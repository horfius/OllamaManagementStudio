using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using ManagementServer.Data;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Security;

/// <summary>Issues ES256 tokens and publishes the matching public keys. Keys rotate every 90 days.</summary>
public class TokenService(IDbContextFactory<AppDbContext> factory, IDataProtectionProvider protection)
{
    private static readonly TimeSpan RotateAfter = TimeSpan.FromDays(90);
    // Published this long before use, so agents that refresh their key cache hourly already know it
    private static readonly TimeSpan PublishAhead = TimeSpan.FromDays(1);
    // Comfortably longer than any token signed by the previous key
    private static readonly TimeSpan KeepAfterReplaced = TimeSpan.FromDays(1);

    private readonly IDataProtector _protector = protection.CreateProtector("jwt-signing.v1");
    private readonly JsonWebTokenHandler _handler = new() { SetDefaultTimesOnTokenCreation = false };
    private readonly ConcurrentDictionary<string, DateTime> _usedAssertions = new();
    private volatile Loaded[] _keys = [];

    private sealed record Loaded(ECDsaSecurityKey Key, DateTime ActivatesAt);

    public string Issuer { get; private set; } = "";

    /// <summary>Runs at startup and hourly.</summary>
    public async Task RefreshKeysAsync()
    {
        await using var db = await factory.CreateDbContextAsync();
        if (await db.Settings.FindAsync("issuer") is not { } issuer)
            db.Settings.Add(issuer = new Setting { Key = "issuer", Value = $"oms:{Guid.NewGuid():D}" });
        Issuer = issuer.Value;

        var now = DateTime.UtcNow;
        var keys = await db.SigningKeys.OrderBy(k => k.ActivatesAt).ToListAsync();
        if (keys.Count == 0) keys.Add(Add(db, now));
        else if (keys[^1].ActivatesAt + RotateAfter - PublishAhead <= now) keys.Add(Add(db, now + PublishAhead));

        for (var i = keys.Count - 2; i >= 0; i--)
        {
            if (keys[i + 1].ActivatesAt + KeepAfterReplaced > now) continue;
            db.SigningKeys.Remove(keys[i]);
            keys.RemoveAt(i);
        }
        await db.SaveChangesAsync();

        _keys = [.. keys.Select(k =>
        {
            var ec = ECDsa.Create();
            ec.ImportPkcs8PrivateKey(_protector.Unprotect(Convert.FromBase64String(k.ProtectedPrivateKey)), out _);
            return new Loaded(new ECDsaSecurityKey(ec) { KeyId = k.Kid }, k.ActivatesAt);
        })];
    }

    private SigningKey Add(AppDbContext db, DateTime activatesAt)
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = new SigningKey
        {
            Kid = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8)),
            PublicKey = ec.ExportSubjectPublicKeyInfo(),
            ProtectedPrivateKey = Convert.ToBase64String(_protector.Protect(ec.ExportPkcs8PrivateKey())),
            CreatedAt = DateTime.UtcNow,
            ActivatesAt = activatesAt,
        };
        db.SigningKeys.Add(key);
        return key;
    }

    public object Jwks() => new
    {
        keys = _keys.Select(k =>
        {
            var p = k.Key.ECDsa.ExportParameters(false);
            return new { kty = "EC", crv = "P-256", use = "sig", alg = "ES256", kid = k.Key.KeyId, x = Base64UrlEncoder.Encode(p.Q.X), y = Base64UrlEncoder.Encode(p.Q.Y) };
        }).ToArray(),
    };

    public string CreateAccessToken(ApiKey key, Guid agentId, IEnumerable<string> scopes, string[] models) =>
        Create(TokenConstants.AgentAudience(agentId), key.UserId, new()
        {
            [TokenConstants.KeyIdClaim] = key.Id.ToString("D"),
            [TokenConstants.ScopeClaim] = string.Join(' ', scopes),
            [TokenConstants.ModelsClaim] = models,
        });

    public const string AgentKeyClaim = "agent_key";

    /// <summary>Bound to the agent's current key, so a machine that has been replaced cannot use an earlier token.</summary>
    public string CreateHubToken(Agent agent) => Create(TokenConstants.ServerAudience, agent.Id, new() { [AgentKeyClaim] = KeyHash(agent) });

    public static string KeyHash(Agent agent) => Convert.ToHexString(SHA256.HashData(agent.PublicKey ?? []));

    private string Create(string audience, Guid subject, Dictionary<string, object> claims)
    {
        var now = DateTime.UtcNow;
        claims["sub"] = subject.ToString("D");
        claims["jti"] = Guid.NewGuid().ToString("N");
        return _handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = now + TokenConstants.AccessTokenLifetime,
            Claims = claims,
            SigningCredentials = new SigningCredentials(_keys.Last(k => k.ActivatesAt <= now).Key, SecurityAlgorithms.EcdsaSha256),
        });
    }

    public TokenValidationParameters HubTokenParameters() => new()
    {
        ValidIssuer = Issuer,
        ValidAudience = TokenConstants.ServerAudience,
        ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256],
        IssuerSigningKeyResolver = (_, _, kid, _) => _keys.Where(k => k.Key.KeyId == kid).Select(k => k.Key),
        ClockSkew = TokenConstants.ClockSkew,
        RequireExpirationTime = true,
        NameClaimType = "sub",
    };

    /// <summary>Verifies an assertion signed by the agent's own key. Each one works once.</summary>
    public async Task<Agent?> VerifyAssertionAsync(string assertion)
    {
        if (assertion.Length > 4096 || !_handler.CanReadToken(assertion)) return null;
        if (!Guid.TryParse(_handler.ReadJsonWebToken(assertion).Issuer, out var agentId)) return null;

        await using var db = await factory.CreateDbContextAsync();
        var agent = await db.Agents.AsNoTracking().SingleOrDefaultAsync(a => a.Id == agentId);
        if (agent?.PublicKey is null) return null;

        using var ec = ECDsa.Create();
        ec.ImportSubjectPublicKeyInfo(agent.PublicKey, out _);
        var result = await _handler.ValidateTokenAsync(assertion, new TokenValidationParameters
        {
            ValidIssuer = agentId.ToString("D"),
            ValidAudience = TokenConstants.ServerAudience,
            ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256],
            IssuerSigningKey = new ECDsaSecurityKey(ec),
            // The agent's assertion may carry any kid; there is only one acceptable key
            TryAllIssuerSigningKeys = true,
            ClockSkew = TokenConstants.ClockSkew,
            RequireExpirationTime = true,
            // Cached signature providers would outlive the disposed key
            CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false },
        });
        if (!result.IsValid || result.SecurityToken is not JsonWebToken token || token.Id is not { Length: > 0 and <= 100 } jti) return null;

        var now = DateTime.UtcNow;
        if (token.ValidTo > now.AddMinutes(3)) return null;
        foreach (var (used, expires) in _usedAssertions)
            if (expires < now) _usedAssertions.TryRemove(used, out _);
        return _usedAssertions.TryAdd($"{agentId}:{jti}", token.ValidTo + TokenConstants.ClockSkew * 2) ? agent : null;
    }
}
