using System.Security.Cryptography;
using ManagementServer.Data;
using ManagementServer.Security;
using Microsoft.EntityFrameworkCore;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Services;

public record TokenResult(TokenResponse? Token, int Status, string? Error);

public class ApiKeyService(IDbContextFactory<AppDbContext> factory, SecretStore secrets, TokenService tokens, RevocationService revocations)
{
    public async Task<List<ApiKey>> ListOwnAsync(Guid actorId)
    {
        await using var db = await factory.CreateDbContextAsync();
        await db.RequireUserAsync(actorId);
        return await db.ApiKeys.AsNoTracking().Include(k => k.Agent).Where(k => k.UserId == actorId && k.RevokedAt == null)
            .OrderByDescending(k => k.CreatedAt).ToListAsync();
    }

    /// <returns>The complete key. It cannot be recovered later.</returns>
    public async Task<string> CreateAsync(Guid actorId, string name, DateTime? expiresAt, Guid? agentId, string[] scopes)
    {
        name = name.Trim();
        if (name.Length is 0 or > 64) throw new UserErrorException("Give the key a name of up to 64 characters.");
        if (expiresAt <= DateTime.UtcNow) throw new UserErrorException("The expiry must be in the future.");
        if (scopes.Length == 0 || scopes.Except(Scopes.All).Any()) throw new UserErrorException("Choose at least one permission.");

        await using var db = await factory.CreateDbContextAsync();
        var actor = await db.RequireUserAsync(actorId);
        if (agentId is { } id && !actor.IsAdmin && await db.Grants.FindAsync(actorId, id) is null) throw new AccessDeniedException();

        var keyId = Guid.NewGuid();
        var (key, hash) = ApiKeySecret.Create(keyId, secrets);
        db.ApiKeys.Add(new ApiKey { Id = keyId, UserId = actorId, Name = name, SecretHash = hash, Scopes = scopes, AgentId = agentId, ExpiresAt = expiresAt });
        db.Audit(actor.UserName, "api-key.create", name);
        await db.SaveChangesAsync();
        return key;
    }

    /// <summary>Owners revoke their own keys; administrators can revoke any.</summary>
    public async Task RevokeAsync(Guid actorId, Guid keyId)
    {
        await using (var db = await factory.CreateDbContextAsync())
        {
            var actor = await db.RequireUserAsync(actorId);
            var key = await db.ApiKeys.FindAsync(keyId);
            if (key is null || (key.UserId != actorId && !actor.IsAdmin)) throw new AccessDeniedException();
            key.RevokedAt ??= DateTime.UtcNow;
            db.Audit(actor.UserName, "api-key.revoke", key.Name);
            await db.SaveChangesAsync();
        }
        await revocations.RevokeAsync(keyId: keyId);
    }

    /// <summary>Exchanges an API key for a token limited to one agent and to what the owner may do there now.</summary>
    public async Task<TokenResult> ExchangeAsync(string? presented, string? agentRef)
    {
        var unauthorized = new TokenResult(null, 401, "The API key is not valid.");
        if (!ApiKeySecret.TryParse(presented, out var keyId, out var secret)) return unauthorized;

        await using var db = await factory.CreateDbContextAsync();
        var key = await db.ApiKeys.Include(k => k.User).SingleOrDefaultAsync(k => k.Id == keyId);
        var hash = ApiKeySecret.Hash(secret, secrets);
        if (key is null || !CryptographicOperations.FixedTimeEquals(hash, key.SecretHash)) return unauthorized;
        var now = DateTime.UtcNow;
        if (key.RevokedAt is not null || key.ExpiresAt <= now || key.User!.IsDisabled) return unauthorized;

        var usable = db.Agents.Include(a => a.Grants.Where(g => g.UserId == key.UserId)).AsNoTracking();
        if (key.AgentId is { } only) usable = usable.Where(a => a.Id == only);
        if (!key.User.IsAdmin) usable = usable.Where(a => a.Grants.Any(g => g.UserId == key.UserId));

        Agent? agent;
        if (string.IsNullOrWhiteSpace(agentRef))
        {
            var candidates = await usable.Take(2).ToListAsync();
            if (candidates.Count > 1) return new(null, 400, "This key can use several agents. Send {\"agent\": \"name\"}.");
            agent = candidates.SingleOrDefault();
        }
        else
        {
            agent = Guid.TryParse(agentRef, out var agentId)
                ? await usable.SingleOrDefaultAsync(a => a.Id == agentId)
                : await usable.SingleOrDefaultAsync(a => a.Name == agentRef);
        }
        if (agent is null) return new(null, 403, "This key has no access to that agent.");

        var grant = agent.Grants.SingleOrDefault();
        string[] allowed = key.User.IsAdmin || grant!.CanManage ? Scopes.All : [Scopes.Infer];
        var scopes = key.Scopes.Intersect(allowed).ToArray();
        if (scopes.Length == 0) return new(null, 403, "This key has no permissions on that agent.");
        string[] models = key.User.IsAdmin ? [TokenConstants.AllModels] : grant!.Models;

        if (key.LastUsedAt is null || now - key.LastUsedAt > TimeSpan.FromMinutes(1))
            await db.ApiKeys.Where(k => k.Id == keyId).ExecuteUpdateAsync(s => s.SetProperty(k => k.LastUsedAt, now));

        // Agents refuse tokens issued in the same second as a revocation, so one issued right now would be dead on arrival
        if (await db.Revocations.Where(r => r.KeyId == keyId || r.UserId == key.UserId).MaxAsync(r => (DateTime?)r.At) is { } revoked)
        {
            var usableFrom = DateTimeOffset.FromUnixTimeSeconds(new DateTimeOffset(revoked).ToUnixTimeSeconds() + 1).UtcDateTime;
            var wait = usableFrom - DateTime.UtcNow;
            if (wait > TimeSpan.Zero) await Task.Delay(wait + TimeSpan.FromMilliseconds(20));
        }

        return new(new TokenResponse(tokens.CreateAccessToken(key, agent.Id, scopes, models), "Bearer",
            (int)TokenConstants.AccessTokenLifetime.TotalSeconds, agent.Url), 200, null);
    }
}
