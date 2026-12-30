using System.Net;
using System.Text.Json;
using AgentService.State;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OllamaManagementStudio.Shared;

namespace AgentService.Security;

/// <summary>What a valid token permits on this agent.</summary>
public record AccessGrant(Guid? KeyId, Guid UserId, string[] Scopes, string[] Models, long IssuedAt)
{
    public bool AllModels => Models.Contains(TokenConstants.AllModels);

    /// <summary>Whose requests are counted together.</summary>
    public Guid CallerId => KeyId ?? UserId;
}

/// <param name="StatusCode">401, 429 after too many wrong keys, or 503 when the server is needed for a decision and cannot be reached.</param>
public record CredentialResult(AccessGrant? Grant, int StatusCode = 200, string? Error = null)
{
    public static CredentialResult Reject(string error) => new(null, StatusCodes.Status401Unauthorized, error);
    public static CredentialResult Unavailable(string error) => new(null, StatusCodes.Status503ServiceUnavailable, error);
}

/// <summary>Accepts a token issued by the server for this agent, or an API key that can be exchanged for one.</summary>
public class CredentialValidator(SigningKeyCache keys, ApiKeyExchanger exchanger, RevocationList revocations, AgentStore store)
{
    private const int MaxTokenLength = 32 * 1024;
    private readonly JsonWebTokenHandler _handler = new() { MapInboundClaims = false, MaximumTokenSizeInBytes = MaxTokenLength };

    public async Task<CredentialResult> ValidateAsync(string credential, IPAddress? client)
    {
        if (!credential.StartsWith(TokenConstants.ApiKeyPrefix, StringComparison.Ordinal))
        {
            var direct = await ValidateTokenAsync(credential);
            return direct.Grant is { } grant && revocations.IsRevoked(grant) ? CredentialResult.Reject("This access has been revoked.") : direct;
        }

        var (result, token) = await ValidateKeyAsync(credential, client, stale: null);
        if (result.Grant is not { } first || !revocations.IsRevoked(first)) return result;

        // The key may still be good and only its permissions changed. Revocations have a resolution of one
        // second, so a token issued within the same second would count as revoked too.
        await Task.Delay(TimeSpan.FromSeconds(1));
        (result, _) = await ValidateKeyAsync(credential, client, stale: token);
        return result.Grant is { } second && revocations.IsRevoked(second) ? CredentialResult.Reject("This access has been revoked.") : result;
    }

    private async Task<(CredentialResult Result, string? Token)> ValidateKeyAsync(string apiKey, IPAddress? client, string? stale)
    {
        var exchange = await exchanger.ExchangeAsync(apiKey, client, stale);
        return exchange.Outcome switch
        {
            ExchangeOutcome.Accepted => (await ValidateTokenAsync(exchange.Token!), exchange.Token),
            ExchangeOutcome.Rejected => (CredentialResult.Reject("The API key is not valid for this agent."), null),
            ExchangeOutcome.Limited => (new CredentialResult(null, StatusCodes.Status429TooManyRequests, "Too many wrong API keys came from this address. Try again in a minute."), null),
            _ => (CredentialResult.Unavailable("The management server cannot be reached to check this API key. Try again shortly."), null),
        };
    }

    private async Task<CredentialResult> ValidateTokenAsync(string credential)
    {
        var invalid = CredentialResult.Reject("The access token is not valid for this agent.");
        if (credential.Length > MaxTokenLength || !_handler.CanReadToken(credential)) return invalid;

        string kid;
        try { kid = _handler.ReadJsonWebToken(credential).Kid; }
        catch (Exception e) when (e is ArgumentException or SecurityTokenException) { return invalid; }
        if (string.IsNullOrEmpty(kid)) return invalid;

        if (await keys.FindAsync(kid) is not { } key)
            return keys.IsEmpty ? CredentialResult.Unavailable("The management server cannot be reached to check this token. Try again shortly.") : invalid;

        var result = await _handler.ValidateTokenAsync(credential, new TokenValidationParameters
        {
            ValidIssuer = store.State.Issuer,
            ValidAudience = TokenConstants.AgentAudience(store.State.AgentId),
            ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256],
            // The only key considered, whatever else the token's header suggests
            IssuerSigningKey = key,
            TryAllIssuerSigningKeys = false,
            ClockSkew = TokenConstants.ClockSkew,
            RequireExpirationTime = true,
            RequireSignedTokens = true,
        });
        if (!result.IsValid)
            return result.Exception is SecurityTokenExpiredException ? CredentialResult.Reject("The access token has expired.") : invalid;
        return ReadGrant((JsonWebToken)result.SecurityToken) is { } grant ? new CredentialResult(grant) : invalid;
    }

    private static AccessGrant? ReadGrant(JsonWebToken token)
    {
        using var payload = JsonDocument.Parse(Base64UrlEncoder.DecodeBytes(token.EncodedPayload));
        var claims = payload.RootElement;
        if (!Guid.TryParse(Text("sub"), out var user) || !claims.TryGetProperty("iat", out var iat) || !iat.TryGetInt64(out var issuedAt)) return null;

        Guid? key = null;
        if (Text(TokenConstants.KeyIdClaim) is { } keyText)
        {
            if (!Guid.TryParse(keyText, out var parsed)) return null;
            key = parsed;
        }
        string[] models = claims.TryGetProperty(TokenConstants.ModelsClaim, out var list) && list.ValueKind == JsonValueKind.Array
            ? [.. list.EnumerateArray().Where(m => m.ValueKind == JsonValueKind.String).Select(m => m.GetString()!)]
            : [];
        return new AccessGrant(key, user, Text(TokenConstants.ScopeClaim)?.Split(' ', StringSplitOptions.RemoveEmptyEntries) ?? [], models, issuedAt);

        string? Text(string name) => claims.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }
}
