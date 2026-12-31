using System.Security.Cryptography;
using ManagementServer.Data;
using ManagementServer.Security;
using Microsoft.EntityFrameworkCore;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Services;

public record TokenResult(TokenResponse? Token, int Status, string? Error);

public class ApiKeyService(IDbContextFactory<AppDbContext> factory, SecretStore secrets, TokenService tokens, RevocationService revocations, AgentDirectory agents, DatabaseHealth database)
{
    private const int MaxKeys = 100;

    public async Task<List<ApiKey>> ListOwnAsync(Guid actorId)
    {
        await using var db = await factory.CreateDbContextAsync();
        await db.RequireUserAsync(actorId);
        return await db.ApiKeys.AsNoTracking().Include(k => k.Agent).Where(k => k.UserId == actorId && k.RevokedAt == null)
            .OrderByDescending(k => k.CreatedAt).ToListAsync();
    }

    /// <summary>For administrators: a user's keys, so that they can be found and revoked.</summary>
    public async Task<List<ApiKey>> ListForUserAsync(Guid actorId, Guid userId)
    {
        await using var db = await factory.CreateDbContextAsync();
        await db.RequireAdminAsync(actorId);
        return await db.ApiKeys.AsNoTracking().Include(k => k.Agent).Where(k => k.UserId == userId && k.RevokedAt == null)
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
        if (await db.ApiKeys.CountAsync(k => k.UserId == actorId && k.RevokedAt == null) >= MaxKeys)
            throw new UserErrorException($"You already have {MaxKeys} API keys. Revoke one you no longer use.");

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

    /// <summary>The joined agents a key can use, or null if the key is not valid.</summary>
    /// <param name="tags">Only agents that have all of these.</param>
    public async Task<List<AgentListing>?> ListAgentsAsync(string? presented, params string?[] tags)
    {
        await using var db = await factory.CreateDbContextAsync();
        if (await FindValidAsync(db, presented) is not { } key) return null;
        return [.. (await agents.ListAsync(key.UserId))
            .Where(a => a.Health != AgentHealth.Joining && (key.AgentId is null || key.AgentId == a.Agent.Id))
            .Where(a => tags.All(t => a.Agent.Tags.Contains(t?.Trim(), StringComparer.OrdinalIgnoreCase)))
            .Select(a => (View: a, Scopes: EffectiveScopes(key, a.CanManage)))
            .Where(a => a.Scopes.Length > 0)
            .Select(a => new AgentListing(a.View.Agent.Id, a.View.Agent.Name, a.View.Agent.Url,
                a.View.Health switch { AgentHealth.Online => "online", AgentHealth.NeedsAttention => "needs_attention", _ => "offline" },
                a.View.LastSeen, a.Scopes,
                [.. (a.View.Status?.Models ?? []).Select(m => new AgentListingModel(m.Name, m.Size, m.ParameterSize, m.Quantization, m.ContextLength, m.LoadedContextLength))],
                a.View.Status?.Selected is { State: ModelState.Running } selected ? selected.Name : null, a.View.Agent.Tags))];
    }

    /// <summary>The tags of those agents, or null if the key is not valid. Tags of other agents stay hidden.</summary>
    public async Task<List<TagListing>?> ListTagsAsync(string? presented) =>
        await ListAgentsAsync(presented) is { } listed
            ? [.. listed.SelectMany(a => a.Tags).GroupBy(t => t).OrderBy(g => g.Key, StringComparer.Ordinal).Select(g => new TagListing(g.Key, g.Count()))]
            : null;

    private async Task<ApiKey?> FindValidAsync(AppDbContext db, string? presented)
    {
        if (!ApiKeySecret.TryParse(presented, out var keyId, out var secret)) return null;
        var key = await db.ApiKeys.Include(k => k.User).SingleOrDefaultAsync(k => k.Id == keyId);
        var hash = ApiKeySecret.Hash(secret, secrets);
        if (key is null || !CryptographicOperations.FixedTimeEquals(hash, key.SecretHash)) return null;
        var now = DateTime.UtcNow;
        if (key.RevokedAt is not null || key.ExpiresAt <= now || key.User!.IsDisabled) return null;

        if (key.LastUsedAt is null || now - key.LastUsedAt > TimeSpan.FromMinutes(1))
            await database.TryWriteAsync(() => db.ApiKeys.Where(k => k.Id == keyId).ExecuteUpdateAsync(s => s.SetProperty(k => k.LastUsedAt, now)));
        return key;
    }

    /// <summary>A key can only narrow what its owner may do.</summary>
    private static string[] EffectiveScopes(ApiKey key, bool canManage) => [.. key.Scopes.Intersect(canManage ? Scopes.All : [Scopes.Infer])];

    /// <summary>Exchanges an API key for a token limited to one agent and to what the owner may do there now.</summary>
    public async Task<TokenResult> ExchangeAsync(string? presented, string? agentRef)
    {
        var unauthorized = new TokenResult(null, 401, "The API key is not valid.");
        await using var db = await factory.CreateDbContextAsync();
        if (await FindValidAsync(db, presented) is not { } key) return unauthorized;

        var usable = db.Agents.Include(a => a.Grants.Where(g => g.UserId == key.UserId)).AsNoTracking();
        if (key.AgentId is { } only) usable = usable.Where(a => a.Id == only);
        if (!key.User!.IsAdmin) usable = usable.Where(a => a.Grants.Any(g => g.UserId == key.UserId));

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
        var scopes = EffectiveScopes(key, key.User.IsAdmin || grant!.CanManage);
        if (scopes.Length == 0) return new(null, 403, "This key has no permissions on that agent.");
        string[] models = key.User.IsAdmin ? [TokenConstants.AllModels] : grant!.Models;

        // Agents refuse tokens issued in the same second as a revocation, so one issued right now would be dead on arrival
        if (await db.Revocations.Where(r => r.KeyId == key.Id || r.UserId == key.UserId).MaxAsync(r => (DateTime?)r.At) is { } revoked)
        {
            var usableFrom = DateTimeOffset.FromUnixTimeSeconds(new DateTimeOffset(revoked).ToUnixTimeSeconds() + 1).UtcDateTime;
            var wait = usableFrom - DateTime.UtcNow;
            if (wait > TimeSpan.Zero) await Task.Delay(wait + TimeSpan.FromMilliseconds(20));
        }

        return new(new TokenResponse(tokens.CreateAccessToken(key, agent.Id, scopes, models), "Bearer",
            (int)TokenConstants.AccessTokenLifetime.TotalSeconds, agent.Url), 200, null);
    }
}
