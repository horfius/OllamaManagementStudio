using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using ManagementServer.Data;
using ManagementServer.Hubs;
using ManagementServer.Security;
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Services;

public enum AgentHealth { Joining, Offline, NeedsAttention, Online }

public record AgentView(Agent Agent, AgentHealth Health, AgentStatus? Status, DateTime? LastSeen, bool CanManage, string[] Models)
{
    /// <summary>What needs attention, in words.</summary>
    public string? Problem => Health switch
    {
        AgentHealth.NeedsAttention when Status!.Ollama != OllamaState.Running => $"Ollama is not running. {Status.OllamaError}".TrimEnd(),
        AgentHealth.NeedsAttention when Status!.Selected is { State: ModelState.Faulting } m => $"{m.Name} could not be started. {m.Error}".TrimEnd(),
        AgentHealth.NeedsAttention when Status!.CertificateError is { } e => $"Certificate problem: {e}",
        AgentHealth.NeedsAttention => "The agent has no valid certificate, so applications can't connect to it.",
        _ => null,
    };
}

public class AgentDirectory(
    IDbContextFactory<AppDbContext> factory, AgentRegistry registry, IHubContext<AgentHub, IAgentClient> hub, TokenService tokens)
{
    public static readonly TimeSpan JoinTokenLifetime = TimeSpan.FromHours(1);
    public const int MaxTags = 10, MaxTagLength = 32;

    public Task<List<AgentView>> ListAsync(Guid actorId) => QueryAsync(actorId, null);

    public async Task<AgentView?> GetAsync(Guid actorId, Guid agentId) => (await QueryAsync(actorId, agentId)).SingleOrDefault();

    private async Task<List<AgentView>> QueryAsync(Guid actorId, Guid? only)
    {
        await using var db = await factory.CreateDbContextAsync();
        var actor = await db.RequireUserAsync(actorId);
        var agents = await db.Agents.AsNoTracking().Include(a => a.Grants.Where(g => g.UserId == actorId))
            .Where(a => only == null || a.Id == only)
            .Where(a => actor.IsAdmin || a.Grants.Any(g => g.UserId == actorId)).OrderBy(a => a.Name).ToListAsync();
        return [.. agents.Select(a => View(a, actor.IsAdmin))];
    }

    /// <summary>For the server's own use: every agent, as an administrator sees it.</summary>
    internal async Task<List<AgentView>> ListAllAsync()
    {
        await using var db = await factory.CreateDbContextAsync();
        return [.. (await db.Agents.AsNoTracking().OrderBy(a => a.Name).ToListAsync()).Select(a => View(a, isAdmin: true))];
    }

    private AgentView View(Agent agent, bool isAdmin)
    {
        var live = registry.Online(agent.Id);
        var status = live?.Status ?? ReadStored(agent.LastStatusJson);
        var grant = agent.Grants.SingleOrDefault();
        var canManage = isAdmin || grant is { CanManage: true };
        string[] models = isAdmin ? [TokenConstants.AllModels] : grant?.Models ?? [];
        if (status is not null)
        {
            bool Visible(string model) => ModelName.TryNormalize(model, out var name) && ModelName.IsAllowed(name, models);
            status = status with { Models = [.. status.Models.Where(m => Visible(m.Name))], Selected = status.Selected is { } s && Visible(s.Name) ? s : null,
                Resources = canManage ? status.Resources : null };
        }
        // From the filtered status, so that nobody is told about a problem they cannot see
        var health = agent.PublicKey is null ? AgentHealth.Joining
            : live?.Status is null || status is not { } current ? AgentHealth.Offline
            : current.Ollama != OllamaState.Running || current.CertificateError is not null || current.Selected?.State == ModelState.Faulting || !(current.CertificateExpiresAt > DateTime.UtcNow) ? AgentHealth.NeedsAttention
            : AgentHealth.Online;
        return new AgentView(agent, health, status, live?.LastSeen ?? agent.LastSeenAt, canManage, models);
    }

    /// <summary>JSON can leave any reference null, and one faulty agent must not break the pages that list all of them.</summary>
    public static AgentStatus Sanitize(AgentStatus status) => status with
    {
        AgentVersion = status.AgentVersion ?? "",
        HostMode = status.HostMode ?? "",
        Models = [.. (status.Models ?? []).Where(m => m?.Name is not null).Select(m => m with
            { ContextLength = m.ContextLength > 0 ? m.ContextLength : null, LoadedContextLength = m.LoadedContextLength > 0 ? m.LoadedContextLength : null })],
        Selected = status.Selected?.Name is null ? null : status.Selected,
        LoadedModels = [.. (status.LoadedModels ?? []).Where(m => m is not null)],
    };

    private static AgentStatus? ReadStored(string? json)
    {
        try { return json is not null && JsonSerializer.Deserialize<AgentStatus>(json) is { } status ? Sanitize(status) : null; }
        catch (JsonException) { return null; }
    }

    /// <returns>The agent and its one-time join token, which is stored only as a hash.</returns>
    public async Task<(Guid Id, string Token)> CreateAsync(Guid actorId, string name, string certificateNames, int port)
    {
        name = name.Trim();
        if (name.Length is 0 or > 64 || Guid.TryParse(name, out _)) throw new UserErrorException("Give the agent a name of up to 64 characters.");
        var names = ParseNames(certificateNames);
        if (port is < 1 or > 65535) throw new UserErrorException("The port must be between 1 and 65535.");

        await using var db = await factory.CreateDbContextAsync();
        var actor = await db.RequireAdminAsync(actorId);
        if (await db.Agents.AnyAsync(a => a.Name == name)) throw new UserErrorException("Another agent already has that name.");
        var agent = new Agent { Name = name, CertificateNames = names, Port = port };
        var token = SetJoinToken(agent);
        db.Agents.Add(agent);
        db.Audit(actor.UserName, "agent.create", name);
        await db.SaveChangesAsync();
        return (agent.Id, token);
    }

    /// <summary>Lets a machine join (or rejoin) under an existing entry. The old identity works until the new one enrolls.</summary>
    public async Task<string> RenewJoinTokenAsync(Guid actorId, Guid agentId)
    {
        await using var db = await factory.CreateDbContextAsync();
        var actor = await db.RequireAdminAsync(actorId);
        var agent = await db.Agents.FindAsync(agentId) ?? throw new UserErrorException("That agent no longer exists.");
        var token = SetJoinToken(agent);
        db.Audit(actor.UserName, "agent.join-token", agent.Name);
        await db.SaveChangesAsync();
        return token;
    }

    public async Task UpdateNamesAsync(Guid actorId, Guid agentId, string certificateNames, int port)
    {
        var names = ParseNames(certificateNames);
        if (port is < 1 or > 65535) throw new UserErrorException("The port must be between 1 and 65535.");
        await using var db = await factory.CreateDbContextAsync();
        var actor = await db.RequireAdminAsync(actorId);
        var agent = await db.Agents.FindAsync(agentId) ?? throw new UserErrorException("That agent no longer exists.");
        var changed = !agent.CertificateNames.SequenceEqual(names);
        agent.CertificateNames = names;
        agent.Port = port;
        db.Audit(actor.UserName, "agent.update", agent.Name);
        await db.SaveChangesAsync();
        if (changed && registry.Online(agentId) is { } live) await hub.Clients.Client(live.ConnectionId).RenewCertificate(names);
    }

    public async Task UpdateTagsAsync(Guid actorId, Guid agentId, string tags)
    {
        var parsed = ParseTags(tags);
        await using var db = await factory.CreateDbContextAsync();
        var actor = await db.RequireAdminAsync(actorId);
        var agent = await db.Agents.FindAsync(agentId) ?? throw new UserErrorException("That agent no longer exists.");
        agent.Tags = parsed;
        db.Audit(actor.UserName, "agent.tags", $"{agent.Name}: {string.Join(", ", parsed)}");
        await db.SaveChangesAsync();
    }

    public async Task RequestRenewalAsync(Guid actorId, Guid agentId)
    {
        await using var db = await factory.CreateDbContextAsync();
        await db.RequireAdminAsync(actorId);
        var agent = await db.Agents.FindAsync(agentId);
        if (agent is null || registry.Online(agentId) is not { } live) throw new UserErrorException("The agent is offline.");
        await hub.Clients.Client(live.ConnectionId).RenewCertificate(agent.CertificateNames);
    }

    public async Task RemoveAsync(Guid actorId, Guid agentId)
    {
        await using var db = await factory.CreateDbContextAsync();
        var actor = await db.RequireAdminAsync(actorId);
        var agent = await db.Agents.FindAsync(agentId);
        if (agent is null) return;
        db.Agents.Remove(agent);
        db.Audit(actor.UserName, "agent.remove", agent.Name);
        await db.SaveChangesAsync();
        registry.Connection(agentId)?.Abort();
    }

    /// <summary>Consumes a join token. The conditional update means only one of several racing requests can win.</summary>
    public async Task<EnrollResponse?> EnrollAsync(EnrollRequest request)
    {
        if (request.Token is null || request.PublicKey is null) return null;
        byte[] publicKey;
        try
        {
            publicKey = Convert.FromBase64String(request.PublicKey);
            using var ec = ECDsa.Create();
            ec.ImportSubjectPublicKeyInfo(publicKey, out _);
            if (ec.KeySize != 256) return null;
        }
        catch (Exception e) when (e is FormatException or CryptographicException)
        {
            return null;
        }

        var hash = HashJoinToken(request.Token);
        var now = DateTime.UtcNow;
        await using var db = await factory.CreateDbContextAsync();
        var agent = await db.Agents.AsNoTracking().SingleOrDefaultAsync(a => a.JoinTokenHash == hash && a.JoinTokenExpiresAt > now);
        if (agent is null) return null;
        // Together with the audit entry, so that an identity never changes without a trace
        await using var transaction = await db.Database.BeginTransactionAsync();
        var won = await db.Agents.Where(a => a.Id == agent.Id && a.JoinTokenHash == hash).ExecuteUpdateAsync(s => s
            .SetProperty(a => a.JoinTokenHash, (byte[]?)null)
            .SetProperty(a => a.JoinTokenExpiresAt, (DateTime?)null)
            .SetProperty(a => a.PublicKey, publicKey)
            .SetProperty(a => a.JoinedAt, now));
        if (won != 1) return null;

        db.Audit(agent.Name, "agent.join", request.Version is { Length: <= 50 } version ? version : null);
        await db.SaveChangesAsync();
        await transaction.CommitAsync();
        registry.Connection(agent.Id)?.Abort(); // a previous machine under this entry loses its place
        return new EnrollResponse(agent.Id, agent.Name, tokens.Issuer, agent.CertificateNames);
    }

    private static string SetJoinToken(Agent agent)
    {
        var token = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        agent.JoinTokenHash = HashJoinToken(token);
        agent.JoinTokenExpiresAt = DateTime.UtcNow + JoinTokenLifetime;
        return token;
    }

    private static byte[] HashJoinToken(string token) => SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(token));

    /// <summary>Lower case and without duplicates, so that "Chat" and "chat" are one tag.</summary>
    public static string[] ParseTags(string input)
    {
        var tags = input.Split([',', ' ', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(t => t.ToLowerInvariant()).Distinct().Order(StringComparer.Ordinal).ToArray();
        if (tags.Length > MaxTags) throw new UserErrorException($"An agent can have up to {MaxTags} tags.");
        foreach (var tag in tags)
            if (tag.Length > MaxTagLength || !tag.All(c => char.IsLetterOrDigit(c) || c is '-' or '_' or '.'))
                throw new UserErrorException($"“{tag}” is not a valid tag. Use up to {MaxTagLength} letters, digits, hyphens, dots or underscores.");
        return tags;
    }

    public static string[] ParseNames(string input)
    {
        var names = input.Split([',', ' ', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(n => IPAddress.TryParse(n, out var ip) ? ip.ToString() : n.ToLowerInvariant()).Distinct().ToArray();
        if (names.Length == 0) throw new UserErrorException("Enter at least one DNS name or IP address that applications will use.");
        foreach (var name in names)
            if (!IPAddress.TryParse(name, out _) && (name.Length > 253 || Uri.CheckHostName(name) != UriHostNameType.Dns || name.Contains('_')))
                throw new UserErrorException($"“{name}” is not a valid DNS name or IP address.");
        return names;
    }
}
