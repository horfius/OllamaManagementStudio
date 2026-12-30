using ManagementServer.Data;
using ManagementServer.Hubs;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Services;

/// <summary>Tells agents to stop honouring tokens that were issued before access changed.</summary>
public class RevocationService(IDbContextFactory<AppDbContext> factory, IHubContext<AgentHub, IAgentClient> hub)
{
    public async Task RevokeAsync(Guid? keyId = null, Guid? userId = null)
    {
        await using var db = await factory.CreateDbContextAsync();
        var entry = new RevocationEntry { KeyId = keyId, UserId = userId };
        db.Revocations.Add(entry);
        await db.SaveChangesAsync();
        await hub.Clients.Group(AgentHub.Accepted).ApplyRevocations([ToContract(entry)]);
    }

    /// <summary>Everything an agent may have missed while offline. Older tokens have expired anyway.</summary>
    public async Task<List<Revocation>> RecentAsync()
    {
        await using var db = await factory.CreateDbContextAsync();
        var since = DateTime.UtcNow - TokenConstants.AccessTokenLifetime - TokenConstants.ClockSkew * 2;
        return [.. (await db.Revocations.Where(r => r.At >= since).ToListAsync()).Select(ToContract)];
    }

    private static Revocation ToContract(RevocationEntry r) => new(r.KeyId, r.UserId, new DateTimeOffset(r.At).ToUnixTimeSeconds());
}
