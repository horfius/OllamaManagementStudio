using System.Text.Json;
using ManagementServer.Data;
using ManagementServer.Security;
using ManagementServer.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Hubs;

[Authorize(AuthenticationSchemes = Scheme)]
public class AgentHub(
    IDbContextFactory<AppDbContext> factory, AgentRegistry registry, CommandService commands, CertificateIssuer issuer, RevocationService revocations, DatabaseHealth database)
    : Hub<IAgentClient>, IAgentHub
{
    public const string Scheme = "AgentToken";
    /// <summary>Connections that passed the check in Hello. Only these receive broadcasts.</summary>
    public const string Accepted = "accepted";
    private static readonly TimeSpan PersistInterval = TimeSpan.FromMinutes(1);

    private Guid AgentId => Guid.Parse(Context.User!.FindFirst("sub")!.Value);

    public async Task<AgentWelcome> Hello(AgentStatus status)
    {
        await using var db = await factory.CreateDbContextAsync();
        if (await db.Agents.FindAsync(AgentId) is not { } agent || Context.User!.FindFirst(TokenService.AgentKeyClaim)?.Value != TokenService.KeyHash(agent))
        {
            Context.Abort(); // removed or replaced since its token was issued
            throw new HubException("This agent is not registered.");
        }
        registry.Connect(agent.Id, new LiveAgent(Context.ConnectionId, Context.Abort));
        await Groups.AddToGroupAsync(Context.ConnectionId, Accepted);
        await ReportStatus(status);
        await commands.ResendUnfinishedAsync(agent.Id, Clients.Caller);
        return new AgentWelcome(agent.CertificateNames, await revocations.RecentAsync());
    }

    public async Task ReportStatus(AgentStatus status)
    {
        var live = Live();
        var now = DateTime.UtcNow;
        status = AgentDirectory.Sanitize(status);
        live.Status = status;
        live.LastSeen = now;
        if (now - live.LastPersisted > PersistInterval)
        {
            live.LastPersisted = now;
            await PersistAsync(status, now);
        }
    }

    public Task ReportCommand(CommandUpdate update)
    {
        Live();
        return commands.ApplyUpdateAsync(AgentId, update);
    }

    public Task<CertificateIssueResponse> RequestCertificate(CertificateIssueRequest request)
    {
        Live();
        return issuer.IssueAsync(AgentId, request.Csr ?? "", Context.ConnectionAborted);
    }

    public override async Task OnDisconnectedAsync(Exception? exception)
    {
        if (registry.Connection(AgentId) is { Status: { } status } live && live.ConnectionId == Context.ConnectionId) await PersistAsync(status, live.LastSeen);
        registry.Disconnect(AgentId, Context.ConnectionId);
        await base.OnDisconnectedAsync(exception);
    }

    /// <summary>Only the current connection of an agent may act; Hello must come first.</summary>
    private LiveAgent Live() => registry.Connection(AgentId) is { } live && live.ConnectionId == Context.ConnectionId
        ? live
        : throw new HubException("Call Hello first.");

    private async Task PersistAsync(AgentStatus status, DateTime seen)
    {
        var json = JsonSerializer.Serialize(status);
        var agentId = AgentId;
        await using var db = await factory.CreateDbContextAsync();
        await database.TryWriteAsync(() => db.Agents.Where(a => a.Id == agentId).ExecuteUpdateAsync(s => s.SetProperty(a => a.LastSeenAt, seen).SetProperty(a => a.LastStatusJson, json)));
    }
}
