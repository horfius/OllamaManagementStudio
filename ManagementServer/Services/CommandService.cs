using ManagementServer.Data;
using ManagementServer.Hubs;
using ManagementServer.Security;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Services;

/// <summary>Durable commands: stored first, then pushed, and pushed again when an agent reconnects.</summary>
public class CommandService(IDbContextFactory<AppDbContext> factory, AgentRegistry registry, IHubContext<AgentHub, IAgentClient> hub)
{
    // A delete that was queued yesterday should not fire when a machine comes back today.
    // Only a pull that already started may resume later, because repeating it does no harm
    private static readonly TimeSpan QueueLifetime = TimeSpan.FromHours(1);
    private static readonly CommandState[] Active = [CommandState.Queued, CommandState.Running];

    public async Task<Guid> SendAsync(Guid actorId, Guid agentId, CommandType type, string model)
    {
        if (!ModelName.TryNormalize(model, out var canonical)) throw new UserErrorException("Enter a model name such as llama3.2:3b.");
        if (ModelName.IsCloud(canonical)) throw new UserErrorException("Cloud models send prompts to ollama.com, so they are blocked.");

        await using var db = await factory.CreateDbContextAsync();
        var actor = await db.RequireManagerAsync(actorId, agentId, canonical);
        if (registry.Online(agentId) is not { } live) throw new UserErrorException("The agent is offline. Try again when it reconnects.");
        // Starting a model unloads the selected one, which this user may not be allowed to touch or even see
        if (type == CommandType.StartModel && live.Status?.Selected is { State: not ModelState.Stopped } selected && !await MayManageAsync(db, actorId, agentId, selected.Name))
            throw new UserErrorException("This agent is running another model that you don't have access to. Ask an administrator to stop it first.");
        if (await db.Commands.AnyAsync(c => c.AgentId == agentId && c.Type == type && c.Model == canonical && Active.Contains(c.State)))
            throw new UserErrorException("That is already in progress.");

        var agentName = (await db.Agents.FindAsync(agentId))!.Name;
        var command = new Command { AgentId = agentId, Type = type, Model = canonical, RequestedBy = actor.UserName };
        db.Commands.Add(command);
        db.Audit(actor.UserName, $"command.{type}", $"{agentName}: {canonical}");
        await db.SaveChangesAsync();
        await hub.Clients.Client(live.ConnectionId).ExecuteCommand(new AgentCommand(command.Id, type, canonical));
        registry.Notify(agentId);
        return command.Id;
    }

    public async Task CancelAsync(Guid actorId, Guid commandId)
    {
        await using var db = await factory.CreateDbContextAsync();
        var command = await db.Commands.FindAsync(commandId) ?? throw new UserErrorException("That task no longer exists.");
        await db.RequireManagerAsync(actorId, command.AgentId, command.Model);
        if (registry.Online(command.AgentId) is not { } live) throw new UserErrorException("The agent is offline.");
        await hub.Clients.Client(live.ConnectionId).CancelCommand(commandId);
    }

    public async Task<List<Command>> RecentAsync(Guid actorId, Guid agentId)
    {
        await using var db = await factory.CreateDbContextAsync();
        await db.RequireManagerAsync(actorId, agentId, null);
        var since = DateTime.UtcNow.AddDays(-1);
        var commands = await db.Commands.AsNoTracking().Where(c => c.AgentId == agentId && (c.CreatedAt > since || Active.Contains(c.State)))
            .OrderByDescending(c => c.CreatedAt).Take(100).ToListAsync();
        var actor = await db.RequireUserAsync(actorId);
        var grant = await db.Grants.FindAsync(actorId, agentId);
        return [.. commands.Where(c => actor.IsAdmin || (c.Model is not null && ModelName.IsAllowed(c.Model, grant!.Models))).Take(20)];
    }

    private static async Task<bool> MayManageAsync(AppDbContext db, Guid actorId, Guid agentId, string model)
    {
        try
        {
            await db.RequireManagerAsync(actorId, agentId, ModelName.TryNormalize(model, out var name) ? name : model);
            return true;
        }
        catch (AccessDeniedException)
        {
            return false;
        }
    }

    public async Task ResendUnfinishedAsync(Guid agentId, IAgentClient client)
    {
        await using var db = await factory.CreateDbContextAsync();
        var expired = DateTime.UtcNow - QueueLifetime;
        await db.Commands.Where(c => c.AgentId == agentId && c.CreatedAt < expired &&
                (c.State == CommandState.Queued || (c.State == CommandState.Running && c.Type != CommandType.PullModel)))
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.State, CommandState.Expired).SetProperty(c => c.CompletedAt, DateTime.UtcNow));
        foreach (var c in await db.Commands.AsNoTracking().Where(c => c.AgentId == agentId && Active.Contains(c.State)).ToListAsync())
            await client.ExecuteCommand(new AgentCommand(c.Id, c.Type, c.Model));
    }

    public async Task ApplyUpdateAsync(Guid agentId, CommandUpdate update)
    {
        var finished = update.State is not (CommandState.Queued or CommandState.Running);
        var own = registry.Connection(agentId)?.Commands;
        var firstReport = own?.ContainsKey(update.Id) != true;
        if (finished || firstReport)
        {
            await using var db = await factory.CreateDbContextAsync();
            var error = update.Error is { Length: > 500 } e ? e[..500] : update.Error;
            // Matching on the agent id stops one agent from changing another's commands
            var rows = await db.Commands.Where(c => c.Id == update.Id && c.AgentId == agentId && Active.Contains(c.State)).ExecuteUpdateAsync(s => s
                .SetProperty(c => c.State, update.State)
                .SetProperty(c => c.Error, error)
                .SetProperty(c => c.CompletedAt, finished ? DateTime.UtcNow : null));
            if (rows == 0) return;
            own?.TryAdd(update.Id, true);
        }
        if (finished)
        {
            own?.TryRemove(update.Id, out _);
            registry.Progress.TryRemove(update.Id, out _);
        }
        else registry.Progress[update.Id] = update;
        registry.Notify(agentId);
    }
}
