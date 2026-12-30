using System.Collections.Concurrent;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Services;

public class LiveAgent(string connectionId, Action abort)
{
    public string ConnectionId { get; } = connectionId;
    public Action Abort { get; } = abort;
    public AgentStatus? Status { get; set; }
    public DateTime LastSeen { get; set; } = DateTime.UtcNow;
    public DateTime LastPersisted { get; set; }
    /// <summary>Commands known to belong to this agent, so that progress reports need no database lookup.</summary>
    public ConcurrentDictionary<Guid, bool> Commands { get; } = new();
}

/// <summary>In-memory view of connected agents and running commands. Pages subscribe to <see cref="Changed"/>.</summary>
public class AgentRegistry
{
    public static readonly TimeSpan OfflineAfter = TimeSpan.FromSeconds(45);

    private readonly ConcurrentDictionary<Guid, LiveAgent> _agents = new();
    public ConcurrentDictionary<Guid, CommandUpdate> Progress { get; } = new();

    public event Action<Guid>? Changed;

    /// <summary>The agent if it is connected and still reporting.</summary>
    public LiveAgent? Online(Guid agentId) =>
        _agents.TryGetValue(agentId, out var agent) && DateTime.UtcNow - agent.LastSeen < OfflineAfter ? agent : null;

    public LiveAgent? Connection(Guid agentId) => _agents.GetValueOrDefault(agentId);

    public void Connect(Guid agentId, LiveAgent agent)
    {
        LiveAgent? previous = null;
        _agents.AddOrUpdate(agentId, agent, (_, old) => { previous = old; return agent; });
        if (previous is not null && previous.ConnectionId != agent.ConnectionId) previous.Abort();
    }

    public void Disconnect(Guid agentId, string connectionId)
    {
        // A newer connection may already have replaced this one
        if (_agents.TryGetValue(agentId, out var agent) && agent.ConnectionId == connectionId)
            _agents.TryRemove(new KeyValuePair<Guid, LiveAgent>(agentId, agent));
        Notify(agentId);
    }

    public void Notify(Guid agentId) => Changed?.Invoke(agentId);
}
