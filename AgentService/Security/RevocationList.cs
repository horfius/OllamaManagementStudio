using System.Text.Json;
using AgentService.State;
using OllamaManagementStudio.Shared;

namespace AgentService.Security;

/// <summary>Kept on disk too, because an agent may restart while the server is down.</summary>
public class RevocationList
{
    // After this long every token the revocation could apply to has expired
    private static readonly TimeSpan KeepFor = TokenConstants.AccessTokenLifetime + 5 * TokenConstants.ClockSkew;

    private readonly AgentStore _store;
    private readonly Lock _lock = new();
    private volatile Revocation[] _current = [];

    public RevocationList(AgentStore store)
    {
        _store = store;
        if (store.Read(AgentStore.RevocationsFile) is { } json) _current = JsonSerializer.Deserialize<Revocation[]>(json) ?? [];
    }

    public void Apply(IReadOnlyList<Revocation> revocations)
    {
        lock (_lock)
        {
            var oldest = (DateTimeOffset.UtcNow - KeepFor).ToUnixTimeSeconds();
            Revocation[] merged = [.. _current.Concat(revocations).Where(r => r.At >= oldest)
                .GroupBy(r => (r.KeyId, r.UserId)).Select(g => g.MaxBy(r => r.At)!)];
            if (merged.ToHashSet().SetEquals(_current)) return;
            _current = merged;
            _store.Write(AgentStore.RevocationsFile, JsonSerializer.Serialize(merged));
        }
    }

    public bool IsRevoked(AccessGrant grant) => _current.Any(r =>
        grant.IssuedAt <= r.At && (r.KeyId is { } key ? key == grant.KeyId : r.UserId is { } user && user == grant.UserId));
}
