using System.Threading.Channels;
using AgentService.Services;
using AgentService.Tls;
using Microsoft.Extensions.Options;
using OllamaManagementStudio.Shared;

namespace AgentService.Server;

/// <summary>Wakes a loop that otherwise waits. Several notifications before it looks count as one.</summary>
public class Signal
{
    private readonly Channel<bool> _channel = Channel.CreateBounded<bool>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });

    public void Notify() => _channel.Writer.TryWrite(true);

    public async Task WaitAsync(TimeSpan timeout, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        try { await _channel.Reader.ReadAsync(limit.Token); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
    }
}

/// <summary>Wakes the server link when something it reports has changed.</summary>
public sealed class StatusSignal : Signal;

public class StatusReporter(OllamaWatchdog watchdog, OllamaLifecycleManagementService lifecycle, OllamaModelService models, CertificateHolder certificate,
    IOptions<AgentOptions> agent, IOptions<OllamaOptions> ollama)
{
    // The server counts an agent as offline if its reports take too long. What is missing follows in the next one.
    private static readonly TimeSpan ContextLengthBudget = TimeSpan.FromSeconds(5);

    private readonly string? _modelsPath = FindModels(ollama.Value, watchdog.HostMode);

    /// <returns>Null if Ollama may run elsewhere or under an account whose folders are unknown.</returns>
    private static string? FindModels(OllamaOptions options, string hostMode)
    {
        if (!string.IsNullOrWhiteSpace(options.ModelsDirectory)) return options.ModelsDirectory;
        return hostMode switch
        {
            nameof(OllamaHostMode.Process) => Environment.GetEnvironmentVariable("OLLAMA_MODELS") is { Length: > 0 } path ? path
                : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ollama", "models"),
            nameof(OllamaHostMode.Systemd) => "/usr/share/ollama/.ollama/models",
            _ => null,
        };
    }

    public async Task<AgentStatus> GetAsync(CancellationToken ct)
    {
        var health = watchdog.Current;
        IReadOnlyList<InstalledModel> installed = [];
        IReadOnlyList<string> loaded = [];
        if (health.State == OllamaState.Running)
        {
            try
            {
                installed = await models.ListAsync(ct);
                var running = await models.ListLoadedAsync(ct);
                loaded = [.. running.Select(m => m.Name)];
                installed = await AddContextLengthsAsync(installed, running, ct);
            }
            catch (OllamaException) { } // the watchdog finds out why
        }
        return new AgentStatus(health.State, health.Error, health.DownSince, health.Version, Enrollment.AgentVersion, watchdog.HostMode,
            installed, loaded, lifecycle.Selected, certificate.ExpiresAt, certificate.Error,
            new MachineResources(_modelsPath is null ? null : DiskSpace.Of(_modelsPath), DiskSpace.Of(agent.Value.DataPath), MemorySpace.Current()));
    }

    private async Task<IReadOnlyList<InstalledModel>> AddContextLengthsAsync(IReadOnlyList<InstalledModel> installed, IReadOnlyList<LoadedModel> loaded, CancellationToken ct)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(ContextLengthBudget);
        var result = new List<InstalledModel>();
        foreach (var model in installed)
        {
            int? length = null;
            try { length = await models.GetContextLengthAsync(model, budget.Token); }
            catch (OllamaException) { } // for example deleted a moment ago
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { } // known sizes are still filled in
            result.Add(model with { ContextLength = length, LoadedContextLength = loaded.FirstOrDefault(m => m.Name == model.Name)?.ContextLength });
        }
        return result;
    }
}
