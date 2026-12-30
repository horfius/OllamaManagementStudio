using System.Threading.Channels;
using AgentService.Services;
using AgentService.Tls;
using OllamaManagementStudio.Shared;

namespace AgentService.Server;

/// <summary>Wakes the server link when something it reports has changed.</summary>
public class StatusSignal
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

public class StatusReporter(OllamaWatchdog watchdog, OllamaLifecycleManagementService lifecycle, OllamaModelService models, CertificateHolder certificate)
{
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
                loaded = [.. (await models.ListLoadedAsync(ct)).Select(m => m.Name)];
            }
            catch (OllamaException) { } // the watchdog finds out why
        }
        return new AgentStatus(health.State, health.Error, health.DownSince, health.Version, Enrollment.AgentVersion, watchdog.HostMode,
            installed, loaded, lifecycle.Selected, certificate.ExpiresAt, certificate.Error);
    }
}
