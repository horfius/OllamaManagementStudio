using AgentService.Server;
using AgentService.Services.Hosting;
using OllamaManagementStudio.Shared;

namespace AgentService.Services;

/// <param name="Error">Why the service is down, and when the agent tries again.</param>
/// <param name="DownSince">UTC; null while the service answers.</param>
public record ServiceHealth(OllamaState State, string? Error = null, DateTime? DownSince = null, string? Version = null);

/// <summary>Watches the Ollama service and starts it whenever it is down.</summary>
public sealed class OllamaWatchdog(
    IOllamaHost host, OllamaModelService models, OllamaTimings timings, StatusSignal signal, ILogger<OllamaWatchdog> logger) : BackgroundService
{
    private static readonly TimeSpan StartPollInterval = TimeSpan.FromMilliseconds(250);

    private volatile ServiceHealth _current = new(OllamaState.Starting);
    private int _failures;
    private DateTime? _upSince;
    private DateTime _nextAttempt = DateTime.MinValue;
    private string? _reason;

    public event Action? Changed;

    public ServiceHealth Current => _current;

    public bool IsUp => _current.State == OllamaState.Running;

    public string HostMode => host.Mode;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var wait = timings.ProbeInterval;
            try { wait = await CheckAsync(ct); }
            catch (Exception) when (ct.IsCancellationRequested) { return; }
            catch (Exception e) { logger.LogError(e, "Checking Ollama failed"); }
            await Task.Delay(wait, ct).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    public override async Task StopAsync(CancellationToken ct)
    {
        await base.StopAsync(ct);
        await host.ShutdownAsync();
    }

    /// <returns>How long to wait before the next check.</returns>
    private async Task<TimeSpan> CheckAsync(CancellationToken ct)
    {
        var (result, version) = await models.ProbeAsync(timings.ProbeTimeout, ct);
        if (result != ProbeResult.Up && IsUp && !await host.HasStoppedAsync(ct))
        {
            // A busy machine can miss one probe
            await Task.Delay(timings.ConfirmDelay, ct);
            (result, version) = await models.ProbeAsync(timings.ProbeTimeout, ct);
        }

        var now = DateTime.UtcNow;
        if (result == ProbeResult.Up)
        {
            _upSince ??= now;
            if (now - _upSince >= timings.HealthyAfter) _failures = 0;
            Set(new ServiceHealth(OllamaState.Running, Version: version));
            return timings.ProbeInterval;
        }

        var downSince = _current.DownSince ?? now;
        if (result == ProbeResult.Unresponsive && host.OwnsRunningProcess)
        {
            if (now - downSince < timings.HungAfter)
            {
                Set(new ServiceHealth(OllamaState.Faulting,
                    $"Ollama is running but does not answer. The agent restarts it at {downSince + timings.HungAfter:HH:mm:ss} UTC if that does not change.", downSince));
                return timings.ProbeInterval;
            }
            logger.LogWarning("Ollama has not answered for {Minutes:0} minutes and is restarted", (now - downSince).TotalMinutes);
            await host.ShutdownAsync();
            return TimeSpan.Zero; // the next check finds it stopped and starts it
        }
        if (result == ProbeResult.Unresponsive)
        {
            // Alive, perhaps only overloaded. Starting a second one would fail, and stopping this one would lose its work.
            Set(new ServiceHealth(OllamaState.Faulting,
                $"Something is listening at {models.Address.Authority} but does not answer as Ollama does. The agent leaves it alone and keeps checking.", downSince));
            return timings.ProbeInterval;
        }

        if (_upSince is { } upSince)
        {
            _upSince = null;
            _reason = await host.DescribeFailureAsync(ct) ?? "Ollama has stopped.";
            logger.LogWarning("Ollama is down: {Reason}", _reason);
            // One that keeps ending soon after its start must not be restarted without pause
            if (now - upSince >= timings.HealthyAfter) (_failures, _nextAttempt) = (0, now);
            else _nextAttempt = now + timings.PauseAfter(++_failures);
        }

        if (host.ManagedElsewhere is { } advice)
        {
            Set(new ServiceHealth(OllamaState.Stopped, advice, downSince));
            return timings.ProbeInterval;
        }

        if (now >= _nextAttempt)
        {
            Set(new ServiceHealth(OllamaState.Starting, _reason, downSince));
            _reason = await TryStartAsync(ct);
            if (_reason is null) return TimeSpan.Zero;
            _nextAttempt = DateTime.UtcNow + timings.PauseAfter(++_failures);
            logger.LogError("Ollama could not be started: {Reason}", _reason);
        }

        Set(new ServiceHealth(OllamaState.Faulting, $"{_reason}\nThe agent tries to start it again at {_nextAttempt:HH:mm:ss} UTC.", downSince));
        // Goes on probing during a long pause, because someone else may start Ollama
        var untilAttempt = _nextAttempt - DateTime.UtcNow;
        return untilAttempt < TimeSpan.Zero ? TimeSpan.Zero : untilAttempt < timings.ProbeInterval ? untilAttempt : timings.ProbeInterval;
    }

    /// <returns>Null once Ollama answers, or why it does not.</returns>
    private async Task<string?> TryStartAsync(CancellationToken ct)
    {
        if (await host.StartAsync(ct) is { } error) return error;
        var deadline = DateTime.UtcNow + timings.StartTimeout;
        while (DateTime.UtcNow < deadline)
        {
            if ((await models.ProbeAsync(timings.ProbeTimeout, ct)).Result == ProbeResult.Up) return null;
            if (await host.HasStoppedAsync(ct)) return await host.DescribeFailureAsync(ct) ?? "Ollama ended right after its start.";
            await Task.Delay(StartPollInterval, ct);
        }
        return await host.DescribeFailureAsync(ct) ?? $"Ollama was started but did not answer within {timings.StartTimeout.TotalSeconds:0} seconds.";
    }

    private void Set(ServiceHealth health)
    {
        if (health == _current) return;
        _current = health;
        Changed?.Invoke();
        signal.Notify();
    }
}
