using System.Collections.Concurrent;
using System.Diagnostics;
using AgentService.Services;
using OllamaManagementStudio.Shared;

namespace AgentService.Server;

/// <summary>Runs server commands in the background and reports on them.</summary>
public sealed class CommandRunner(
    IAgentHub hub, OllamaModelService models, OllamaLifecycleManagementService lifecycle, StatusSignal signal,
    IHostApplicationLifetime lifetime, ILogger<CommandRunner> logger)
{
    private const int RememberedResults = 200;
    private static readonly TimeSpan ReportInterval = TimeSpan.FromMilliseconds(500);

    private readonly ConcurrentDictionary<Guid, CancellationTokenSource> _running = new();
    // A result reported while the link was down is lost, and the server then sends the command again
    private readonly ConcurrentDictionary<Guid, CommandUpdate> _finished = new();
    private readonly ConcurrentQueue<Guid> _finishedOrder = new();

    public void Execute(AgentCommand command)
    {
        var cancellation = CancellationTokenSource.CreateLinkedTokenSource(lifetime.ApplicationStopping);
        if (!_running.TryAdd(command.Id, cancellation))
        {
            cancellation.Dispose();
            return;
        }
        if (_finished.TryGetValue(command.Id, out var result))
        {
            _running.TryRemove(command.Id, out _);
            cancellation.Dispose();
            _ = ReportAsync(result);
            return;
        }
        _ = Task.Run(() => RunAsync(command, cancellation));
    }

    public void Cancel(Guid id)
    {
        if (_running.TryGetValue(id, out var cancellation))
        {
            try { cancellation.Cancel(); }
            catch (ObjectDisposedException) { } // finished at the same moment
        }
        else _ = ReportAsync(_finished.GetValueOrDefault(id) ?? new CommandUpdate(id, CommandState.Cancelled, null, null, null, null));
    }

    private async Task RunAsync(AgentCommand command, CancellationTokenSource cancellation)
    {
        CommandUpdate result;
        try
        {
            await ReportAsync(new CommandUpdate(command.Id, CommandState.Running, null, null, null, null));
            await ExecuteAsync(command, cancellation.Token);
            result = new CommandUpdate(command.Id, CommandState.Succeeded, null, null, null, null);
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            // On shutdown the server keeps the command and sends it again after the restart
            if (lifetime.ApplicationStopping.IsCancellationRequested) return;
            result = new CommandUpdate(command.Id, CommandState.Cancelled, null, null, null, null);
        }
        catch (Exception e)
        {
            if (e is not OllamaException) logger.LogError(e, "Command {Type} failed", command.Type);
            result = new CommandUpdate(command.Id, CommandState.Failed, null, null, null, e.Message);
        }

        _finished[command.Id] = result;
        _finishedOrder.Enqueue(command.Id);
        while (_finishedOrder.Count > RememberedResults && _finishedOrder.TryDequeue(out var old)) _finished.TryRemove(old, out _);
        _running.TryRemove(command.Id, out _);
        cancellation.Dispose();

        await ReportAsync(result);
        signal.Notify();
    }

    private async Task ExecuteAsync(AgentCommand command, CancellationToken ct)
    {
        switch (command.Type)
        {
            case CommandType.PullModel:
                var sinceReport = Stopwatch.StartNew();
                await models.PullAsync(RequireModel(command), async p =>
                {
                    if (sinceReport.Elapsed < ReportInterval) return;
                    await ReportAsync(new CommandUpdate(command.Id, CommandState.Running, p.Phase, p.Completed, p.Total, null));
                    sinceReport.Restart();
                }, ct);
                break;
            case CommandType.DeleteModel:
                var model = RequireModel(command);
                await lifecycle.PrepareDeleteAsync(model, ct);
                await models.DeleteAsync(model, ct);
                lifecycle.Forget(model);
                break;
            case CommandType.StartModel:
                await StartAsync(RequireModel(command), ct);
                break;
            case CommandType.StopModel:
                await lifecycle.StopModelAsync(RequireModel(command), ct);
                break;
            default:
                throw new OllamaException("This agent does not know that command. Update the agent.");
        }
    }

    private static string RequireModel(AgentCommand command)
    {
        if (!ModelName.TryNormalize(command.Model, out var model)) throw new OllamaException("The model name is not valid.");
        if (ModelName.IsCloud(model)) throw new OllamaException("Cloud models are not supported.");
        return model;
    }

    private async Task StartAsync(string model, CancellationToken ct)
    {
        try { await lifecycle.StartModelAsync(model, ct); }
        catch (OperationCanceledException) when (!lifetime.ApplicationStopping.IsCancellationRequested)
        {
            lifecycle.AbandonStart(model);
            throw;
        }
    }

    private async Task ReportAsync(CommandUpdate update)
    {
        try { await hub.ReportCommand(update); }
        catch (Exception e) { logger.LogDebug("Could not report on a command: {Reason}", e.Message); }
    }
}
