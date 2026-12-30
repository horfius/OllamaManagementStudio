using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using AgentService.Server;
using AgentService.State;
using OllamaManagementStudio.Shared;

namespace AgentService.Services
{

    /// <summary>
    /// Keeps the selected model the way the operator wants it. Ollama forgets loaded models when it restarts and
    /// changes their expiry with client requests, so the wish is stored here and compared with reality regularly.
    /// </summary>
    public sealed class OllamaLifecycleManagementService : BackgroundService
    {
        private const string SelectionFile = "current-model.json";
        private static readonly TimeSpan UnloadPollInterval = TimeSpan.FromMilliseconds(250);

        /// <param name="Wanted">The model should be loaded.</param>
        /// <param name="Unload">Models that still have to be unloaded, kept here so that a restart does not lose them.</param>
        private record Selection(string? Reference, bool Wanted, string[] Unload);

        private record Status(ModelState State, string? Error = null);

        private readonly OllamaWatchdog _watchdog;
        private readonly OllamaModelService _models;
        private readonly AgentStore _store;
        private readonly OllamaTimings _timings;
        private readonly StatusSignal _signal;
        private readonly ILogger<OllamaLifecycleManagementService> _logger;
        private readonly Channel<bool> _trigger = Channel.CreateBounded<bool>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });

        // Guards everything below
        private readonly Lock _lock = new();
        private Selection _selection;
        private Status _status = new(ModelState.Stopped);
        private CancellationTokenSource? _work;
        private TaskCompletionSource _changed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _failures;
        private DateTime _nextAttempt = DateTime.MinValue;
        private string? _loadError;

        public OllamaLifecycleManagementService(OllamaWatchdog watchdog, OllamaModelService models, AgentStore store, OllamaTimings timings,
            StatusSignal signal, ILogger<OllamaLifecycleManagementService> logger)
        {
            (_watchdog, _models, _store, _timings, _signal, _logger) = (watchdog, models, store, timings, signal, logger);
            _selection = Load();
            if (_selection.Wanted) _status = new Status(ModelState.Starting);
            watchdog.Changed += () =>
            {
                lock (_lock) Pulse();
                Check();
            };
        }

        public SelectedModel? Selected
        {
            get
            {
                lock (_lock) return _selection.Reference is { } reference ? new SelectedModel(reference, _status.State, _status.Error) : null;
            }
        }

        /// <summary>Clients may not change how long this model stays loaded.</summary>
        public bool IsKeptLoaded(string reference)
        {
            lock (_lock) return _selection.Wanted && _selection.Reference == reference;
        }

        /// <summary>Selects a model. It is loaded if <paramref name="start"/> is set, or if it replaces one that is.</summary>
        /// <param name="expected">The selection the caller was allowed to replace.</param>
        /// <returns>The new selection, or null if the current one is not the expected one.</returns>
        public SelectedModel? Select(string reference, string? expected, bool start)
        {
            lock (_lock)
            {
                if (_selection.Reference != expected) return null;
                Select(reference, start || _selection.Wanted, retryNow: start);
                return Selected;
            }
        }

        /// <summary>Unloads the selected model without waiting for it.</summary>
        /// <returns>The selection, or null if it is no longer the given model.</returns>
        public SelectedModel? Stop(string reference)
        {
            lock (_lock)
            {
                if (_selection.Reference != reference) return null;
                if (_selection.Wanted) Change(_selection with { Wanted = false, Unload = [.. _selection.Unload.Append(reference).Distinct()] });
                return Selected;
            }
        }

        /// <summary>Selects a model, loads it and waits for the result.</summary>
        /// <exception cref="OllamaException">The model could not be loaded. The agent goes on trying.</exception>
        public async Task StartModelAsync(string reference, CancellationToken ct)
        {
            if (!await IsInstalledAsync(reference, ct)) throw new OllamaException($"The model {reference} is not installed on this agent.");
            lock (_lock) Select(reference, wanted: true, retryNow: true);

            await WaitUntilAsync(() =>
            {
                if (!_selection.Wanted || _selection.Reference != reference) throw new OllamaException("The model was stopped or replaced before it had loaded.");
                if (_status.State == ModelState.Faulting) throw new OllamaException(_status.Error ?? "The model could not be loaded.");
                return _status.State == ModelState.Running;
            }, ct);
        }

        /// <summary>Unloads a model and waits until it is gone, whether it is the selected one or not.</summary>
        public async Task StopModelAsync(string reference, CancellationToken ct)
        {
            lock (_lock)
            {
                var wanted = _selection.Wanted && _selection.Reference != reference;
                Change(_selection with { Wanted = wanted, Unload = [.. _selection.Unload.Append(reference).Distinct()] });
            }

            await WaitUntilAsync(() => !_selection.Unload.Contains(reference) || !_watchdog.IsUp, ct);
            if (_watchdog.IsUp && Find(await _models.ListLoadedAsync(ct), reference) is not null && !IsKeptLoaded(reference))
                throw new OllamaException($"{reference} is still in use. Ollama unloads it when the requests have finished.");
        }

        /// <summary>Takes back a start that was cancelled.</summary>
        public void AbandonStart(string reference)
        {
            lock (_lock)
            {
                if (_selection.Wanted) Stop(reference);
            }
        }

        /// <summary>Unloads the selected model before it is deleted, since Ollama cannot unload a deleted one.</summary>
        public Task PrepareDeleteAsync(string reference, CancellationToken ct)
        {
            if (Selected?.Name != reference) return Task.CompletedTask;
            if (!_watchdog.IsUp) throw new OllamaException("Ollama is not running on this agent.");
            return StopModelAsync(reference, ct);
        }

        /// <summary>Clears the selection after its model has been deleted.</summary>
        public void Forget(string reference)
        {
            lock (_lock)
            {
                if (_selection.Reference == reference) Change(new Selection(null, false, [.. _selection.Unload.Except([reference])]));
            }
        }

        private void Select(string reference, bool wanted, bool retryNow)
        {
            var replaced = _selection.Reference;
            var unload = _selection.Unload.Except([reference]);
            if (_selection.Wanted && replaced is not null && replaced != reference) unload = unload.Append(replaced).Distinct();

            // Nothing changes for a model that is running
            if (wanted && _selection.Wanted && replaced == reference && _status.State == ModelState.Running)
                retryNow = false;
            Change(new Selection(reference, wanted, [.. unload]), retryNow);
        }

        /// <summary>Stores a new selection and interrupts whatever was being done for the old one.</summary>
        /// <exception cref="OllamaException">It could not be stored; nothing has changed.</exception>
        private void Change(Selection next, bool retryNow = false)
        {
            lock (_lock)
            {
                var previous = _selection;
                if (!Save(next)) throw new OllamaException("The agent could not save the selected model. Check its data directory.");

                var same = previous.Reference == next.Reference && previous.Wanted == next.Wanted && previous.Unload.SequenceEqual(next.Unload);
                if (!same || retryNow)
                {
                    (_failures, _nextAttempt) = (0, DateTime.MinValue);
                    // A start that is already in progress can simply go on
                    if (!same) _work?.Cancel();
                    if (!same || _status.State != ModelState.Starting)
                        _status = new Status(next.Wanted ? ModelState.Starting : next.Reference is { } r && next.Unload.Contains(r) ? ModelState.Stopping : ModelState.Stopped);
                    Pulse();
                    Check();
                }
            }
        }

        private bool Save(Selection next)
        {
            try { _store.Write(SelectionFile, JsonSerializer.Serialize(next)); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                _logger.LogError(e, "Could not save the selected model");
                return false;
            }
            _selection = next;
            return true;
        }

        private Selection Load()
        {
            try
            {
                if (_store.Read(SelectionFile) is { } json && JsonSerializer.Deserialize<Selection>(json) is { Unload: not null } selection)
                    return selection.Reference is null ? selection with { Reference = FromOldFormat(json) } : selection;
            }
            catch (JsonException e) { _logger.LogError("The stored model selection cannot be read: {Reason}", e.Message); }
            return new Selection(null, false, []);
        }

        /// <summary>Versions before 0.2 stored the name and tag separately.</summary>
        private static string? FromOldFormat(string json)
        {
            if (JsonNode.Parse(json)?["Model"] is not JsonObject model) return null;
            var tag = (string?)model["TargetTag"];
            return ModelName.TryNormalize(tag?.Contains(':') == true ? tag : $"{(string?)model["Name"]}:{tag}", out var reference) ? reference : null;
        }

        private void Check() => _trigger.Writer.TryWrite(true);

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                Selection selection;
                CancellationTokenSource work;
                lock (_lock)
                {
                    selection = _selection;
                    work = _work = CancellationTokenSource.CreateLinkedTokenSource(ct);
                }
                var wait = _timings.ModelCheckInterval;
                try { wait = await ReconcileAsync(selection, work); }
                catch (OperationCanceledException) when (work.IsCancellationRequested) { } // the change has triggered another round
                catch (OllamaException e) { _logger.LogDebug("Could not check the loaded models: {Reason}", e.Message); }
                catch (Exception e) { _logger.LogError(e, "Checking the selected model failed"); }
                lock (_lock)
                {
                    _work = null;
                    work.Dispose();
                }

                using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                limit.CancelAfter(wait);
                try { await _trigger.Reader.ReadAsync(limit.Token); }
                catch (OperationCanceledException) { }
            }
        }

        /// <returns>How long to wait before the next check.</returns>
        private async Task<TimeSpan> ReconcileAsync(Selection selection, CancellationTokenSource work)
        {
            var ct = work.Token;
            var health = _watchdog.Current;
            if (health.State != OllamaState.Running)
            {
                // Nothing is loaded in a service that is down. The watchdog triggers another check once it is back.
                if (selection.Wanted) Set(work, health.State == OllamaState.Starting && health.Error is null
                    ? new Status(ModelState.Starting)
                    : new Status(ModelState.Faulting, "The Ollama service is not running. The model loads as soon as it is back."));
                else Set(work, new Status(ModelState.Stopped));
                return _timings.ModelCheckInterval;
            }

            foreach (var reference in selection.Unload)
            {
                await UnloadAsync(reference, ct);
                Update(work, () => Save(_selection with { Unload = [.. _selection.Unload.Except([reference])] }));
            }
            if (!selection.Wanted || selection.Reference is not { } wanted)
            {
                Set(work, new Status(ModelState.Stopped));
                return _timings.ModelCheckInterval;
            }

            var loaded = Find(await _models.ListLoadedAsync(ct), wanted);
            if (loaded is not { StaysLoaded: true })
            {
                var untilAttempt = _nextAttempt - DateTime.UtcNow;
                if (loaded is null && untilAttempt > TimeSpan.Zero)
                {
                    Set(work, new Status(ModelState.Faulting, _loadError));
                    return untilAttempt < _timings.ModelCheckInterval ? untilAttempt : _timings.ModelCheckInterval;
                }
                if (loaded is null) Set(work, new Status(ModelState.Starting));
                try
                {
                    await _models.LoadAsync(wanted, loaded?.ContextLength, ct);
                    if (loaded is null) _logger.LogInformation("Loaded {Model}", wanted);
                }
                catch (OllamaException e)
                {
                    _logger.LogWarning("Could not load {Model}: {Reason}", wanted, e.Message);
                    Update(work, () =>
                    {
                        _nextAttempt = DateTime.UtcNow + _timings.PauseAfter(++_failures);
                        _loadError = $"{e.Message}\nThe agent tries to load it again at {_nextAttempt:HH:mm:ss} UTC.";
                        _status = new Status(ModelState.Faulting, _loadError);
                    });
                    return _timings.PauseAfter(_failures);
                }
            }
            Update(work, () =>
            {
                _failures = 0;
                _status = new Status(ModelState.Running);
            });
            return _timings.ModelCheckInterval;
        }

        private async Task UnloadAsync(string reference, CancellationToken ct)
        {
            if (Find(await _models.ListLoadedAsync(ct), reference) is null) return;
            try { await _models.UnloadAsync(reference, ct); }
            catch (OllamaException e)
            {
                _logger.LogWarning("Could not unload {Model}: {Reason}", reference, e.Message);
                return;
            }
            var deadline = DateTime.UtcNow + _timings.UnloadTimeout;
            while (DateTime.UtcNow < deadline && Find(await _models.ListLoadedAsync(ct), reference) is not null) await Task.Delay(UnloadPollInterval, ct);
        }

        private static LoadedModel? Find(IEnumerable<LoadedModel> loaded, string reference) =>
            loaded.FirstOrDefault(m => ModelName.TryNormalize(m.Name, out var name) && name == reference);

        /// <summary>True as well when Ollama cannot be asked. Loading reports the problem then.</summary>
        public async Task<bool> IsInstalledAsync(string reference, CancellationToken ct)
        {
            if (!_watchdog.IsUp) return true;
            try { return (await _models.ListAsync(ct)).Any(m => ModelName.TryNormalize(m.Name, out var name) && name == reference); }
            catch (OllamaException) { return true; }
        }

        private void Set(CancellationTokenSource work, Status status) => Update(work, () => _status = status);

        /// <summary>Applies a result, unless the selection it belongs to has been changed.</summary>
        private void Update(CancellationTokenSource work, Action change)
        {
            lock (_lock)
            {
                work.Token.ThrowIfCancellationRequested();
                var before = (_status, _selection);
                change();
                if (before != (_status, _selection)) Pulse();
            }
        }

        private void Pulse()
        {
            _changed.TrySetResult();
            _changed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _signal.Notify();
        }

        /// <param name="condition">Evaluated under the lock after every change. May throw to give up.</param>
        private async Task WaitUntilAsync(Func<bool> condition, CancellationToken ct)
        {
            while (true)
            {
                Task changed;
                lock (_lock)
                {
                    if (condition()) return;
                    changed = _changed.Task;
                }
                await changed.WaitAsync(ct);
            }
        }
    }
}
