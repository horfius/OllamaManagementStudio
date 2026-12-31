using System.Net;
using AgentService.Services;
using AgentService.Services.Hosting;
using AgentService.State;
using Microsoft.Extensions.Logging.Abstractions;
using OllamaManagementStudio.Shared;

namespace AgentService.Tests;

/// <summary>Keeping the service up and the selected model loaded.</summary>
public class OllamaTests
{
    private const string Allowed = "allowed:latest";
    private const string Secret = "secret:latest";

    private static async Task RunAsync(Func<AgentFixture, Task> test, params string[] arguments)
    {
        var agent = new AgentFixture { ExtraArguments = arguments };
        try
        {
            await agent.InitializeAsync();
            await test(agent);
            Assert.Empty(agent.Server.Violations);
        }
        finally { await agent.DisposeAsync(); }
    }

    private static async Task<CommandUpdate> ExecuteAsync(AgentFixture agent, CommandType type, string model)
    {
        var command = await SendAsync(agent, type, model);
        return await FinalAsync(agent, command);
    }

    private static async Task<AgentCommand> SendAsync(AgentFixture agent, CommandType type, string model)
    {
        var command = new AgentCommand(Guid.NewGuid(), type, model);
        await agent.Server.Agent.ExecuteCommand(command);
        return command;
    }

    private static async Task<CommandUpdate> FinalAsync(AgentFixture agent, AgentCommand command)
    {
        CommandUpdate? Find() => agent.Server.Updates.FirstOrDefault(u => u.Id == command.Id && u.State > CommandState.Running);
        await AgentFixture.Eventually(() => Find() is not null);
        return Find()!;
    }

    private static Task ReportedAsync(AgentFixture agent, Func<AgentStatus, bool> condition) => AgentFixture.Eventually(() => condition(agent.Server.Status!));

    [Fact]
    public Task Starts_replaces_and_stops_the_selected_model() => RunAsync(async agent =>
    {
        Assert.Equal(CommandState.Succeeded, (await ExecuteAsync(agent, CommandType.StartModel, "allowed")).State);
        Assert.True(agent.Ollama.KeepsLoaded(Allowed));
        await ReportedAsync(agent, s => s.Selected == new SelectedModel(Allowed, ModelState.Running, null) && s.LoadedModels.Contains(Allowed));

        Assert.Equal(CommandState.Succeeded, (await ExecuteAsync(agent, CommandType.StartModel, "secret")).State);
        Assert.True(agent.Ollama.KeepsLoaded(Secret));
        Assert.False(agent.Ollama.Loaded.ContainsKey(Allowed));

        for (var i = 0; i < 2; i++) // stopping twice is fine
            Assert.Equal(CommandState.Succeeded, (await ExecuteAsync(agent, CommandType.StopModel, "secret")).State);
        Assert.Empty(agent.Ollama.Loaded);
        await ReportedAsync(agent, s => s.Selected == new SelectedModel(Secret, ModelState.Stopped, null));

        // Applications can still use it on demand
        agent.Ollama.Loaded[Secret] = DateTimeOffset.UtcNow.AddMinutes(5);
        await Task.Delay(500);
        Assert.False(agent.Ollama.KeepsLoaded(Secret));
        Assert.True(agent.Ollama.Loaded.ContainsKey(Secret));
    });

    [Fact]
    public Task Reports_context_sizes_and_asks_for_each_only_once() => RunAsync(async agent =>
    {
        await ReportedAsync(agent, s => s.Models.Any(m => m is { Name: Secret, ContextLength: 131072, LoadedContextLength: null }));
        await ExecuteAsync(agent, CommandType.StartModel, "secret");
        agent.Ollama.Requests.Clear();
        await ReportedAsync(agent, s => s.Models.Any(m => m is { Name: Secret, ContextLength: 131072, LoadedContextLength: 8192 }));
        await agent.Get<Server.StatusReporter>().GetAsync(default);
        Assert.DoesNotContain(agent.Ollama.Requests, r => r.Target == "/api/show");

        // Not asked about, but still listed
        Assert.Contains((await agent.Get<Server.StatusReporter>().GetAsync(default)).Models, m => m is { Name: "big:120b-cloud", ContextLength: null });
    });

    [Fact]
    public Task Loads_an_embedding_model() => RunAsync(async agent =>
    {
        agent.Ollama.Installed["embedder:latest"] = "embedding";
        Assert.Equal(CommandState.Succeeded, (await ExecuteAsync(agent, CommandType.StartModel, "embedder")).State);
        Assert.True(agent.Ollama.KeepsLoaded("embedder:latest"));
    });

    [Fact]
    public Task Loads_a_wanted_model_again_after_ollama_restarts() => RunAsync(async agent =>
    {
        await ExecuteAsync(agent, CommandType.StartModel, "allowed");
        await agent.Ollama.StopAsync();
        await ReportedAsync(agent, s => s is { Ollama: OllamaState.Stopped, OllamaDownSince: not null, Selected.State: ModelState.Faulting } && s.OllamaError!.Contains("start it there"));
        await agent.Ollama.ResumeAsync();
        await AgentFixture.Eventually(() => agent.Ollama.KeepsLoaded(Allowed));
        await ReportedAsync(agent, s => s is { Ollama: OllamaState.Running, OllamaError: null, OllamaDownSince: null, Selected: { State: ModelState.Running, Error: null } });
    });

    [Fact]
    public Task Restores_the_expiry_that_client_requests_change() => RunAsync(async agent =>
    {
        await ExecuteAsync(agent, CommandType.StartModel, "allowed");
        agent.Ollama.Loaded[Allowed] = DateTimeOffset.UtcNow.AddMinutes(5);
        await AgentFixture.Eventually(() => agent.Ollama.KeepsLoaded(Allowed));
        // With the context it has now, or Ollama would load it again
        Assert.Contains("\"num_ctx\":8192", agent.Ollama.Requests.Last(r => r.Target == "/api/generate").Body);

        agent.Ollama.Loaded.Clear();
        await AgentFixture.Eventually(() => agent.Ollama.KeepsLoaded(Allowed));
    });

    [Fact]
    public Task Clients_cannot_unload_the_wanted_model() => RunAsync(async agent =>
    {
        await ExecuteAsync(agent, CommandType.StartModel, "allowed");
        var token = agent.Server.CreateToken(models: ["*"]);
        foreach (var body in (string[])["""{"model":"allowed","Keep_Alive":0}""", """{"model":"allowed","prompt":"x"}"""])
        {
            using var response = await agent.SendAsync(HttpMethod.Post, "/api/generate", token, body);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var forwarded = agent.Ollama.Forwarded.Last().Body;
            Assert.EndsWith("\"keep_alive\":-1}", forwarded);
            Assert.DoesNotContain("Keep_Alive", forwarded);
        }
        using (await agent.SendAsync(HttpMethod.Post, "/v1/chat/completions", token, """{"keep_alive":0,"model":"allowed"}"""))
            Assert.Equal("""{"model":"allowed:latest","keep_alive":-1}""", agent.Ollama.Forwarded.Last().Body);

        // Where the running model is placed is for those who control it
        const string placed = """{"model":"allowed","options":{"num_gpu":0,"temperature":0.5,"NUM_THREAD":1},"stream":false}""";
        using (await agent.SendAsync(HttpMethod.Post, "/api/generate", token, placed))
            Assert.Equal("""{"model":"allowed:latest","options":{"temperature":0.5},"stream":false,"keep_alive":-1}""", agent.Ollama.Forwarded.Last().Body);
        using (await agent.SendAsync(HttpMethod.Post, "/api/generate", agent.Server.CreateToken($"{Scopes.Infer} {Scopes.Control}", ["*"]), placed))
            Assert.Contains("num_gpu", agent.Ollama.Forwarded.Last().Body);

        using var other = await agent.SendAsync(HttpMethod.Post, "/api/generate", token, """{"model":"secret","keep_alive":0}""");
        Assert.Equal("""{"model":"secret:latest","keep_alive":0}""", agent.Ollama.Forwarded.Last().Body);
    });

    [Fact]
    public Task Reports_ollamas_reason_and_keeps_trying() => RunAsync(async agent =>
    {
        agent.Ollama.LoadError = "model requires more system memory (40.0 GiB) than is available (8.0 GiB)";
        var update = await ExecuteAsync(agent, CommandType.StartModel, "allowed");
        Assert.Equal(CommandState.Failed, update.State);
        Assert.Contains("more system memory", update.Error);
        await ReportedAsync(agent, s => s.Selected is { State: ModelState.Faulting, Error: { } error } && error.Contains("more system memory") && error.Contains("UTC"));

        agent.Ollama.LoadError = null;
        await AgentFixture.Eventually(() => agent.Ollama.KeepsLoaded(Allowed));
        await ReportedAsync(agent, s => s.Selected is { State: ModelState.Running, Error: null });
    });

    [Fact]
    public Task A_slow_start_blocks_nothing_and_can_be_cancelled() => RunAsync(async agent =>
    {
        agent.Ollama.LoadGate = new SemaphoreSlim(0);
        var start = await SendAsync(agent, CommandType.StartModel, "allowed");
        await ReportedAsync(agent, s => s.Selected is { State: ModelState.Starting });
        Assert.Equal(CommandState.Succeeded, (await ExecuteAsync(agent, CommandType.PullModel, "new")).State);
        using var health = await agent.SendAsync(HttpMethod.Get, "/ollama/health", agent.Server.CreateToken(Scopes.Control));
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);

        await agent.Server.Agent.CancelCommand(start.Id);
        Assert.Equal(CommandState.Cancelled, (await FinalAsync(agent, start)).State);
        await ReportedAsync(agent, s => s.Selected is { State: ModelState.Stopped });

        // Replaced while loading
        var replaced = await SendAsync(agent, CommandType.StartModel, "allowed");
        await ReportedAsync(agent, s => s.Selected is { State: ModelState.Starting });
        var next = await SendAsync(agent, CommandType.StartModel, "secret");
        Assert.Contains("replaced", (await FinalAsync(agent, replaced)).Error);
        agent.Ollama.LoadGate.Release(10);
        Assert.Equal(CommandState.Succeeded, (await FinalAsync(agent, next)).State);
    });

    [Fact]
    public Task Deleting_the_selected_model_unloads_it_and_clears_the_selection() => RunAsync(async agent =>
    {
        await ExecuteAsync(agent, CommandType.StartModel, "allowed");
        Assert.Equal(CommandState.Succeeded, (await ExecuteAsync(agent, CommandType.DeleteModel, "allowed")).State);
        Assert.Empty(agent.Ollama.Loaded);
        await ReportedAsync(agent, s => s.Selected is null);

        await ExecuteAsync(agent, CommandType.StartModel, "secret");
        using var response = await agent.SendAsync(HttpMethod.Delete, "/api/delete", agent.Server.CreateToken(Scopes.Models, ["*"]), """{"model":"secret"}""");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Empty(agent.Ollama.Loaded);
        Assert.Null(agent.Get<OllamaLifecycleManagementService>().Selected);
    });

    [Fact]
    public Task The_control_api_checks_scope_and_model() => RunAsync(async agent =>
    {
        static string Body(string name) => $$"""{"model":"{{name}}"}""";
        var token = agent.Server.CreateToken(Scopes.Control);
        var all = agent.Server.CreateToken(Scopes.Control, ["*"]);
        async Task<(HttpStatusCode Status, string Text)> CallAsync(HttpMethod method, string path, string caller, string? body = null)
        {
            using var response = await agent.SendAsync(method, path, caller, body);
            return (response.StatusCode, await response.Content.ReadAsStringAsync());
        }

        await agent.AssertRefusedAsync(HttpStatusCode.Forbidden, HttpMethod.Put, "/ollama/model/start", agent.Server.CreateToken("infer models", ["*"]), Body("allowed"));
        foreach (var old in (string[])["/ollama/start", "/ollama/stop"]) await agent.AssertRefusedAsync(HttpStatusCode.NotFound, HttpMethod.Put, old, all);
        await agent.AssertRefusedAsync(HttpStatusCode.NotFound, HttpMethod.Get, "/ollama/status", all);

        Assert.Equal(HttpStatusCode.NotFound, (await CallAsync(HttpMethod.Get, "/ollama/model", token)).Status);
        foreach (var nothingSelected in (string[])["start", "stop"]) await agent.AssertRefusedAsync(HttpStatusCode.NotFound, HttpMethod.Put, "/ollama/model/" + nothingSelected, token);
        foreach (var invalid in (string[])["{}", "x", """{"model":"a b"}"""]) await agent.AssertRefusedAsync(HttpStatusCode.BadRequest, HttpMethod.Put, "/ollama/model/start", all, invalid);
        await agent.AssertRefusedAsync(HttpStatusCode.Forbidden, HttpMethod.Put, "/ollama/model/start", all, Body("allowed:cloud"));
        await agent.AssertRefusedAsync(HttpStatusCode.Forbidden, HttpMethod.Put, "/ollama/model/start", token, Body("secret"));
        await agent.AssertRefusedAsync(HttpStatusCode.Forbidden, HttpMethod.Put, "/ollama/model", token, Body("secret"));
        await agent.AssertRefusedAsync(HttpStatusCode.NotFound, HttpMethod.Put, "/ollama/model", all, Body("missing"));

        Assert.Equal(HttpStatusCode.OK, (await CallAsync(HttpMethod.Put, "/ollama/model", token, Body("allowed"))).Status);
        Assert.Contains("\"status\":\"Stopped\"", (await CallAsync(HttpMethod.Get, "/ollama/model", token)).Text);
        Assert.Equal(HttpStatusCode.Accepted, (await CallAsync(HttpMethod.Put, "/ollama/model/start", token)).Status);
        await AgentFixture.Eventually(() => agent.Ollama.KeepsLoaded(Allowed));
        // What GET returns can be sent back
        Assert.True((await CallAsync(HttpMethod.Put, "/ollama/model/start", token, (await CallAsync(HttpMethod.Get, "/ollama/model", token)).Text)).Status is HttpStatusCode.OK or HttpStatusCode.Accepted);

        // Someone limited to one model may not stop, replace or see another one
        Assert.Equal(HttpStatusCode.Accepted, (await CallAsync(HttpMethod.Put, "/ollama/model/start", all, Body("secret"))).Status);
        await AgentFixture.Eventually(() => agent.Ollama.KeepsLoaded(Secret) && !agent.Ollama.Loaded.ContainsKey(Allowed));
        await agent.AssertRefusedAsync(HttpStatusCode.Forbidden, HttpMethod.Put, "/ollama/model/stop", token);
        await agent.AssertRefusedAsync(HttpStatusCode.Forbidden, HttpMethod.Put, "/ollama/model/start", token, Body("allowed"));
        await agent.AssertRefusedAsync(HttpStatusCode.Forbidden, HttpMethod.Get, "/ollama/model", token);

        // The selection changed after the caller's access was checked
        Assert.Null(agent.Get<OllamaLifecycleManagementService>().Select(Allowed, expected: Allowed, start: true));
        Assert.Null(agent.Get<OllamaLifecycleManagementService>().Stop(Allowed));

        await CallAsync(HttpMethod.Put, "/ollama/model/stop", all);
        await AgentFixture.Eventually(() => agent.Ollama.Loaded.IsEmpty);
    });

    [Fact]
    public async Task A_wanted_model_is_loaded_after_the_agent_restarts()
    {
        await using var ollama = await FakeOllama.StartAsync();
        await using var server = await FakeServer.StartAsync();
        var directory = Directory.CreateTempSubdirectory("oms-agent-").FullName;
        try
        {
            for (var start = 0; start < 2; start++)
            {
                await using var app = await Program.CreateAsync(AgentFixture.Arguments(server, ollama, directory), AgentFixture.Timings);
                await app.StartAsync();
                if (start == 0) await ((OllamaLifecycleManagementService)app.Services.GetService(typeof(OllamaLifecycleManagementService))!).StartModelAsync(Allowed, default);
                await AgentFixture.Eventually(() => ollama.KeepsLoaded(Allowed));
                await app.StopAsync();
                ollama.Loaded.Clear();
            }
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public async Task A_failing_ollama_is_retried_and_its_own_error_reported()
    {
        var directory = Directory.CreateTempSubdirectory("oms-host-").FullName;
        var stub = Path.Combine(directory, OperatingSystem.IsWindows() ? "ollama.cmd" : "ollama");
        var starts = Path.Combine(directory, "starts");
        await File.WriteAllTextAsync(stub, OperatingSystem.IsWindows()
            ? $"@echo %1 %OLLAMA_NO_CLOUD% %OLLAMA_HOST% >> \"{starts}\"\r\n@echo Error: no space left on device 1>&2\r\n@exit /b 3\r\n"
            : $"#!/bin/sh\necho $1 $OLLAMA_NO_CLOUD $OLLAMA_HOST >> '{starts}'\necho 'Error: no space left on device' >&2\nexit 3\n");
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(stub, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            var agent = new AgentFixture { ExtraArguments = ["--Ollama:HostMode=Auto", $"--Ollama:ExecutablePath={stub}"] };
            try
            {
                await agent.InitializeAsync();
                await AgentFixture.Eventually(() => agent.Get<OllamaWatchdog>().IsUp);
                Assert.False(File.Exists(starts)); // it was running already
                await agent.Ollama.StopAsync();
                await ReportedAsync(agent, s => s.Ollama == OllamaState.Faulting && s.OllamaError is { } e && e.Contains("exit code 3") && e.Contains("no space left on device") && e.Contains("UTC"));
                Assert.Equal("Process", agent.Server.Status!.HostMode);
                await AgentFixture.Eventually(() => File.ReadAllLines(starts).Length >= 2);
                Assert.Equal($"serve 1 {new Uri(agent.Ollama.Url).Authority}", File.ReadAllLines(starts)[0].Trim());

                using var health = await agent.SendAsync(HttpMethod.Get, "/ollama/health", agent.Server.CreateToken(Scopes.Control, ["*"]));
                Assert.Equal(HttpStatusCode.ServiceUnavailable, health.StatusCode);
                Assert.Contains("no space left", await health.Content.ReadAsStringAsync());
                using var limited = await agent.SendAsync(HttpMethod.Get, "/ollama/service", agent.Server.CreateToken(Scopes.Control));
                Assert.DoesNotContain("no space left", await limited.Content.ReadAsStringAsync());

                await agent.Ollama.ResumeAsync();
                await ReportedAsync(agent, s => s is { Ollama: OllamaState.Running, OllamaError: null, OllamaDownSince: null });
            }
            finally { await agent.DisposeAsync(); }
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public async Task A_missing_ollama_is_explained()
    {
        var host = new ProcessHost(Path.Combine(Path.GetTempPath(), "no-such-ollama"), new Uri("http://127.0.0.1:9"), NullLogger.Instance);
        Assert.Contains("Ollama:ExecutablePath", await host.StartAsync(default));
    }

    [Fact]
    public async Task The_child_process_is_stopped_with_the_agent()
    {
        var directory = Directory.CreateTempSubdirectory("oms-host-").FullName;
        var stub = Path.Combine(directory, OperatingSystem.IsWindows() ? "ollama.cmd" : "ollama");
        await File.WriteAllTextAsync(stub, OperatingSystem.IsWindows() ? "@ping -n 60 127.0.0.1 >nul" : "#!/bin/sh\nexec sleep 60\n");
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(stub, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            using var host = new ProcessHost(stub, new Uri("http://127.0.0.1:9"), NullLogger.Instance);
            Assert.Null(await host.StartAsync(default));
            Assert.False(await host.HasStoppedAsync(default));
            Assert.Contains("does not answer", await host.DescribeFailureAsync(default));
            await host.ShutdownAsync();
            await Task.Delay(200);
            Assert.True(await host.HasStoppedAsync(default));
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    /// <summary>Starts a fake Ollama in this process, or fails to.</summary>
    private sealed class StubHost(FakeOllama ollama) : IOllamaHost
    {
        public List<DateTime> Starts { get; } = [];
        public bool Works { get; set; }
        public bool OwnsRunningProcess { get; set; }
        public async Task ShutdownAsync()
        {
            if (!OwnsRunningProcess) return;
            (OwnsRunningProcess, ollama.Hangs) = (false, false);
            await ollama.StopAsync();
        }
        public string Mode => "Stub";
        public Task<bool> HasStoppedAsync(CancellationToken ct) => Task.FromResult(false);
        public Task<string?> DescribeFailureAsync(CancellationToken ct) => Task.FromResult<string?>("it crashed.");

        public async Task<string?> StartAsync(CancellationToken ct)
        {
            Starts.Add(DateTime.UtcNow);
            if (!Works) return "it does not start.";
            await ollama.ResumeAsync();
            return null;
        }
    }

    [Fact]
    public async Task The_watchdog_pauses_longer_after_each_failure_and_recovers()
    {
        await using var ollama = await FakeOllama.StartAsync();
        await ollama.StopAsync();
        var host = new StubHost(ollama);
        using var models = new OllamaModelService(new Uri(ollama.Url));
        using var watchdog = new OllamaWatchdog(host, models, AgentFixture.Timings, new Server.StatusSignal(), NullLogger<OllamaWatchdog>.Instance);
        await watchdog.StartAsync(default);
        await AgentFixture.Eventually(() => host.Starts.Count >= 3);
        Assert.Equal(OllamaState.Faulting, (await UntilAsync(watchdog, h => h.State == OllamaState.Faulting)).State);

        host.Works = true;
        await AgentFixture.Eventually(() => watchdog.IsUp);
        await Task.Delay(AgentFixture.Timings.HealthyAfter + TimeSpan.FromMilliseconds(300));

        // After a healthy period it is started again at once
        var starts = host.Starts.Count;
        await ollama.StopAsync();
        await AgentFixture.Eventually(() => host.Starts.Count > starts && watchdog.IsUp);
        await watchdog.StopAsync(default);
    }

    private static async Task<ServiceHealth> UntilAsync(OllamaWatchdog watchdog, Func<ServiceHealth, bool> condition)
    {
        ServiceHealth health = watchdog.Current;
        await AgentFixture.Eventually(() => condition(health = watchdog.Current));
        return health;
    }

    [Fact]
    public async Task A_busy_ollama_is_never_started_a_second_time()
    {
        await using var ollama = await FakeOllama.StartAsync();
        var host = new StubHost(ollama);
        using var models = new OllamaModelService(new Uri(ollama.Url));
        var timings = AgentFixture.Timings with { ProbeTimeout = TimeSpan.FromMilliseconds(200) };
        using var watchdog = new OllamaWatchdog(host, models, timings, new Server.StatusSignal(), NullLogger<OllamaWatchdog>.Instance);
        await watchdog.StartAsync(default);
        await AgentFixture.Eventually(() => watchdog.IsUp);

        ollama.Hangs = true;
        var health = await UntilAsync(watchdog, h => h.State == OllamaState.Faulting);
        Assert.Contains("leaves it alone", health.Error);
        ollama.Hangs = false;
        await AgentFixture.Eventually(() => watchdog.IsUp);
        Assert.Empty(host.Starts);
        await watchdog.StopAsync(default);
    }

    [Fact]
    public async Task An_ollama_of_our_own_that_hangs_is_restarted()
    {
        await using var ollama = await FakeOllama.StartAsync();
        var host = new StubHost(ollama) { Works = true, OwnsRunningProcess = true };
        using var models = new OllamaModelService(new Uri(ollama.Url));
        var timings = AgentFixture.Timings with { ProbeTimeout = TimeSpan.FromSeconds(3), HungAfter = TimeSpan.FromSeconds(1) }; // Windows needs 2 s to refuse a connection
        using var watchdog = new OllamaWatchdog(host, models, timings, new Server.StatusSignal(), NullLogger<OllamaWatchdog>.Instance);
        await watchdog.StartAsync(default);
        await AgentFixture.Eventually(() => watchdog.IsUp);

        ollama.Hangs = true;
        Assert.Contains("restarts it at", (await UntilAsync(watchdog, h => h.State == OllamaState.Faulting)).Error);
        Assert.Empty(host.Starts);
        await AgentFixture.Eventually(() => host.Starts.Count > 0 && watchdog.IsUp);
        await watchdog.StopAsync(default);
    }

    [Fact]
    public async Task One_failed_probe_changes_nothing()
    {
        await using var ollama = await FakeOllama.StartAsync();
        using var models = new OllamaModelService(new Uri(ollama.Url));
        using var watchdog = new OllamaWatchdog(new StubHost(ollama), models, AgentFixture.Timings, new Server.StatusSignal(), NullLogger<OllamaWatchdog>.Instance);
        await watchdog.StartAsync(default);
        await AgentFixture.Eventually(() => watchdog.IsUp);

        var changes = 0;
        watchdog.Changed += () => changes++;
        ollama.FailProbes = 1;
        await AgentFixture.Eventually(() => ollama.FailProbes <= 0);
        await Task.Delay(300);
        Assert.Equal(0, changes);
        await watchdog.StopAsync(default);
    }

    [Fact]
    public void Pauses_grow_up_to_the_limit()
    {
        var timings = new OllamaTimings();
        Assert.Equal([10, 20, 40, 80, 160, 300, 300], new[] { 1, 2, 3, 4, 5, 6, 100 }.Select(n => timings.PauseAfter(n).TotalSeconds));
    }

    [Fact]
    public void Output_is_limited()
    {
        var tail = OutputTail.From(string.Join('\n', Enumerable.Range(1, 100).Select(i => $"{i} \u001b[31m" + new string('x', 1000))));
        Assert.True(tail.Length <= 2001);
        Assert.StartsWith("100 [31m", tail.Split('\n')[^1]);
        Assert.DoesNotContain('\u001b', tail);
    }

    [Fact]
    public async Task A_selection_stored_by_an_earlier_version_is_kept()
    {
        await using var ollama = await FakeOllama.StartAsync();
        await using var server = await FakeServer.StartAsync();
        var directory = Directory.CreateTempSubdirectory("oms-agent-").FullName;
        try
        {
            await File.WriteAllTextAsync(Path.Combine(directory, "current-model.json"),
                """{"Model":{"Name":"allowed","Description":null,"LibraryURL":"https://ollama.com/library/allowed","TargetTag":"latest","MemoryUsage":0,"ContextSize":0,"InputTypes":0},"Wanted":true,"Unload":[]}""");
            await using var app = await Program.CreateAsync(AgentFixture.Arguments(server, ollama, directory), AgentFixture.Timings);
            await app.StartAsync();
            await AgentFixture.Eventually(() => ollama.KeepsLoaded(Allowed));
            await app.StopAsync();
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public Task The_health_check_command_reflects_the_listener() => RunAsync(async agent =>
    {
        var directory = Directory.CreateTempSubdirectory("oms-health-").FullName;
        try
        {
            string[] arguments = ["healthcheck", $"--Agent:Port={new Uri(agent.App.Urls.Single()).Port}", $"--Agent:DataDirectory={directory}"];
            Assert.Equal(0, await Program.Main(arguments)); // no certificate yet: a TCP connection is enough
            await File.WriteAllTextAsync(Path.Combine(directory, AgentStore.CertificateFile), "");
            Assert.Equal(0, await Program.Main(arguments));
            await agent.App.StopAsync();
            Assert.Equal(1, await Program.Main(arguments));
        }
        finally { Directory.Delete(directory, recursive: true); }
    });
}
