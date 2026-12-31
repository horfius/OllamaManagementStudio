using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using ManagementServer.Data;
using ManagementServer.Services;
using ManagementServer.Tests;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using OllamaManagementStudio.Shared;

namespace EndToEnd.Tests;

/// <summary>Real server, real agent process, simulated Ollama and CA.</summary>
public class StackTests : IAsyncLifetime
{
    private readonly ServerFixture _server = new();
    private readonly string _agentData = Path.Combine(Path.GetTempPath(), "oms-agent-" + Guid.NewGuid().ToString("N"));
    private readonly int _agentPort = ServerFixture.FreePort();
    private readonly int _ollamaPort = ServerFixture.FreePort();
    private readonly ConcurrentDictionary<string, bool> _models = new() { ["llama3:latest"] = true, ["secret:latest"] = true };
    private readonly ConcurrentQueue<string> _ollamaRequests = new();
    private readonly StringBuilder _agentLog = new();
    private WebApplication _ollama = null!;
    private FakeCa _ca = null!;
    private Process? _agent;

    public async Task InitializeAsync()
    {
        _ca = await FakeCa.StartAsync();
        await _server.InitializeAsync();

        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls($"http://127.0.0.1:{_ollamaPort}");
        _ollama = builder.Build();
        _ollama.Use((context, next) => { _ollamaRequests.Enqueue($"{context.Request.Method} {context.Request.Path} {context.Request.Headers.Authorization}"); return next(); });
        _ollama.MapGet("/api/version", () => new { version = "0.40.26" });
        _ollama.MapGet("/api/tags", () => new { models = _models.Keys.Select(m => new { name = m, model = m, size = 1000, modified_at = DateTime.UtcNow, digest = "x", details = new { parameter_size = "8B", quantization_level = "Q4" } }) });
        _ollama.MapGet("/api/ps", () => new { models = Array.Empty<object>() });
        _ollama.MapPost("/api/show", () => new Dictionary<string, object> { ["model_info"] = new Dictionary<string, object> { ["general.architecture"] = "llama", ["llama.context_length"] = 8192 } });
        _ollama.MapPost("/api/chat", async (HttpContext http) =>
        {
            for (var i = 0; i < 3; i++)
            {
                await http.Response.WriteAsync($"{{\"chunk\":{i}}}\n");
                await http.Response.Body.FlushAsync();
                await Task.Delay(300);
            }
        });
        _ollama.MapPost("/api/pull", async (HttpContext http) =>
        {
            var name = (await JsonDocument.ParseAsync(http.Request.Body)).RootElement.GetProperty("model").GetString()!;
            for (var i = 1; i <= (name.StartsWith("huge") ? 600 : 10); i++)
            {
                await http.Response.WriteAsync($"{{\"status\":\"pulling abc\",\"digest\":\"sha256:abc\",\"total\":1000,\"completed\":{Math.Min(i * 100, 999)}}}\n", http.RequestAborted);
                await http.Response.Body.FlushAsync(http.RequestAborted);
                await Task.Delay(100, http.RequestAborted);
            }
            _models[name] = true;
            await http.Response.WriteAsync("{\"status\":\"success\"}\n");
        });
        _ollama.MapDelete("/api/delete", async (HttpContext http) =>
            _models.TryRemove((await JsonDocument.ParseAsync(http.Request.Body)).RootElement.GetProperty("model").GetString()!, out _) ? Results.Ok() : Results.NotFound(new { error = "not found" }));
        await _ollama.StartAsync();
    }

    public async Task DisposeAsync()
    {
        await StopAgentAsync();
        await _ollama.DisposeAsync();
        await _ca.DisposeAsync();
        await _server.DisposeAsync();
        try { Directory.Delete(_agentData, true); } catch (IOException) { }
    }

    private Process Launch(params string[] args)
    {
        var configuration = AppContext.BaseDirectory.Contains($"{Path.DirectorySeparatorChar}Release{Path.DirectorySeparatorChar}") ? "Release" : "Debug";
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "OllamaManagementStudio.slnx"))) root = Path.GetDirectoryName(root)!;
        var start = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = Path.Combine(root, "AgentService") };
        start.ArgumentList.Add(Path.Combine(root, "AgentService", "bin", configuration, "net10.0", "AgentService.dll"));
        foreach (var a in args) start.ArgumentList.Add(a);
        start.Environment["Agent__Port"] = _agentPort.ToString();
        start.Environment["Agent__DataDirectory"] = _agentData;
        start.Environment["Ollama__Url"] = $"http://127.0.0.1:{_ollamaPort}";
        start.Environment["Ollama__HostMode"] = "External";
        start.Environment["ASPNETCORE_URLS"] = $"http://127.0.0.1:{ServerFixture.FreePort()}";
        var process = Process.Start(start)!;
        void Log(object _, DataReceivedEventArgs e) { if (e.Data is not null) lock (_agentLog) _agentLog.AppendLine(e.Data); }
        process.OutputDataReceived += Log;
        process.ErrorDataReceived += Log;
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        return process;
    }

    private async Task StopAgentAsync()
    {
        if (_agent is null) return;
        _agent.Kill(true);
        await _agent.WaitForExitAsync();
        _agent = null;
    }

    private async Task UntilAsync(Func<Task<bool>> condition, string what, int seconds = 30)
    {
        var until = DateTime.UtcNow.AddSeconds(seconds);
        while (DateTime.UtcNow < until)
        {
            if (await condition()) return;
            await Task.Delay(200);
        }
        lock (_agentLog) Assert.Fail($"Timed out: {what}\n{_agentLog}");
    }

    private HttpClient AgentClient(string bearer)
    {
        var handler = new SocketsHttpHandler { SslOptions = { RemoteCertificateValidationCallback = (_, c, chain, e) => CertificateTrust.Validate(c, chain, e, [_ca.Root]) } };
        return new HttpClient(handler) { BaseAddress = new Uri($"https://localhost:{_agentPort}"), DefaultRequestHeaders = { Authorization = new AuthenticationHeaderValue("Bearer", bearer) } };
    }

    [Fact]
    public async Task Whole_stack()
    {
        var directory = _server.Get<AgentDirectory>();
        var commands = _server.Get<CommandService>();
        var admin = _server.AdminId;
        await _server.Get<CertificateIssuer>().TestAndSaveAsync(admin, _ca.Options);

        // Join, with a wrong fingerprint first: the token must survive because it was never sent
        var (id, token) = await directory.CreateAsync(admin, "box", "localhost, 127.0.0.1", _agentPort);
        var fingerprint = _server.Get<ServerCertificateService>().Info.AnchorFingerprint;
        using (var wrong = Launch("join", "--server", _server.Url, "--token", token, "--fingerprint", new string('A', 64)))
        {
            await wrong.WaitForExitAsync();
            Assert.Equal(1, wrong.ExitCode);
        }
        using (var join = Launch("join", "--server", _server.Url, "--token", token, "--fingerprint", fingerprint))
        {
            await join.WaitForExitAsync();
            Assert.True(join.ExitCode == 0, _agentLog.ToString());
        }

        // It connects and obtains its certificate
        _agent = Launch();
        async Task<bool> Online() => (await directory.GetAsync(admin, id))!.Health == AgentHealth.Online;
        await UntilAsync(Online, "agent online with a certificate");

        // A restricted user, both ways of calling
        var user = await _server.CreateUserAsync(new GrantInput(id, ["llama3"], false));
        var key = await _server.Get<ApiKeyService>().CreateAsync(user, "app", null, null, [Scopes.Infer]);
        var jwt = (await (await _server.ExchangeAsync(key, "box")).Content.ReadFromJsonAsync<TokenResponse>())!.AccessToken;
        foreach (var credential in new[] { key, jwt })
        {
            using var app = AgentClient(credential);
            Assert.Equal("llama3:latest", (await app.GetFromJsonAsync<JsonElement>("/api/tags")).GetProperty("models").EnumerateArray().Single().GetProperty("name").GetString());

            using var response = await app.SendAsync(new HttpRequestMessage(HttpMethod.Post, "/api/chat") { Content = JsonContent.Create(new { model = "llama3" }) }, HttpCompletionOption.ResponseHeadersRead);
            using var reader = new StreamReader(await response.Content.ReadAsStreamAsync());
            var clock = Stopwatch.StartNew();
            Assert.Contains("0", await reader.ReadLineAsync());
            await reader.ReadToEndAsync();
            Assert.True(clock.ElapsedMilliseconds > 300, "the reply was buffered instead of streamed");

            Assert.Equal(HttpStatusCode.Forbidden, (await app.PostAsJsonAsync("/api/chat", new { model = "secret" })).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await app.PostAsJsonAsync("/api/pull", new { model = "llama3" })).StatusCode);
        }

        // The client library, against the real server and agent
        var handler = new SocketsHttpHandler { SslOptions = { RemoteCertificateValidationCallback = (_, c, chain, e) =>
            CertificateTrust.Validate(c, chain, e, [_ca.Root, .. CertificateTrust.LoadPem(_server.Get<ServerCertificateService>().AnchorPem)]) } };
        using var http = new HttpClient(handler);
        var studio = new OllamaManagementStudio.Client.StudioClient(http, new() { ServerUrl = new Uri(_server.Url), ApiKey = key });
        var found = (await studio.FindAgentsWithModelAsync("llama3")).Single();
        Assert.Equal(8192, found.Models.Single(m => m.Name == "llama3:latest").ContextLength);
        Assert.Empty(await studio.ListTagsAsync());
        await _server.Get<AgentDirectory>().UpdateTagsAsync(_server.AdminId, found.Id, "Chat, coding");
        Assert.Equal(["chat", "coding"], (await studio.ListTagsAsync()).Select(t => t.Name));
        Assert.Equal(found.Id, (await studio.FindAgentsWithTagsAsync(["chat"])).Single().Id);
        Assert.Empty(await studio.FindAgentsWithTagsAsync(["chat", "vision"]));
        Assert.Equal(("box", id), (found.Name, found.Id));
        Assert.Equal("llama3:latest", found.Models.Single().Name);
        using (var ollama = studio.CreateAgentClient(found))
        {
            using var response = await ollama.SendAsync(new HttpRequestMessage(HttpMethod.Post, "api/chat") { Content = JsonContent.Create(new { model = "llama3" }) }, HttpCompletionOption.ResponseHeadersRead);
            using var reader = new StreamReader(await response.Content.ReadAsStreamAsync());
            var clock = Stopwatch.StartNew();
            Assert.Contains("0", await reader.ReadLineAsync());
            await reader.ReadToEndAsync();
            Assert.True(clock.ElapsedMilliseconds > 300, "the library buffered the reply instead of streaming it");
            Assert.Equal(HttpStatusCode.Forbidden, (await ollama.PostAsJsonAsync("api/chat", new { model = "secret" })).StatusCode);
        }
        using (var anonymous = AgentClient("nonsense")) Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/api/tags")).StatusCode);
        Assert.DoesNotContain(_ollamaRequests, r => r.Contains("Bearer"));

        // Pull with progress, cancel, delete
        async Task<CommandState> State(Guid c) => (await commands.RecentAsync(admin, id)).Single(x => x.Id == c).State;
        var pull = await commands.SendAsync(admin, id, CommandType.PullModel, "qwen3");
        await UntilAsync(() => Task.FromResult(_server.Get<AgentRegistry>().Progress.TryGetValue(pull, out var p) && p.Total == 1000), "pull progress");
        await UntilAsync(async () => await State(pull) == CommandState.Succeeded, "pull finished");
        await UntilAsync(async () => (await directory.GetAsync(admin, id))!.Status!.Models.Any(m => m.Name == "qwen3:latest"), "new model listed");
        var huge = await commands.SendAsync(admin, id, CommandType.PullModel, "huge");
        await UntilAsync(async () => await State(huge) == CommandState.Running, "second pull running");
        await commands.CancelAsync(admin, huge);
        await UntilAsync(async () => await State(huge) == CommandState.Cancelled, "pull cancelled");
        var delete = await commands.SendAsync(admin, id, CommandType.DeleteModel, "qwen3");
        await UntilAsync(async () => await State(delete) == CommandState.Succeeded, "model deleted");
        Assert.False(_models.ContainsKey("qwen3:latest"));

        // Agent restart in the middle of a pull: the command is delivered again
        var interrupted = await commands.SendAsync(admin, id, CommandType.PullModel, "resume");
        await UntilAsync(async () => await State(interrupted) == CommandState.Running, "third pull running");
        await StopAgentAsync();
        await UntilAsync(async () => (await directory.GetAsync(admin, id))!.Health == AgentHealth.Offline, "agent shown offline", 60);
        _agent = Launch();
        await UntilAsync(async () => await State(interrupted) == CommandState.Succeeded, "pull finished after restart");

        // Replacing the server certificate must not lose the agent
        await _server.Get<ServerCertificateService>().ReplaceAsync(admin, _ca.IssueServerPfx("localhost"), null, null);
        _server.Get<AgentRegistry>().Connection(id)!.Abort();
        await UntilAsync(async () => !await Online(), "agent dropped");
        await UntilAsync(Online, "agent back under the new server certificate", 60);

        // Revoking the key stops both the key and the token already issued
        var keyId = (await _server.Get<ApiKeyService>().ListOwnAsync(user)).Single().Id;
        await _server.Get<ApiKeyService>().RevokeAsync(user, keyId);
        foreach (var credential in new[] { key, jwt })
        {
            using var app = AgentClient(credential);
            await UntilAsync(async () => (await app.GetAsync("/api/tags")).StatusCode == HttpStatusCode.Unauthorized, "revoked credential refused", 5);
        }

        // Server down: a token issued earlier still works, new keys are refused
        var second = await _server.Get<ApiKeyService>().CreateAsync(admin, "offline", null, null, [Scopes.Infer]);
        var offlineJwt = (await (await _server.ExchangeAsync(second, "box")).Content.ReadFromJsonAsync<TokenResponse>())!.AccessToken;
        await _server.App.StopAsync();
        using (var app = AgentClient(offlineJwt)) Assert.Equal(HttpStatusCode.OK, (await app.GetAsync("/api/tags")).StatusCode);
        using (var app = AgentClient(second)) Assert.Equal(HttpStatusCode.ServiceUnavailable, (await app.GetAsync("/api/tags")).StatusCode);

        lock (_agentLog)
            foreach (var secret in new[] { key.Split('_', 3)[2], jwt, token }) Assert.DoesNotContain(secret, _agentLog.ToString());
    }
}
