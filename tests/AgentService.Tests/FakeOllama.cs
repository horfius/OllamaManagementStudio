using System.Collections.Concurrent;
using System.Net;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using OllamaManagementStudio.Shared;

namespace AgentService.Tests;

public record RecordedRequest(string Method, string Target, Dictionary<string, string> Headers, string Body);

/// <summary>Records every request, whatever its path, and imitates how Ollama loads and expires models.</summary>
public sealed class FakeOllama : IAsyncDisposable
{
    private WebApplication? _app;
    private int _port;

    public ConcurrentQueue<RecordedRequest> Requests { get; } = new();
    public string Url => $"http://127.0.0.1:{_port}";

    public ConcurrentDictionary<string, string> Installed { get; } = new() { ["allowed:latest"] = "completion", ["secret:latest"] = "completion" };
    /// <summary>Loaded models and when they expire.</summary>
    public ConcurrentDictionary<string, DateTimeOffset> Loaded { get; } = new();
    /// <summary>Makes loading fail with this message.</summary>
    public string? LoadError { get; set; }
    /// <summary>Makes loading wait until the test releases it.</summary>
    public SemaphoreSlim? LoadGate { get; set; }
    /// <summary>Makes /api/version hang, as on an overloaded machine.</summary>
    public bool Hangs { get; set; }

    /// <summary>Makes this many probes fail.</summary>
    public int FailProbes;

    /// <summary>Released by a test to let a streamed answer continue.</summary>
    public SemaphoreSlim Continue { get; } = new(0);
    public TaskCompletionSource Aborted { get; } = new();

    /// <summary>Requests from the test client. The agent's own calls carry no user agent.</summary>
    public RecordedRequest[] Forwarded => [.. Requests.Where(r => r.Headers.ContainsKey("User-Agent"))];

    public bool KeepsLoaded(string model) => Loaded.TryGetValue(model, out var expires) && expires > DateTimeOffset.UtcNow.AddYears(100);

    public static async Task<FakeOllama> StartAsync()
    {
        var fake = new FakeOllama();
        await fake.ResumeAsync();
        return fake;
    }

    /// <summary>Starts on the port used before, with nothing loaded.</summary>
    public async Task ResumeAsync()
    {
        Loaded.Clear();
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Listen(IPAddress.Loopback, _port);
            k.Limits.MaxRequestBodySize = null;
        });
        var app = builder.Build();
        app.Run(HandleAsync);
        await app.StartAsync();
        _port = new Uri(app.Urls.Single()).Port;
        _app = app;
    }

    public async Task StopAsync()
    {
        if (_app is not { } app) return;
        _app = null;
        using var now = new CancellationTokenSource();
        now.Cancel(); // drops open connections like a crash
        try { await app.StopAsync(now.Token); }
        catch (OperationCanceledException) { }
        await app.DisposeAsync();
    }

    private async Task HandleAsync(HttpContext context)
    {
        var body = await new StreamReader(context.Request.Body).ReadToEndAsync();
        var target = context.Request.Path + context.Request.QueryString;
        Requests.Enqueue(new RecordedRequest(context.Request.Method, target,
            context.Request.Headers.ToDictionary(h => h.Key, h => h.Value.ToString(), StringComparer.OrdinalIgnoreCase), body));

        switch (context.Request.Path.Value)
        {
            case "/api/version":
                if (FailProbes > 0 && Interlocked.Decrement(ref FailProbes) >= 0) context.Response.StatusCode = 500;
                if (Hangs) await Task.Delay(Timeout.Infinite, context.RequestAborted).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                await context.Response.WriteAsync("""{"version":"0.0.1-fake"}""");
                break;
            case "/api/tags":
                var installed = Installed.Keys.Select(n => (JsonNode)new JsonObject
                    { ["name"] = n, ["model"] = n, ["size"] = 1, ["details"] = new JsonObject { ["parameter_size"] = "8B", ["quantization_level"] = "Q4" } });
                await context.Response.WriteAsJsonAsync(new JsonObject
                {
                    ["models"] = new JsonArray([.. installed,
                        new JsonObject { ["name"] = "big:120b-cloud", ["model"] = "big:120b-cloud" },
                        new JsonObject { ["name"] = "alias:latest", ["model"] = "alias:latest", ["remote_host"] = "https://ollama.com" }]),
                });
                break;
            case "/api/ps":
                await context.Response.WriteAsJsonAsync(new JsonObject
                {
                    ["models"] = new JsonArray([.. Loaded.Select(m => (JsonNode)new JsonObject
                        { ["name"] = m.Key, ["model"] = m.Key, ["expires_at"] = m.Value.ToString("O"), ["context_length"] = 8192 })]),
                });
                break;
            case "/v1/models":
                await context.Response.WriteAsync("""{"object":"list","data":[{"id":"allowed:latest","object":"model"},{"id":"secret:latest","object":"model"}]}""");
                break;
            case "/api/show" when Read(body, out _, out var shown):
                if (!Installed.TryGetValue(shown, out var capability)) await FailAsync(context, 404, $"model '{shown}' not found");
                else await context.Response.WriteAsync($$$"""{"capabilities":["{{{capability}}}"],"model_info":{"general.architecture":"llama","llama.context_length":131072}}""");
                break;
            case "/api/chat" when body.Contains("wait-for-test"):
                await context.Response.WriteAsync("{\"part\":1}\n");
                await context.Response.Body.FlushAsync();
                try
                {
                    await Continue.WaitAsync(context.RequestAborted);
                    await context.Response.WriteAsync("{\"part\":2}\n");
                }
                catch (OperationCanceledException) { Aborted.TrySetResult(); }
                break;
            case "/api/generate" or "/api/chat" or "/api/embed" or "/v1/chat/completions" when Read(body, out var request, out var model):
                await RunAsync(context, request, model);
                break;
            case "/api/pull":
                foreach (var line in (string[])["""{"status":"pulling manifest"}""", """{"status":"pulling abc","total":10,"completed":10}""", """{"status":"success"}"""])
                    await context.Response.WriteAsync(line + "\n");
                break;
            case "/api/delete" when Read(body, out _, out var deleted):
                if (!Installed.TryRemove(deleted, out _)) await FailAsync(context, 404, $"model '{deleted}' not found");
                break;
            default:
                await context.Response.WriteAsync("""{"done":true}""");
                break;
        }
    }

    private async Task RunAsync(HttpContext context, JsonNode request, string model)
    {
        var path = context.Request.Path.Value;
        var keepAlive = path!.StartsWith("/v1") ? null : (int?)request["keep_alive"];
        if (keepAlive == 0 && request["prompt"] is null && path == "/api/generate") Loaded.TryRemove(model, out _);
        else if (path == "/api/generate" && Installed.GetValueOrDefault(model) == "embedding")
        {
            await FailAsync(context, 400, $"\"{model}\" does not support generate");
            return;
        }
        else
        {
            if (!Loaded.ContainsKey(model))
            {
                if (LoadGate is { } gate) await gate.WaitAsync(context.RequestAborted);
                if (LoadError is { } error)
                {
                    await FailAsync(context, 500, error);
                    return;
                }
            }
            if (keepAlive == 0) Loaded.TryRemove(model, out _);
            else Loaded[model] = keepAlive < 0 ? new DateTimeOffset(2318, 1, 1, 0, 0, 0, TimeSpan.Zero) : DateTimeOffset.UtcNow.AddMinutes(5);
        }
        await context.Response.WriteAsync("""{"done":true}""");
    }

    private static bool Read(string body, out JsonNode request, out string model)
    {
        request = JsonNode.Parse(body)!;
        return ModelName.TryNormalize((string?)request["model"], out model);
    }

    private static Task FailAsync(HttpContext context, int status, string error)
    {
        context.Response.StatusCode = status;
        return context.Response.WriteAsJsonAsync(new { error });
    }

    public async ValueTask DisposeAsync() => await StopAsync();
}
