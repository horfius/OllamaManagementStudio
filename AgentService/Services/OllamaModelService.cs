using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using OllamaManagementStudio.Shared;

namespace AgentService.Services;

/// <summary>The message is safe to show to an administrator.</summary>
public class OllamaException(string message) : Exception(message);

public record PullProgress(string? Phase, long? Completed, long? Total);

/// <param name="ExpiresAt">When Ollama unloads the model if nobody uses it.</param>
public record LoadedModel(string Name, DateTimeOffset? ExpiresAt, int? ContextLength)
{
    /// <summary>Ollama turns a negative keep_alive into a date centuries away.</summary>
    public bool StaysLoaded => ExpiresAt > DateTimeOffset.UtcNow.AddYears(10);
}

public enum ProbeResult
{
    Up,
    /// <summary>Nothing listens on the port.</summary>
    Down,
    /// <summary>Something listens but gave no valid answer. It must not be started a second time.</summary>
    Unresponsive,
}

/// <summary>The agent's own calls to Ollama, as opposed to those it forwards.</summary>
public sealed class OllamaModelService(Uri address) : IDisposable
{
    private static readonly TimeSpan QuickTimeout = TimeSpan.FromSeconds(30);

    private readonly HttpClient _http = new(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false })
    {
        BaseAddress = address,
        Timeout = Timeout.InfiniteTimeSpan, // pulling and loading models is slow
    };

    // Asking Ollama reads the model's file, and the answer changes only with the model
    private readonly ConcurrentDictionary<string, (DateTime? ModifiedAt, int? Length)> _contextLengths = new();

    public Uri Address => address;

    public async Task<(ProbeResult Result, string? Version)> ProbeAsync(TimeSpan timeout, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(timeout);
        try
        {
            using var response = await _http.GetAsync("/api/version", limit.Token);
            var version = response.IsSuccessStatusCode ? (string?)JsonNode.Parse(await response.Content.ReadAsStringAsync(limit.Token))?["version"] : null;
            return version is null ? (ProbeResult.Unresponsive, null) : (ProbeResult.Up, version);
        }
        catch (HttpRequestException e) when (e.InnerException is SocketException)
        {
            return (ProbeResult.Down, null);
        }
        catch (Exception e) when (e is HttpRequestException or IOException or JsonException or InvalidOperationException or OperationCanceledException && !ct.IsCancellationRequested)
        {
            return (ProbeResult.Unresponsive, null);
        }
    }

    public async Task<IReadOnlyList<InstalledModel>> ListAsync(CancellationToken ct)
    {
        var result = new List<InstalledModel>();
        foreach (var m in Models(await GetAsync("/api/tags", ct)))
        {
            var model = new InstalledModel(
                (string)m["name"]!,
                (long?)m["size"] ?? 0,
                DateTimeOffset.TryParse((string?)m["modified_at"], out var modified) ? modified.UtcDateTime : null,
                (string?)m["details"]?["parameter_size"],
                (string?)m["details"]?["quantization_level"]);
            // Cloud models are never served, and Ollama might ask ollama.com about them, so their size stays unknown
            if (!string.IsNullOrEmpty((string?)m["remote_host"]) || !ModelName.TryNormalize(model.Name, out var name) || ModelName.IsCloud(name))
                _contextLengths[model.Name] = (model.ModifiedAt, null);
            result.Add(model);
        }
        return result;
    }

    public async Task<IReadOnlyList<LoadedModel>> ListLoadedAsync(CancellationToken ct) =>
        [.. Models(await GetAsync("/api/ps", ct)).Select(m => new LoadedModel(
            (string)m["name"]!,
            DateTimeOffset.TryParse((string?)m["expires_at"], out var expires) ? expires : null,
            (int?)m["context_length"]))];

    /// <summary>The most tokens a model supports, or null if Ollama does not say.</summary>
    public async Task<int?> GetContextLengthAsync(InstalledModel model, CancellationToken ct)
    {
        if (_contextLengths.TryGetValue(model.Name, out var known) && known.ModifiedAt == model.ModifiedAt) return known.Length;
        var info = (await ShowAsync(model.Name, ct))["model_info"] as JsonObject;
        var length = info?["general.architecture"] is JsonValue architecture && info[$"{architecture}.context_length"] is JsonValue value
            && value.TryGetValue<int>(out var tokens) && tokens > 0 ? tokens : (int?)null;
        _contextLengths[model.Name] = (model.ModifiedAt, length);
        return length;
    }

    private Task<JsonNode> ShowAsync(string model, CancellationToken ct) =>
        SendForJsonAsync(HttpMethod.Post, "/api/show", new JsonObject { ["model"] = model }, ct);

    private static IEnumerable<JsonNode> Models(JsonNode response) =>
        (response["models"] as JsonArray ?? []).OfType<JsonNode>().Where(m => m["name"] is not null);

    /// <summary>Reads a JSON document from a fixed Ollama path.</summary>
    public Task<JsonNode> GetAsync(string path, CancellationToken ct) => SendForJsonAsync(HttpMethod.Get, path, null, ct);

    private async Task<JsonNode> SendForJsonAsync(HttpMethod method, string path, JsonObject? body, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(QuickTimeout);
        try
        {
            using var response = await SendAsync(method, path, body, limit.Token);
            await EnsureSuccessAsync(response, limit.Token);
            await using var stream = await response.Content.ReadAsStreamAsync(limit.Token);
            return await JsonNode.ParseAsync(stream, cancellationToken: limit.Token) ?? throw new OllamaException("Ollama returned an empty answer.");
        }
        catch (Exception e) when (e is JsonException or IOException or HttpRequestException or OperationCanceledException && !ct.IsCancellationRequested)
        {
            throw new OllamaException("Ollama did not return a valid answer.");
        }
    }

    public async Task PullAsync(string model, Func<PullProgress, Task> progress, CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Post, "/api/pull", new JsonObject { ["model"] = model, ["stream"] = true }, ct);
        await EnsureSuccessAsync(response, ct);
        string? phase = null;
        try
        {
            using var reader = new StreamReader(await response.Content.ReadAsStreamAsync(ct));
            while (await reader.ReadLineAsync(ct) is { } line)
            {
                if (line.Length == 0) continue;
                var update = JsonNode.Parse(line)!;
                if ((string?)update["error"] is { } error) throw new OllamaException(error);
                phase = (string?)update["status"];
                await progress(new PullProgress(phase, (long?)update["completed"], (long?)update["total"]));
            }
        }
        catch (Exception e) when (e is JsonException or IOException or HttpRequestException)
        {
            throw new OllamaException("The connection to Ollama broke during the download.");
        }
        // Ollama can close the stream without an error, for example when it is stopped
        if (phase != "success") throw new OllamaException("The download did not finish.");
    }

    /// <summary>Deleting a model that is not installed succeeds.</summary>
    public async Task DeleteAsync(string model, CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Delete, "/api/delete", new JsonObject { ["model"] = model }, ct);
        if (response.StatusCode != HttpStatusCode.NotFound) await EnsureSuccessAsync(response, ct);
    }

    /// <summary>Loads a model until it is unloaded explicitly. Returns when it is ready.</summary>
    /// <param name="contextLength">
    /// The context the model is loaded with now, if any. Asking for another one would make Ollama load it again.
    /// </param>
    public async Task LoadAsync(string model, int? contextLength, CancellationToken ct)
    {
        var body = new JsonObject { ["model"] = model, ["keep_alive"] = -1, ["stream"] = false };
        if (contextLength > 0) body["options"] = new JsonObject { ["num_ctx"] = contextLength };

        // Without a prompt, /api/generate only loads the model, but it refuses models that cannot generate text
        var path = "/api/generate";
        if (await IsEmbeddingOnlyAsync(model, ct))
        {
            path = "/api/embed";
            body["input"] = "load";
        }
        await RunAsync(path, body, ct);
    }

    private async Task<bool> IsEmbeddingOnlyAsync(string model, CancellationToken ct)
    {
        var details = await ShowAsync(model, ct);
        var capabilities = (details["capabilities"] as JsonArray ?? []).Select(c => c?.ToString()).ToArray();
        return capabilities.Contains("embedding") && !capabilities.Contains("completion");
    }

    /// <summary>Ollama finishes running requests first, so the model can stay loaded for a while.</summary>
    public Task UnloadAsync(string model, CancellationToken ct) =>
        RunAsync("/api/generate", new JsonObject { ["model"] = model, ["keep_alive"] = 0, ["stream"] = false }, ct);

    private async Task RunAsync(string path, JsonObject body, CancellationToken ct)
    {
        try
        {
            using var response = await SendAsync(HttpMethod.Post, path, body, ct);
            await EnsureSuccessAsync(response, ct);
        }
        catch (Exception e) when (e is IOException or HttpRequestException)
        {
            throw new OllamaException("The connection to Ollama broke. It may have run out of memory.");
        }
    }

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, JsonObject? body, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, path);
        if (body is not null) request.Content = JsonContent.Create(body);
        try { return await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct); }
        catch (HttpRequestException e) when (e.InnerException is SocketException) { throw new OllamaException("Ollama is not running on this agent."); }
        catch (HttpRequestException) { throw new OllamaException("The connection to Ollama broke. It may have run out of memory."); }
    }

    private static async Task EnsureSuccessAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (response.IsSuccessStatusCode) return;
        string? error = null;
        try { error = (string?)JsonNode.Parse(await response.Content.ReadAsStringAsync(ct))?["error"]; }
        catch (Exception e) when (e is JsonException or InvalidOperationException) { }
        throw new OllamaException(error ?? $"Ollama answered with status {(int)response.StatusCode}.");
    }

    public void Dispose() => _http.Dispose();
}
