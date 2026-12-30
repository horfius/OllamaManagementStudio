using System.Net;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using AgentService.Security;
using AgentService.Services;
using Microsoft.AspNetCore.Http.Features;
using OllamaManagementStudio.Shared;
using Yarp.ReverseProxy.Forwarder;

namespace AgentService.Proxy;

/// <summary>Forwards permitted requests to the local Ollama. Each route is listed; anything else is 404.</summary>
public sealed partial class OllamaProxy(Uri destination, IHttpForwarder forwarder, OllamaModelService ollama, OllamaLifecycleManagementService lifecycle, BodyBudget memory, ILogger<OllamaProxy> logger) : IDisposable
{
    public const string RateLimitPolicy = "per-key";

    private static readonly ForwarderRequestConfig ForwarderConfig = new()
    {
        // Ollama is silent while it loads a model or evaluates a long prompt
        ActivityTimeout = TimeSpan.FromMinutes(30),
        Version = HttpVersion.Version11,
        VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        AllowResponseBuffering = false,
    };

    private readonly HttpMessageInvoker _client = new(new SocketsHttpHandler
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        UseCookies = false,
        AutomaticDecompression = DecompressionMethods.None,
        ConnectTimeout = TimeSpan.FromSeconds(5),
    });

    [GeneratedRegex(@"\Asha256:[0-9a-f]{64}\z")]
    private static partial Regex BlobDigest();

    public void Map(IEndpointRouteBuilder app)
    {
        // Some of the /v1 routes ignore keep_alive. The lifecycle service puts the expiry right after those.
        string[] inference =
        [
            "/api/generate", "/api/chat", "/api/embed", "/api/embeddings",
            "/v1/chat/completions", "/v1/completions", "/v1/embeddings", "/v1/responses", "/v1/messages",
        ];
        foreach (var path in inference) Add(HttpMethods.Post, path, Scopes.Infer, c => ForwardJsonAsync(c, path, new(KeepsLoaded: lifecycle.IsKeptLoaded)));
        Add(HttpMethods.Post, "/api/show", Scopes.Infer, c => ForwardJsonAsync(c, "/api/show", new()));

        Add(HttpMethods.Get, "/api/version", Scopes.Infer, c => ForwardAsync(c, "/api/version"));
        Add(HttpMethods.Get, "/api/tags", Scopes.Infer, c => ListAsync(c, "/api/tags", "models"));
        Add(HttpMethods.Get, "/api/ps", Scopes.Infer, c => ListAsync(c, "/api/ps", "models"));
        Add(HttpMethods.Get, "/v1/models", Scopes.Infer, c => ListAsync(c, "/v1/models", "data"));
        Add(HttpMethods.Get, "/v1/models/{model}", Scopes.Infer, c =>
            ForwardAsync(c, "/v1/models/" + Uri.EscapeDataString(ModelRequest.Authorize((string?)c.GetRouteValue("model"), Grant(c)))));

        Add(HttpMethods.Post, "/api/pull", Scopes.Models, c => ForwardJsonAsync(c, "/api/pull", new()));
        Add(HttpMethods.Delete, "/api/delete", Scopes.Models, DeleteModelAsync);

        // These can give a model any name or content, which would defeat a restriction to certain models
        Add(HttpMethods.Post, "/api/create", Scopes.Models, c => ForwardJsonAsync(c, "/api/create", new(CreatesModels: true)));
        Add(HttpMethods.Post, "/api/push", Scopes.Models, c => ForwardJsonAsync(c, "/api/push", new(CreatesModels: true)));
        Add(HttpMethods.Post, "/api/copy", Scopes.Models, c => ForwardJsonAsync(c, "/api/copy", new(RequireModel: false, CreatesModels: true)));
        Add(HttpMethods.Head, "/api/blobs/{digest}", Scopes.Models, ForwardBlobAsync);
        Add(HttpMethods.Post, "/api/blobs/{digest}", Scopes.Models, ForwardBlobAsync);

        void Add(string method, string path, string scope, RequestDelegate handler) =>
            app.MapMethods(path, [method], handler).RequireAuthorization(scope).RequireRateLimiting(RateLimitPolicy);
    }

    private static AccessGrant Grant(HttpContext context) => context.Features.GetRequiredFeature<AccessGrant>();

    private static void RequireAllModels(HttpContext context)
    {
        if (!Grant(context).AllModels)
            throw new RequestRejectedException(StatusCodes.Status403Forbidden, "This needs access to all models.");
    }

    private async Task ForwardJsonAsync(HttpContext context, string path, ModelRequest.Rules rules)
    {
        if (rules.CreatesModels) RequireAllModels(context);
        using var reservation = memory.Reserve(Grant(context).CallerId); // until Ollama has answered, because the body is kept that long
        var (body, _) = await ModelRequest.ReadAsync(context.Request, Grant(context), rules, reservation);
        await ForwardBodyAsync(context, path, body);
    }

    private async Task DeleteModelAsync(HttpContext context)
    {
        using var reservation = memory.Reserve(Grant(context).CallerId);
        var (body, model) = await ModelRequest.ReadAsync(context.Request, Grant(context), new(), reservation);
        try { await lifecycle.PrepareDeleteAsync(model!, context.RequestAborted); }
        catch (OllamaException e) { throw new RequestRejectedException(StatusCodes.Status503ServiceUnavailable, e.Message); }
        await ForwardBodyAsync(context, "/api/delete", body);
        if (context.Response.StatusCode is StatusCodes.Status200OK or StatusCodes.Status404NotFound) lifecycle.Forget(model!);
    }

    private async Task ForwardBodyAsync(HttpContext context, string path, byte[] body)
    {
        context.Request.Body = new MemoryStream(body);
        context.Request.Headers.Remove("Transfer-Encoding");
        context.Request.ContentLength = body.Length;
        context.Request.ContentType = "application/json";
        await ForwardAsync(context, path);
    }

    private Task ForwardBlobAsync(HttpContext context)
    {
        RequireAllModels(context);
        ModelRequest.RejectCompression(context.Request);
        var digest = (string?)context.GetRouteValue("digest") ?? "";
        if (!BlobDigest().IsMatch(digest)) throw new RequestRejectedException(StatusCodes.Status400BadRequest, "The blob digest is not valid.");
        context.Features.GetRequiredFeature<IHttpMaxRequestBodySizeFeature>().MaxRequestBodySize = null;
        return ForwardAsync(context, "/api/blobs/" + digest);
    }

    private async Task ForwardAsync(HttpContext context, string path)
    {
        // An upgraded connection would bypass every check after the first request
        if (context.Features.Get<IHttpUpgradeFeature>()?.IsUpgradableRequest == true)
            throw new RequestRejectedException(StatusCodes.Status400BadRequest, "Protocol upgrades are not supported.");

        var target = new Uri(destination, path);
        var error = await forwarder.SendAsync(context, destination.ToString(), _client, ForwarderConfig, new FixedTargetTransformer(target));
        if (error == ForwarderError.None || context.RequestAborted.IsCancellationRequested) return;

        logger.LogWarning("Forwarding {Path} failed: {Error}", path, error);
        if (context.Response.HasStarted) return;
        if (error == ForwarderError.Request) await JsonError.WriteAsync(context, StatusCodes.Status503ServiceUnavailable, "Ollama is not running on this agent.");
        else await JsonError.WriteAsync(context, context.Response.StatusCode, "Ollama did not complete the request.");
    }

    private async Task ListAsync(HttpContext context, string path, string property)
    {
        JsonNode list;
        try { list = await ollama.GetAsync(path, context.RequestAborted); }
        catch (OllamaException e) { throw new RequestRejectedException(StatusCodes.Status503ServiceUnavailable, e.Message); }

        var grant = Grant(context);
        list[property] = new JsonArray([.. (list[property] as JsonArray ?? []).Where(m => IsVisible(m, grant)).Select(m => m!.DeepClone())]);
        await context.Response.WriteAsJsonAsync(list);
    }

    private static bool IsVisible(JsonNode? entry, AccessGrant grant) =>
        entry is JsonObject model
        && string.IsNullOrEmpty((string?)model["remote_host"])
        && ModelName.TryNormalize((string?)(model["model"] ?? model["name"] ?? model["id"]), out var name)
        && !ModelName.IsCloud(name)
        && ModelName.IsAllowed(name, grant.Models);

    public void Dispose() => _client.Dispose();

    /// <summary>Sends to one prepared address and withholds what Ollama must not see.</summary>
    private sealed class FixedTargetTransformer(Uri target) : HttpTransformer
    {
        // Ollama rejects unknown origins, and credentials are the agent's business alone
        private static readonly string[] Withheld =
            ["Authorization", "Proxy-Authorization", "X-Api-Key", "Cookie", "Origin", "Referer", "Forwarded", "X-Real-IP", "Expect"];

        public override async ValueTask TransformRequestAsync(HttpContext context, HttpRequestMessage request, string destinationPrefix, CancellationToken ct)
        {
            await base.TransformRequestAsync(context, request, destinationPrefix, ct);
            request.RequestUri = target; // the caller's query string is dropped, since no listed route uses one
            request.Headers.Host = null;
            foreach (var name in Withheld) request.Headers.Remove(name);
            foreach (var name in request.Headers.Select(h => h.Key).Where(n => n.StartsWith("X-Forwarded-", StringComparison.OrdinalIgnoreCase)).ToArray())
                request.Headers.Remove(name);
        }
    }
}
