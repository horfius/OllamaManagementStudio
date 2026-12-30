using System.Text.Json;
using AgentService.Security;
using AgentService.Services;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc;
using OllamaManagementStudio.Shared;

namespace AgentService.Proxy;

/// <summary>Status of the Ollama service, and starting and stopping the selected model.</summary>
public static class ControlApi
{
    private record ModelInput(string? Model);

    public static void MapControlApi(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup("/ollama").RequireAuthorization(Scopes.Control).RequireRateLimiting(OllamaProxy.RateLimitPolicy)
            .WithMetadata(new RequestSizeLimitAttribute(16 * 1024));

        api.MapGet("/health", (HttpContext context, OllamaWatchdog watchdog) =>
        {
            // Starting is fine unless an earlier attempt has already failed
            var health = watchdog.Current;
            return health.State == OllamaState.Running || health is { State: OllamaState.Starting, Error: null }
                ? Results.Ok()
                : Results.Json(new { error = Reason(context, health) }, statusCode: StatusCodes.Status503ServiceUnavailable);
        });

        api.MapGet("/service", (HttpContext context, OllamaWatchdog watchdog) =>
        {
            var health = watchdog.Current;
            return Results.Json(new { status = health.State.ToString(), error = Reason(context, health), health.DownSince, health.Version });
        });

        api.MapGet("/model", (HttpContext context, OllamaLifecycleManagementService lifecycle) =>
        {
            var selected = RequireSelected(context, lifecycle);
            return Results.Json(new { model = selected.Name, status = selected.State.ToString(), selected.Error });
        });

        api.MapPut("/model", async (HttpContext context, OllamaLifecycleManagementService lifecycle) =>
        {
            var model = Authorize(context, (await ReadAsync(context))?.Model);
            var current = PermittedSelection(context, lifecycle);
            await RequireInstalledAsync(lifecycle, model, context.RequestAborted);
            return Answer(lifecycle.Select(model, current?.Name, start: false));
        });

        // Without a body, starts the model that is already selected. 202 while it is being loaded; GET model shows the progress.
        api.MapPut("/model/start", async (HttpContext context, OllamaLifecycleManagementService lifecycle) =>
        {
            var model = await ReadAsync(context) is not { } input ? RequireSelected(context, lifecycle).Name : Authorize(context, input.Model);
            var current = PermittedSelection(context, lifecycle);
            await RequireInstalledAsync(lifecycle, model, context.RequestAborted);
            return Answer(lifecycle.Select(model, current?.Name, start: true), ModelState.Running);
        });

        api.MapPut("/model/stop", (HttpContext context, OllamaLifecycleManagementService lifecycle) =>
            Answer(lifecycle.Stop(RequireSelected(context, lifecycle).Name), ModelState.Stopped));
    }

    /// <summary>Null without a body. Like the other routes, this does not insist on a content type, which "curl -d" gets wrong.</summary>
    private static async Task<ModelInput?> ReadAsync(HttpContext context)
    {
        using var body = new MemoryStream();
        await context.Request.Body.CopyToAsync(body, context.RequestAborted);
        if (body.Length == 0) return null;
        try { return JsonSerializer.Deserialize<ModelInput>(body.ToArray(), JsonSerializerOptions.Web) ?? new ModelInput(null); }
        catch (JsonException) { throw new RequestRejectedException(StatusCodes.Status400BadRequest, "The request body is not valid JSON."); }
    }

    private static AccessGrant Grant(HttpContext context) => context.Features.GetRequiredFeature<AccessGrant>();

    private static string Authorize(HttpContext context, string? model) => ModelRequest.Authorize(model, Grant(context));

    /// <summary>Selecting a model replaces the current one, so the caller needs access to both.</summary>
    private static SelectedModel? PermittedSelection(HttpContext context, OllamaLifecycleManagementService lifecycle)
    {
        if (lifecycle.Selected is not { } selected) return null;
        if (!ModelName.IsAllowed(selected.Name, Grant(context).Models))
            throw new RequestRejectedException(StatusCodes.Status403Forbidden, "Another model is selected that you do not have access to.");
        return selected;
    }

    private static SelectedModel RequireSelected(HttpContext context, OllamaLifecycleManagementService lifecycle) =>
        PermittedSelection(context, lifecycle) ?? throw new RequestRejectedException(StatusCodes.Status404NotFound, "No model is selected.");

    private static async Task RequireInstalledAsync(OllamaLifecycleManagementService lifecycle, string model, CancellationToken ct)
    {
        if (!await lifecycle.IsInstalledAsync(model, ct)) throw new RequestRejectedException(StatusCodes.Status404NotFound, $"The model {model} is not installed on this agent.");
    }

    /// <param name="goal">The state the caller is waiting for, if any.</param>
    private static IResult Answer(SelectedModel? result, ModelState? goal = null) =>
        result is null ? throw new RequestRejectedException(StatusCodes.Status409Conflict, "The selected model has just been changed by someone else. Try again.")
        : goal is null || result.State == goal ? Results.Ok() : Results.Accepted();

    /// <summary>Ollama's own output can name other models and folders.</summary>
    private static string? Reason(HttpContext context, ServiceHealth health) =>
        health.Error is null || Grant(context).AllModels ? health.Error : "Ollama is not running. An administrator can see the reason in the management server.";
}
