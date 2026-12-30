using System.Threading.RateLimiting;
using AgentService.Security;
using AgentService.Services;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.RateLimiting;

namespace AgentService.Proxy;

public static class ProxyPipeline
{
    /// <summary>
    /// Refuses paths that a router and Ollama could read differently. Kestrel has already resolved dot segments
    /// in Request.Path, so this looks at what the client really sent.
    /// </summary>
    public static IApplicationBuilder UseUnambiguousPaths(this IApplicationBuilder app) => app.Use(async (context, next) =>
    {
        var target = context.Features.GetRequiredFeature<IHttpRequestFeature>().RawTarget;
        var path = target.Split('?', 2)[0];
        string[] refused = ["%2f", "%5c", "%2e", "%25", "%00", "\\", "/./", "/../"];
        if (refused.Any(r => path.Contains(r, StringComparison.OrdinalIgnoreCase)) || path.EndsWith("/.") || path.EndsWith("/.."))
            await JsonError.WriteAsync(context, StatusCodes.Status400BadRequest, "The request path is not valid.");
        else await next();
    });

    public static IApplicationBuilder UseJsonErrors(this IApplicationBuilder app) => app.Use(async (context, next) =>
    {
        try { await next(); }
        catch (RequestRejectedException e) when (!context.Response.HasStarted)
        {
            await JsonError.WriteAsync(context, e.StatusCode, e.Message);
        }
        catch (OllamaException e) when (!context.Response.HasStarted)
        {
            await JsonError.WriteAsync(context, StatusCodes.Status503ServiceUnavailable, e.Message);
        }
        catch (BadHttpRequestException e) when (!context.Response.HasStarted)
        {
            await JsonError.WriteAsync(context, e.StatusCode, e.StatusCode == StatusCodes.Status413PayloadTooLarge ? "The request body is too large." : "The request is not valid.");
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested) { } // the client is gone
    });

    public static IServiceCollection AddPerKeyConcurrencyLimit(this IServiceCollection services, int limit) => services.AddRateLimiter(options =>
    {
        options.OnRejected = async (context, _) =>
            await JsonError.WriteAsync(context.HttpContext, StatusCodes.Status429TooManyRequests, "Too many requests are running for this key. Try again when one has finished.");
        options.AddPolicy(OllamaProxy.RateLimitPolicy, context => RateLimitPartition.GetConcurrencyLimiter(
            context.Features.Get<AccessGrant>()?.CallerId ?? Guid.Empty,
            _ => new ConcurrencyLimiterOptions { PermitLimit = limit, QueueLimit = 0 }));
    });
}
