using ManagementServer.Security;
using ManagementServer.Services;
using Microsoft.AspNetCore.Mvc;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Endpoints;

public static class ApiEndpoints
{
    public const string RateLimit = "credentials";
    public const string AgentRateLimit = "agents";

    public static void MapApi(this WebApplication app)
    {
        app.MapGet("/healthz", () => Results.Text("ok"));
        app.MapGet(ServerRoutes.Jwks, (TokenService tokens) => tokens.Jwks());
        app.MapGet(ServerRoutes.TrustAnchor, (ServerCertificateService certificate) => Results.Text(certificate.AnchorPem, "application/x-pem-file"));

        var credentials = app.MapGroup("").RequireRateLimiting(RateLimit).DisableAntiforgery();

        // The key is accepted only in a header, because URLs end up in logs
        credentials.MapPost(ServerRoutes.Token, async (HttpContext http, ApiKeyService keys, [FromBody] TokenRequest? request) =>
        {
            var result = await keys.ExchangeAsync(ReadApiKey(http.Request), request?.Agent);
            http.Response.Headers.CacheControl = "no-store";
            return result.Token is not null ? Results.Json(result.Token) : Results.Json(new { error = result.Error }, statusCode: result.Status);
        });

        credentials.MapGet(ServerRoutes.Agents, async (HttpContext http, ApiKeyService keys, string[]? tag) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            return await keys.ListAgentsAsync(ReadApiKey(http.Request), tag ?? []) is { } agents
                ? Results.Json(agents)
                : Results.Json(new { error = "The API key is not valid." }, statusCode: 401);
        });

        credentials.MapGet(ServerRoutes.Tags, async (HttpContext http, ApiKeyService keys) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            return await keys.ListTagsAsync(ReadApiKey(http.Request)) is { } tags
                ? Results.Json(tags)
                : Results.Json(new { error = "The API key is not valid." }, statusCode: 401);
        });

        var agentSignIn = app.MapGroup("").RequireRateLimiting(AgentRateLimit).DisableAntiforgery();

        agentSignIn.MapPost(ServerRoutes.AgentEnroll, async (EnrollRequest request, AgentDirectory agents) =>
            await agents.EnrollAsync(request) is { } response
                ? Results.Json(response)
                : Results.Json(new { error = "The join token is invalid, expired or already used." }, statusCode: 401));

        agentSignIn.MapPost(ServerRoutes.AgentToken, async (AgentTokenRequest request, TokenService tokens) =>
            request.Assertion is not null && await tokens.VerifyAssertionAsync(request.Assertion) is { } agent
                ? Results.Json(new TokenResponse(tokens.CreateHubToken(agent), "Bearer", (int)TokenConstants.AccessTokenLifetime.TotalSeconds))
                : Results.Json(new { error = "The agent could not be verified." }, statusCode: 401));
    }

    private static string ReadApiKey(HttpRequest request)
    {
        var authorization = request.Headers.Authorization.ToString();
        return authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? authorization[7..].Trim() : request.Headers["X-Api-Key"].ToString();
    }
}
