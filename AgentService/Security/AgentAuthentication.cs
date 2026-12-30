using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using OllamaManagementStudio.Shared;

namespace AgentService.Security;

public class AgentAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory loggers, UrlEncoder encoder, CredentialValidator validator)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, loggers, encoder)
{
    public const string SchemeName = "Agent";
    private const string BearerPrefix = "Bearer ";
    private CredentialResult? _result;

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (FindCredential() is not { } credential) return AuthenticateResult.NoResult();
        _result = await validator.ValidateAsync(credential, Context.Connection.RemoteIpAddress);
        if (_result.Grant is not { } grant) return AuthenticateResult.Fail(_result.Error!);

        Context.Features.Set(grant);
        var identity = new ClaimsIdentity(grant.Scopes.Select(s => new Claim(TokenConstants.ScopeClaim, s)), SchemeName);
        identity.AddClaim(new Claim("sub", grant.UserId.ToString()));
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName));
    }

    /// <summary>Ollama and OpenAI clients send a bearer token, Anthropic clients X-Api-Key.</summary>
    private string? FindCredential()
    {
        if (Request.Headers.Authorization is [{ } value] && value.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase)
            && value[BearerPrefix.Length..].Trim() is { Length: > 0 } bearer) return bearer;
        return Request.Headers["X-Api-Key"] is [{ } key] && key.Trim() is { Length: > 0 } trimmed ? trimmed : null;
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        var status = _result?.StatusCode ?? StatusCodes.Status401Unauthorized;
        if (status == StatusCodes.Status401Unauthorized) Response.Headers.WWWAuthenticate = "Bearer";
        if (status == StatusCodes.Status429TooManyRequests) Response.Headers.RetryAfter = "60";
        return JsonError.WriteAsync(Context, status, _result?.Error ?? "An API key or access token is required.");
    }

    protected override Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        var scope = Context.GetEndpoint()?.Metadata.GetOrderedMetadata<IAuthorizeData>().Select(a => a.Policy).FirstOrDefault(p => p is not null);
        return JsonError.WriteAsync(Context, StatusCodes.Status403Forbidden, scope is null ? "Not permitted." : $"This needs the \"{scope}\" permission.");
    }
}

public static class JsonError
{
    /// <summary>Ollama clients display the "error" property.</summary>
    public static Task WriteAsync(HttpContext context, int status, string message)
    {
        context.Response.StatusCode = status;
        return context.Response.WriteAsJsonAsync(new { error = message });
    }
}
