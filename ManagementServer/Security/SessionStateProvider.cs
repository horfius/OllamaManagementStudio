using ManagementServer.Services;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server;

namespace ManagementServer.Security;

/// <summary>Ends open pages when the user is disabled, demoted or changes password.</summary>
public class SessionStateProvider(ILoggerFactory loggerFactory, UserService users) : RevalidatingServerAuthenticationStateProvider(loggerFactory)
{
    protected override TimeSpan RevalidationInterval => TimeSpan.FromSeconds(30);

    protected override async Task<bool> ValidateAuthenticationStateAsync(AuthenticationState state, CancellationToken cancellationToken) =>
        await users.ValidateSessionAsync(state.User) is not null;
}
