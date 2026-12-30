using System.Security.Claims;
using ManagementServer.Services;
using Microsoft.AspNetCore.Authentication;

namespace ManagementServer.Security;

public static class SessionCookies
{
    private const string DeviceCookie = "__Host-oms-device";

    /// <summary>Signs the browser in and remembers it, so that strangers' wrong guesses cannot lock its user out.</summary>
    public static async Task StartSessionAsync(this HttpContext http, ClaimsPrincipal principal)
    {
        await http.SignInAsync(principal);
        http.Response.Cookies.Append(DeviceCookie, http.RequestServices.GetRequiredService<UserService>().CreateDeviceToken(principal),
            new CookieOptions { Secure = true, HttpOnly = true, SameSite = SameSiteMode.Strict, Path = "/", MaxAge = TimeSpan.FromDays(365) });
    }

    public static string? DeviceToken(this HttpContext http) => http.Request.Cookies[DeviceCookie];
}
