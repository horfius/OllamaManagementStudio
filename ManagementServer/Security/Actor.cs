using System.Security.Claims;
using ManagementServer.Data;
using Microsoft.EntityFrameworkCore;

namespace ManagementServer.Security;

public class AccessDeniedException() : Exception("You don't have permission to do that.");

/// <summary>A problem the user can fix; the message is shown as is.</summary>
public class UserErrorException(string message) : Exception(message);

public static class AppClaims
{
    public const string Stamp = "stamp";
    public const string Session = "sid";
    public const string AdminRole = "Admin";
    public static Guid? SessionId(this ClaimsPrincipal? principal) => Guid.TryParse(principal?.FindFirstValue(Session), out var id) ? id : null;
    public static Guid UserId(this ClaimsPrincipal principal) => Guid.Parse(principal.FindFirstValue(ClaimTypes.NameIdentifier)!);
}

/// <summary>
/// Services take the acting user's id and re-read their rights on every call, so a demoted or
/// disabled user cannot keep acting through a page that is already open.
/// </summary>
public static class Access
{
    public static async Task<User> RequireUserAsync(this AppDbContext db, Guid actorId) =>
        await db.Users.SingleOrDefaultAsync(u => u.Id == actorId && !u.IsDisabled) ?? throw new AccessDeniedException();

    public static async Task<User> RequireAdminAsync(this AppDbContext db, Guid actorId)
    {
        var user = await db.RequireUserAsync(actorId);
        return user.IsAdmin ? user : throw new AccessDeniedException();
    }

    public static async Task<User> RequireManagerAsync(this AppDbContext db, Guid actorId, Guid agentId, string? model)
    {
        var user = await db.RequireUserAsync(actorId);
        if (user.IsAdmin) return user;
        var grant = await db.Grants.FindAsync(actorId, agentId);
        if (grant is not { CanManage: true }) throw new AccessDeniedException();
        if (model is not null && !OllamaManagementStudio.Shared.ModelName.IsAllowed(model, grant.Models)) throw new AccessDeniedException();
        return user;
    }

    public static void Audit(this AppDbContext db, string actor, string action, string? target = null) =>
        db.AuditEvents.Add(new AuditEvent { Actor = actor, Action = action, Target = target });
}
