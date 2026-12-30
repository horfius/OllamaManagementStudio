using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ManagementServer.Data;
using ManagementServer.Security;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Services;

public record GrantInput(Guid AgentId, string[] Models, bool CanManage);

public partial class UserService(IDbContextFactory<AppDbContext> factory, PasswordHasher hasher, RevocationService revocations, ILogger<UserService> logger)
{
    private const int MaxFailures = 5;
    private static readonly TimeSpan Lockout = TimeSpan.FromMinutes(10);
    private readonly SemaphoreSlim _setupLock = new(1);
    private string? _setupCode;

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9._@\-]{1,63}\z")]
    private static partial Regex ValidName();

    // First run

    public bool SetupRequired => _setupCode is not null;

    public async Task InitializeAsync()
    {
        await using var db = await factory.CreateDbContextAsync();
        if (await db.Users.AnyAsync()) return;
        _setupCode = Convert.ToHexString(RandomNumberGenerator.GetBytes(8));
        logger.LogWarning("No administrator exists yet. Open /setup and enter this one-time setup code: {SetupCode}", _setupCode);
    }

    public async Task CreateFirstAdminAsync(string code, string userName, string password)
    {
        await _setupLock.WaitAsync();
        try
        {
            if (_setupCode is null) throw new UserErrorException("Setup is already complete. Sign in instead.");
            if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(code.Trim().ToUpperInvariant()), Encoding.UTF8.GetBytes(_setupCode)))
                throw new UserErrorException("That setup code is not correct. It is in the server log.");

            await using var db = await factory.CreateDbContextAsync();
            var user = await BuildAsync(db, userName, password);
            user.IsAdmin = true;
            db.Users.Add(user);
            db.Audit(user.UserName, "setup.complete");
            await db.SaveChangesAsync();
            _setupCode = null;
        }
        finally
        {
            _setupLock.Release();
        }
    }

    // Sign-in

    public async Task<ClaimsPrincipal?> SignInAsync(string? userName, string? password)
    {
        await using var db = await factory.CreateDbContextAsync();
        var normalized = (userName ?? "").Trim().ToLowerInvariant();
        var user = await db.Users.SingleOrDefaultAsync(u => u.NormalizedName == normalized);
        var now = DateTime.UtcNow;
        var lockUntil = now + Lockout;
        // Count the attempt before the slow hash, so parallel guesses cannot all start before the first one fails
        var admitted = user is { IsDisabled: false } && await db.Users
            .Where(u => u.Id == user.Id && (u.LockedUntil == null || u.LockedUntil <= now))
            .ExecuteUpdateAsync(s => s
                .SetProperty(u => u.LockedUntil, u => u.FailedSignIns + 1 >= MaxFailures ? lockUntil : null)
                .SetProperty(u => u.FailedSignIns, u => u.FailedSignIns + 1 >= MaxFailures ? 0 : u.FailedSignIns + 1)) == 1;
        if (!admitted)
        {
            await hasher.VerifyDummyAsync(password ?? "");
            return null;
        }

        var (ok, needsRehash) = await hasher.VerifyAsync(password ?? "", user!.PasswordHash);
        if (!ok)
        {
            if (await db.Users.AnyAsync(u => u.Id == user.Id && u.LockedUntil == lockUntil))
            {
                db.Audit(user.UserName, "user.locked-out");
                await db.SaveChangesAsync();
            }
            return null;
        }

        var hash = needsRehash ? await hasher.HashAsync(password!) : user.PasswordHash;
        // Fails if the password was changed or the user disabled while this was being checked
        var signedIn = await db.Users.Where(u => u.Id == user.Id && u.SecurityStamp == user.SecurityStamp && !u.IsDisabled).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.FailedSignIns, 0)
            .SetProperty(u => u.LockedUntil, (DateTime?)null)
            .SetProperty(u => u.LastSignInAt, DateTime.UtcNow)
            .SetProperty(u => u.PasswordHash, hash));
        if (signedIn != 1) return null;
        return CreatePrincipal(user);
    }

    public static ClaimsPrincipal CreatePrincipal(User user)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new(ClaimTypes.Name, user.UserName),
            new(AppClaims.Stamp, user.SecurityStamp.ToString()),
        };
        if (user.IsAdmin) claims.Add(new Claim(ClaimTypes.Role, AppClaims.AdminRole));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme));
    }

    /// <summary>The user behind a session, or null once it must end.</summary>
    public async Task<User?> ValidateSessionAsync(ClaimsPrincipal? principal)
    {
        if (!Guid.TryParse(principal?.FindFirstValue(ClaimTypes.NameIdentifier), out var id) ||
            !Guid.TryParse(principal?.FindFirstValue(AppClaims.Stamp), out var stamp)) return null;
        await using var db = await factory.CreateDbContextAsync();
        return await db.Users.AsNoTracking().SingleOrDefaultAsync(u => u.Id == id && !u.IsDisabled && u.SecurityStamp == stamp);
    }

    public async Task<ClaimsPrincipal> ChangeOwnPasswordAsync(Guid actorId, string current, string next)
    {
        await using var db = await factory.CreateDbContextAsync();
        var user = await db.RequireUserAsync(actorId);
        if (!(await hasher.VerifyAsync(current, user.PasswordHash)).Ok) throw new UserErrorException("Your current password is incorrect.");
        if (current == next) throw new UserErrorException("Choose a password different from the current one.");
        await SetPasswordAsync(user, next);
        user.MustChangePassword = false;
        db.Audit(user.UserName, "user.password-change");
        await db.SaveChangesAsync();
        return CreatePrincipal(user);
    }

    // Administration

    public async Task<List<User>> ListAsync(Guid actorId)
    {
        await using var db = await factory.CreateDbContextAsync();
        await db.RequireAdminAsync(actorId);
        return await db.Users.AsNoTracking().Include(u => u.Grants).OrderBy(u => u.NormalizedName).ToListAsync();
    }

    public async Task CreateAsync(Guid actorId, string userName, string password, bool isAdmin)
    {
        await using var db = await factory.CreateDbContextAsync();
        var actor = await db.RequireAdminAsync(actorId);
        var user = await BuildAsync(db, userName, password);
        user.IsAdmin = isAdmin;
        user.MustChangePassword = true;
        db.Users.Add(user);
        db.Audit(actor.UserName, "user.create", user.UserName);
        await db.SaveChangesAsync();
    }

    /// <summary>Changes role, status and grants, and ends the user's sessions and tokens so it applies at once.</summary>
    public async Task UpdateAsync(Guid actorId, Guid userId, bool isAdmin, bool isDisabled, IReadOnlyList<GrantInput> grants, string? newPassword)
    {
        await using (var db = await factory.CreateDbContextAsync())
        {
            var actor = await db.RequireAdminAsync(actorId);
            var user = await db.Users.Include(u => u.Grants).SingleOrDefaultAsync(u => u.Id == userId) ?? throw new UserErrorException("That user no longer exists.");
            if (user.IsAdmin && (!isAdmin || isDisabled)) await RequireAnotherAdminAsync(db, userId);

            user.IsAdmin = isAdmin;
            user.IsDisabled = isDisabled;
            user.Grants.Clear();
            foreach (var grant in grants) user.Grants.Add(new AgentGrant { AgentId = grant.AgentId, Models = NormalizeModels(grant.Models), CanManage = grant.CanManage });
            if (!string.IsNullOrEmpty(newPassword))
            {
                await SetPasswordAsync(user, newPassword);
                user.MustChangePassword = true;
                user.LockedUntil = null;
            }
            // Editing yourself must not sign you out unless your password changed
            if (userId != actorId) user.SecurityStamp = Guid.NewGuid();
            db.Audit(actor.UserName, "user.update", user.UserName);
            await db.SaveChangesAsync();
        }
        await revocations.RevokeAsync(userId: userId);
    }

    public async Task DeleteAsync(Guid actorId, Guid userId)
    {
        await using (var db = await factory.CreateDbContextAsync())
        {
            var actor = await db.RequireAdminAsync(actorId);
            if (actorId == userId) throw new UserErrorException("You can't delete your own account.");
            var user = await db.Users.FindAsync(userId);
            if (user is null) return;
            db.Users.Remove(user);
            db.Audit(actor.UserName, "user.delete", user.UserName);
            await db.SaveChangesAsync();
        }
        await revocations.RevokeAsync(userId: userId);
    }

    public async Task<List<AuditEvent>> AuditLogAsync(Guid actorId)
    {
        await using var db = await factory.CreateDbContextAsync();
        await db.RequireAdminAsync(actorId);
        return await db.AuditEvents.AsNoTracking().OrderByDescending(e => e.Id).Take(200).ToListAsync();
    }

    private static async Task RequireAnotherAdminAsync(AppDbContext db, Guid userId)
    {
        if (!await db.Users.AnyAsync(u => u.Id != userId && u.IsAdmin && !u.IsDisabled))
            throw new UserErrorException("This is the only active administrator, so it can't be disabled or demoted.");
    }

    private static string[] NormalizeModels(string[] models)
    {
        if (models.Length == 0) throw new UserErrorException("List at least one model, or * for all models.");
        if (models.Contains(TokenConstants.AllModels)) return [TokenConstants.AllModels];
        return [.. models.Select(m => ModelName.TryNormalize(m, out var name) ? name : throw new UserErrorException($"“{m}” is not a valid model name.")).Distinct()];
    }

    private async Task<User> BuildAsync(AppDbContext db, string userName, string password)
    {
        userName = userName.Trim();
        if (!ValidName().IsMatch(userName)) throw new UserErrorException("Usernames need 2 to 64 letters, digits, or . _ @ - characters.");
        var normalized = userName.ToLowerInvariant();
        if (await db.Users.AnyAsync(u => u.NormalizedName == normalized)) throw new UserErrorException("That username is already taken.");
        var user = new User { UserName = userName, NormalizedName = normalized, PasswordHash = "" };
        await SetPasswordAsync(user, password);
        return user;
    }

    private async Task SetPasswordAsync(User user, string password)
    {
        if (PasswordHasher.Validate(password, user.UserName) is { } problem) throw new UserErrorException(problem);
        user.PasswordHash = await hasher.HashAsync(password);
        user.SecurityStamp = Guid.NewGuid();
    }
}
