using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ManagementServer.Data;
using ManagementServer.Security;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Services;

public record GrantInput(Guid AgentId, string[] Models, bool CanManage);

public partial class UserService(
    IDbContextFactory<AppDbContext> factory, PasswordHasher hasher, RevocationService revocations, IDataProtectionProvider protection, ILogger<UserService> logger)
{
    private const int MaxFailures = 5;
    private static readonly TimeSpan Lockout = TimeSpan.FromMinutes(10);
    /// <summary>Sessions end after this long however much they are used.</summary>
    public static readonly TimeSpan SessionLifetime = TimeSpan.FromDays(7);
    private readonly SemaphoreSlim _setupLock = new(1);
    /// <summary>Changes to accounts happen one at a time: none may undo another, and two administrators cannot demote each other at once.</summary>
    private readonly SemaphoreSlim _accountLock = new(1);
    private readonly IDataProtector _devices = protection.CreateProtector("known-device");
    private readonly Dictionary<Guid, (int Failures, DateTime LockedUntil)> _deviceFailures = [];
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

    /// <param name="deviceToken">
    /// From a browser that has signed in before. Its failures are counted separately from everyone else's, so a stranger who
    /// keeps the account locked does not keep out its owner.
    /// </param>
    public async Task<ClaimsPrincipal?> SignInAsync(string? userName, string? password, string? deviceToken = null)
    {
        await using var db = await factory.CreateDbContextAsync();
        var normalized = (userName ?? "").Trim().ToLowerInvariant();
        var user = await db.Users.SingleOrDefaultAsync(u => u.NormalizedName == normalized);
        var now = DateTime.UtcNow;
        var lockUntil = now + Lockout;
        // Count the attempt before the slow hash, so parallel guesses cannot all start before the first one fails
        var device = user is null ? null : KnownDevice(user, deviceToken);
        var admitted = user is { IsDisabled: false } && (device is { } known ? AdmitDevice(known, now) : await db.Users
            .Where(u => u.Id == user.Id && (u.LockedUntil == null || u.LockedUntil <= now))
            .ExecuteUpdateAsync(s => s
                .SetProperty(u => u.LockedUntil, u => u.FailedSignIns + 1 >= MaxFailures ? lockUntil : null)
                .SetProperty(u => u.FailedSignIns, u => u.FailedSignIns + 1 >= MaxFailures ? 0 : u.FailedSignIns + 1)) == 1);
        if (!admitted)
        {
            await hasher.VerifyDummyAsync(password ?? "");
            return null;
        }

        var (ok, needsRehash) = await hasher.VerifyAsync(password ?? "", user!.PasswordHash);
        if (!ok)
        {
            if (device is null && await db.Users.AnyAsync(u => u.Id == user.Id && u.LockedUntil == lockUntil))
            {
                db.Audit(user.UserName, "user.locked-out");
                await db.SaveChangesAsync();
            }
            return null;
        }

        var hash = needsRehash ? await hasher.HashAsync(password!) : user.PasswordHash;
        // Fails if the password was changed or the user disabled while this was being checked
        var signedIn = await db.Users.Where(u => u.Id == user.Id && u.SecurityStamp == user.SecurityStamp && !u.IsDisabled).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.FailedSignIns, u => device == null ? 0 : u.FailedSignIns)
            .SetProperty(u => u.LockedUntil, u => device == null ? null : u.LockedUntil)
            .SetProperty(u => u.LastSignInAt, DateTime.UtcNow)
            .SetProperty(u => u.PasswordHash, hash));
        if (signedIn != 1) return null;
        if (device is { } trusted) lock (_deviceFailures) _deviceFailures.Remove(trusted);
        var session = new Session { UserId = user.Id };
        db.Sessions.Add(session);
        db.Audit(user.UserName, "user.sign-in");
        await db.SaveChangesAsync();
        return CreatePrincipal(user, session.Id);
    }

    public async Task SignOutAsync(ClaimsPrincipal principal)
    {
        if (principal.SessionId() is not { } id) return;
        await using var db = await factory.CreateDbContextAsync();
        await db.Sessions.Where(s => s.Id == id).ExecuteDeleteAsync();
    }

    /// <summary>Bound to the security stamp, so a password change makes older ones worthless.</summary>
    public string CreateDeviceToken(ClaimsPrincipal principal) =>
        _devices.Protect($"{principal.UserId()}|{principal.FindFirstValue(AppClaims.Stamp)}|{Guid.NewGuid()}");

    private Guid? KnownDevice(User user, string? token)
    {
        if (string.IsNullOrEmpty(token)) return null;
        try
        {
            var parts = _devices.Unprotect(token).Split('|');
            return parts[0] == user.Id.ToString() && parts[1] == user.SecurityStamp.ToString() ? Guid.Parse(parts[2]) : null;
        }
        catch (CryptographicException) { return null; }
    }

    private bool AdmitDevice(Guid device, DateTime now)
    {
        lock (_deviceFailures)
        {
            var (failures, lockedUntil) = _deviceFailures.GetValueOrDefault(device);
            if (lockedUntil > now) return false;
            _deviceFailures[device] = failures + 1 >= MaxFailures ? (0, now + Lockout) : (failures + 1, default);
            return true;
        }
    }

    public static ClaimsPrincipal CreatePrincipal(User user, Guid sessionId)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new(ClaimTypes.Name, user.UserName),
            new(AppClaims.Stamp, user.SecurityStamp.ToString()),
            new(AppClaims.Session, sessionId.ToString()),
        };
        if (user.IsAdmin) claims.Add(new Claim(ClaimTypes.Role, AppClaims.AdminRole));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme));
    }

    /// <summary>The user behind a session, or null once it must end.</summary>
    public async Task<User?> ValidateSessionAsync(ClaimsPrincipal? principal)
    {
        if (!Guid.TryParse(principal?.FindFirstValue(ClaimTypes.NameIdentifier), out var id) ||
            !Guid.TryParse(principal?.FindFirstValue(AppClaims.Stamp), out var stamp) || principal.SessionId() is not { } session) return null;
        var oldest = DateTime.UtcNow - SessionLifetime;
        await using var db = await factory.CreateDbContextAsync();
        return await db.Users.AsNoTracking().SingleOrDefaultAsync(u => u.Id == id && !u.IsDisabled && u.SecurityStamp == stamp
            && db.Sessions.Any(s => s.Id == session && s.UserId == id && s.CreatedAt > oldest));
    }

    /// <returns>A new session; all others of this user end.</returns>
    public async Task<ClaimsPrincipal> ChangeOwnPasswordAsync(ClaimsPrincipal principal, string current, string next, bool revokeKeys = false)
    {
        var ended = new UserErrorException("Your session has ended. Sign in again.");
        var checkedUser = await ValidateSessionAsync(principal) ?? throw ended;
        var sessionId = principal.SessionId()!.Value;

        await using var db = await factory.CreateDbContextAsync();
        var thisSession = db.Sessions.Where(s => s.Id == sessionId);
        // Counted before the slow hash, as when signing in
        if (await thisSession.Where(s => s.FailedChecks < MaxFailures).ExecuteUpdateAsync(s => s.SetProperty(x => x.FailedChecks, x => x.FailedChecks + 1)) != 1) throw ended;
        if (!(await hasher.VerifyAsync(current, checkedUser.PasswordHash)).Ok)
        {
            if (await thisSession.Where(s => s.FailedChecks >= MaxFailures).ExecuteDeleteAsync() == 0) throw new UserErrorException("Your current password is incorrect.");
            db.Audit(checkedUser.UserName, "user.session-ended", "too many wrong passwords");
            await db.SaveChangesAsync();
            throw ended;
        }
        await thisSession.ExecuteUpdateAsync(s => s.SetProperty(x => x.FailedChecks, 0));
        if (current == next) throw new UserErrorException("Choose a password different from the current one.");
        var hash = await HashNewAsync(checkedUser.UserName, next);

        var session = new Session { UserId = checkedUser.Id };
        User user;
        await _accountLock.WaitAsync();
        try
        {
            // An administrator may have reset the password while this one was being checked; theirs must stand
            user = await db.Users.SingleOrDefaultAsync(u => u.Id == checkedUser.Id && u.SecurityStamp == checkedUser.SecurityStamp && !u.IsDisabled) ?? throw ended;
            SetPassword(user, hash);
            user.MustChangePassword = false;
            db.Sessions.RemoveRange(await db.Sessions.Where(s => s.UserId == user.Id).ToListAsync());
            db.Sessions.Add(session);
            if (revokeKeys) await RevokeKeysAsync(db, user.Id);
            db.Audit(user.UserName, "user.password-change", revokeKeys ? "API keys revoked" : null);
            await db.SaveChangesAsync();
        }
        finally
        {
            _accountLock.Release();
        }
        if (revokeKeys) await revocations.RevokeAsync(userId: user.Id);
        return CreatePrincipal(user, session.Id);
    }

    public async Task SetOwnThemeAsync(ClaimsPrincipal principal, Theme theme)
    {
        if (!Enum.IsDefined(theme)) throw new UserErrorException("Choose one of the listed themes.");
        var user = await ValidateSessionAsync(principal) ?? throw new UserErrorException("Your session has ended. Sign in again.");
        await using var db = await factory.CreateDbContextAsync();
        await db.Users.Where(u => u.Id == user.Id).ExecuteUpdateAsync(s => s.SetProperty(u => u.Theme, theme));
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
    public async Task UpdateAsync(Guid actorId, Guid userId, bool isAdmin, bool isDisabled, IReadOnlyList<GrantInput> grants, string? newPassword, bool revokeKeys = false)
    {
        await _accountLock.WaitAsync();
        try
        {
            await using var db = await factory.CreateDbContextAsync();
            var actor = await db.RequireAdminAsync(actorId);
            var user = await db.Users.Include(u => u.Grants).SingleOrDefaultAsync(u => u.Id == userId) ?? throw new UserErrorException("That user no longer exists.");
            if (user.IsAdmin && (!isAdmin || isDisabled)) await RequireAnotherAdminAsync(db, userId);

            // Editing yourself must not sign you out unless your password or role changed
            if (userId != actorId || user.IsAdmin != isAdmin) user.SecurityStamp = Guid.NewGuid();
            user.IsAdmin = isAdmin;
            user.IsDisabled = isDisabled;
            user.Grants.Clear();
            foreach (var grant in grants) user.Grants.Add(new AgentGrant { AgentId = grant.AgentId, Models = NormalizeModels(grant.Models), CanManage = grant.CanManage });
            if (!string.IsNullOrEmpty(newPassword))
            {
                SetPassword(user, await HashNewAsync(user.UserName, newPassword));
                user.MustChangePassword = true;
                user.LockedUntil = null;
            }
            if (revokeKeys) await RevokeKeysAsync(db, userId);
            db.Audit(actor.UserName, "user.update", user.UserName + (string.IsNullOrEmpty(newPassword) ? "" : ": password reset") + (revokeKeys ? ", API keys revoked" : ""));
            await db.SaveChangesAsync();
        }
        finally
        {
            _accountLock.Release();
        }
        await revocations.RevokeAsync(userId: userId);
    }

    public async Task DeleteAsync(Guid actorId, Guid userId)
    {
        await _accountLock.WaitAsync();
        try
        {
            await using var db = await factory.CreateDbContextAsync();
            var actor = await db.RequireAdminAsync(actorId);
            if (actorId == userId) throw new UserErrorException("You can't delete your own account.");
            var user = await db.Users.FindAsync(userId);
            if (user is null) return;
            db.Users.Remove(user);
            db.Audit(actor.UserName, "user.delete", user.UserName);
            await db.SaveChangesAsync();
        }
        finally
        {
            _accountLock.Release();
        }
        await revocations.RevokeAsync(userId: userId);
    }

    public const int AuditPage = 200;

    /// <param name="before">Only events older than the one with this id.</param>
    public async Task<List<AuditEvent>> AuditLogAsync(Guid actorId, int? before = null)
    {
        await using var db = await factory.CreateDbContextAsync();
        await db.RequireAdminAsync(actorId);
        return await db.AuditEvents.AsNoTracking().Where(e => before == null || e.Id < before).OrderByDescending(e => e.Id).Take(AuditPage).ToListAsync();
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
        SetPassword(user, await HashNewAsync(userName, password));
        return user;
    }

    private async Task<string> HashNewAsync(string userName, string password) =>
        PasswordHasher.Validate(password, userName) is { } problem ? throw new UserErrorException(problem) : await hasher.HashAsync(password);

    private static void SetPassword(User user, string hash)
    {
        user.PasswordHash = hash;
        user.SecurityStamp = Guid.NewGuid();
    }

    private static async Task RevokeKeysAsync(AppDbContext db, Guid userId)
    {
        foreach (var key in await db.ApiKeys.Where(k => k.UserId == userId && k.RevokedAt == null).ToListAsync()) key.RevokedAt = DateTime.UtcNow;
    }
}
