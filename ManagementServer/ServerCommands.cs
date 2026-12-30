using System.Net.Security;
using System.Security.Cryptography;
using ManagementServer.Data;
using ManagementServer.Security;
using Microsoft.EntityFrameworkCore;

namespace ManagementServer;

/// <summary>What the executable does besides running the server. Whoever can run these already controls the server's files.</summary>
public static class ServerCommands
{
    /// <returns>The exit code, or null if the arguments ask for the server itself.</returns>
    public static async Task<int?> TryRunAsync(string[] args)
    {
        try
        {
            return args switch
            {
                ["healthcheck"] => await CheckHealthAsync(),
                ["reset-admin", .. var rest] => await ResetAdminAsync(rest),
                ["rollback", [not '-', ..] name, .. var rest] => await RollBackAsync(name, rest),
                ["rollback", .. var rest] => ListBackups(rest),
                [['-', ..], ..] or [] => null, // settings such as --Server:Port=7443
                [var unknown, ..] => throw new UserErrorException($"Unknown command \"{unknown}\". Commands: reset-admin, rollback, healthcheck. Without a command, the server starts."),
            };
        }
        catch (Exception e) when (e is UserErrorException or InvalidOperationException or IOException or UnauthorizedAccessException or DbUpdateException or Microsoft.Data.Sqlite.SqliteException)
        {
            await Console.Error.WriteLineAsync(e.Message);
            return 1;
        }
    }

    /// <summary>The database and secrets of the configured server, without starting it.</summary>
    private static ServiceProvider OpenStorage(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        var options = ServerOptions.Read(builder.Configuration);
        if (!File.Exists(options.DatabasePath)) throw new UserErrorException($"There is no database at {options.DatabasePath}. Run this with the same settings as the server.");
        builder.Logging.ClearProviders();
        ServerApp.AddStorage(builder.Services, options);
        builder.Services.AddSingleton<PasswordHasher>();
        return builder.Services.BuildServiceProvider();
    }

    private static DatabaseFiles Files(string[] args) => new(ServerOptions.Read(WebApplication.CreateBuilder(args).Configuration));

    private static int ListBackups(string[] args)
    {
        var backups = Files(args).List();
        Console.WriteLine(backups.Count == 0 ? "There are no backups." : "Backups, newest first. Stop the server, then run \"rollback NAME\" or \"rollback latest\".");
        foreach (var b in backups) Console.WriteLine($"{b.Name}  {b.CreatedAt:yyyy-MM-dd HH:mm} UTC  {b.Size / 1024} KB");
        return 0;
    }

    private static async Task<int> RollBackAsync(string name, string[] args)
    {
        var (restored, replaced) = await Files(args).RollBackAsync(name);
        Console.WriteLine($"The database is now the one from {restored.CreatedAt:yyyy-MM-dd HH:mm} UTC ({restored.Name}).");
        Console.WriteLine(replaced is null ? "The previous database could not be read; its file is in the backup folder." : $"The previous one is kept as {replaced.Name}.");
        Console.WriteLine("Everyone has to sign in again. API keys revoked since then stay revoked, but deleted users and old passwords are back: check the Users page.");
        return 0;
    }

    /// <summary>For a lost password when nobody else can reset it.</summary>
    internal static async Task<int> ResetAdminAsync(string[] args)
    {
        await using var services = OpenStorage(args);
        await using var db = await services.GetRequiredService<IDbContextFactory<AppDbContext>>().CreateDbContextAsync();
        var admins = await db.Users.Where(u => u.IsAdmin && !u.IsDisabled).ToListAsync();
        if (admins.Count == 0) throw new UserErrorException("There is no active administrator account.");
        if (admins.Count > 1) throw new UserErrorException("There is more than one administrator. Another administrator can reset the password on the Users page.");

        var admin = admins[0];
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();
        admin.PasswordHash = await services.GetRequiredService<PasswordHasher>().HashAsync(password);
        admin.SecurityStamp = Guid.NewGuid(); // ends every session
        admin.MustChangePassword = true;
        (admin.FailedSignIns, admin.LockedUntil) = (0, null);
        db.Audit("command line", "user.reset-admin", admin.UserName);
        await db.SaveChangesAsync();
        Console.WriteLine($"Sign in as {admin.UserName} with this password, then choose your own: {password}");
        return 0;
    }

    /// <summary>For container health checks: the image has no shell or curl.</summary>
    private static async Task<int> CheckHealthAsync()
    {
        var port = new ConfigurationBuilder().AddJsonFile(Path.Combine(AppContext.BaseDirectory, "appsettings.json")).AddEnvironmentVariables().Build().GetValue("Server:Port", 7443);
        using var handler = new SocketsHttpHandler
        {
            // The certificate names the public address, not localhost. This never leaves the machine and sends nothing secret.
            SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = (_, _, _, _) => true },
        };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
        try { return (await http.GetAsync($"https://127.0.0.1:{port}/healthz")).IsSuccessStatusCode ? 0 : 1; }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException) { return 1; }
    }
}
