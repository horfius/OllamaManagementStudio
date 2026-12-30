using System.Globalization;
using System.Text.RegularExpressions;
using ManagementServer.Security;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Data;

public enum BackupKind { Auto, Manual, Upgrade, Rollback }

/// <param name="Kind">Why it was made. Upgrade and Rollback copies hold the state before that change.</param>
public record BackupFile(string Name, DateTime CreatedAt, BackupKind Kind, long Size);

/// <summary>
/// The database file and its copies. Copies contain no key material, so they are useless without the secrets folder:
/// passwords and API keys are keyed hashes, and stored secrets are encrypted.
/// </summary>
public partial class DatabaseFiles(ServerOptions options)
{
    private const string TimeFormat = "yyyyMMdd'T'HHmmssfff'Z'";

    [GeneratedRegex(@"\Astudio-(\d{8}T\d{9}Z)-(auto|manual|upgrade|rollback)\.db\z")]
    private static partial Regex BackupName();

    /// <summary>Held while a server uses the database, so that it is not replaced underneath it.</summary>
    /// <exception cref="UserErrorException">Another process holds it.</exception>
    public IDisposable Lock()
    {
        try { return new FileStream(Path.Combine(options.DataPath, "server.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
        catch (IOException e) when (e is not DirectoryNotFoundException)
        {
            throw new UserErrorException($"The database in {options.DataPath} is in use by a running server. Stop it first.");
        }
    }

    /// <summary>Newest first.</summary>
    public List<BackupFile> List() => !Directory.Exists(options.BackupPath) ? [] :
        [.. new DirectoryInfo(options.BackupPath).EnumerateFiles("studio-*.db")
            .Select(f => (File: f, Match: BackupName().Match(f.Name))).Where(f => f.Match.Success)
            .Select(f => new BackupFile(f.File.Name,
                DateTime.ParseExact(f.Match.Groups[1].Value, TimeFormat, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal),
                Enum.Parse<BackupKind>(f.Match.Groups[2].Value, ignoreCase: true), f.File.Length))
            .OrderByDescending(f => f.CreatedAt)];

    /// <summary>Copies the database as it is at this moment, also while the server writes to it. Copying the file would not do that.</summary>
    public async Task<BackupFile> CreateAsync(BackupKind kind)
    {
        PrivateDirectory.Create(options.BackupPath, "Server:BackupDirectory");
        var now = DateTime.UtcNow;
        var name = $"studio-{now.ToString(TimeFormat, CultureInfo.InvariantCulture)}-{kind.ToString().ToLowerInvariant()}.db";
        var path = Path.Combine(options.BackupPath, name);
        var temporary = path + ".tmp";
        try
        {
            await using (var connection = Open(options.DatabasePath, SqliteOpenMode.ReadWrite))
            {
                await using var command = connection.CreateCommand();
                command.CommandText = "VACUUM INTO $path";
                command.Parameters.AddWithValue("$path", temporary);
                await command.ExecuteNonQueryAsync();
            }
            File.Move(temporary, path);
        }
        catch
        {
            File.Delete(temporary);
            throw;
        }
        return new BackupFile(name, now, kind, new FileInfo(path).Length);
    }

    /// <summary>A copy must not take the last space, which the database itself needs.</summary>
    public void RequireSpace()
    {
        if (DiskSpace.Of(options.BackupPath) is { } disk && disk.Free < new FileInfo(options.DatabasePath).Length + 100_000_000)
            throw new IOException("There is not enough free space on the disk with the backups.");
    }

    public void Prune(int keep)
    {
        if (!Directory.Exists(options.BackupPath)) return;
        foreach (var unfinished in Directory.EnumerateFiles(options.BackupPath, "studio-*.db.tmp")) File.Delete(unfinished);
        foreach (var old in List().Skip(Math.Max(1, keep))) File.Delete(Path.Combine(options.BackupPath, old.Name));
    }

    /// <summary>Replaces the database with a copy, after copying the current one. The server must not be running.</summary>
    /// <param name="name">A name from <see cref="List"/>, or "latest".</param>
    /// <returns>The copy that is now in use, and the copy of the database it replaced, if that could still be read.</returns>
    public async Task<(BackupFile Restored, BackupFile? Replaced)> RollBackAsync(string name)
    {
        using var exclusive = Lock();
        var backups = List();
        var chosen = (name == "latest" ? backups.FirstOrDefault() : backups.FirstOrDefault(b => b.Name == name))
            ?? throw new UserErrorException(backups.Count == 0 ? $"There are no backups in {options.BackupPath}." : $"There is no backup called {name}. Run \"rollback\" without a name to list them.");

        // Prepared beside the database first, so that a bad copy or a full disk changes nothing
        var prepared = options.DatabasePath + ".rollback";
        BackupFile? replaced = null;
        try
        {
            File.Copy(Path.Combine(options.BackupPath, chosen.Name), prepared, overwrite: true);
            await CheckAsync(prepared);
            if (File.Exists(options.DatabasePath))
            {
                try
                {
                    replaced = await CreateAsync(BackupKind.Rollback);
                    await CarryOverAsync(prepared, Path.Combine(options.BackupPath, replaced.Name));
                }
                catch (SqliteException e) when (e.SqliteErrorCode is 11 or 26) // damaged, which may be why someone rolls back
                {
                    File.Copy(options.DatabasePath, Path.Combine(options.BackupPath, $"damaged-{DateTime.UtcNow:yyyyMMddHHmmss}.db"));
                }
            }
            await using (var db = Context(prepared))
            {
                db.Audit("command line", "database.rollback", chosen.Name);
                await db.SaveChangesAsync();
            }
            SqliteConnection.ClearAllPools();
            foreach (var log in (string[])["-wal", "-shm"]) File.Delete(options.DatabasePath + log);
            File.Move(prepared, options.DatabasePath, overwrite: true);
        }
        finally
        {
            foreach (var file in (string[])["", "-wal", "-shm", "-journal"]) File.Delete(prepared + file);
        }
        return (chosen, replaced);
    }

    /// <summary>An older version of the server would misread, or damage, a database that a newer one has changed.</summary>
    public static async Task<bool> NeedsUpgradeAsync(AppDbContext db)
    {
        var applied = (await db.Database.GetAppliedMigrationsAsync()).ToList();
        if (applied.Except(db.Database.GetMigrations()).Any())
            throw new UserErrorException("The database was made by a newer version of the management server. Start that version, or roll back to a backup from before the upgrade with the \"rollback\" command.");
        return applied.Count > 0 && (await db.Database.GetPendingMigrationsAsync()).Any();
    }

    private static async Task CheckAsync(string path)
    {
        try
        {
            await using (var connection = Open(path, SqliteOpenMode.ReadWrite))
            {
                await using var command = connection.CreateCommand();
                command.CommandText = "PRAGMA integrity_check";
                if ((string?)await command.ExecuteScalarAsync() != "ok") throw new UserErrorException("That backup is damaged. Choose another one.");
            }
            await using var db = Context(path);
            await NeedsUpgradeAsync(db);
        }
        catch (SqliteException e) when (e.SqliteErrorCode is 11 or 26) { throw new UserErrorException("That backup is damaged. Choose another one."); }
    }

    /// <summary>Going back in time must not bring revoked API keys or ended sessions back to life.</summary>
    private static async Task CarryOverAsync(string restored, string current)
    {
        await using var connection = Open(restored, SqliteOpenMode.ReadWrite);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            ATTACH $current AS current;
            UPDATE ApiKeys SET RevokedAt = (SELECT c.RevokedAt FROM current.ApiKeys c WHERE c.Id = ApiKeys.Id)
            WHERE RevokedAt IS NULL AND Id IN (SELECT Id FROM current.ApiKeys WHERE RevokedAt IS NOT NULL);
            UPDATE Users SET SecurityStamp = upper(substr(h, 1, 8) || '-' || substr(h, 9, 4) || '-' || substr(h, 13, 4) || '-' || substr(h, 17, 4) || '-' || substr(h, 21))
            FROM (SELECT Id AS UserId, hex(randomblob(16)) AS h FROM Users) WHERE Users.Id = UserId;
            """;
        command.Parameters.AddWithValue("$current", current);
        await command.ExecuteNonQueryAsync();
    }

    private static AppDbContext Context(string path) =>
        new(new DbContextOptionsBuilder<AppDbContext>().UseSqlite(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString()).Options);

    private static SqliteConnection Open(string path, SqliteOpenMode mode)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = mode, Pooling = false }.ToString());
        connection.Open();
        return connection;
    }
}
