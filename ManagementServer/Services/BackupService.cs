using ManagementServer.Data;
using ManagementServer.Security;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace ManagementServer.Services;

/// <param name="EveryHours">Null switches automatic backups off.</param>
/// <param name="Keep">Copies of any kind; the oldest are deleted.</param>
public record BackupSettings(int? EveryHours, int Keep)
{
    public static readonly BackupSettings Default = new(24, 7);
}

/// <summary>Makes copies of the database on a schedule and on request.</summary>
public class BackupService(DatabaseFiles files, SettingsService settings, IDbContextFactory<AppDbContext> factory, ILogger<BackupService> logger) : BackgroundService
{
    public const int MaxKeep = 100;
    private readonly SemaphoreSlim _running = new(1);

    /// <summary>Why the last attempt failed; null after a success.</summary>
    public string? LastError { get; private set; }

    public async Task<BackupSettings> LoadSettingsAsync() => new(
        await settings.GetAsync("backup.hours") is { } hours ? int.Parse(hours) is > 0 and var h ? h : null : BackupSettings.Default.EveryHours,
        await settings.GetAsync("backup.keep") is { } keep ? int.Parse(keep) : BackupSettings.Default.Keep);

    public async Task<(BackupSettings Settings, List<BackupFile> Files)> GetAsync(Guid actorId)
    {
        await using var db = await factory.CreateDbContextAsync();
        await db.RequireAdminAsync(actorId);
        return (await LoadSettingsAsync(), files.List());
    }

    public async Task SaveSettingsAsync(Guid actorId, BackupSettings value)
    {
        if (value.Keep is < 1 or > MaxKeep) throw new UserErrorException($"Keep between 1 and {MaxKeep} copies.");
        if (value.EveryHours is < 1 or > 24 * 31) throw new UserErrorException("Choose an interval between an hour and a month.");
        await using var db = await factory.CreateDbContextAsync();
        var actor = await db.RequireAdminAsync(actorId);
        await settings.StageAsync(db, "backup.keep", value.Keep.ToString());
        await settings.StageAsync(db, "backup.hours", (value.EveryHours ?? 0).ToString());
        db.Audit(actor.UserName, "backup.settings", $"{(value.EveryHours is { } h ? $"every {h} h" : "off")}, keep {value.Keep}");
        await db.SaveChangesAsync();
        await _running.WaitAsync(); // a copy being made must not be taken for an unfinished one
        try { files.Prune(value.Keep); }
        finally { _running.Release(); }
    }

    public async Task<BackupFile> BackUpNowAsync(Guid actorId)
    {
        await using var db = await factory.CreateDbContextAsync();
        var actor = await db.RequireAdminAsync(actorId);
        var file = await CreateAsync(BackupKind.Manual) ?? throw new UserErrorException($"The backup failed: {LastError}");
        db.Audit(actor.UserName, "backup.create", file.Name);
        await db.SaveChangesAsync();
        return file;
    }

    private async Task<BackupFile?> CreateAsync(BackupKind kind)
    {
        await _running.WaitAsync();
        try
        {
            files.RequireSpace();
            var file = await files.CreateAsync(kind);
            files.Prune((await LoadSettingsAsync()).Keep);
            LastError = null;
            return file;
        }
        catch (Exception e) when (e is SqliteException or IOException or UnauthorizedAccessException)
        {
            LastError = e.Message;
            logger.LogError("Could not back up the database: {Reason}", e.Message);
            return null;
        }
        finally
        {
            _running.Release();
        }
    }

    public async Task RunIfDueAsync()
    {
        if ((await LoadSettingsAsync()).EveryHours is not { } hours) return;
        var last = files.List().FirstOrDefault(f => f.Kind is BackupKind.Auto);
        if (last is null || last.CreatedAt <= DateTime.UtcNow.AddHours(-hours)) await CreateAsync(BackupKind.Auto);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(5));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try { await RunIfDueAsync(); }
            catch (Exception e) when (e is not OperationCanceledException) { logger.LogError(e, "The scheduled backup failed; it will be tried again"); }
        }
    }
}
