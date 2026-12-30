using ManagementServer.Components;
using ManagementServer.Data;
using ManagementServer.Security;
using Microsoft.EntityFrameworkCore;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Services;

/// <param name="Source">The agent's name, or null for the management server.</param>
/// <param name="Link">The page where something can be done about it.</param>
public record Alarm(string? Source, string Message, string? Link, DateTime Since);

/// <param name="DatabaseSize">Without backups.</param>
public record SystemState(IReadOnlyList<Alarm> Alarms, DiskSpace? Data, DiskSpace? Backups, long DatabaseSize, MemorySpace? Memory, List<AgentView> Agents, int ModelDiskGigabytes);

/// <summary>Finds conditions someone should act on. They are shown on the status page and written to the log when they start and end.</summary>
public class AlarmService(
    AgentDirectory agents, BackupService backups, DatabaseHealth database, ServerCertificateService certificate, SettingsService settings,
    ServerOptions options, IDbContextFactory<AppDbContext> factory, ILogger<AlarmService> logger) : BackgroundService
{
    public const int DefaultModelDiskGigabytes = 10;
    /// <summary>For disks without models, where only small files are written.</summary>
    public const long LowSpace = 1_000_000_000;
    /// <summary>An agent that restarts, or that reconnects after the server did, is not worth an alarm.</summary>
    public static readonly TimeSpan OfflineGrace = TimeSpan.FromMinutes(3);
    private const string ThresholdKey = "alarm.model-disk-gb";

    private readonly DateTime _startedAt = DateTime.UtcNow;
    private readonly SemaphoreSlim _checking = new(1);
    // By source and kind, because the wording can change while the problem stays the same
    private Dictionary<(string? Source, string Kind), Alarm> _alarms = [];

    public int Count => _alarms.Count;

    public async Task<SystemState> GetAsync(Guid actorId)
    {
        await using var db = await factory.CreateDbContextAsync();
        await db.RequireAdminAsync(actorId);
        return await CheckAsync();
    }

    public async Task SetThresholdAsync(Guid actorId, int gigabytes)
    {
        if (gigabytes is < 1 or > 10_000) throw new UserErrorException("Enter between 1 and 10,000 GB.");
        await using var db = await factory.CreateDbContextAsync();
        var actor = await db.RequireAdminAsync(actorId);
        await settings.StageAsync(db, ThresholdKey, gigabytes.ToString());
        db.Audit(actor.UserName, "alarm.settings", $"model disk below {gigabytes} GB");
        await db.SaveChangesAsync();
    }

    public async Task<SystemState> CheckAsync()
    {
        await _checking.WaitAsync();
        try
        {
            var threshold = await settings.GetAsync(ThresholdKey) is { } stored ? int.Parse(stored) : DefaultModelDiskGigabytes;
            var all = await agents.ListAllAsync();
            var (data, copies) = (DiskSpace.Of(options.DataPath), DiskSpace.Of(options.BackupPath));
            var now = DateTime.UtcNow;
            var found = new Dictionary<(string?, string), Alarm>();
            void Raise(string? source, string kind, string message, string? link) =>
                found[(source, kind)] = new Alarm(source, message, link, _alarms.GetValueOrDefault((source, kind))?.Since ?? now);

            if (data is { Free: < LowSpace }) Raise(null, "disk", $"Only {Format.Bytes(data.Free)} is free on the disk with the database.", null);
            if (copies is { Free: < LowSpace } && copies.Total != data?.Total) Raise(null, "backup-disk", $"Only {Format.Bytes(copies.Free)} is free on the disk with the backups.", "/backups");
            if (database.LastError is { } writing) Raise(null, "database", writing, null);
            if (backups.LastError is { } backup) Raise(null, "backup", $"The last backup failed: {backup}", "/backups");
            if (!certificate.Info.IsTemporary && certificate.Info.NotAfter < now.AddDays(14))
                Raise(null, "certificate", certificate.Info.NotAfter < now ? "The server's certificate has expired. Agents and applications can't connect." : $"The server's certificate expires on {Format.Date(certificate.Info.NotAfter)}.", "/certificates");

            foreach (var view in all)
            {
                var (name, link) = (view.Agent.Name, $"/agents/{view.Agent.Id}");
                if (view.Problem is { } problem) Raise(name, "agent", problem, link);
                if (view.Health == AgentHealth.Offline)
                {
                    if (now - (view.LastSeen ?? view.Agent.JoinedAt) > OfflineGrace && now - _startedAt > OfflineGrace) Raise(name, "offline", $"The agent is offline. It was last seen at {Format.Time(view.LastSeen)}.", link);
                    continue; // what it reported last may no longer be true
                }
                if (view.Status?.Resources is not { } resources) continue;
                if (resources.Models is { } models && models.Free < threshold * 1_000_000_000L) Raise(name, "model-disk", $"Only {Format.Bytes(models.Free)} is free on the disk with the models.", link);
                if (resources.Data is { Free: < LowSpace } own && own.Total != resources.Models?.Total) Raise(name, "disk", $"Only {Format.Bytes(own.Free)} is free on the disk with the agent's data.", link);
            }

            foreach (var (key, alarm) in found)
                if (!_alarms.ContainsKey(key)) logger.LogWarning("Alarm for {Source}: {Message}", alarm.Source ?? "the server", alarm.Message);
            foreach (var (key, alarm) in _alarms)
                if (!found.ContainsKey(key)) logger.LogInformation("Over for {Source}: {Message}", alarm.Source ?? "the server", alarm.Message);
            _alarms = found;

            var size = ((string[])["", "-wal"]).Select(s => new FileInfo(options.DatabasePath + s)).Where(f => f.Exists).Sum(f => f.Length);
            return new SystemState([.. found.Values.OrderBy(a => a.Source is not null).ThenBy(a => a.Source)], data, copies, size, MemorySpace.Current(), all, threshold);
        }
        finally
        {
            _checking.Release();
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try { await CheckAsync(); }
            catch (Exception e) when (e is not OperationCanceledException) { logger.LogError(e, "The check for alarms failed"); }
        }
    }
}
