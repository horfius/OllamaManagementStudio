using ManagementServer.Data;
using ManagementServer.Security;
using Microsoft.EntityFrameworkCore;

namespace ManagementServer.Services;

/// <summary>Hourly key rotation and clean-up of rows nobody needs any more.</summary>
public class MaintenanceService(TokenService tokens, IDbContextFactory<AppDbContext> factory, ILogger<MaintenanceService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(1));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                await tokens.RefreshKeysAsync();
                await using var db = await factory.CreateDbContextAsync(stoppingToken);
                var now = DateTime.UtcNow;
                var day = now.AddDays(-1);
                var month = now.AddDays(-30);
                var year = now.AddDays(-365);
                var ended = now - UserService.SessionLifetime;
                await db.Sessions.Where(s => s.CreatedAt < ended).ExecuteDeleteAsync(stoppingToken);
                await db.Revocations.Where(r => r.At < day).ExecuteDeleteAsync(stoppingToken);
                await db.Commands.Where(c => c.CompletedAt < month).ExecuteDeleteAsync(stoppingToken);
                await db.AuditEvents.Where(e => e.At < year).ExecuteDeleteAsync(stoppingToken);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                logger.LogError(e, "Maintenance failed; it will run again in an hour");
            }
        }
    }
}
