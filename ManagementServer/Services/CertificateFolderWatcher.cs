namespace ManagementServer.Services;

/// <summary>Polls, because file notifications do not work reliably on container volumes.</summary>
public class CertificateFolderWatcher(ServerCertificateService certificate) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        while (await timer.WaitForNextTickAsync(stoppingToken)) await certificate.ReloadFromDirectoryAsync();
    }
}
