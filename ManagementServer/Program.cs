using System.Net.Security;
using ManagementServer;

if (args is ["healthcheck"]) return await CheckHealthAsync();

await using var app = await ServerApp.CreateAsync(args);
await app.StartHttpsOnlyAsync();
await app.WaitForShutdownAsync();
return 0;

// For container health checks: the image has no shell or curl
static async Task<int> CheckHealthAsync()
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

public partial class Program;
