using System.Security.Cryptography.X509Certificates;
using ManagementServer.Services;
using ManagementServer.Tests;
using OllamaManagementStudio.Shared;

// Runs inside the server image, so files are created with the same user, paths and Linux behaviour as in production
await using var ca = await FakeCa.StartAsync("ca", 9443);
void WriteServerCertificate()
{
    var all = X509CertificateLoader.LoadPkcs12Collection(ca.IssueServerPfx("server", "localhost"), null, X509KeyStorageFlags.Exportable);
    File.WriteAllText("/certs/tls.crt", string.Join('\n', all.OrderByDescending(c => c.HasPrivateKey).Select(c => c.ExportCertificatePem())));
    File.WriteAllText("/certs/tls.key", all.First(c => c.HasPrivateKey).GetECDsaPrivateKey()!.ExportPkcs8PrivateKeyPem());
}

var server = new ServerFixture { DataDirectory = "/data" };
await server.InitializeAsync();
await server.Get<CertificateIssuer>().TestAndSaveAsync(server.AdminId, ca.Options);
var (agentId, token) = await server.Get<AgentDirectory>().CreateAsync(server.AdminId, "box", "agent, localhost, 127.0.0.1", 11443);
var keys = server.Get<ApiKeyService>();
var admin = await keys.CreateAsync(server.AdminId, "admin", null, null, Scopes.All);
var user = await server.CreateUserAsync(new GrantInput(agentId, ["other"], false));
var restricted = await keys.CreateAsync(user, "restricted", null, null, [Scopes.Infer]);
await server.Get<BackupService>().BackUpNowAsync(server.AdminId);
server.Http.Dispose();
await server.App.StopAsync();
await server.App.DisposeAsync();
WriteServerCertificate();

Console.WriteLine($"TOKEN={token}");
Console.WriteLine($"FINGERPRINT={CertificateTrust.Fingerprint(ca.Root)}");
Console.WriteLine($"ADMIN_KEY={admin}");
Console.WriteLine($"USER_KEY={restricted}");
Console.WriteLine($"ROOT={Convert.ToBase64String(System.Text.Encoding.ASCII.GetBytes(ca.Root.ExportCertificatePem()))}");
Console.WriteLine("READY=1");
await Task.Delay(Timeout.Infinite);
