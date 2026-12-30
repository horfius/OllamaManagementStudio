using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ManagementServer.Data;
using ManagementServer.Services;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Tests;

/// <summary>The real server on a real TLS port, with a temporary data directory and one administrator.</summary>
public class ServerFixture : IAsyncLifetime
{
    public const string AdminPassword = "correct horse battery";
    public string DataDirectory { get; init; } = Path.Combine(Path.GetTempPath(), "oms-test-" + Guid.NewGuid().ToString("N"));
    public int Port { get; } = FreePort();
    public WebApplication App { get; private set; } = null!;
    public HttpClient Http { get; private set; } = null!;
    public Guid AdminId { get; private set; }
    public string Url => $"https://localhost:{Port}";

    public T Get<T>() where T : notnull => App.Services.GetRequiredService<T>();
    public AppDbContext Db() => Get<IDbContextFactory<AppDbContext>>().CreateDbContext();

    public async Task InitializeAsync()
    {
        App = await StartAsync(DataDirectory, Port);
        Http = CreateClient();
        await Get<UserService>().CreateFirstAdminAsync(SetupCode(), "admin", AdminPassword);
        await using var db = Db();
        AdminId = (await db.Users.SingleAsync()).Id;
    }

    public static async Task<WebApplication> StartAsync(string directory, int port, params string[] extra)
    {
        var app = await ServerApp.CreateAsync([$"--Server:DataDirectory={directory}", $"--Server:Port={port}", "--applicationName=ManagementServer",
            "--Logging:LogLevel:Default=Error", $"--urls=http://127.0.0.1:{FreePort()}", .. extra]);
        await app.StartHttpsOnlyAsync();
        return app;
    }

    public string SetupCode() => (string)typeof(UserService).GetField("_setupCode", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(Get<UserService>())!;

    /// <summary>Trusts exactly the server's published anchor, as an agent would.</summary>
    public HttpClient CreateClient() => new(CreateHandler()) { BaseAddress = new Uri(Url) };

    public SocketsHttpHandler CreateHandler() => new()
    {
        AllowAutoRedirect = false,
        SslOptions = { RemoteCertificateValidationCallback = (_, c, chain, errors) => CertificateTrust.Validate(c, chain, errors, [.. CertificateTrust.LoadPem(Get<ServerCertificateService>().AnchorPem)]) },
    };

    public async Task<Guid> CreateUserAsync(params GrantInput[] grants)
    {
        var name = "u" + Guid.NewGuid().ToString("N")[..10];
        await Get<UserService>().CreateAsync(AdminId, name, "initial password 1", false);
        await using var db = Db();
        var id = (await db.Users.SingleAsync(u => u.UserName == name)).Id;
        await Get<UserService>().UpdateAsync(AdminId, id, false, false, grants, null);
        return id;
    }

    /// <summary>Signs in without a password.</summary>
    public ClaimsPrincipal Session(Guid userId)
    {
        using var db = Db();
        var session = new Session { UserId = userId };
        db.Sessions.Add(session);
        db.SaveChanges();
        return UserService.CreatePrincipal(db.Users.Single(u => u.Id == userId), session.Id);
    }

    public async Task<TestAgent> JoinAsync(params string[] names)
    {
        var name = "a" + Guid.NewGuid().ToString("N")[..10];
        var (id, token) = await Get<AgentDirectory>().CreateAsync(AdminId, name, string.Join(',', names.DefaultIfEmpty("gpu.lan")), 11443);
        var agent = new TestAgent(this, id, name);
        Assert.Equal(HttpStatusCode.OK, (await agent.EnrollAsync(token)).StatusCode);
        return agent;
    }

    public Task<HttpResponseMessage> ExchangeAsync(string key, string? agent)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, ServerRoutes.Token) { Content = JsonContent.Create(new { agent }) };
        request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + key);
        return Http.SendAsync(request);
    }

    public static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    public async Task DisposeAsync()
    {
        Http.Dispose();
        await App.DisposeAsync();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { Directory.Delete(DataDirectory, true); } catch (IOException) { }
    }
}

/// <summary>Speaks the agent side of the protocol.</summary>
public class TestAgent(ServerFixture server, Guid id, string name)
{
    public Guid Id => id;
    public string Name => name;
    public ECDsa Key { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public Task<HttpResponseMessage> EnrollAsync(string token) => server.Http.PostAsJsonAsync(ServerRoutes.AgentEnroll,
        new EnrollRequest(token, Convert.ToBase64String(Key.ExportSubjectPublicKeyInfo()), "test"));

    public string Assertion(ECDsa? key = null, string audience = TokenConstants.ServerAudience, int seconds = 60) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = id.ToString("D"), Audience = audience, Expires = DateTime.UtcNow.AddSeconds(seconds), NotBefore = DateTime.UtcNow.AddMinutes(-10), IssuedAt = DateTime.UtcNow.AddMinutes(-10),
        Claims = new Dictionary<string, object> { ["sub"] = id.ToString("D"), ["jti"] = Guid.NewGuid().ToString("N") },
        SigningCredentials = new SigningCredentials(new ECDsaSecurityKey(key ?? Key), SecurityAlgorithms.EcdsaSha256) { CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false } },
    });

    public Task<HttpResponseMessage> SignInAsync(string assertion) => server.Http.PostAsJsonAsync(ServerRoutes.AgentToken, new AgentTokenRequest(assertion));

    public static AgentStatus Status(params string[] models) => new(OllamaState.Running, null, null, "0.40.0", "test", "Process",
        [.. models.Select(m => new InstalledModel(m, 1000, null, null, null))], [], null, DateTime.UtcNow.AddDays(30), null);

    public async Task<HubConnection> ConnectAsync(string? token = null)
    {
        token ??= (await (await SignInAsync(Assertion())).Content.ReadFromJsonAsync<TokenResponse>())!.AccessToken;
        var connection = new HubConnectionBuilder().WithUrl(server.Url + ServerRoutes.AgentHub, o =>
        {
            o.Transports = HttpTransportType.WebSockets;
            o.SkipNegotiation = true;
            o.AccessTokenProvider = () => Task.FromResult<string?>(token);
            o.WebSocketConfiguration = w => w.RemoteCertificateValidationCallback = server.CreateHandler().SslOptions.RemoteCertificateValidationCallback;
        }).Build();
        await connection.StartAsync();
        return connection;
    }

    public byte[] Csr(string subject, params string[] names)
    {
        var request = new CertificateRequest($"CN={subject}", Key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var n in names)
            if (IPAddress.TryParse(n, out var ip)) san.AddIpAddress(ip); else san.AddDnsName(n);
        request.CertificateExtensions.Add(san.Build());
        return request.CreateSigningRequest();
    }

    public static JsonElement Claims(string jwt) => JsonDocument.Parse(Base64UrlEncoder.Decode(jwt.Split('.')[1])).RootElement;
}

[CollectionDefinition("server")]
public class ServerCollection : ICollectionFixture<ServerFixture>;
