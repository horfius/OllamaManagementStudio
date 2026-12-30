using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AgentService.Security;
using AgentService.Server;
using AgentService.State;
using AgentService.Tls;
using Microsoft.Extensions.DependencyInjection;
using OllamaManagementStudio.Shared;

namespace AgentService.Tests;

/// <summary>Each test has its own agent, since these change its state.</summary>
public class ServerLinkTests
{
    private const string Chat = """{"model":"allowed"}""";

    private static async Task RunAsync(Func<AgentFixture, Task> test)
    {
        var agent = new AgentFixture();
        try
        {
            await agent.InitializeAsync();
            await test(agent);
            Assert.Empty(agent.Server.Violations);
        }
        finally { await agent.DisposeAsync(); }
    }

    private static async Task WithDirectoryAsync(Func<string, Task> test)
    {
        var directory = Directory.CreateTempSubdirectory("oms-agent-").FullName;
        try { await test(directory); }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public Task Only_listens_with_tls() => RunAsync(async agent =>
    {
        var url = new Uri(Assert.Single(agent.App.Urls));
        Assert.Equal("https", url.Scheme);
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, url.Port);
        await tcp.GetStream().WriteAsync("GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n"u8.ToArray());
        var answer = new MemoryStream();
        try { await tcp.GetStream().CopyToAsync(answer).WaitAsync(TimeSpan.FromSeconds(10)); }
        catch (IOException) { } // a reset is fine too
        Assert.DoesNotContain("HTTP", Encoding.Latin1.GetString(answer.ToArray()));
    });

    [Fact]
    public Task Exchanges_api_keys_and_caches_the_result() => RunAsync(async agent =>
    {
        for (var i = 0; i < 3; i++)
        {
            using var bearer = await agent.SendAsync(HttpMethod.Post, "/api/chat", FakeServer.ApiKey, Chat);
            Assert.Equal(HttpStatusCode.OK, bearer.StatusCode);
            using var header = await agent.SendAsync(HttpMethod.Post, "/v1/messages", null, Chat, configure: r => r.Headers.Add("X-Api-Key", FakeServer.ApiKey));
            Assert.Equal(HttpStatusCode.OK, header.StatusCode);
        }
        Assert.Equal(1, agent.Server.Count(ServerRoutes.Token));

        var wrong = FakeServer.WrongKey();
        for (var i = 0; i < 3; i++) await agent.AssertRefusedAsync(HttpStatusCode.Unauthorized, HttpMethod.Post, "/api/chat", wrong, Chat);
        Assert.Equal(2, agent.Server.Count(ServerRoutes.Token));
    });

    [Fact]
    public Task Wrong_api_keys_do_not_use_up_the_servers_patience() => RunAsync(async agent =>
    {
        using (var good = await agent.SendAsync(HttpMethod.Post, "/api/chat", FakeServer.ApiKey, Chat)) Assert.Equal(HttpStatusCode.OK, good.StatusCode);
        foreach (var malformed in (string[])["oms_wrong", FakeServer.WrongKey() + "x", FakeServer.WrongKey().ToUpperInvariant().Replace("OMS_", "oms_")])
            await agent.AssertRefusedAsync(HttpStatusCode.Unauthorized, HttpMethod.Post, "/api/chat", malformed, Chat);
        Assert.Equal(1, agent.Server.Count(ServerRoutes.Token));

        for (var i = 0; i < RejectionLimiter.PerMinute; i++)
            await agent.AssertRefusedAsync(HttpStatusCode.Unauthorized, HttpMethod.Post, "/api/chat", FakeServer.WrongKey(), Chat);
        for (var i = 0; i < 5; i++)
            await agent.AssertRefusedAsync(HttpStatusCode.TooManyRequests, HttpMethod.Post, "/api/chat", FakeServer.WrongKey(), Chat);
        Assert.Equal(1 + RejectionLimiter.PerMinute, agent.Server.Count(ServerRoutes.Token));

        using var cached = await agent.SendAsync(HttpMethod.Post, "/api/chat", FakeServer.ApiKey, Chat);
        Assert.Equal(HttpStatusCode.OK, cached.StatusCode);
    });

    [Fact]
    public Task An_unreachable_server_does_not_count_against_the_client() => RunAsync(async agent =>
    {
        await agent.Server.StopAsync();
        // In two groups, because each attempt takes seconds on Windows. Together they exceed the limit.
        for (var group = 0; group < 2; group++)
            await Task.WhenAll(Enumerable.Range(0, RejectionLimiter.PerMinute * 2 / 3).Select(_ =>
                agent.AssertRefusedAsync(HttpStatusCode.ServiceUnavailable, HttpMethod.Post, "/api/chat", FakeServer.WrongKey(), Chat)));
    });

    [Fact]
    public Task Keys_that_worked_before_a_restart_are_not_blocked_by_wrong_ones() => RunAsync(async agent =>
    {
        ApiKeyExchanger Restarted() => new(agent.App.Services.GetRequiredService<AgentService.Server.ServerConnection>(),
            agent.App.Services.GetRequiredService<AgentService.State.AgentStore>(), Microsoft.Extensions.Logging.Abstractions.NullLogger<ApiKeyExchanger>.Instance);
        async Task<ExchangeOutcome> AfterAttackAsync()
        {
            var exchanger = Restarted();
            for (var i = 0; i < RejectionLimiter.PerMinute; i++) await exchanger.ExchangeAsync(FakeServer.WrongKey(), IPAddress.Loopback);
            return (await exchanger.ExchangeAsync(FakeServer.ApiKey, IPAddress.Loopback)).Outcome;
        }
        Assert.Equal(ExchangeOutcome.Limited, await AfterAttackAsync());
        Assert.Equal(ExchangeOutcome.Accepted, (await Restarted().ExchangeAsync(FakeServer.ApiKey, IPAddress.Loopback)).Outcome);
        Assert.Equal(ExchangeOutcome.Accepted, await AfterAttackAsync());
    });

    [Fact]
    public Task Revocation_blocks_tokens_and_refreshes_exchanged_keys() => RunAsync(async agent =>
    {
        var token = agent.Server.CreateToken();
        using (var before = await agent.SendAsync(HttpMethod.Post, "/api/chat", token, Chat)) Assert.Equal(HttpStatusCode.OK, before.StatusCode);
        using (var before = await agent.SendAsync(HttpMethod.Post, "/api/chat", FakeServer.ApiKey, Chat)) Assert.Equal(HttpStatusCode.OK, before.StatusCode);

        agent.Server.KeyModels = ["secret"];
        await agent.Server.Agent.ApplyRevocations([new Revocation(agent.Server.KeyId, null, DateTimeOffset.UtcNow.ToUnixTimeSeconds())]);
        var revocations = agent.App.Services.GetRequiredService<RevocationList>();
        await AgentFixture.Eventually(() => revocations.IsRevoked(new AccessGrant(agent.Server.KeyId, Guid.Empty, [], [], 0)));

        await agent.AssertRefusedAsync(HttpStatusCode.Unauthorized, HttpMethod.Post, "/api/chat", token, Chat);
        // The key itself still works, now with its new permissions
        await agent.AssertRefusedAsync(HttpStatusCode.Forbidden, HttpMethod.Post, "/api/chat", FakeServer.ApiKey, Chat);
        using var after = await agent.SendAsync(HttpMethod.Post, "/api/chat", FakeServer.ApiKey, """{"model":"secret"}""");
        Assert.Equal(HttpStatusCode.OK, after.StatusCode);
        Assert.Equal(2, agent.Server.Count(ServerRoutes.Token));
    });

    [Fact]
    public Task Answers_503_when_the_server_or_ollama_is_down() => RunAsync(async agent =>
    {
        var token = agent.Server.CreateToken();
        await agent.Server.StopAsync();
        using var response = await agent.SendAsync(HttpMethod.Post, "/api/chat", token, Chat);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode); // tokens outlive the server
        await agent.AssertRefusedAsync(HttpStatusCode.ServiceUnavailable, HttpMethod.Post, "/api/chat", FakeServer.ApiKey, Chat);

        await agent.Ollama.DisposeAsync();
        using var down = await agent.SendAsync(HttpMethod.Post, "/api/chat", token, Chat);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, down.StatusCode);
        Assert.Contains("not running", await down.Content.ReadAsStringAsync());
    });

    [Fact]
    public Task Runs_commands_and_reports_status() => RunAsync(async agent =>
    {
        await AgentFixture.Eventually(() => agent.Server.Status!.Ollama == OllamaState.Running);
        Assert.Equal("8B", agent.Server.Status!.Models.Single(m => m.Name == "allowed:latest").ParameterSize);
        Assert.Null(agent.Server.Status.Selected);
        await AgentFixture.Eventually(() => agent.Server.Status.CertificateExpiresAt is not null);

        var pull = new AgentCommand(Guid.NewGuid(), CommandType.PullModel, "new");
        var delete = new AgentCommand(Guid.NewGuid(), CommandType.DeleteModel, "absent");
        var start = new AgentCommand(Guid.NewGuid(), CommandType.StartModel, "not-installed");
        foreach (var command in (AgentCommand[])[pull, delete, start]) await agent.Server.Agent.ExecuteCommand(command);

        Assert.Equal(CommandState.Succeeded, await FinalStateAsync(pull));
        Assert.Equal(CommandState.Succeeded, await FinalStateAsync(delete));
        Assert.Equal(CommandState.Failed, await FinalStateAsync(start));

        // Sent again after a lost result: reported once more, not run once more
        agent.Server.Updates.Clear();
        await agent.Server.Agent.ExecuteCommand(pull);
        Assert.Equal(CommandState.Succeeded, await FinalStateAsync(pull));
        Assert.Single(agent.Ollama.Requests, r => r.Target == "/api/pull");

        async Task<CommandState> FinalStateAsync(AgentCommand command)
        {
            CommandUpdate? Find() => agent.Server.Updates.FirstOrDefault(u => u.Id == command.Id && u.State > CommandState.Running);
            await AgentFixture.Eventually(() => Find() is not null);
            return Find()!.State;
        }
    });

    [Fact]
    public Task Requests_only_its_names_and_renews_on_demand() => RunAsync(async agent =>
    {
        var csr = CertificateRequest.LoadSigningRequest(Assert.Single(agent.Server.SigningRequests), HashAlgorithmName.SHA256,
            CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        Assert.Equal("CN=agent.test", csr.SubjectName.Name);
        var extension = Assert.Single(csr.CertificateExtensions);
        var san = new X509SubjectAlternativeNameExtension(extension.RawData);
        Assert.Equal("2.5.29.17", extension.Oid!.Value);
        Assert.Equal(["agent.test"], san.EnumerateDnsNames());
        Assert.Equal([IPAddress.Loopback], san.EnumerateIPAddresses());

        var holder = agent.App.Services.GetRequiredService<CertificateHolder>();
        var first = holder.Leaf!.Thumbprint;
        agent.Server.CertificateNames = ["renamed.test", "127.0.0.1"];
        await agent.Server.Agent.RenewCertificate(agent.Server.CertificateNames);
        await AgentFixture.Eventually(() => holder.Leaf!.Thumbprint != first);
        Assert.True(CertificateFactory.Covers(holder.Leaf!, "renamed.test"));

        using var client = agent.CreateClient();
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/healthz")).StatusCode);
    });

    [Fact]
    public Task A_wrong_fingerprint_sends_no_token() => WithDirectoryAsync(async directory =>
    {
        await using var server = await FakeServer.StartAsync();
        var store = new AgentStore(directory);
        var options = new AgentOptions { ServerUrl = server.Url, JoinToken = FakeServer.JoinToken, ServerFingerprint = new string('0', 64) };
        await Assert.ThrowsAsync<EnrollmentException>(() => Enrollment.EnrollAsync(store, options, null));
        Assert.Equal([ServerRoutes.TrustAnchor], server.Paths);

        // Without a fingerprint the OS would have to trust the server, which it does not
        options.ServerFingerprint = null;
        await Assert.ThrowsAsync<HttpRequestException>(() => Enrollment.EnrollAsync(store, options, null));
        Assert.Equal([ServerRoutes.TrustAnchor], server.Paths);
        Assert.False(store.IsEnrolled);
    });

    [Fact]
    public Task Join_command_enrolls_and_exits() => WithDirectoryAsync(async directory =>
    {
        await using var server = await FakeServer.StartAsync();
        string[] arguments = ["join", "--server", server.Url, "--token", FakeServer.JoinToken, "--fingerprint", server.Fingerprint, "--ollama", "http://127.0.0.1:9", "--data", directory];
        Assert.Equal(0, await Program.Main(arguments));
        var state = new AgentStore(directory).State;
        Assert.Equal(server.AgentId, state.AgentId);
        Assert.Equal("http://127.0.0.1:9", state.OllamaUrl);

        arguments[4] = "wrong";
        Assert.Equal(1, await Program.Main(arguments));
    });

    [Fact]
    public void Result_codes_can_be_stripped_of_their_flags()
    {
        Assert.Equal(1000u, ResultCode.VALIDATION_SUCCEEDED.WithoutSuccess());
        Assert.Equal(1003u, ResultCode.VALIDATION_TAG_FAILED.WithoutUserError());
        Assert.Equal(10001u, ResultCode.UPDATE_VALUE_FAILED_UNKNOWN.WithoutUserError());
        Assert.Equal(10001u, ResultCode.UPDATE_VALUE_FAILED_UNKNOWN.WithoutSuccess());
    }
}
