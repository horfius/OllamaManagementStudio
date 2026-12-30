using AgentService.State;
using AgentService.Tls;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using OllamaManagementStudio.Shared;

namespace AgentService.Tests;

/// <summary>Restarts agents on the same data directory, unlike the other tests.</summary>
public sealed class CertificateTests : IAsyncLifetime
{
    private readonly string _root = Directory.CreateTempSubdirectory("oms-agent-").FullName;
    private FakeOllama _ollama = null!;
    private FakeServer _server = null!;

    private string Data => Path.Combine(_root, "agent");

    public async Task InitializeAsync()
    {
        _ollama = await FakeOllama.StartAsync();
        _server = await FakeServer.StartAsync();
    }

    public async Task DisposeAsync()
    {
        await _server.DisposeAsync();
        await _ollama.DisposeAsync();
        Directory.Delete(_root, recursive: true);
    }

    private async Task RunAsync(FakeServer server, string[] arguments, Func<WebApplication, Task> test)
    {
        await using var app = await Program.CreateAsync([.. AgentFixture.Arguments(server, _ollama, Data), .. arguments], AgentFixture.Timings);
        await app.StartAsync();
        await test(app);
        await app.StopAsync();
    }

    private static CertificateHolder Holder(WebApplication app) => app.Services.GetRequiredService<CertificateHolder>();
    private static void Check(WebApplication app, bool force = false) => app.Services.GetRequiredService<CertificateManager>().CheckNow(force);
    private static AgentState State(WebApplication app) => app.Services.GetRequiredService<AgentStore>().State;

    [Fact]
    public async Task Resends_the_same_request_until_it_is_approved()
    {
        _server.CaStatus = 202;
        await RunAsync(_server, [], app => AgentFixture.Eventually(() => Holder(app).Error?.Contains("holding the request for approval") == true));

        // Approved while the agent was restarting
        _server.CaStatus = null;
        await RunAsync(_server, [], async app =>
        {
            await AgentFixture.Eventually(() => Holder(app).Leaf is not null);
            Assert.Null(Holder(app).Error);
        });
        Assert.True(_server.SigningRequests.Count >= 2);
        Assert.Single(_server.SigningRequests.Select(Convert.ToBase64String).Distinct());
        Assert.False(File.Exists(Path.Combine(Data, AgentStore.PendingCertificateFile)));
    }

    [Fact]
    public async Task Starts_over_after_a_refusal()
    {
        _server.CaStatus = 400;
        await RunAsync(_server, [], async app =>
        {
            await AgentFixture.Eventually(() => Holder(app).Error?.Contains("400") == true);
            _server.CaStatus = null;
            var refused = Convert.ToBase64String(_server.SigningRequests.Last());
            Check(app);
            await AgentFixture.Eventually(() => Holder(app).Leaf is not null);
            Assert.NotEqual(refused, Convert.ToBase64String(_server.SigningRequests.Last()));
        });
    }

    [Fact]
    public async Task Changed_names_replace_a_waiting_request()
    {
        _server.CaStatus = 202;
        await RunAsync(_server, [], async app =>
        {
            await AgentFixture.Eventually(() => Holder(app).Error is not null);
            _server.CaStatus = null;
            _server.CertificateNames = ["renamed.test"];
            await _server.Agent.RenewCertificate(_server.CertificateNames);
            await AgentFixture.Eventually(() => Holder(app).Leaf is not null);
            Assert.True(CertificateFactory.Covers(Holder(app).Leaf!, "renamed.test"));
        });
    }

    [Fact]
    public async Task Renews_when_a_third_of_the_lifetime_remains()
    {
        _server.IssuedAgo = TimeSpan.FromDays(25); // with 10 days left
        await RunAsync(_server, [], async app =>
        {
            await AgentFixture.Eventually(() => Holder(app).Leaf is not null);
            var first = Holder(app).Leaf!.Thumbprint;
            _server.IssuedAgo = TimeSpan.FromMinutes(5);
            Check(app);
            await AgentFixture.Eventually(() => Holder(app).Leaf!.Thumbprint != first);

            var requests = _server.SigningRequests.Count;
            Check(app);
            await Task.Delay(500);
            Assert.Equal(requests, _server.SigningRequests.Count);
        });
    }

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("other.test", false)]
    public async Task A_new_join_token_enrolls_again(string newName, bool keepsCertificate)
    {
        var served = "";
        await RunAsync(_server, [], async app =>
        {
            await AgentFixture.Eventually(() => Holder(app).Leaf is not null);
            served = Holder(app).Leaf!.Thumbprint;
        });
        await File.WriteAllTextAsync(Path.Combine(Data, AgentStore.RevocationsFile), "[]");

        await using var second = await FakeServer.StartAsync();
        second.AcceptedJoinToken = "second-token";
        second.CertificateNames = [newName];
        for (var start = 0; start < 2; start++)
        {
            await RunAsync(second, ["--Agent:JoinToken=second-token"], async app =>
            {
                Assert.Equal(second.AgentId, State(app).AgentId);
                await AgentFixture.Eventually(() => second.ConnectionId is not null && Holder(app).Leaf is not null);
                Assert.Equal(keepsCertificate, Holder(app).Leaf!.Thumbprint == served);
            });
            Assert.False(File.Exists(Path.Combine(Data, AgentStore.RevocationsFile)));
        }
        Assert.Equal(1, second.Count(ServerRoutes.AgentEnroll)); // the second start used the same token
        Assert.Equal(1, _server.Count(ServerRoutes.AgentEnroll));
    }

    [Theory]
    [InlineData("rejected")]
    [InlineData("fingerprint")]
    [InlineData("unreachable")]
    public async Task A_failed_new_enrollment_keeps_the_old_identity(string problem)
    {
        await RunAsync(_server, [], app => AgentFixture.Eventually(() => Holder(app).Leaf is not null));
        _server.ConnectionId = null;

        await using var second = await FakeServer.StartAsync();
        second.AcceptedJoinToken = problem == "rejected" ? "something else" : "second-token";
        if (problem == "unreachable") await second.StopAsync();
        string[] arguments = problem == "fingerprint" ? ["--Agent:JoinToken=second-token", $"--Agent:ServerFingerprint={new string('0', 64)}"] : ["--Agent:JoinToken=second-token"];
        await RunAsync(second, arguments, async app =>
        {
            Assert.Equal(_server.AgentId, State(app).AgentId);
            await AgentFixture.Eventually(() => _server.ConnectionId is not null); // the old server, not the configured one
            Assert.NotNull(Holder(app).Leaf);
        });
    }
}
