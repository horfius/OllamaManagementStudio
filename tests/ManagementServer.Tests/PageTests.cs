using System.Security.Claims;
using Bunit;
using ManagementServer.Components;
using ManagementServer.Components.Pages;
using ManagementServer.Data;
using ManagementServer.Security;
using ManagementServer.Services;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Tests;

/// <summary>Clicks through the interactive pages against the real services.</summary>
[Collection("server")]
public class PageTests : BunitContext
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);
    private readonly ServerFixture _server;

    public PageTests(ServerFixture server)
    {
        _server = server;
        JSInterop.Mode = JSRuntimeMode.Loose;
        Services.AddSingleton(server.Get<UserService>());
        Services.AddSingleton(server.Get<AgentDirectory>());
        Services.AddSingleton(server.Get<AgentRegistry>());
        Services.AddSingleton(server.Get<CommandService>());
        Services.AddSingleton(server.Get<ApiKeyService>());
        Services.AddSingleton(server.Get<ServerCertificateService>());
        Services.AddSingleton(server.Get<CertificateIssuer>());
        Services.AddSingleton(server.Get<AlarmService>());
        Services.AddSingleton(server.Get<BackupService>());
        Services.AddSingleton(server.Get<ServerOptions>());
        var auth = this.AddAuthorization();
        auth.SetAuthorized("admin");
        auth.SetRoles(AppClaims.AdminRole);
        auth.SetClaims([.. Claims(server.Session(server.AdminId))]);
    }

    private static IEnumerable<Claim> Claims(ClaimsPrincipal principal) => principal.Claims.Where(c => c.Type is ClaimTypes.NameIdentifier or AppClaims.Stamp or AppClaims.Session);

    [Fact]
    public async Task Tags_and_context_sizes_are_shown_and_tags_can_be_changed()
    {
        var agent = await _server.JoinAsync();
        await using var hub = await agent.ConnectAsync();
        var status = TestAgent.Status("loaded:latest", "idle:latest");
        await hub.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), status with
        {
            Models = [status.Models[0] with { ContextLength = 131072, LoadedContextLength = 8192 }, status.Models[1] with { ContextLength = 4096 }],
        });
        var page = Render<AgentDetail>(p => p.Add(x => x.Id, agent.Id));
        page.WaitForAssertion(() => Assert.Contains("8,192 of 131,072", page.Markup), Wait);
        Assert.Contains("4,096", page.Markup);

        page.Find("input[aria-describedby=tags-hint]").Change("Coding, chat");
        page.FindAll("form").Single(f => f.TextContent.Contains("Save tags")).Submit();
        page.WaitForAssertion(() => Assert.Equal(["chat", "coding"], page.FindAll(".tags li").Select(t => t.TextContent)), Wait);
        Assert.Equal("chat, coding", page.Find("input[aria-describedby=tags-hint]").GetAttribute("value"));

        var list = Render<Agents>();
        list.WaitForAssertion(() => Assert.Equal(["chat", "coding"],
            list.FindAll("tr").Single(r => r.TextContent.Contains(agent.Name)).QuerySelectorAll(".tags li").Select(t => t.TextContent)), Wait);
    }

    [Fact]
    public async Task Api_key_can_be_created_and_revoked()
    {
        var agent = await _server.JoinAsync();
        var page = Render<ApiKeys>();
        page.WaitForElement("button.primary", Wait).Click();
        page.Find("input[maxlength]").Change("from the page");
        page.Find("form").Submit(); // no agent chosen yet
        page.WaitForAssertion(() => Assert.Contains("Choose an agent", page.Find("[role=alert]").TextContent), Wait);
        Assert.Equal("all", page.FindAll("select")[1].QuerySelectorAll("option").Last().GetAttribute("value"));
        page.FindAll("select")[1].Change(agent.Id.ToString());
        page.Find("form").Submit();
        page.WaitForAssertion(() => Assert.StartsWith("oms_", page.Find(".secret pre").TextContent), Wait);
        var key = page.Find(".secret pre").TextContent;
        Assert.True((await _server.ExchangeAsync(key, null)).IsSuccessStatusCode);

        page.FindAll("button").Single(b => b.TextContent == "I've saved the key").Click();
        Assert.DoesNotContain(key, page.Markup);
        page.Find("button[aria-label='Revoke from the page']").Click();
        page.WaitForElement("dialog button.danger", Wait).Click();
        page.WaitForAssertion(() => Assert.Contains("Revoked", page.Markup), Wait);
        Assert.False((await _server.ExchangeAsync(key, null)).IsSuccessStatusCode);
    }

    [Fact]
    public async Task User_can_be_added_and_granted_an_agent()
    {
        var agent = await _server.JoinAsync();
        var page = Render<Users>();
        page.WaitForElement("button.primary", Wait).Click();
        page.Find("input[autocomplete=off]").Change("pageuser");
        page.Find("input[type=password]").Change("short");
        page.Find("form").Submit();
        page.WaitForAssertion(() => Assert.Contains("at least 12", page.Find("[role=alert]").TextContent), Wait);
        page.Find("input[type=password]").Change("a long enough password");
        page.Find("form").Submit();
        page.WaitForElement("button[aria-label='Edit pageuser']", Wait).Click();
        page.WaitForElement($"select[aria-label='Access to {agent.Name}']", Wait).Change("manage");
        page.Find($"input[aria-label='Models on {agent.Name}']").Change("llama3, Qwen3:8b");
        page.Find("form").Submit();
        page.WaitForAssertion(() => Assert.Contains("Saved pageuser", page.Markup), Wait);

        await using var db = _server.Db();
        var grant = (await db.Users.Include(u => u.Grants).SingleAsync(u => u.UserName == "pageuser")).Grants.Single();
        Assert.True(grant.CanManage);
        Assert.Equal(["llama3:latest", "qwen3:8b"], grant.Models);
    }

    [Fact]
    public async Task Join_page_shows_a_working_token_and_progress()
    {
        var page = Render<AgentJoin>();
        page.WaitForElement("form", Wait);
        page.FindAll("input")[0].Change("joined-from-page");
        page.FindAll("input")[1].Change("page.lan");
        page.Find("form").Submit();
        var secrets = page.WaitForElements(".secret pre", Wait).Select(e => e.TextContent).ToList();
        var command = secrets.Single(s => s.StartsWith("./AgentService join"));
        Assert.Contains(_server.Get<ServerCertificateService>().Info.AnchorFingerprint, command);
        var token = command.Split("--token ")[1].Split(' ')[0];
        Assert.Contains($"OMS_JOIN_TOKEN={token}\nOMS_SERVER_FINGERPRINT=", secrets[0]);

        await using var db = _server.Db();
        var id = (await db.Agents.SingleAsync(a => a.Name == "joined-from-page")).Id;
        var agent = new TestAgent(_server, id, "joined-from-page");
        Assert.True((await agent.EnrollAsync(token)).IsSuccessStatusCode);
        await using var hub = await agent.ConnectAsync();
        await hub.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), TestAgent.Status());
        page.WaitForAssertion(() => Assert.Equal(4, page.FindAll(".checklist .done").Count), Wait);
    }

    [Fact]
    public async Task Agent_page_pulls_and_deletes_models()
    {
        var agent = await _server.JoinAsync();
        await using var hub = await agent.ConnectAsync();
        var received = new List<AgentCommand>();
        hub.On<AgentCommand>(nameof(IAgentClient.ExecuteCommand), c => { lock (received) received.Add(c); });
        await hub.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), TestAgent.Status("llama3:latest"));

        var page = Render<AgentDetail>(p => p.Add(x => x.Id, agent.Id));
        page.WaitForElement("form.inline input", Wait).Change("qwen3:8b");
        page.Find("form.inline").Submit();
        page.WaitForAssertion(() => { lock (received) Assert.Equal(CommandType.PullModel, Assert.Single(received).Type); }, Wait);
        await hub.InvokeAsync(nameof(IAgentHub.ReportCommand), new CommandUpdate(received[0].Id, CommandState.Running, "pulling", 5_000_000, 10_000_000, null));
        page.WaitForAssertion(() => Assert.Contains("5.0 MB of 10.0 MB (50%)", page.Markup), Wait);
        await hub.InvokeAsync(nameof(IAgentHub.ReportCommand), new CommandUpdate(received[0].Id, CommandState.Failed, null, null, null, "disk full"));
        page.WaitForAssertion(() => Assert.Contains("Failed: disk full", page.Markup), Wait);

        page.Find("button[aria-label='Delete llama3:latest']").Click();
        page.WaitForAssertion(() => Assert.Contains("Delete llama3:latest from", page.Find("dialog").TextContent), Wait);
        page.FindAll("dialog button")[0].Click(); // Cancel
        lock (received) Assert.Single(received);
        page.Find("button[aria-label='Delete llama3:latest']").Click();
        page.WaitForElement("dialog button.danger", Wait).Click();
        page.WaitForAssertion(() => { lock (received) Assert.Equal(CommandType.DeleteModel, received[^1].Type); }, Wait);
    }

    [Fact]
    public async Task Agent_page_starts_and_stops_models_and_shows_why_ollama_is_down()
    {
        var agent = await _server.JoinAsync();
        await using var hub = await agent.ConnectAsync();
        var received = new List<AgentCommand>();
        hub.On<AgentCommand>(nameof(IAgentClient.ExecuteCommand), c => { lock (received) received.Add(c); });
        var status = TestAgent.Status("llama3:latest", "qwen3:8b") with { Selected = new SelectedModel("llama3:latest", ModelState.Running, null) };
        await hub.InvokeAsync<AgentWelcome>(nameof(IAgentHub.Hello), status);

        var page = Render<AgentDetail>(p => p.Add(x => x.Id, agent.Id));
        page.WaitForElement("button[aria-label='Start qwen3:8b']", Wait).Click();
        page.WaitForAssertion(() => Assert.Contains("instead of llama3:latest", page.Find("dialog").TextContent), Wait);
        page.Find("dialog button.danger").Click();
        page.WaitForAssertion(() => { lock (received) Assert.Equal((CommandType.StartModel, "qwen3:8b"), (received[^1].Type, received[^1].Model)); }, Wait);
        page.Find("button[aria-label='Stop llama3:latest']").Click();
        page.WaitForAssertion(() => { lock (received) Assert.Equal((CommandType.StopModel, "llama3:latest"), (received[^1].Type, received[^1].Model)); }, Wait);

        await hub.InvokeAsync(nameof(IAgentHub.ReportStatus), status with { Ollama = OllamaState.Faulting, OllamaDownSince = DateTime.UtcNow, OllamaError = "exit code 1: address already in use" });
        page.WaitForAssertion(() => Assert.Contains("address already in use", page.Find(".message.warn").TextContent), Wait);

        // A selected model that has disappeared can still be stopped
        await hub.InvokeAsync(nameof(IAgentHub.ReportStatus), status with { Models = [], Selected = new SelectedModel("gone:latest", ModelState.Faulting, "not found") });
        page.WaitForAssertion(() => page.FindAll("button").Single(b => b.TextContent == "Stop gone:latest"), Wait);
    }

    [Fact]
    public async Task Open_page_stops_working_when_the_session_ends()
    {
        var id = await _server.CreateUserAsync();
        await using var db = _server.Db();
        var user = await db.Users.AsNoTracking().SingleAsync(u => u.Id == id);
        var auth = this.AddAuthorization();
        auth.SetAuthorized(user.UserName);
        var session = _server.Session(id);
        auth.SetClaims([.. Claims(session)]);
        var page = Render<ApiKeys>();
        page.WaitForElement("button.primary", Wait).Click();
        page.Find("input[maxlength]").Change("too late");

        await _server.Get<UserService>().ChangeOwnPasswordAsync(session, "initial password 1", "a brand new password");
        page.Find("form").Submit();
        page.WaitForAssertion(() => Assert.Contains("session has ended", page.Find("[role=alert]").TextContent), Wait);
        Assert.False(await db.ApiKeys.AnyAsync(k => k.UserId == id));
    }

    [Fact]
    public async Task Status_page_shows_the_server_and_every_agent()
    {
        var agent = await _server.JoinAsync();
        var page = Render<Status>();
        page.WaitForAssertion(() => Assert.Contains(agent.Name, page.Markup), Wait);
        Assert.Contains(" free of ", page.Find("dl").TextContent);
        page.Find("input[type=number]").Change("0");
        page.Find("form").Submit();
        page.WaitForAssertion(() => Assert.Contains("Enter between", page.Find("[role=alert]").TextContent), Wait);
    }

    [Fact]
    public void Backups_page_makes_a_copy_and_saves_the_schedule()
    {
        var page = Render<Backups>();
        page.WaitForAssertion(() => Assert.Equal("7", page.Find("input[type=number]").GetAttribute("value")), Wait);
        page.Find("button.primary").Click();
        page.WaitForAssertion(() => Assert.Contains("-manual.db", page.Find("tbody").TextContent), Wait);
        page.Find("input[type=number]").Change("5");
        page.Find("form").Submit();
        page.WaitForAssertion(() => Assert.Contains("Saved.", page.Markup), Wait);
        Assert.Equal("5", page.Find("input[type=number]").GetAttribute("value"));
    }

    [Fact]
    public async Task Agents_page_lists_health()
    {
        var agent = await _server.JoinAsync();
        var page = Render<Agents>();
        page.WaitForAssertion(() => Assert.Contains(agent.Name, page.Markup), Wait);
        Assert.Contains("Offline", page.FindAll("tr").Single(r => r.TextContent.Contains(agent.Name)).TextContent);
    }
}
