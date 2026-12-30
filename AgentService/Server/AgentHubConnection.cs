using Microsoft.AspNetCore.Http.Connections;
using Microsoft.AspNetCore.SignalR.Client;
using OllamaManagementStudio.Shared;

namespace AgentService.Server;

/// <summary>Typed access to the server hub. <see cref="ServerLink"/> keeps it connected.</summary>
public sealed class AgentHubConnection(ServerConnection server) : IAgentHub, IAsyncDisposable
{
    private static readonly TimeSpan HelloTimeout = TimeSpan.FromSeconds(30);

    // The server refuses every other call until Hello has completed, yet may already send commands during it
    private volatile TaskCompletionSource _ready = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public HubConnection Connection { get; } = new HubConnectionBuilder()
        .WithUrl(new Uri(server.BaseAddress, ServerRoutes.AgentHub), options =>
        {
            options.Transports = HttpTransportType.WebSockets;
            options.SkipNegotiation = true;
            options.AccessTokenProvider = server.GetHubTokenAsync;
            options.WebSocketConfiguration = socket => socket.RemoteCertificateValidationCallback = server.Validate;
        })
        .Build();

    public bool IsConnected => Connection.State == HubConnectionState.Connected && _ready.Task.IsCompleted;

    public async Task ConnectAsync(CancellationToken ct)
    {
        _ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await Connection.StartAsync(ct);
    }

    public async Task<AgentWelcome> Hello(AgentStatus status)
    {
        var welcome = await Connection.InvokeAsync<AgentWelcome>(nameof(Hello), status).WaitAsync(HelloTimeout);
        _ready.TrySetResult();
        return welcome;
    }

    public async Task ReportStatus(AgentStatus status)
    {
        await WaitUntilReadyAsync();
        await Connection.InvokeAsync(nameof(ReportStatus), status);
    }

    public async Task ReportCommand(CommandUpdate update)
    {
        await WaitUntilReadyAsync();
        await Connection.InvokeAsync(nameof(ReportCommand), update);
    }

    public async Task<CertificateIssueResponse> RequestCertificate(CertificateIssueRequest request)
    {
        await WaitUntilReadyAsync();
        return await Connection.InvokeAsync<CertificateIssueResponse>(nameof(RequestCertificate), request);
    }

    private Task WaitUntilReadyAsync() => Connection.State == HubConnectionState.Connected
        ? _ready.Task.WaitAsync(HelloTimeout)
        : throw new InvalidOperationException("Not connected to the management server.");

    public ValueTask DisposeAsync() => Connection.DisposeAsync();
}
