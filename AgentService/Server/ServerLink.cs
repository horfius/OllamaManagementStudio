using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using AgentService.Security;
using AgentService.State;
using AgentService.Tls;
using Microsoft.AspNetCore.SignalR.Client;
using OllamaManagementStudio.Shared;

namespace AgentService.Server;

/// <summary>Keeps the outbound connection to the management server and handles its calls.</summary>
public sealed class ServerLink : BackgroundService, IAgentClient
{
    private static readonly TimeSpan ReportEvery = TimeSpan.FromSeconds(15);
    // Ollama can change without the agent's involvement, for example through its own CLI
    private static readonly TimeSpan PollEvery = TimeSpan.FromSeconds(5);

    private readonly AgentHubConnection _hub;
    private readonly ServerConnection _server;
    private readonly AgentStore _store;
    private readonly StatusReporter _reporter;
    private readonly StatusSignal _signal;
    private readonly CommandRunner _commands;
    private readonly RevocationList _revocations;
    private readonly CertificateManager _certificates;
    private readonly ILogger<ServerLink> _logger;

    public ServerLink(AgentHubConnection hub, ServerConnection server, AgentStore store, StatusReporter reporter, StatusSignal signal,
        CommandRunner commands, RevocationList revocations, CertificateManager certificates, ILogger<ServerLink> logger)
    {
        (_hub, _server, _store, _reporter, _signal) = (hub, server, store, reporter, signal);
        (_commands, _revocations, _certificates, _logger) = (commands, revocations, certificates, logger);

        hub.Connection.On<AgentCommand>(nameof(ExecuteCommand), ExecuteCommand);
        hub.Connection.On<Guid>(nameof(CancelCommand), CancelCommand);
        hub.Connection.On<IReadOnlyList<Revocation>>(nameof(ApplyRevocations), ApplyRevocations);
        hub.Connection.On<string>(nameof(UpdateTrustAnchor), UpdateTrustAnchor);
        hub.Connection.On<string[]>(nameof(RenewCertificate), RenewCertificate);
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        for (var attempt = 0; !ct.IsCancellationRequested; attempt++)
        {
            try
            {
                await _hub.ConnectAsync(ct);
                var status = await _reporter.GetAsync(ct);
                var welcome = await _hub.Hello(status);
                _logger.LogInformation("Connected to {Server}", _server.BaseAddress);
                attempt = 0;
                _revocations.Apply(welcome.Revocations);
                UpdateNames(welcome.CertificateNames, renew: false);
                await ReportWhileConnectedAsync(status, ct);
                _logger.LogWarning("Lost the connection to {Server}", _server.BaseAddress);
            }
            catch (Exception e) when (!ct.IsCancellationRequested)
            {
                _logger.LogWarning("Could not stay connected to {Server}: {Reason}", _server.BaseAddress, e.InnerException?.Message ?? e.Message);
            }
            catch (Exception) { } // shutting down

            try
            {
                await _hub.Connection.StopAsync(CancellationToken.None);
                await Task.Delay(Backoff.Next(attempt), ct);
            }
            catch (OperationCanceledException) { }
        }
    }

    private async Task ReportWhileConnectedAsync(AgentStatus last, CancellationToken ct)
    {
        var lastJson = JsonSerializer.Serialize(last);
        var sinceReport = Stopwatch.StartNew();
        while (_hub.IsConnected)
        {
            await _signal.WaitAsync(PollEvery, ct);
            var status = await _reporter.GetAsync(ct);
            var json = JsonSerializer.Serialize(status);
            if (json == lastJson && sinceReport.Elapsed < ReportEvery - PollEvery / 2) continue;
            if (!_hub.IsConnected) return;
            await _hub.ReportStatus(status);
            lastJson = json;
            sinceReport.Restart();
        }
    }

    public Task ExecuteCommand(AgentCommand command)
    {
        _commands.Execute(command);
        return Task.CompletedTask;
    }

    public Task CancelCommand(Guid commandId)
    {
        _commands.Cancel(commandId);
        return Task.CompletedTask;
    }

    public Task ApplyRevocations(IReadOnlyList<Revocation> revocations)
    {
        _revocations.Apply(revocations);
        return Task.CompletedTask;
    }

    public Task UpdateTrustAnchor(string pem)
    {
        try
        {
            _server.AddAnchor(pem);
            _logger.LogInformation("The server announced a new trust anchor");
        }
        catch (CryptographicException e)
        {
            _logger.LogError("Ignored an invalid trust anchor: {Reason}", e.Message);
        }
        return Task.CompletedTask;
    }

    public Task RenewCertificate(string[] certificateNames)
    {
        UpdateNames(certificateNames, renew: true);
        return Task.CompletedTask;
    }

    private void UpdateNames(string[] names, bool renew)
    {
        var changed = !names.ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(_store.State.CertificateNames);
        if (changed) _store.UpdateState(s => s with { CertificateNames = names });
        _certificates.CheckNow(force: renew || changed);
    }
}
