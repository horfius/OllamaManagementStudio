using System.ComponentModel;
using System.Runtime.Versioning;
using System.ServiceProcess;
using System.Text.RegularExpressions;

namespace AgentService.Services.Hosting;

[SupportedOSPlatform("windows")]
public partial class WindowsServiceHost(string serviceName) : IOllamaHost
{
    private const int AccessDenied = 5;
    private const int ServiceDoesNotExist = 1060;
    private const int ServiceSpecificError = 1066;

    public string Mode => nameof(OllamaHostMode.WindowsService);

    [GeneratedRegex(@"(?<name>WIN32|SERVICE)_EXIT_CODE\s*:\s*(?<code>\d+)")]
    private static partial Regex ExitCodes();

    public Task<bool> HasStoppedAsync(CancellationToken ct)
    {
        using var service = new ServiceController(serviceName);
        try { return Task.FromResult(service.Status == ServiceControllerStatus.Stopped); }
        catch (InvalidOperationException) { return Task.FromResult(false); }
    }

    public Task<string?> StartAsync(CancellationToken ct)
    {
        using var service = new ServiceController(serviceName);
        try
        {
            if (service.Status == ServiceControllerStatus.Stopped) service.Start();
            return Task.FromResult<string?>(null);
        }
        catch (InvalidOperationException e)
        {
            return Task.FromResult<string?>((e.InnerException as Win32Exception)?.NativeErrorCode switch
            {
                AccessDenied => $"The agent's account may not start the Windows service {serviceName}.",
                ServiceDoesNotExist => $"There is no Windows service named {serviceName}. Correct Ollama:ServiceName.",
                _ => $"The Windows service {serviceName} could not be started: {e.InnerException?.Message ?? e.Message}",
            });
        }
    }

    public async Task<string?> DescribeFailureAsync(CancellationToken ct)
    {
        // ServiceController does not expose the exit code
        var (_, output) = await CommandLine.RunAsync(Path.Combine(Environment.SystemDirectory, "sc.exe"), ["query", serviceName], ct);
        var codes = ExitCodes().Matches(output).ToDictionary(m => m.Groups["name"].Value, m => int.Parse(m.Groups["code"].Value));
        if (!codes.TryGetValue("WIN32", out var code)) return null;
        return code == ServiceSpecificError
            ? $"The Windows service {serviceName} ended with its own error code {codes.GetValueOrDefault("SERVICE")}."
            : $"The Windows service {serviceName} ended with code {code}: {new Win32Exception(code).Message}";
    }
}
