namespace AgentService.Services.Hosting;

/// <summary>Uses systemctl. Unless the agent runs as root, its account needs a polkit rule for the unit.</summary>
public class SystemdHost(string unitName) : IOllamaHost
{
    public string Mode => nameof(OllamaHostMode.Systemd);

    public async Task<bool> HasStoppedAsync(CancellationToken ct)
    {
        var (_, output) = await RunAsync(ct, "show", "--property=ActiveState", "--value");
        return output.Trim() is "inactive" or "failed";
    }

    public async Task<string?> StartAsync(CancellationToken ct)
    {
        var (exitCode, output) = await RunAsync(ct, "start");
        return exitCode == 0 ? null : OutputTail.Append($"systemd could not start {unitName}.", OutputTail.From(output));
    }

    public async Task<string?> DescribeFailureAsync(CancellationToken ct)
    {
        var (_, state) = await RunAsync(ct, "show", "--property=ActiveState,Result,ExecMainStatus");
        // Prints a hint instead of the log if the account may not read it, which is worth showing as well
        var (_, log) = await CommandLine.RunAsync("journalctl", ["--unit", unitName, "--lines=20", "--no-pager", "--output=cat"], ct);
        return OutputTail.Append($"{unitName}: {string.Join(", ", state.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))}.", OutputTail.From(log));
    }

    private Task<(int? ExitCode, string Output)> RunAsync(CancellationToken ct, params string[] arguments) =>
        CommandLine.RunAsync("systemctl", ["--no-ask-password", .. arguments, "--", unitName], ct);
}
