using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace AgentService.Services.Hosting;

/// <summary>Runs `ollama serve` as a child process. An Ollama that was already running is left alone.</summary>
public sealed class ProcessHost(string? executablePath, Uri address, ILogger logger) : IOllamaHost, IDisposable
{
    private const int SigTerm = 15;
    private static readonly TimeSpan ShutdownTimeout = TimeSpan.FromSeconds(10);
    private readonly OutputTail _output = new();
    private volatile Process? _process;

    public string Mode => nameof(OllamaHostMode.Process);

    public Task<bool> HasStoppedAsync(CancellationToken ct) => Task.FromResult(_process is { HasExited: true });

    public Task<string?> StartAsync(CancellationToken ct)
    {
        if (_process is { HasExited: false }) return Task.FromResult<string?>(null);
        // Looked up every time, so that installing Ollama later is enough
        if (FindExecutable(executablePath) is not { } executable)
            return Task.FromResult<string?>(string.IsNullOrWhiteSpace(executablePath)
                ? "Ollama is not installed on this machine, or not in a usual place. Install it from https://ollama.com/download or set Ollama:ExecutablePath."
                : $"There is no Ollama at {executablePath}. Correct Ollama:ExecutablePath.");

        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.ArgumentList.Add("serve");
        // OLLAMA_MODELS, GPU settings and the like are inherited
        start.Environment["OLLAMA_HOST"] = address.Authority;
        start.Environment["OLLAMA_NO_CLOUD"] = "1";
        // Ollama has no use for the agent's settings, which may include the join token
        foreach (var name in start.Environment.Keys.Where(n => n.StartsWith("Agent__", StringComparison.OrdinalIgnoreCase)).ToArray())
            start.Environment.Remove(name);

        _output.Clear();
        _process?.Dispose();
        var process = new Process { StartInfo = start };
        process.OutputDataReceived += OnOutput;
        process.ErrorDataReceived += OnOutput;
        try
        {
            process.Start();
        }
        catch (Win32Exception e)
        {
            _process = null;
            process.Dispose();
            return Task.FromResult<string?>($"{executable} could not be started: {e.Message}");
        }
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        _process = process;
        logger.LogInformation("Started {Path}", executable);
        return Task.FromResult<string?>(null);
    }

    private void OnOutput(object sender, DataReceivedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(e.Data)) return;
        // Ollama logs every request, including the agent's own health checks; they would crowd out the actual error
        var isRequest = e.Data.StartsWith("[GIN]", StringComparison.Ordinal);
        if (!isRequest) _output.Add(e.Data);
        logger.Log(isRequest ? LogLevel.Debug : LogLevel.Information, "{Line}", e.Data);
    }

    public bool OwnsRunningProcess => _process is { HasExited: false };

    public async Task<string?> DescribeFailureAsync(CancellationToken ct)
    {
        if (_process is not { } process) return null;
        if (!process.HasExited) return OutputTail.Append("Ollama is running but does not answer.", _output.ToString());

        // The last lines can arrive after the exit. Model runners that outlive Ollama may keep the pipe open.
        try { await process.WaitForExitAsync(ct).WaitAsync(TimeSpan.FromSeconds(1), ct); }
        catch (TimeoutException) { }
        return OutputTail.Append($"Ollama ended with exit code {process.ExitCode}.", _output.ToString());
    }

    // Resolved to a full path so that Windows never picks an executable from the current directory
    private static string? FindExecutable(string? configured)
    {
        if (!string.IsNullOrWhiteSpace(configured)) return File.Exists(configured) ? Path.GetFullPath(configured) : null;

        var file = OperatingSystem.IsWindows() ? "ollama.exe" : "ollama";
        var directories = (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator).Where(Path.IsPathFullyQualified).ToList();
        if (OperatingSystem.IsWindows())
        {
            directories.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "Ollama"));
            directories.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Ollama"));
        }
        else directories.AddRange(["/usr/local/bin", "/usr/bin", "/opt/homebrew/bin"]);
        return directories.Select(d => Path.Combine(d, file)).FirstOrDefault(File.Exists);
    }

    /// <summary>Stops the child with the agent. Left running, its output would have nowhere to go.</summary>
    public async Task ShutdownAsync()
    {
        if (_process is not { HasExited: false } process) return;
        if (!OperatingSystem.IsWindows() && SendSignal(process.Id, SigTerm) == 0)
        {
            using var limit = new CancellationTokenSource(ShutdownTimeout);
            try { await process.WaitForExitAsync(limit.Token); }
            catch (OperationCanceledException) { }
        }
        Kill(process);
    }

    private static void Kill(Process process)
    {
        try { if (!process.HasExited) process.Kill(entireProcessTree: true); } // includes the model runners
        catch (Exception e) when (e is InvalidOperationException or Win32Exception) { }
    }

    [DllImport("libc", EntryPoint = "kill")]
    private static extern int SendSignal(int processId, int signal);

    public void Dispose()
    {
        if (_process is not { } process) return;
        Kill(process);
        process.Dispose();
    }
}
