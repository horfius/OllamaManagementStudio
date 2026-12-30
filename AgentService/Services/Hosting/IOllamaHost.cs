namespace AgentService.Services.Hosting;

/// <summary>Whatever runs the Ollama service on this machine.</summary>
public interface IOllamaHost
{
    string Mode { get; }

    /// <summary>Explains what to do if this agent has no means to start Ollama at all.</summary>
    string? ManagedElsewhere => null;

    /// <summary>True while an Ollama that this agent started, and may therefore stop, is running.</summary>
    bool OwnsRunningProcess => false;

    /// <summary>
    /// True if Ollama is known to have ended. False while it runs, or if the host cannot tell.
    /// </summary>
    Task<bool> HasStoppedAsync(CancellationToken ct);

    /// <summary>Starts Ollama. Does nothing if it is already running but not answering yet.</summary>
    /// <returns>Null, or why it could not be started.</returns>
    Task<string?> StartAsync(CancellationToken ct);

    /// <summary>What is known about why Ollama ended or does not answer, including its own last output.</summary>
    Task<string?> DescribeFailureAsync(CancellationToken ct);

    /// <summary>Stops an Ollama that this agent started. Called when the agent shuts down, or to replace one that hangs.</summary>
    Task ShutdownAsync() => Task.CompletedTask;
}

/// <summary>Someone else manages Ollama.</summary>
public class ExternalHost(Uri address) : IOllamaHost
{
    public string Mode => nameof(OllamaHostMode.External);

    public string ManagedElsewhere =>
        $"Ollama does not answer at {address.Authority}. This agent is set not to manage it (Ollama:HostMode=External), so start it there.";

    public Task<bool> HasStoppedAsync(CancellationToken ct) => Task.FromResult(false);
    public Task<string?> StartAsync(CancellationToken ct) => Task.FromResult<string?>(ManagedElsewhere);
    public Task<string?> DescribeFailureAsync(CancellationToken ct) => Task.FromResult<string?>(null);
}

public static class OllamaHostFactory
{
    public static IOllamaHost Create(OllamaOptions options, Uri address, ILoggerFactory loggers) => options.HostMode switch
    {
        OllamaHostMode.WindowsService when OperatingSystem.IsWindows() => new WindowsServiceHost(options.ServiceName),
        OllamaHostMode.WindowsService => throw new InvalidOperationException("Ollama:HostMode=WindowsService needs Windows."),
        OllamaHostMode.Systemd => new SystemdHost(options.UnitName),
        OllamaHostMode.External => new ExternalHost(address),
        _ => new ProcessHost(options.ExecutablePath, address, loggers.CreateLogger("Ollama")),
    };
}

/// <summary>The end of a program's output, cleaned up for display and limited in size.</summary>
public class OutputTail
{
    private const int MaxLines = 20;
    private const int MaxLineLength = 500;
    private const int MaxLength = 2000;
    private readonly Queue<string> _lines = new();

    public void Add(string line)
    {
        line = new string([.. line.Where(c => !char.IsControl(c)).Take(MaxLineLength)]).Trim();
        if (line.Length == 0) return;
        lock (_lines)
        {
            _lines.Enqueue(line);
            if (_lines.Count > MaxLines) _lines.Dequeue();
        }
    }

    public void Clear()
    {
        lock (_lines) _lines.Clear();
    }

    public override string ToString()
    {
        string text;
        lock (_lines) text = string.Join('\n', _lines);
        return text.Length > MaxLength ? "…" + text[^MaxLength..] : text;
    }

    public static string From(string output)
    {
        var tail = new OutputTail();
        foreach (var line in output.Split('\n')) tail.Add(line);
        return tail.ToString();
    }

    public static string Append(string reason, string output) => output.Length == 0 ? reason : $"{reason} Last output:\n{output}";
}
