namespace AgentService;

public class AgentOptions
{
    /// <summary>Management server address. Must be https.</summary>
    public string? ServerUrl { get; set; }

    /// <summary>One-time enrollment token. Only used while the agent is not enrolled.</summary>
    public string? JoinToken { get; set; }
    public string? JoinTokenFile { get; set; }

    /// <summary>SHA-256 of the server's trust anchor. Without it the OS must already trust the server.</summary>
    public string? ServerFingerprint { get; set; }

    public int Port { get; set; } = 11443;

    /// <summary>IP address to listen on. Empty listens on all interfaces.</summary>
    public string? BindAddress { get; set; }

    public string? DataDirectory { get; set; }

    public int MaxConcurrentRequestsPerKey { get; set; } = 16;

    public string DataPath => Path.GetFullPath(!string.IsNullOrWhiteSpace(DataDirectory) ? DataDirectory : OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "OllamaManagementStudio", "agent")
        : "/var/lib/oms-agent");
}

/// <summary>Auto means Process: the agent runs `ollama serve` itself unless one is already running.</summary>
public enum OllamaHostMode { Auto, Process, WindowsService, Systemd, External }

public class OllamaOptions
{
    public const string DefaultUrl = "http://127.0.0.1:11434";

    /// <summary>Overrides the address given to "join". Defaults to <see cref="DefaultUrl"/>.</summary>
    public string? Url { get; set; }

    public OllamaHostMode HostMode { get; set; } = OllamaHostMode.Auto;

    /// <summary>Process mode. Empty searches PATH and the usual install locations.</summary>
    public string? ExecutablePath { get; set; }

    /// <summary>Where Ollama stores models. Only used to report free disk space. Empty means OLLAMA_MODELS or Ollama's default.</summary>
    public string? ModelsDirectory { get; set; }

    public string ServiceName { get; set; } = "Ollama";
    public string UnitName { get; set; } = "ollama.service";
}

public static class Secret
{
    /// <summary>A secret set directly wins over one stored in a file.</summary>
    public static string? Read(string? value, string? file) =>
        !string.IsNullOrWhiteSpace(value) ? value.Trim() :
        !string.IsNullOrWhiteSpace(file) ? File.ReadAllText(file).Trim() : null;
}
