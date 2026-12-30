namespace ManagementServer;

public class ServerOptions
{
    public int Port { get; set; } = 7443;

    /// <summary>Holds the database. Defaults to a per-machine location.</summary>
    public string? DataDirectory { get; set; }

    /// <summary>Holds the pepper, API-key HMAC key and Data Protection keys. Back it up apart from the database.</summary>
    public string? SecretsDirectory { get; set; }

    /// <summary>
    /// Optional folder with the server's certificate: tls.crt and tls.key (PEM, chain included in tls.crt), or
    /// server.pfx with an optional server.pfx.password. It takes precedence over an uploaded certificate, and
    /// changed files are picked up without a restart.
    /// </summary>
    public string? CertificateDirectory { get; set; }

    /// <summary>Holds copies of the database. Defaults to a folder beside it.</summary>
    public string? BackupDirectory { get; set; }

    public static ServerOptions Read(IConfiguration configuration) => configuration.GetSection("Server").Get<ServerOptions>() ?? new ServerOptions();

    public string DataPath => Path.GetFullPath(DataDirectory ?? (OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "OllamaManagementStudio", "server")
        : "/var/lib/oms-server"));

    public string DatabasePath => Path.Combine(DataPath, "studio.db");

    public string BackupPath => Path.GetFullPath(BackupDirectory ?? Path.Combine(DataPath, "backups"));

    public string SecretsPath => Path.GetFullPath(SecretsDirectory ?? Path.Combine(DataPath, "secrets"));
}
