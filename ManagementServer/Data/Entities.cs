using System.ComponentModel.DataAnnotations;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Data;

// All times are UTC. SQLite cannot order by DateTimeOffset, so DateTime is used throughout.

/// <summary>Colours of the web pages. System follows the browser, which normally follows the operating system.</summary>
public enum Theme { System, Light, Dark }

public class User
{
    public Guid Id { get; set; } = Guid.NewGuid();
    [MaxLength(64)] public required string UserName { get; set; }
    /// <summary>Lower-case copy with a unique index, so names are case-insensitive.</summary>
    [MaxLength(64)] public required string NormalizedName { get; set; }
    public required string PasswordHash { get; set; }
    public bool IsAdmin { get; set; }
    public bool IsDisabled { get; set; }
    public bool MustChangePassword { get; set; }
    public Theme Theme { get; set; }
    /// <summary>Changes whenever existing sessions must end.</summary>
    public Guid SecurityStamp { get; set; } = Guid.NewGuid();
    public int FailedSignIns { get; set; }
    public DateTime? LockedUntil { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? LastSignInAt { get; set; }
    public List<ApiKey> ApiKeys { get; set; } = [];
    public List<AgentGrant> Grants { get; set; } = [];
}

/// <summary>One signed-in browser. Removing the row signs it out everywhere it is open.</summary>
public class Session
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public User? User { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    /// <summary>Wrong guesses of the current password. A borrowed session must not be a way to find it.</summary>
    public int FailedChecks { get; set; }
}

public class ApiKey
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public User? User { get; set; }
    [MaxLength(64)] public required string Name { get; set; }
    public required byte[] SecretHash { get; set; }
    public required string[] Scopes { get; set; }
    /// <summary>Null means every agent the owner can use.</summary>
    public Guid? AgentId { get; set; }
    public Agent? Agent { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? ExpiresAt { get; set; }
    public DateTime? LastUsedAt { get; set; }
    public DateTime? RevokedAt { get; set; }
}

public class Agent
{
    public Guid Id { get; set; } = Guid.NewGuid();
    [MaxLength(64)] public required string Name { get; set; }
    /// <summary>DNS names and IP addresses the agent may hold a certificate for. The first is used in its URL.</summary>
    public required string[] CertificateNames { get; set; }
    public int Port { get; set; } = 11443;
    /// <summary>What the agent is for, in an administrator's words. Lower case, sorted.</summary>
    public string[] Tags { get; set; } = [];
    /// <summary>SubjectPublicKeyInfo; null until the agent has joined.</summary>
    public byte[]? PublicKey { get; set; }
    public byte[]? JoinTokenHash { get; set; }
    public DateTime? JoinTokenExpiresAt { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? JoinedAt { get; set; }
    public DateTime? LastSeenAt { get; set; }
    /// <summary>Last reported AgentStatus, so models stay visible while an agent is offline.</summary>
    public string? LastStatusJson { get; set; }
    public List<AgentGrant> Grants { get; set; } = [];

    public string Url => $"https://{(CertificateNames[0].Contains(':') ? $"[{CertificateNames[0]}]" : CertificateNames[0])}:{Port}";
}

public class AgentGrant
{
    public Guid UserId { get; set; }
    public User? User { get; set; }
    public Guid AgentId { get; set; }
    public Agent? Agent { get; set; }
    /// <summary>Canonical model names, or ["*"].</summary>
    public required string[] Models { get; set; }
    /// <summary>May pull, delete, start and stop models.</summary>
    public bool CanManage { get; set; }
}

public class Command
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid AgentId { get; set; }
    public Agent? Agent { get; set; }
    public CommandType Type { get; set; }
    public string? Model { get; set; }
    public CommandState State { get; set; }
    public string? Error { get; set; }
    public required string RequestedBy { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? CompletedAt { get; set; }
}

public class SigningKey
{
    [Key] public required string Kid { get; set; }
    public required byte[] PublicKey { get; set; }
    public required string ProtectedPrivateKey { get; set; }
    public DateTime CreatedAt { get; set; }
    public DateTime ActivatesAt { get; set; }
}

public class RevocationEntry
{
    public int Id { get; set; }
    public Guid? KeyId { get; set; }
    public Guid? UserId { get; set; }
    public DateTime At { get; set; } = DateTime.UtcNow;
}

public class Setting
{
    [Key] public required string Key { get; set; }
    public required string Value { get; set; }
}

public class AuditEvent
{
    public int Id { get; set; }
    public DateTime At { get; set; } = DateTime.UtcNow;
    public required string Actor { get; set; }
    public required string Action { get; set; }
    public string? Target { get; set; }
}
