using System.Text.RegularExpressions;

namespace OllamaManagementStudio.Shared;

/// <summary>
/// Ollama treats "Llama3", "llama3:latest" and "registry.ollama.ai/library/llama3:latest" as one model.
/// Every permission check must compare the canonical form.
/// </summary>
public static partial class ModelName
{
    [GeneratedRegex(@"\A[a-z0-9_][a-z0-9_.\-]*(:[0-9]+)?(/[a-z0-9_][a-z0-9_.\-]*){0,2}(:[a-z0-9_][a-z0-9_.\-]*)?\z")]
    private static partial Regex Valid();

    public static bool TryNormalize(string? input, out string canonical)
    {
        canonical = "";
        if (string.IsNullOrWhiteSpace(input) || input.Length > 350) return false;
        var name = input.Trim().ToLowerInvariant();
        if (!Valid().IsMatch(name) || name.Contains("..")) return false;

        // The tag is whatever follows a colon in the last path segment
        var lastSlash = name.LastIndexOf('/');
        var colon = name.IndexOf(':', lastSlash + 1);
        var tag = colon < 0 ? "latest" : name[(colon + 1)..];
        var path = colon < 0 ? name : name[..colon];
        if (tag.Contains(':')) return false;

        var parts = path.Split('/');
        if (parts.Length == 3 && parts[0] == "registry.ollama.ai") parts = parts[1..];
        if (parts.Length == 2 && parts[0] == "library") parts = parts[1..];
        canonical = string.Join('/', parts) + ":" + tag;
        return true;
    }

    /// <summary>Cloud models send prompts to ollama.com, so they are never served.</summary>
    public static bool IsCloud(string canonical)
    {
        var tag = canonical[(canonical.LastIndexOf(':') + 1)..];
        return tag == "cloud" || tag.EndsWith("-cloud");
    }

    public static bool IsAllowed(string canonical, IEnumerable<string> allowed) =>
        allowed.Any(a => a == TokenConstants.AllModels || (TryNormalize(a, out var c) && c == canonical));
}
