using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using OllamaManagementStudio.Shared;

namespace ManagementServer.Security;

/// <summary>oms_{key id}_{256-bit secret}. The secret is random, so a fast keyed hash is sufficient.</summary>
public static class ApiKeySecret
{
    public static (string Key, byte[] Hash) Create(Guid id, SecretStore secrets)
    {
        var secret = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        return ($"{TokenConstants.ApiKeyPrefix}{id:N}_{secret}", Hash(secret, secrets));
    }

    public static byte[] Hash(string secret, SecretStore secrets) => HMACSHA256.HashData(secrets.ApiKeyHmacKey, Encoding.UTF8.GetBytes(secret));

    public static bool TryParse(string? key, out Guid id, [NotNullWhen(true)] out string? secret)
    {
        id = default;
        secret = null;
        var start = TokenConstants.ApiKeyPrefix.Length;
        if (key is null || key.Length is < 60 or > 120 || !key.StartsWith(TokenConstants.ApiKeyPrefix, StringComparison.Ordinal) || key[start + 32] != '_') return false;
        secret = key[(start + 33)..];
        return Guid.TryParseExact(key.AsSpan(start, 32), "N", out id);
    }
}
