using System.Security.Cryptography;
using System.Text;

namespace ManagementServer.Security;

/// <summary>
/// PBKDF2-HMAC-SHA512 with a per-user salt over HMAC-SHA512(pepper, password).
/// Format: pbkdf2-sha512$p1$iterations$salt$hash, where p1 is the pepper version.
/// </summary>
public class PasswordHasher(SecretStore secrets)
{
    public const int MinimumLength = 12;
    public const int MaximumLength = 128;
    private const int Iterations = 300_000;
    private const string Scheme = "pbkdf2-sha512";
    private const string PepperVersion = "p1";

    // Hashing is deliberately expensive, so sign-in floods must not be able to occupy every core
    private readonly SemaphoreSlim _gate = new(Math.Max(1, Environment.ProcessorCount / 2));
    private string? _dummyHash;

    public async Task<string> HashAsync(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(32);
        var hash = await DeriveAsync(password, salt, Iterations, 64);
        return string.Join('$', Scheme, PepperVersion, Iterations, Convert.ToBase64String(salt), Convert.ToBase64String(hash));
    }

    public async Task<(bool Ok, bool NeedsRehash)> VerifyAsync(string password, string stored)
    {
        var parts = stored.Split('$');
        if (parts.Length != 5 || parts[0] != Scheme || parts[1] != PepperVersion || !int.TryParse(parts[2], out var iterations)) return (false, false);
        var expected = Convert.FromBase64String(parts[4]);
        var actual = await DeriveAsync(password, Convert.FromBase64String(parts[3]), iterations, expected.Length);
        return (CryptographicOperations.FixedTimeEquals(actual, expected), iterations < Iterations);
    }

    /// <summary>Spends the same time as a real check, so response time does not reveal which names exist.</summary>
    public async Task VerifyDummyAsync(string password) =>
        await VerifyAsync(password, _dummyHash ??= await HashAsync(Guid.NewGuid().ToString()));

    public static string? Validate(string? password, string userName)
    {
        if (password is null || password.Length < MinimumLength) return $"Use at least {MinimumLength} characters.";
        if (password.Length > MaximumLength) return $"Use at most {MaximumLength} characters.";
        if (password.Distinct().Count() < 5) return "Use a less repetitive password.";
        if (password.Contains(userName, StringComparison.OrdinalIgnoreCase)) return "Don't include the username in the password.";
        return null;
    }

    private async Task<byte[]> DeriveAsync(string password, byte[] salt, int iterations, int length)
    {
        if (password.Length > MaximumLength) password = "";
        // NFC, so an accented character matches however the keyboard composed it
        var peppered = HMACSHA512.HashData(secrets.Pepper, Encoding.UTF8.GetBytes(password.Normalize(NormalizationForm.FormC)));
        await _gate.WaitAsync();
        try
        {
            return await Task.Run(() => Rfc2898DeriveBytes.Pbkdf2(peppered, salt, iterations, HashAlgorithmName.SHA512, length));
        }
        finally
        {
            _gate.Release();
        }
    }
}
