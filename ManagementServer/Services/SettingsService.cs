using ManagementServer.Data;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;

namespace ManagementServer.Services;

public class SettingsService(IDbContextFactory<AppDbContext> factory, IDataProtectionProvider protection)
{
    private readonly IDataProtector _protector = protection.CreateProtector("settings.v1");

    public async Task<string?> GetAsync(string key)
    {
        await using var db = await factory.CreateDbContextAsync();
        return (await db.Settings.FindAsync(key))?.Value;
    }

    public async Task SetAsync(string key, string? value)
    {
        await using var db = await factory.CreateDbContextAsync();
        var setting = await db.Settings.FindAsync(key);
        if (value is null)
        {
            if (setting is not null) db.Settings.Remove(setting);
        }
        else if (setting is null) db.Settings.Add(new Setting { Key = key, Value = value });
        else setting.Value = value;
        await db.SaveChangesAsync();
    }

    public async Task<string?> GetSecretAsync(string key) => await GetAsync(key) is { } value ? _protector.Unprotect(value) : null;

    public Task SetSecretAsync(string key, string? value) => SetAsync(key, value is null ? null : _protector.Protect(value));
}
