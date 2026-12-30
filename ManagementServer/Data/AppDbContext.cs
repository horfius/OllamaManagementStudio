using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace ManagementServer.Data;

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<User> Users => Set<User>();
    public DbSet<Session> Sessions => Set<Session>();
    public DbSet<ApiKey> ApiKeys => Set<ApiKey>();
    public DbSet<Agent> Agents => Set<Agent>();
    public DbSet<AgentGrant> Grants => Set<AgentGrant>();
    public DbSet<Command> Commands => Set<Command>();
    public DbSet<SigningKey> SigningKeys => Set<SigningKey>();
    public DbSet<RevocationEntry> Revocations => Set<RevocationEntry>();
    public DbSet<Setting> Settings => Set<Setting>();
    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();

    protected override void OnModelCreating(ModelBuilder model)
    {
        model.Entity<User>().HasIndex(u => u.NormalizedName).IsUnique();
        model.Entity<Agent>().Property(a => a.Name).UseCollation("NOCASE");
        model.Entity<Agent>().HasIndex(a => a.Name).IsUnique();
        model.Entity<AgentGrant>().HasKey(g => new { g.UserId, g.AgentId });
        model.Entity<ApiKey>().HasOne(k => k.Agent).WithMany().OnDelete(DeleteBehavior.Cascade);
        model.Entity<Command>().HasIndex(c => new { c.AgentId, c.State });
        model.Entity<AuditEvent>().HasIndex(e => e.At);
    }

    protected override void ConfigureConventions(ModelConfigurationBuilder configuration) =>
        configuration.Properties<DateTime>().HaveConversion<UtcConverter>();

    // SQLite returns DateTime values without a kind; without this they would be treated as local time
    private class UtcConverter() : ValueConverter<DateTime, DateTime>(v => v, v => DateTime.SpecifyKind(v, DateTimeKind.Utc));
}

/// <summary>Used only by "dotnet ef".</summary>
public class DesignTimeFactory : IDesignTimeDbContextFactory<AppDbContext>
{
    public AppDbContext CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<AppDbContext>().UseSqlite("Data Source=design.db").Options);
}
