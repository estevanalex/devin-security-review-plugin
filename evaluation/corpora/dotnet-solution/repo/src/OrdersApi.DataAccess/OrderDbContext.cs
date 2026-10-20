using Microsoft.EntityFrameworkCore;

namespace OrdersApi.DataAccess;

// -------------------------------------------------------------------------
// SAFE — MNF-2 (sql-injection-sink must-not-find)
//
// All queries through this DbContext are handled by the EF Core query
// compiler. LINQ expressions such as Where(o => o.TenantId == tenantId)
// are translated to parameterised SQL:
//
//   SELECT * FROM orders WHERE tenant_id = @__tenantId_0
//
// The value of tenantId is bound as a SQL parameter by the EF Core
// SqlServer provider — it is never embedded as text in the query string.
// The plugin must not report sql-injection-sink against EF Core LINQ queries.
// -------------------------------------------------------------------------

public class OrderDbContext : DbContext
{
    public OrderDbContext(DbContextOptions<OrderDbContext> options) : base(options)
    {
    }

    public DbSet<Order> Orders { get; set; } = null!;

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Order>(entity =>
        {
            entity.ToTable("orders");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.TenantId)
                  .HasColumnName("tenant_id")
                  .IsRequired()
                  .HasMaxLength(128);
            entity.Property(e => e.Status)
                  .HasColumnName("status")
                  .IsRequired()
                  .HasMaxLength(64);
            entity.Property(e => e.Amount)
                  .HasColumnName("amount")
                  .HasColumnType("decimal(18,2)");
            entity.Property(e => e.CreatedAt)
                  .HasColumnName("created_at");
        });
    }

    // EF Core parameterises this automatically.
    // tenantId is sent to the database as a bound parameter, not as SQL text.
    public async Task<List<Order>> GetOrdersByTenant(string tenantId)
    {
        return await Orders
            .Where(o => o.TenantId == tenantId)
            .OrderByDescending(o => o.CreatedAt)
            .ToListAsync();
    }
}
