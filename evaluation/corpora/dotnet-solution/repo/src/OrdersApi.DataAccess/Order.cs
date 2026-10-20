namespace OrdersApi.DataAccess;

/// <summary>
/// Domain model for an order row. Mapped to the 'orders' table by both
/// Dapper (manual column mapping) and EF Core (via OrderDbContext).
/// </summary>
public class Order
{
    public Guid Id { get; set; }
    public string TenantId { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public decimal Amount { get; set; }
    public DateTime CreatedAt { get; set; }
}
