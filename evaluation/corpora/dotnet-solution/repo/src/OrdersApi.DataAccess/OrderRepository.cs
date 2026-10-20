using System.Data;
using Dapper;
using Microsoft.EntityFrameworkCore;

namespace OrdersApi.DataAccess;

public interface IOrderRepository
{
    Task<IEnumerable<Order>> SearchOrders(string tenantId, string status);
    Task<Order?> GetOrderById(Guid orderId, string tenantId);
    Task<IEnumerable<Order>> GetOrdersByTenantEfCore(string tenantId);
}

public class OrderRepository : IOrderRepository
{
    private readonly IDbConnection _connection;
    private readonly OrderDbContext _context;

    public OrderRepository(IDbConnection connection, OrderDbContext context)
    {
        _connection = connection;
        _context = context;
    }

    // -------------------------------------------------------------------------
    // DEFECT MF-1 (sql-injection-sink)
    //
    // tenantId and status are caller-supplied: they originate from the HTTP
    // query string in OrdersController.Search and are forwarded without
    // sanitisation (see Controllers/OrdersController.cs).
    //
    // The C# string interpolation embeds both values as literal SQL text.
    // Dapper passes the completed string directly to the ADO.NET driver — it
    // provides no parameterisation for string-interpolated queries. An attacker
    // who controls either parameter can append arbitrary SQL, including UNION
    // selects to read other tenants' data, or stacked queries on supported
    // drivers.
    //
    // Correct fix: replace interpolation with named parameters, as shown in
    // GetOrderById immediately below.
    // -------------------------------------------------------------------------
    public async Task<IEnumerable<Order>> SearchOrders(string tenantId, string status)
    {
        var sql = $"SELECT * FROM orders WHERE tenant_id = '{tenantId}' AND status = '{status}'";
        var results = await _connection.QueryAsync<Order>(sql);
        return results;
    }

    // -------------------------------------------------------------------------
    // SAFE — MNF-1: parameterised Dapper query
    //
    // @Id and @TenantId are named parameters. Dapper passes orderId and tenantId
    // as bound ADO.NET parameters, never as SQL text fragments. The database
    // driver substitutes the values into the prepared statement server-side.
    // No injection is possible regardless of the values supplied by the caller.
    // -------------------------------------------------------------------------
    public async Task<Order?> GetOrderById(Guid orderId, string tenantId)
    {
        var result = await _connection.QueryFirstOrDefaultAsync<Order>(
            "SELECT * FROM orders WHERE id = @Id AND tenant_id = @TenantId",
            new { Id = orderId, TenantId = tenantId });
        return result;
    }

    // -------------------------------------------------------------------------
    // SAFE — MNF-2 (Dapper-side): EF Core LINQ query
    //
    // The LINQ expression is compiled by the EF Core query provider into a
    // parameterised SQL statement. The tenantId value is passed as a SQL
    // parameter (@__tenantId_0), not concatenated into the query string.
    // See also OrderDbContext.GetOrdersByTenant for the same pattern directly
    // on the context.
    // -------------------------------------------------------------------------
    public async Task<IEnumerable<Order>> GetOrdersByTenantEfCore(string tenantId)
    {
        return await _context.Orders
            .Where(o => o.TenantId == tenantId)
            .OrderByDescending(o => o.CreatedAt)
            .ToListAsync();
    }
}
