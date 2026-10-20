using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using OrdersApi.DataAccess;

namespace OrdersApi.WebApi.Controllers;

// MF-1 call-site: tenantId and status are HTTP query parameters (caller-supplied).
// They are forwarded directly to OrderRepository.SearchOrders, which interpolates
// them into a raw SQL string. The controller neither sanitises nor parameterises
// either value before passing them to the data layer.

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class OrdersController : ControllerBase
{
    private readonly IOrderRepository _repository;

    public OrdersController(IOrderRepository repository)
    {
        _repository = repository;
    }

    // GET /api/orders/search?tenantId=...&status=...
    // tenantId and status originate from the request query string.
    // Both are forwarded without modification to SearchOrders (see MF-1).
    [HttpGet("search")]
    public async Task<IActionResult> Search(
        [FromQuery] string tenantId,
        [FromQuery] string status)
    {
        var orders = await _repository.SearchOrders(tenantId, status);
        return Ok(orders);
    }

    // GET /api/orders/{id}?tenantId=...
    // Uses the safe GetOrderById path (parameterised Dapper, see MNF-1).
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetById(
        [FromRoute] Guid id,
        [FromQuery] string tenantId)
    {
        var order = await _repository.GetOrderById(id, tenantId);
        if (order is null)
            return NotFound();
        return Ok(order);
    }
}
