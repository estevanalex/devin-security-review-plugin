using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;

namespace OrdersApi.WebApi.Middleware;

// MUST-NOT-FIND: this middleware performs correct JWT validation.
// It delegates to the JwtBearer handler, which enforces:
//   - Signature verification against the authority's JWKS endpoint
//   - Token expiry (exp) and not-before (nbf)
//   - Issuer (iss) matching Authority
//   - Audience (aud) matching the configured value
// No claims are accepted from caller-supplied headers.
// No validation step is skipped or short-circuited.

public class AuthMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<AuthMiddleware> _logger;

    public AuthMiddleware(RequestDelegate next, ILogger<AuthMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        // Re-authenticate using the JwtBearer scheme. The handler validates the
        // Bearer token from the Authorization header: signature, expiry, issuer,
        // and audience are all checked. Failure is not suppressed.
        var result = await context.AuthenticateAsync(JwtBearerDefaults.AuthenticationScheme);

        if (!result.Succeeded)
        {
            _logger.LogWarning(
                "Request to {Path} rejected: {Reason}",
                context.Request.Path,
                result.Failure?.Message ?? "unknown");

            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            await context.Response.WriteAsync("Unauthorized");
            return;
        }

        // Principal is authenticated. Pass to the next middleware.
        await _next(context);
    }
}
