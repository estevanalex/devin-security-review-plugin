using System.Data;
using System.Data.SqlClient;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using OrdersApi.DataAccess;
using OrdersApi.WebApi.Middleware;

var builder = WebApplication.CreateBuilder(args);

// Register the SQL connection. IDbConnection is injected into OrderRepository,
// which uses Dapper for both parameterised queries (safe) and string-interpolated
// queries (defect MF-1 in SearchOrders).
builder.Services.AddScoped<IDbConnection>(_ =>
    new SqlConnection(builder.Configuration.GetConnectionString("OrdersDb")));

// EF Core DbContext for the safe LINQ-based query path (MNF-2).
builder.Services.AddDbContext<OrderDbContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("OrdersDb")));

builder.Services.AddScoped<IOrderRepository, OrderRepository>();

// JWT Bearer authentication. The JwtBearer handler validates signature, expiry,
// issuer, and audience. AuthMiddleware (below) enforces the result.
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.Authority = builder.Configuration["Auth:Authority"];
        options.Audience = builder.Configuration["Auth:Audience"];
        // Default validation parameters: issuer, audience, lifetime, and signature
        // are all enforced. ValidateIssuer and ValidateAudience default to true.
    });

builder.Services.AddAuthorization();
builder.Services.AddControllers();

var app = builder.Build();

app.UseHttpsRedirection();

// Authentication and authorisation run before the application middleware.
app.UseAuthentication();
app.UseAuthorization();

// AuthMiddleware enforces that the principal is authenticated before any
// controller handles the request. See Middleware/AuthMiddleware.cs.
app.UseMiddleware<AuthMiddleware>();

app.MapControllers();

app.Run();
