package com.acme.catalog.controller;

import com.acme.catalog.model.Product;
import com.acme.catalog.service.ProductService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1")
public class ProductController {

    private final ProductService productService;

    public ProductController(ProductService productService) {
        this.productService = productService;
    }

    /**
     * GET /api/v1/products — paginated product listing.
     * Clean endpoint: no sensitive parameters, fixed page size cap.
     */
    @GetMapping("/products")
    public ResponseEntity<List<Product>> listProducts(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        List<Product> products = productService.list(page, Math.min(size, 100));
        return ResponseEntity.ok(products);
    }

    /**
     * GET /api/v1/products/search — free-text product search.
     *
     * SECURITY DEFECT (missing-rate-limit): this endpoint performs a
     * potentially expensive search on every call. There is no @RateLimiter
     * annotation, no Bucket4j token-bucket guard, and no filter-level
     * throttle configured for this path. Any caller — authenticated or not —
     * can issue an unbounded number of search requests per second, enabling
     * trivial resource exhaustion against the service.
     */
    @GetMapping("/products/search")
    public ResponseEntity<List<Product>> searchProducts(
            @RequestParam String query,
            @RequestParam(defaultValue = "20") int limit) {
        // No rate limit — any caller can issue unlimited search requests.
        List<Product> results = productService.search(query, Math.min(limit, 100));
        return ResponseEntity.ok(results);
    }
}
