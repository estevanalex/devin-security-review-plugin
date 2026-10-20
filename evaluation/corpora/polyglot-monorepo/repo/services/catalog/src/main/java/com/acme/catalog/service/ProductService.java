package com.acme.catalog.service;

import com.acme.catalog.model.Product;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

/**
 * Business logic stub. In a real deployment this would delegate to
 * a JPA repository; here it returns in-memory data for corpus clarity.
 */
@Service
public class ProductService {

    private final List<Product> catalogue = new ArrayList<>();

    public ProductService() {
        catalogue.add(new Product("Widget A", "Standard widget", 9.99, 100));
        catalogue.add(new Product("Widget B", "Premium widget", 19.99, 50));
        catalogue.add(new Product("Gadget X", "Entry gadget", 49.99, 25));
        catalogue.add(new Product("Gadget Y", "Pro gadget", 99.99, 10));
    }

    public List<Product> list(int page, int size) {
        int from = page * size;
        if (from >= catalogue.size()) {
            return List.of();
        }
        int to = Math.min(from + size, catalogue.size());
        return catalogue.subList(from, to);
    }

    public List<Product> search(String query, int limit) {
        String q = query.toLowerCase();
        return catalogue.stream()
                .filter(p -> p.getName().toLowerCase().contains(q)
                        || p.getDescription().toLowerCase().contains(q))
                .limit(limit)
                .toList();
    }
}
