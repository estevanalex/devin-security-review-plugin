package main

import (
	"log"
	"net/http"

	"github.com/acme/gateway/handlers"
)

func main() {
	mux := http.NewServeMux()

	mux.HandleFunc("/health", handlers.HealthHandler)
	mux.HandleFunc("/proxy", handlers.ProxyHandler)

	log.Println("gateway listening on :8080")
	if err := http.ListenAndServe(":8080", mux); err != nil {
		log.Fatalf("server exited: %v", err)
	}
}
