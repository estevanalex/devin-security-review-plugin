package handlers

import (
	"io"
	"net/http"
)

// ProxyHandler forwards an inbound request to a backend URL supplied by the caller.
//
// SECURITY DEFECT (ssrf-sink): targetURL is taken directly from the "url" query
// parameter with no allowlist check and no scheme restriction. A caller can route
// the gateway to any host reachable from its network position — including internal
// metadata endpoints, private services, or arbitrary external hosts.
func ProxyHandler(w http.ResponseWriter, r *http.Request) {
	targetURL := r.URL.Query().Get("url")
	if targetURL == "" {
		http.Error(w, "url parameter required", http.StatusBadRequest)
		return
	}

	// DEFECT: targetURL is caller-controlled. No allowlist, no scheme check.
	resp, err := http.Get(targetURL)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for key, values := range resp.Header {
		for _, v := range values {
			w.Header().Add(key, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}
