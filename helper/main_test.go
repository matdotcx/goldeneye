package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHandler(t *testing.T) {
	page := []byte("<!doctype html><title>Goldeneye</title>")
	h := handler(page, 8642)
	cases := []struct {
		name, method, host, path string
		status                   int
	}{
		{"the page", "GET", "localhost:8642", "/", 200},
		{"head", "HEAD", "localhost:8642", "/", 200},
		{"other path", "GET", "localhost:8642", "/vault.json", 404},
		{"path traversal", "GET", "localhost:8642", "/../main.go", 404},
		{"query string", "GET", "localhost:8642", "/?x=1", 404},
		{"post", "POST", "localhost:8642", "/", 405},
		{"address redirects to the name", "GET", "127.0.0.1:8642", "/", 302},
		{"ipv6 address redirects to the name", "GET", "[::1]:8642", "/", 302},
		{"dns rebinding", "GET", "evil.example:8642", "/", 403},
		{"wrong port in host", "GET", "localhost:9999", "/", 403},
		{"no port", "GET", "localhost", "/", 403},
	}
	for _, c := range cases {
		req := httptest.NewRequest(c.method, "http://"+c.host+c.path, nil)
		req.Host = c.host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != c.status {
			t.Errorf("%s: status %d, want %d", c.name, rec.Code, c.status)
		}
		if c.status == 200 && c.method == "GET" && rec.Body.String() != string(page) {
			t.Errorf("%s: wrong body", c.name)
		}
		if c.status != 200 && strings.Contains(rec.Body.String(), "Goldeneye") {
			t.Errorf("%s: page leaked on a refused request", c.name)
		}
		if c.status == 302 && rec.Header().Get("Location") != "http://localhost:8642/" {
			t.Errorf("%s: redirect to %q", c.name, rec.Header().Get("Location"))
		}
		for k, v := range map[string]string{
			"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
			"Content-Security-Policy": "frame-ancestors 'none'", "Referrer-Policy": "no-referrer",
		} {
			if rec.Header().Get(k) != v {
				t.Errorf("%s: header %s = %q", c.name, k, rec.Header().Get(k))
			}
		}
	}
}

func TestListenIsLoopbackOnly(t *testing.T) {
	ls, port, err := listen(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range ls {
		defer l.Close()
		host := l.Addr().String()
		if !strings.HasPrefix(host, "127.0.0.1:") && !strings.HasPrefix(host, "[::1]:") {
			t.Errorf("listening on %s", host)
		}
	}
	if port == 0 {
		t.Error("no port chosen")
	}
	srv := &http.Server{Handler: handler([]byte("x"), port)}
	// Serve every listener: "localhost" may resolve to either address family.
	for _, l := range ls {
		go srv.Serve(l)
	}
	defer srv.Close()
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get("http://localhost:" + strconv.Itoa(port) + "/")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Errorf("status %d", resp.StatusCode)
	}
}

func TestPortHeldOnIPv6OnlyIsRefused(t *testing.T) {
	if !hasIPv6Loopback() {
		t.Skip("this computer has no IPv6 loopback")
	}
	// Another program holds [::1]:P and leaves 127.0.0.1:P free.
	squatter, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer squatter.Close()
	port := squatter.Addr().(*net.TCPAddr).Port
	ls, _, err := listen(port)
	if err == nil {
		for _, l := range ls {
			l.Close()
		}
		t.Fatalf("listen(%d) succeeded with [::1]:%d held by another program", port, port)
	}
	// And the IPv4 side was let go again, not left half open.
	l4, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatalf("127.0.0.1:%d was left bound: %v", port, err)
	}
	l4.Close()
	// Asking for any port still works and holds both addresses.
	ls, chosen, err := listen(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range ls {
		l.Close()
	}
	if len(ls) != 2 || chosen == port {
		t.Errorf("fallback gave %d listeners on port %d", len(ls), chosen)
	}
}
