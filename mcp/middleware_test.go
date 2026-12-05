package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// dummyHandler 返回 200 OK 并标记已调用
func dummyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})
}

func TestAuthMiddleware_ValidBasic(t *testing.T) {
	// authFn 返回 nil（模拟验证通过）-> 200
	authFn := func(r *http.Request) error {
		return nil // 模拟验证通过
	}
	h := NewAuthMiddleware(authFn, dummyHandler())
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz") // user:pass
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

func TestAuthMiddleware_InvalidBearer(t *testing.T) {
	// authFn 返回 error -> 401
	authFn := func(r *http.Request) error {
		return errUnauthorized("invalid bearer token")
	}
	h := NewAuthMiddleware(authFn, dummyHandler())
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer invalid-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to parse error body: %v", err)
	}
	if body["error"] != "invalid bearer token" {
		t.Fatalf("unexpected error message: %q", body["error"])
	}
}

func TestOriginProtectionMiddleware(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		origin     string
		fetchSite  string
		host       string
		wantStatus int
	}{
		{name: "non-browser client", method: http.MethodPost, host: "admin.example.test", wantStatus: http.StatusOK},
		{name: "same origin", method: http.MethodPost, origin: "https://admin.example.test", host: "admin.example.test", wantStatus: http.StatusOK},
		{name: "browser same origin", method: http.MethodPost, origin: "https://admin.example.test", fetchSite: "same-origin", host: "admin.example.test", wantStatus: http.StatusOK},
		{name: "cross origin post", method: http.MethodPost, origin: "https://evil.example.test", host: "admin.example.test", wantStatus: http.StatusForbidden},
		{name: "cross origin stream GET", method: http.MethodGet, origin: "https://evil.example.test", host: "admin.example.test", wantStatus: http.StatusForbidden},
		{name: "browser cross site get", method: http.MethodGet, origin: "https://evil.example.test", fetchSite: "cross-site", host: "admin.example.test", wantStatus: http.StatusForbidden},
		{name: "opaque origin", method: http.MethodPost, origin: "null", host: "admin.example.test", wantStatus: http.StatusForbidden},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := NewOriginProtectionMiddleware(dummyHandler())
			req := httptest.NewRequest(tt.method, "https://"+tt.host+"/mcp", nil)
			req.Host = tt.host
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			if tt.fetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tt.fetchSite)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
		})
	}
}

func TestAllowedOrigins(t *testing.T) {
	for _, tt := range []struct {
		name    string
		entries []string
		origins []string
		want    int
	}{
		{"empty list rejects Origin", []string{}, []string{"https://ui.example.test"}, http.StatusForbidden},
		{"empty list allows native clients", []string{}, nil, http.StatusOK},
		{"case and default port normalize", []string{"https://*.EXAMPLE.TEST"}, []string{"https://UI.example.test:443"}, http.StatusOK},
		{"scheme must match", []string{"https://*.example.test"}, []string{"http://ui.example.test"}, http.StatusForbidden},
		{"port must match", []string{"https://*.example.test"}, []string{"https://ui.example.test:8443"}, http.StatusForbidden},
		{"exact origin with a custom port", []string{"http://localhost:3000"}, []string{"http://localhost:3000"}, http.StatusOK},
		{"same origin also needs an entry", []string{"https://ui.example.test"}, []string{"https://mcp.example.test"}, http.StatusForbidden},
		{"path is invalid", []string{"https://ui.example.test"}, []string{"https://ui.example.test/"}, http.StatusForbidden},
		{"duplicate Origin is invalid", []string{"https://ui.example.test"}, []string{"https://ui.example.test", "https://ui.example.test"}, http.StatusForbidden},
	} {
		t.Run(tt.name, func(t *testing.T) {
			handler, err := withAllowedOrigins(dummyHandler(), tt.entries)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "https://mcp.example.test/mcp", nil)
			req.Header["Origin"] = tt.origins
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

func TestAllowedOriginsRejectsInvalidConfig(t *testing.T) {
	for _, entry := range []string{"", "*", "*.example.test", "https://a.*.example.test", "https://example.test/path", "https://[example.test]"} {
		t.Run(entry, func(t *testing.T) {
			if _, err := withAllowedOrigins(dummyHandler(), []string{entry}); err == nil {
				t.Fatalf("accepted invalid allowed_origins entry %q", entry)
			}
		})
	}
}

// captureAuthHandler 捕获下游收到的 context 中的 Authorization 值。
type captureAuthHandler struct {
	got string
}

func (c *captureAuthHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.got = AuthHeaderFromContext(r.Context())
	w.WriteHeader(http.StatusOK)
}

func TestAuthMiddleware_InjectsAuthHeader(t *testing.T) {
	// 设置 Authorization header -> authFn nil -> 下游通过 AuthHeaderFromContext 拿到原始值
	capture := &captureAuthHandler{}
	h := NewAuthMiddleware(nil, capture)
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer test-token-123")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if capture.got != "Bearer test-token-123" {
		t.Fatalf("expected downstream to receive 'Bearer test-token-123', got %q", capture.got)
	}
}

func TestAuthMiddleware_AuthFnNilStillInjects(t *testing.T) {
	// authFn nil + 无 Authorization header -> 下游拿到的 authHeader 为空字符串（不 panic）
	capture := &captureAuthHandler{}
	h := NewAuthMiddleware(nil, capture)
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if capture.got != "" {
		t.Fatalf("expected empty auth header, got %q", capture.got)
	}
}

func TestAuthMiddleware_AuthFnErrorDoesNotInject(t *testing.T) {
	// authFn 返回 error -> 下游不调用，不注入
	capture := &captureAuthHandler{}
	authFn := func(r *http.Request) error {
		return errUnauthorized("invalid token")
	}
	h := NewAuthMiddleware(authFn, capture)
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer invalid")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if capture.got != "" {
		t.Fatalf("expected no injection on auth failure, but downstream received %q", capture.got)
	}
}

// errUnauthorized 是测试用的简单 error
type testError string

func (e testError) Error() string { return string(e) }

func errUnauthorized(msg string) error { return testError(msg) }
