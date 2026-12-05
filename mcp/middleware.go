package mcp

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"time"

	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"
)

// AuthFunc 是 MCP 认证回调函数签名。
// 验证成功返回 nil，失败返回 error。
// pkg/cfg.SecurityConfig.VerifyHTTPRequest 满足此签名。
type AuthFunc func(r *http.Request) error

// NewOriginProtectionMiddleware 为浏览器发起的 MCP 请求启用同源保护。
// Go 标准库 CrossOriginProtection 会拒绝不可信跨站请求，同时保持无 Origin
// 的非浏览器 MCP Client 兼容。可信跨域来源如有需要应通过显式配置另行扩展，
// 不应在这里使用通配符放行。
func NewOriginProtectionMiddleware(next http.Handler) http.Handler {
	protection := http.NewCrossOriginProtection()
	protected := protection.Handler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// CrossOriginProtection 对 GET/HEAD/OPTIONS 默认放行；MCP 的 SSE/Streamable
		// HTTP GET 同样会建立长连接，因此在这里对所有方法执行严格同源检查。
		if fetchSite := r.Header.Get("Sec-Fetch-Site"); fetchSite != "" && fetchSite != "same-origin" && fetchSite != "none" {
			http.Error(w, "cross-origin MCP request is forbidden", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			parsed, err := url.Parse(origin)
			if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host != r.Host {
				http.Error(w, "cross-origin MCP request is forbidden", http.StatusForbidden)
				return
			}
		}
		protected.ServeHTTP(w, r)
	})
}

// authHeaderKey 是用于在 context 中传递原始 Authorization header 的 key。
// 通过 unexported struct 类型避免与其他包的 context key 冲突。
type authHeaderKey struct{}

// ContextWithAuthHeader 返回一个携带 Authorization header 值的子 context。
// 调用方通常是 HTTP 中间件，把客户端原始 Authorization 注入 context，
// 供下游的 MCP tool handler 透传到 outgoing HTTP 请求（如 AutoBridge 调用 gateway）。
func ContextWithAuthHeader(parent context.Context, authHeader string) context.Context {
	return context.WithValue(parent, authHeaderKey{}, authHeader)
}

// AuthHeaderFromContext 从 context 中取出 Authorization header 值。
// 若 context 中不存在则返回空字符串。
func AuthHeaderFromContext(ctx context.Context) string {
	v, _ := ctx.Value(authHeaderKey{}).(string)
	return v
}

// NewAuthMiddleware 创建 HTTP 认证中间件。
// 若 authFn 为 nil 则直接放行（无认证模式）；
// 否则在调用下游 handler 前执行认证，失败时返回 401 JSON 错误。
//
// 无论 authFn 是否 nil，本中间件都会通过 r.WithContext 把原始 Authorization
// header 注入到请求 context，使下游 AutoBridge tool handler 能透传给 gateway。
// 这样即便 SecurityConfig.Enable=false（authFn=nil），客户端携带的 Authorization
// 仍可被透传到 gateway，保证审计与鉴权链路完整。
func NewAuthMiddleware(authFn AuthFunc, next http.Handler) http.Handler {
	return newUserAuthMiddleware(func(r *http.Request) (string, error) {
		if authFn == nil {
			return "", nil
		}
		return "", authFn(r)
	}, next)
}

type verifiedUserKey struct{}

func newUserAuthMiddleware(verify func(*http.Request) (string, error), next http.Handler) http.Handler {
	// The SDK installs TokenInfo through its bearer middleware. Both Basic and
	// Bearer are already verified here. The temporary header stays inside this
	// adapter, and the original header is restored before invoking MCP.
	attachUser := sdkauth.RequireBearerToken(func(ctx context.Context, _ string, _ *http.Request) (*sdkauth.TokenInfo, error) {
		return &sdkauth.TokenInfo{UserID: ctx.Value(verifiedUserKey{}).(string)}, nil
	}, &sdkauth.RequireBearerTokenOptions{AllowMissingExpiration: true})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", AuthHeaderFromContext(r.Context()))
		next.ServeHTTP(w, r)
	}))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userID, err := verify(r)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		ctx := ContextWithAuthHeader(r.Context(), r.Header.Get("Authorization"))
		if userID == "" {
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		authenticated := r.Clone(context.WithValue(ctx, verifiedUserKey{}, userID))
		authenticated.Header.Set("Authorization", "Bearer verified")
		attachUser.ServeHTTP(w, authenticated)
	})
}

// statusRecorder 捕获响应状态码，供日志中间件使用
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

// LoggingMiddleware 是简易的 HTTP 请求日志中间件，
// 记录 method、path、status 和 duration。
func LoggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sr := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sr, r)
		log.Printf("mcp %s %s -> %d (%v)", r.Method, r.URL.Path, sr.status, time.Since(start))
	})
}
