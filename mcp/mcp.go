package mcp

import (
	"fmt"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/grpc-kit/pkg/vars"
)

// Server 封装 MCP 服务端及其 HTTP 处理器。
type Server struct {
	mcpServer *mcp.Server
	handler   http.Handler
}

// ServerOptions 配置 Streamable HTTP 处理器。
type ServerOptions struct {
	// DisableLocalhostProtection 默认值为 true。显式设为 false 时，SDK 检查回环连接请求的 Host。
	DisableLocalhostProtection *bool
	// AllowedOrigins 为 nil 时使用默认同源策略。显式配置时改用来源白名单，
	// 空白名单会拒绝携带 Origin 请求头的请求。
	AllowedOrigins []string
	// Authenticate 验证实际的 MCP 请求，CORS 预检由来源白名单中间件处理。
	Authenticate AuthFunc
	// AuthenticateUser 验证请求并返回稳定的用户标识，设置后优先于 Authenticate。
	// 空标识表示匿名访问。
	AuthenticateUser func(*http.Request) (string, error)
	// JSONResponse 为 true 时，普通 POST 请求返回 JSON。订阅响应继续使用 SSE。
	JSONResponse bool
	// MaxRequestBodyBytes 指定 MCP 请求体大小上限（字节），0 表示使用 SDK 默认值。
	MaxRequestBodyBytes int64
}

// NewServer 使用默认选项创建 MCP 服务端。
// 若 enable 为 false，返回 nil, nil。
func NewServer(enable bool, transport string) (*Server, error) {
	return NewServerWithOptions(enable, transport, ServerOptions{})
}

// NewServerWithOptions 使用指定的 Streamable HTTP 选项创建 MCP 服务端。
func NewServerWithOptions(enable bool, transport string, options ServerOptions) (*Server, error) {
	if !enable {
		return nil, nil
	}
	if transport != "streamable_http" {
		return nil, fmt.Errorf("unsupported MCP transport %q, use streamable_http", transport)
	}
	if options.MaxRequestBodyBytes < 0 {
		return nil, fmt.Errorf("MCP max request body bytes must be non-negative")
	}

	// 获取服务版本信息，ReleaseVersion 默认为 "0.0.0"。
	v := vars.GetVersion()

	// 构造 SDK 使用的服务标识，应用名称允许为空。
	impl := &mcp.Implementation{
		Name:    v.Appname,
		Version: v.ReleaseVersion,
	}

	// 使用 SDK 的默认选项创建 MCP 服务端。
	mcpServer := mcp.NewServer(impl, nil)

	// 两个 HTTP 处理器共享同一个 MCP 服务端实例。
	getServer := func(_ *http.Request) *mcp.Server {
		return mcpServer
	}

	disableLocalhostProtection := true
	if options.DisableLocalhostProtection != nil {
		disableLocalhostProtection = *options.DisableLocalhostProtection
	}
	transportOptions := mcp.StreamableHTTPOptions{
		DisableLocalhostProtection: disableLocalhostProtection,
		MaxRequestBodyBytes:        options.MaxRequestBodyBytes,
		JSONResponse:               options.JSONResponse,
	}
	legacy := mcp.NewStreamableHTTPHandler(getServer, &transportOptions)
	statelessOptions := transportOptions
	statelessOptions.Stateless = true
	statelessOptions.PropagateRequestCancellation = true
	stateless := mcp.NewStreamableHTTPHandler(getServer, &statelessOptions)
	var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 新版协议的每个 HTTP 请求都携带日期格式的协议版本。
		if version := r.Header.Get("MCP-Protocol-Version"); version >= "2026-07-28" {
			if _, err := time.Parse(time.DateOnly, version); err != nil {
				http.Error(w, "invalid MCP-Protocol-Version", http.StatusBadRequest)
				return
			}
			stateless.ServeHTTP(w, r)
			return
		}
		legacy.ServeHTTP(w, r)
	})
	// 默认同源检查在身份验证之后执行。显式配置的来源白名单在身份验证之前处理 CORS 预检。
	if options.AllowedOrigins == nil {
		handler = NewOriginProtectionMiddleware(handler)
	}
	if options.AuthenticateUser != nil {
		handler = newUserAuthMiddleware(options.AuthenticateUser, handler)
	} else if options.Authenticate != nil {
		handler = NewAuthMiddleware(options.Authenticate, handler)
	}
	handler, err := withAllowedOrigins(handler, options.AllowedOrigins)
	if err != nil {
		return nil, err
	}

	return &Server{
		mcpServer: mcpServer,
		handler:   handler,
	}, nil
}

// Handler 返回 MCP 服务端的 HTTP 处理器。
func (s *Server) Handler() http.Handler {
	return s.handler
}

// MCPServer 返回底层 MCP 服务端实例，用于注册工具、资源和提示词。
func (s *Server) MCPServer() *mcp.Server {
	return s.mcpServer
}

// Close 逐个关闭 MCP 服务端的活跃会话。遇到错误时仍继续关闭其余会话，最终返回首个错误。
// 对应的 HTTP 响应流会随会话关闭而结束。
func (s *Server) Close() error {
	if s == nil || s.mcpServer == nil {
		return nil
	}

	var firstErr error
	for session := range s.mcpServer.Sessions() {
		if err := session.Close(); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}
