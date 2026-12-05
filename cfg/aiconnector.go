package cfg

import (
	"context"
	"errors"
	"time"
)

// AIConnectorConfig 智能连接配置
// 一期仅包含 MCP Server 配置；LLM Client 配置将在第二阶段添加
type AIConnectorConfig struct {
	// 是否启用智能连接（默认 false）
	Enable bool `mapstructure:"enable"`

	// MCP Server 配置
	MCPServer MCPServerConfig `mapstructure:"mcp_server"`
}

// MCPServerConfig MCP 服务端配置
type MCPServerConfig struct {
	// 是否启用 MCP 服务端（默认 false）
	Enable bool `mapstructure:"enable"`

	// MCP 服务端点路径（默认 "/mcp"）
	Path string `mapstructure:"path"`

	// 传输协议（默认 streamable_http）
	Transport string `mapstructure:"transport"`

	// 省略时使用 true，显式 false 启用 SDK 回环 Host 检查。
	DisableLocalhostProtection *bool `mapstructure:"disable_localhost_protection"`

	// 省略时沿用同源保护。显式配置后按白名单校验 Origin。
	AllowedOrigins []string `mapstructure:"allowed_origins"`

	// AllowedTags 控制 AutoBridge 仅暴露 tags 命中此白名单的 gRPC 方法为 MCP tool。
	// 匹配语义：operation 的 tags 列表中只要有一个值出现在 AllowedTags 中即命中（OR 语义）。
	// 默认值 ["mcp"]：仅暴露 openapiv2.yaml 中标注了 tags: [..., "mcp"] 的方法（最小暴露原则）。
	// 如需暴露其他 tag 的方法，需在此显式追加，例如 allowed_tags: ["mcp", "chat"]。
	// 注意：未设 tags 或未命中白名单的方法不会被暴露。
	AllowedTags []string `mapstructure:"allowed_tags"`

	StreamableHTTP MCPStreamableHTTPConfig `mapstructure:"streamable_http"`
	AutoBridge     MCPAutoBridgeConfig     `mapstructure:"auto_bridge"`
}

// MCPStreamableHTTPConfig controls the MCP HTTP transport.
type MCPStreamableHTTPConfig struct {
	JSONResponse bool `mapstructure:"json_response"`
	// Zero uses the SDK default limit of 4 MiB.
	MaxRequestBodyBytes int64 `mapstructure:"max_request_body_bytes"`
}

// MCPAutoBridgeConfig controls MCP calls forwarded to the Gateway.
type MCPAutoBridgeConfig struct {
	Enabled *bool         `mapstructure:"enabled"`
	Timeout time.Duration `mapstructure:"timeout"`
	// Zero preserves the existing behavior of reading the full response.
	MaxResponseBodyBytes int64 `mapstructure:"max_response_body_bytes"`
}

func (c MCPAutoBridgeConfig) enabled() bool {
	return c.Enabled == nil || *c.Enabled
}

func (c MCPAutoBridgeConfig) timeout() time.Duration {
	if c.Timeout == 0 {
		return 30 * time.Second
	}
	return c.Timeout
}

// DefaultAIConnectorConfig 返回 AIConnectorConfig 默认值
func DefaultAIConnectorConfig() *AIConnectorConfig {
	return &AIConnectorConfig{
		Enable: false,
		MCPServer: MCPServerConfig{
			Enable:      false,
			Path:        "/mcp",
			Transport:   "streamable_http",
			AllowedTags: []string{"mcp"},
		},
	}
}

// initAIConnector 初始化智能连接配置
// 放在 Init 链最后，因为智能连接可能需要引用其他子系统配置
func (c *LocalConfig) initAIConnector(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if c.AIConnector == nil {
		c.AIConnector = DefaultAIConnectorConfig()
		return nil
	}

	// 填充 MCP Server 默认值（即使 Enable=false 也填充，后续 handler 挂载需要读取）
	mcp := &c.AIConnector.MCPServer
	if mcp.Path == "" {
		mcp.Path = "/mcp"
	}
	if mcp.Transport == "" {
		mcp.Transport = "streamable_http"
	}
	if len(mcp.AllowedTags) == 0 {
		mcp.AllowedTags = []string{"mcp"}
	}
	if mcp.StreamableHTTP.MaxRequestBodyBytes < 0 {
		return errors.New("aiconnector.mcp_server.streamable_http.max_request_body_bytes must be non-negative")
	}
	if mcp.AutoBridge.MaxResponseBodyBytes < 0 {
		return errors.New("aiconnector.mcp_server.auto_bridge.max_response_body_bytes must be non-negative")
	}
	if mcp.AutoBridge.Timeout < 0 {
		return errors.New("aiconnector.mcp_server.auto_bridge.timeout must be non-negative")
	}

	// 注意：MCP Server 的名称和版本使用 pkg/vars/base.go 中的
	// vars.Appname 和 vars.ReleaseVersion，无需在此处初始化
	// 注意：MCP 认证复用 SecurityConfig.Authentication / Authorization，
	// 不在 AIConnectorConfig 中配置，无需在此处初始化

	// LLM Client 初始化推迟到第二阶段

	return nil
}
