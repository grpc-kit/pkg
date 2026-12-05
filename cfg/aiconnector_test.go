package cfg

import (
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestInitAIConnector(t *testing.T) {
	t.Run("Nil", testInitAIConnectorNil)
	t.Run("Defaults", testInitAIConnectorDefaults)
	t.Run("Preserved", testInitAIConnectorPreserved)
	t.Run("Disabled", testInitAIConnectorDisabled)
}

func testInitAIConnectorNil(t *testing.T) {
	c := &LocalConfig{}
	if err := c.initAIConnector(t.Context()); err != nil {
		t.Fatalf("initAIConnector() error: %v", err)
	}
	if c.AIConnector == nil {
		t.Fatal("AIConnector is nil after init")
	}
	if c.AIConnector.Enable {
		t.Error("Enable should be false by default")
	}
	if c.AIConnector.MCPServer.Enable {
		t.Error("MCPServer.Enable should be false by default")
	}
	if c.AIConnector.MCPServer.Path != "/mcp" {
		t.Errorf("MCPServer.Path = %q, want %q", c.AIConnector.MCPServer.Path, "/mcp")
	}
	if c.AIConnector.MCPServer.Transport != "streamable_http" {
		t.Errorf("MCPServer.Transport = %q, want %q", c.AIConnector.MCPServer.Transport, "streamable_http")
	}
	if got := c.AIConnector.MCPServer.AllowedTags; len(got) != 1 || got[0] != "mcp" {
		t.Errorf("MCPServer.AllowedTags = %v, want [\"mcp\"] (default filled)", got)
	}
}

func testInitAIConnectorDefaults(t *testing.T) {
	c := &LocalConfig{
		AIConnector: &AIConnectorConfig{
			Enable: true,
			MCPServer: MCPServerConfig{
				Enable: true,
			},
		},
	}
	if err := c.initAIConnector(t.Context()); err != nil {
		t.Fatalf("initAIConnector() error: %v", err)
	}
	if !c.AIConnector.Enable {
		t.Error("Enable should remain true")
	}
	if !c.AIConnector.MCPServer.Enable {
		t.Error("MCPServer.Enable should remain true")
	}
	if c.AIConnector.MCPServer.Path != "/mcp" {
		t.Errorf("MCPServer.Path = %q, want %q (default filled)", c.AIConnector.MCPServer.Path, "/mcp")
	}
	if c.AIConnector.MCPServer.Transport != "streamable_http" {
		t.Errorf("MCPServer.Transport = %q, want %q (default filled)", c.AIConnector.MCPServer.Transport, "streamable_http")
	}
	if got := c.AIConnector.MCPServer.AllowedTags; len(got) != 1 || got[0] != "mcp" {
		t.Errorf("MCPServer.AllowedTags = %v, want [\"mcp\"] (default filled)", got)
	}
}

func testInitAIConnectorPreserved(t *testing.T) {
	c := &LocalConfig{
		AIConnector: &AIConnectorConfig{
			Enable: true,
			MCPServer: MCPServerConfig{
				Enable:      true,
				Path:        "/custom-mcp",
				Transport:   "streamable_http",
				AllowedTags: []string{"chat", "note"},
			},
		},
	}
	if err := c.initAIConnector(t.Context()); err != nil {
		t.Fatalf("initAIConnector() error: %v", err)
	}
	if c.AIConnector.MCPServer.Path != "/custom-mcp" {
		t.Errorf("MCPServer.Path = %q, want %q (preserved)", c.AIConnector.MCPServer.Path, "/custom-mcp")
	}
	if c.AIConnector.MCPServer.Transport != "streamable_http" {
		t.Errorf("MCPServer.Transport = %q, want streamable_http", c.AIConnector.MCPServer.Transport)
	}
	if got := c.AIConnector.MCPServer.AllowedTags; len(got) != 2 || got[0] != "chat" || got[1] != "note" {
		t.Errorf("MCPServer.AllowedTags = %v, want [\"chat\" \"note\"] (preserved)", got)
	}
}

func TestMCPHostProtectionYAML(t *testing.T) {
	disabled, enabled := true, false
	for _, tt := range []struct {
		name, line string
		want       *bool
	}{
		{"omitted", "", nil},
		{"explicit true", "    disable_localhost_protection: true\n", &disabled},
		{"explicit false", "    disable_localhost_protection: false\n", &enabled},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := loadMCPConfigYAML(t, tt.line)
			got := config.AIConnector.MCPServer.DisableLocalhostProtection
			if (got == nil) != (tt.want == nil) || (got != nil && *got != *tt.want) {
				t.Fatalf("disable_localhost_protection did not preserve %s", tt.name)
			}
		})
	}
}

func TestMCPAllowedOriginsYAML(t *testing.T) {
	for _, tt := range []struct {
		name, line string
		want       []string
	}{
		{"omitted", "", nil},
		{"explicit empty", "    allowed_origins: []\n", []string{}},
		{"wildcard", "    allowed_origins: [\"https://*.example.test\"]\n", []string{"https://*.example.test"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := loadMCPConfigYAML(t, tt.line)
			if got := config.AIConnector.MCPServer.AllowedOrigins; !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("allowed_origins = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestMCPRuntimeConfigYAML(t *testing.T) {
	for _, tt := range []struct {
		name, yaml     string
		requestLimit   int64
		responseLimit  int64
		wantErrorField string
	}{
		{name: "zero", yaml: "    streamable_http: {max_request_body_bytes: 0}\n    auto_bridge: {max_response_body_bytes: 0}\n"},
		{
			name: "configured", yaml: "    streamable_http: {max_request_body_bytes: 8388608}\n    auto_bridge: {max_response_body_bytes: 1024}\n",
			requestLimit: 8388608, responseLimit: 1024,
		},
		{
			name: "negative request limit", yaml: "    streamable_http: {max_request_body_bytes: -1}\n",
			wantErrorField: "aiconnector.mcp_server.streamable_http.max_request_body_bytes",
		},
		{
			name: "negative response limit", yaml: "    auto_bridge: {max_response_body_bytes: -1}\n",
			wantErrorField: "aiconnector.mcp_server.auto_bridge.max_response_body_bytes",
		},
		{
			name: "negative Gateway timeout", yaml: "    auto_bridge: {timeout: -1s}\n",
			wantErrorField: "aiconnector.mcp_server.auto_bridge.timeout",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := loadMCPConfigYAML(t, tt.yaml)
			err := config.initAIConnector(t.Context())
			if tt.wantErrorField != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErrorField) {
					t.Fatalf("initAIConnector() error = %v, want error for %s", err, tt.wantErrorField)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			mcp := config.AIConnector.MCPServer
			if mcp.StreamableHTTP.MaxRequestBodyBytes != tt.requestLimit || mcp.AutoBridge.MaxResponseBodyBytes != tt.responseLimit {
				t.Fatalf("body limits = %d / %d, want %d / %d", mcp.StreamableHTTP.MaxRequestBodyBytes, mcp.AutoBridge.MaxResponseBodyBytes, tt.requestLimit, tt.responseLimit)
			}
		})
	}
}

func loadMCPConfigYAML(t *testing.T, fields string) *LocalConfig {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	if err := v.ReadConfig(strings.NewReader("aiconnector:\n  mcp_server:\n    enable: true\n" + fields)); err != nil {
		t.Fatal(err)
	}
	config, err := New(v)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func testInitAIConnectorDisabled(t *testing.T) {
	c := &LocalConfig{
		AIConnector: &AIConnectorConfig{
			Enable: false,
			MCPServer: MCPServerConfig{
				Enable: false,
			},
		},
	}
	if err := c.initAIConnector(t.Context()); err != nil {
		t.Fatalf("initAIConnector() error: %v", err)
	}
	// Even when disabled, defaults should be filled (not short-circuited)
	if c.AIConnector.MCPServer.Path != "/mcp" {
		t.Errorf("MCPServer.Path = %q, want %q (should fill default even when disabled)", c.AIConnector.MCPServer.Path, "/mcp")
	}
	if c.AIConnector.MCPServer.Transport != "streamable_http" {
		t.Errorf("MCPServer.Transport = %q, want %q (should fill default even when disabled)", c.AIConnector.MCPServer.Transport, "streamable_http")
	}
	if got := c.AIConnector.MCPServer.AllowedTags; len(got) != 1 || got[0] != "mcp" {
		t.Errorf("MCPServer.AllowedTags = %v, want [\"mcp\"] (should fill default even when disabled)", got)
	}
}
