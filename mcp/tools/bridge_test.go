package tools

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/grpc-kit/pkg/admin/openapiconfig"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/genproto/googleapis/api/serviceconfig"

	mcpserver "github.com/grpc-kit/pkg/mcp"

	options "github.com/grpc-ecosystem/grpc-gateway/v2/protoc-gen-openapiv2/options"
)

// === 单元测试：辅助函数 ===

func TestToSnakeCase(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"User", "user"},
		{"UserService", "user_service"},
		{"OneopsNetdev", "oneops_netdev"},
		{"DeleteSwitchAdminUser", "delete_switch_admin_user"},
		{"ID", "id"},
		{"HTTPS", "https"},
		{"MyHTTPSService", "my_httpsservice"}, // 连续大写会粘合，符合预期
	}
	for _, tc := range tests {
		got := toSnakeCase(tc.in)
		if got != tc.want {
			t.Errorf("toSnakeCase(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseSelector(t *testing.T) {
	tests := []struct {
		in          string
		wantService string
		wantMethod  string
	}{
		// 7 段：grpc_kit.api.known.admin.v1.KnownAdmin.CreateAuthLogin
		{"grpc_kit.api.known.admin.v1.KnownAdmin.CreateAuthLogin", "KnownAdmin", "CreateAuthLogin"},
		// 6 段：package.api.test.v1.Service.Method
		{"grpc_kit.api.test.v1.TestService.GetItem", "TestService", "GetItem"},
		{"default.api.oneops.netdev.v1.OneopsNetdev.DeleteSwitchAdminUser", "OneopsNetdev", "DeleteSwitchAdminUser"},
		{"", "", ""},
		{"short", "", ""},
		{"a.b.c.d.e", "", ""}, // 5 段，不足
	}
	for _, tc := range tests {
		gotSvc, gotMth := parseSelector(tc.in)
		if gotSvc != tc.wantService || gotMth != tc.wantMethod {
			t.Errorf("parseSelector(%q) = (%q, %q), want (%q, %q)",
				tc.in, gotSvc, gotMth, tc.wantService, tc.wantMethod)
		}
	}
}

func TestHttpRuleMethodAndPath(t *testing.T) {
	tests := []struct {
		name       string
		rule       *annotations.HttpRule
		wantMethod string
		wantPath   string
	}{
		{"nil", nil, "", ""},
		{"GET", &annotations.HttpRule{Pattern: &annotations.HttpRule_Get{Get: "/v1/items"}}, "GET", "/v1/items"},
		{"POST", &annotations.HttpRule{Pattern: &annotations.HttpRule_Post{Post: "/v1/items"}}, "POST", "/v1/items"},
		{"PUT", &annotations.HttpRule{Pattern: &annotations.HttpRule_Put{Put: "/v1/items/{id}"}}, "PUT", "/v1/items/{id}"},
		{"DELETE", &annotations.HttpRule{Pattern: &annotations.HttpRule_Delete{Delete: "/v1/items/{id}"}}, "DELETE", "/v1/items/{id}"},
		{"PATCH", &annotations.HttpRule{Pattern: &annotations.HttpRule_Patch{Patch: "/v1/items/{id}"}}, "PATCH", "/v1/items/{id}"},
		{"Custom", &annotations.HttpRule{Pattern: &annotations.HttpRule_Custom{Custom: &annotations.CustomHttpPattern{Kind: "QUERY", Path: "/v1/search"}}}, "QUERY", "/v1/search"},
		{"empty", &annotations.HttpRule{}, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotM, gotP := httpRuleMethodAndPath(tc.rule)
			if gotM != tc.wantMethod || gotP != tc.wantPath {
				t.Errorf("got (%q, %q), want (%q, %q)", gotM, gotP, tc.wantMethod, tc.wantPath)
			}
		})
	}
}

func TestFormatDescription(t *testing.T) {
	tests := []struct {
		name string
		tags []string
		desc string
		want string
	}{
		{"empty", nil, "no tags here", "no tags here"},
		{"with_tags", []string{"user", "list"}, "list users", "[user, list] list users"},
		{"tags_only", []string{"admin"}, "", "[admin]"},
		{"empty_desc_with_tags", []string{"x", "y"}, " ", "[x, y]  "}, // 描述非空时空格保留
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := formatDescription(tc.tags, tc.desc)
			if got != tc.want {
				t.Errorf("formatDescription(%v, %q) = %q, want %q", tc.tags, tc.desc, got, tc.want)
			}
		})
	}
}

func TestBuildToolAnnotations(t *testing.T) {
	tests := []struct {
		name             string
		method           string
		wantReadOnly     bool
		wantIdempotent   bool
		wantDestructive  *bool // nil = 期望 DestructiveHint 为 nil; 非 nil = 期望值
		wantOpenWorldNil bool  // true = 期望 OpenWorldHint 为 nil
	}{
		{"GET", "GET", true, true, ptrBool(false), true},
		{"HEAD", "HEAD", true, true, ptrBool(false), true},
		{"OPTIONS", "OPTIONS", true, true, ptrBool(false), true},
		{"PUT", "PUT", false, true, ptrBool(false), true},
		{"DELETE", "DELETE", false, true, ptrBool(true), true},
		{"POST", "POST", false, false, ptrBool(false), true},
		{"PATCH", "PATCH", false, false, ptrBool(false), true},
		{"lowercase_get", "get", true, true, ptrBool(false), true}, // 大小写不敏感
		{"custom_QUERY", "QUERY", false, false, ptrBool(false), true},
		{"empty", "", false, false, ptrBool(false), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := buildToolAnnotations(tc.method)
			if got == nil {
				t.Fatal("buildToolAnnotations returned nil")
			}
			if got.ReadOnlyHint != tc.wantReadOnly {
				t.Errorf("ReadOnlyHint = %v, want %v", got.ReadOnlyHint, tc.wantReadOnly)
			}
			if got.IdempotentHint != tc.wantIdempotent {
				t.Errorf("IdempotentHint = %v, want %v", got.IdempotentHint, tc.wantIdempotent)
			}
			// DestructiveHint 是 *bool，需 nil 检查
			if tc.wantDestructive == nil {
				if got.DestructiveHint != nil {
					t.Errorf("DestructiveHint = %v, want nil", *got.DestructiveHint)
				}
			} else {
				if got.DestructiveHint == nil {
					t.Errorf("DestructiveHint = nil, want %v", *tc.wantDestructive)
				} else if *got.DestructiveHint != *tc.wantDestructive {
					t.Errorf("DestructiveHint = %v, want %v", *got.DestructiveHint, *tc.wantDestructive)
				}
			}
			// OpenWorldHint 应始终为 nil
			if tc.wantOpenWorldNil && got.OpenWorldHint != nil {
				t.Errorf("OpenWorldHint = %v, want nil", *got.OpenWorldHint)
			}
		})
	}
}

func TestBuildInputSchema(t *testing.T) {
	tests := []struct {
		tmpl      string
		wantProps bool
		wantName  string
	}{
		{"/v1/items", false, ""},
		{"/v1/items/{id}", true, "id"},
		{"/v1/models/{model.id}", true, "model.id"},
		{"/v1/{a}/{b}/items/{a}", true, "a"}, // 去重
	}
	for _, tc := range tests {
		got := buildInputSchema(tc.tmpl)
		// buildInputSchema 返回 map[string]any
		if got["type"] != "object" {
			t.Errorf("expected type=object, got %v", got["type"])
		}
		if !tc.wantProps {
			if got["properties"] != nil {
				t.Errorf("expected no properties for %q, got %v", tc.tmpl, got["properties"])
			}
			continue
		}
		// 内部嵌套 map 是 map[string]map[string]string
		rawProps, ok := got["properties"].(map[string]map[string]string)
		if !ok {
			t.Fatalf("expected properties map[string]map[string]string, got %T", got["properties"])
		}
		if tc.wantName != "" {
			if _, exists := rawProps[tc.wantName]; !exists {
				t.Errorf("expected property %q in %v", tc.wantName, rawProps)
			}
		}
	}
}

func TestSubstitutePathParams(t *testing.T) {
	tests := []struct {
		name        string
		tmpl        string
		args        map[string]json.RawMessage
		wantPath    string
		wantMissing string
	}{
		{
			name:        "string params (regression)",
			tmpl:        "/v1/{id}/users/{name}",
			args:        map[string]json.RawMessage{"id": json.RawMessage(`"123"`), "name": json.RawMessage(`"alice"`)},
			wantPath:    "/v1/123/users/alice",
			wantMissing: "",
		},
		{
			name:        "integer param",
			tmpl:        "/api/backup/upload/config/{host}/{timepoint}",
			args:        map[string]json.RawMessage{"host": json.RawMessage(`"192.168.17.252"`), "timepoint": json.RawMessage(`1784787173`)},
			wantPath:    "/api/backup/upload/config/192.168.17.252/1784787173",
			wantMissing: "",
		},
		{
			name:        "int64 max (no precision loss)",
			tmpl:        "/v1/{id}",
			args:        map[string]json.RawMessage{"id": json.RawMessage(`9223372036854775807`)},
			wantPath:    "/v1/9223372036854775807",
			wantMissing: "",
		},
		{
			name:        "boolean true",
			tmpl:        "/v1/{enabled}",
			args:        map[string]json.RawMessage{"enabled": json.RawMessage(`true`)},
			wantPath:    "/v1/true",
			wantMissing: "",
		},
		{
			name:        "boolean false (not treated as missing)",
			tmpl:        "/v1/{enabled}",
			args:        map[string]json.RawMessage{"enabled": json.RawMessage(`false`)},
			wantPath:    "/v1/false",
			wantMissing: "",
		},
		{
			name:        "float number",
			tmpl:        "/v1/{ratio}",
			args:        map[string]json.RawMessage{"ratio": json.RawMessage(`1.5`)},
			wantPath:    "/v1/1.5",
			wantMissing: "",
		},
		{
			name:        "null value treated as missing",
			tmpl:        "/v1/{id}",
			args:        map[string]json.RawMessage{"id": json.RawMessage(`null`)},
			wantPath:    "",
			wantMissing: "id",
		},
		{
			name:        "missing param",
			tmpl:        "/v1/{id}",
			args:        map[string]json.RawMessage{},
			wantPath:    "",
			wantMissing: "id",
		},
		{
			name:        "empty string treated as missing",
			tmpl:        "/v1/{id}",
			args:        map[string]json.RawMessage{"id": json.RawMessage(`""`)},
			wantPath:    "",
			wantMissing: "id",
		},
		{
			name:        "nested field path",
			tmpl:        "/api/models/{model.id}",
			args:        map[string]json.RawMessage{"model.id": json.RawMessage(`"team-gemma"`)},
			wantPath:    "/api/models/team-gemma",
			wantMissing: "",
		},
		{
			name:        "nested field path missing",
			tmpl:        "/api/models/{model.id}",
			args:        map[string]json.RawMessage{},
			wantPath:    "",
			wantMissing: "model.id",
		},
		{
			name:        "nested field path null",
			tmpl:        "/api/models/{model.id}",
			args:        map[string]json.RawMessage{"model.id": json.RawMessage(`null`)},
			wantPath:    "",
			wantMissing: "model.id",
		},
		{
			name:        "nested field path empty",
			tmpl:        "/api/models/{model.id}",
			args:        map[string]json.RawMessage{"model.id": json.RawMessage(`""`)},
			wantPath:    "",
			wantMissing: "model.id",
		},
		{
			name: "simple and nested parameters",
			tmpl: "/v1/{parent.id}/children/{id}",
			args: map[string]json.RawMessage{
				"parent.id": json.RawMessage(`"parent-1"`),
				"id":        json.RawMessage(`"child-1"`),
			},
			wantPath:    "/v1/parent-1/children/child-1",
			wantMissing: "",
		},
		{
			name:        "first missing parameter",
			tmpl:        "/v1/{parent.id}/children/{id}",
			args:        map[string]json.RawMessage{},
			wantPath:    "",
			wantMissing: "parent.id",
		},
		{
			name:        "path segment is escaped",
			tmpl:        "/v1/models/{model.id}",
			args:        map[string]json.RawMessage{"model.id": json.RawMessage(`"team/gemma 100%"`)},
			wantPath:    "/v1/models/team%2Fgemma%20100%25",
			wantMissing: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, missing := substitutePathParams(tt.tmpl, tt.args)
			if missing != tt.wantMissing {
				t.Errorf("missing=%q, want %q", missing, tt.wantMissing)
			}
			if got != tt.wantPath {
				t.Errorf("path=%q, want %q", got, tt.wantPath)
			}
		})
	}
}

func TestResourcePathSubstitution(t *testing.T) {
	for _, test := range []struct {
		name, template, field, value, path string
	}{
		{"whitelist", "/api/admin/{name=whitelists/*}", "name", "whitelists/292", "/api/admin/whitelists/292"},
		{"nested field", "/api/admin/{login_whitelist.name=whitelists/*}", "login_whitelist.name", "whitelists/292", "/api/admin/whitelists/292"},
		{"parent", "/api/admin/logs/{parent=types/*}/rules", "parent", "types/os", "/api/admin/logs/types/os/rules"},
		{"nested resource", "/api/admin/logs/{name=types/*/rules/*}", "name", "types/os/rules/12", "/api/admin/logs/types/os/rules/12"},
		{"reserved chars", "/v1/{name=projects/*}", "name", "projects/a ?#%", "/v1/projects/a%20%3F%23%25"},
		{"verb", "/v1/{name=projects/*}:archive", "name", "projects/test", "/v1/projects/test:archive"},
		{"multi segment", "/v1/{name=projects/*/files/**}", "name", "projects/test/files/a/b", "/v1/projects/test/files/a/b"},
		{"single star", "/v1/{id=*}", "id", "abc", "/v1/abc"},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, _ := json.Marshal(test.value)
			args := map[string]json.RawMessage{test.field: raw}
			path, missing := substitutePathParams(test.template, args)
			if missing != "" || path != test.path {
				t.Fatalf("path=%q missing=%q, want %q", path, missing, test.path)
			}
			if _, ok := pathParamNames(test.template)[test.field]; !ok {
				t.Fatal("resource field missing from path classification")
			}
			requireContains(t, buildInputSchema(test.template), test.field, true)
		})
	}
}

func TestResourcePathRejectsInvalidNames(t *testing.T) {
	for _, value := range []string{"", "292", "login_whitelists/292", "/whitelists/292", "whitelists/", "whitelists/292/extra", "whitelists/..", "whitelists/.", "whitelists//292", "whitelists/../logs/types"} {
		t.Run(value, func(t *testing.T) {
			raw, _ := json.Marshal(value)
			path, missing := substitutePathParams("/api/admin/{name=whitelists/*}", map[string]json.RawMessage{"name": raw})
			if path != "" || missing != "name" {
				t.Fatalf("invalid resource reached HTTP routing: path=%q missing=%q", path, missing)
			}
		})
	}
}

func TestPathParamNames(t *testing.T) {
	got := pathParamNames("/v1/{parent.id}/children/{id}/{credential.uuid}")
	for _, name := range []string{"parent.id", "id", "credential.uuid"} {
		if _, ok := got[name]; !ok {
			t.Errorf("pathParamNames missing %q: %v", name, got)
		}
	}
	if len(got) != 3 {
		t.Errorf("pathParamNames = %v, want exactly 3 entries", got)
	}
}

func TestBridgeHandlerNestedPathParamMissing(t *testing.T) {
	transport := &countingErrorTransport{}
	client := &http.Client{Transport: transport}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	for _, arguments := range []json.RawMessage{
		json.RawMessage(`{}`),
		json.RawMessage(`{"model.id":null}`),
		json.RawMessage(`{"model.id":""}`),
	} {
		result, err := bridgeHandler(
			context.Background(),
			&mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Arguments: arguments}},
			client,
			"http://gateway.test",
			"PUT",
			"/api/models/{model.id}",
			"*",
			nil,
			logger,
			0,
		)
		if err != nil {
			t.Fatalf("bridgeHandler(%s): %v", arguments, err)
		}
		if !result.IsError {
			t.Fatalf("bridgeHandler(%s) should return an error result", arguments)
		}
		textContent, ok := result.Content[0].(*mcp.TextContent)
		if !ok || !strings.Contains(textContent.Text, "missing path parameter: model.id") {
			t.Errorf("bridgeHandler(%s) error = %v", arguments, result.Content)
		}
	}
	if transport.calls != 0 {
		t.Errorf("gateway transport called %d times for missing path parameters", transport.calls)
	}
}

func TestBridgeHandlerLimitsGatewayErrorBody(t *testing.T) {
	const limit = 16
	const payload = "upstream error details exceed the limit"
	body := strings.NewReader(payload)
	client := &http.Client{Transport: bridgeRoundTripperFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusInternalServerError,
			Body:          io.NopCloser(body),
			ContentLength: -1,
		}, nil
	})}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	request := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Arguments: []byte("{}")}}
	result, err := bridgeHandler(t.Context(), request, client, "http://gateway.test", http.MethodGet, "/api/items", "", nil, logger, limit)
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError || len(result.Content) != 1 {
		t.Fatalf("expected one tool error, got %+v", result)
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok || text.Text != `{"error":"gateway response body exceeds 16 bytes"}` {
		t.Fatalf("unexpected error content: %+v", result.Content[0])
	}
	if read := len(payload) - body.Len(); read != limit+1 {
		t.Fatalf("Gateway response read %d bytes, want %d", read, limit+1)
	}
}

type countingErrorTransport struct {
	calls int
}

func (t *countingErrorTransport) RoundTrip(*http.Request) (*http.Response, error) {
	t.calls++
	return nil, errors.New("unexpected gateway request")
}

func TestRawToString(t *testing.T) {
	tests := []struct {
		name string
		raw  json.RawMessage
		want string
	}{
		{"string", json.RawMessage(`"hello"`), "hello"},
		{"empty string", json.RawMessage(`""`), ""},
		{"integer", json.RawMessage(`42`), "42"},
		{"int64 max", json.RawMessage(`9223372036854775807`), "9223372036854775807"},
		{"float", json.RawMessage(`3.14`), "3.14"},
		{"bool true", json.RawMessage(`true`), "true"},
		{"bool false", json.RawMessage(`false`), "false"},
		{"null", json.RawMessage(`null`), ""},
		{"empty raw", json.RawMessage(``), ""},
		{"object (unrecognized)", json.RawMessage(`{}`), ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := rawToString(tt.raw)
			if got != tt.want {
				t.Errorf("rawToString(%s) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

func TestSanitizePathSuffix(t *testing.T) {
	tests := []struct {
		tmpl   string
		method string
		want   string
	}{
		{"/v1/auth/login", "POST", "login"},
		{"/v1/items/{id}", "GET", "items"},
		{"/{a}", "GET", "get"},     // 全是参数时用 method
		{"/v1/foo/", "GET", "foo"}, // 末尾 / 忽略
	}
	for _, tc := range tests {
		got := sanitizePathSuffix(tc.tmpl, tc.method)
		if got != tc.want {
			t.Errorf("sanitizePathSuffix(%q, %q) = %q, want %q", tc.tmpl, tc.method, got, tc.want)
		}
	}
}

// === AutoBridge 集成测试 ===

// makeGatewayCfg 构造一个 serviceconfig.Service 用于测试。
func makeGatewayCfg(rules ...*annotations.HttpRule) *serviceconfig.Service {
	return &serviceconfig.Service{
		Http: &annotations.Http{
			Rules: rules,
		},
	}
}

func TestAutoBridge_NilServer(t *testing.T) {
	// nil server 不应 panic
	err := AutoBridge(nil, nil, nil, "", makeGatewayCfg(), nil, nil, "", nil, nil)
	if err != nil {
		t.Errorf("expected nil error, got %v", err)
	}
}

func TestAutoBridge_NilConfig(t *testing.T) {
	srv := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	// nil gatewayCfg 不应 panic
	err := AutoBridge(srv, nil, nil, "", nil, nil, nil, "", nil, nil)
	if err != nil {
		t.Errorf("expected nil error, got %v", err)
	}
}

func TestAutoBridge_NilSwagger(t *testing.T) {
	// swaggerCfg=nil 仍应注册 tool
	mcpSrv, err := mcpserver.NewServer(true, "streamable_http")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	cfg := makeGatewayCfg(
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.GetItem",
			Pattern:  &annotations.HttpRule_Get{Get: "/v1/items/{id}"},
		},
	)
	if err := AutoBridge(mcpSrv.MCPServer(), nil, http.DefaultClient, "http://localhost:8080", cfg, nil, nil, "", nil, nil); err != nil {
		t.Fatalf("AutoBridge: %v", err)
	}

	httpServer := httptest.NewServer(mcpSrv.Handler())
	defer httpServer.Close()

	ctx := context.Background()
	transport := &mcp.StreamableClientTransport{Endpoint: httpServer.URL}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()

	// 注册的 toolName: get_item (snake_case 拼接)
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(tools.Tools) == 0 {
		t.Fatalf("expected at least 1 tool, got 0")
	}
}

func TestAutoBridge_ToolRegistration(t *testing.T) {
	mcpSrv, err := mcpserver.NewServer(true, "streamable_http")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// swagger: 两个方法都有 description 和 tags
	swagger := &openapiconfig.OpenAPIConfig{
		OpenapiOptions: &openapiconfig.OpenAPIOptions{
			Method: []*openapiconfig.OpenAPIMethodOption{
				{
					Method: "grpc_kit.api.test.v1.TestService.GetItem",
				},
				{
					Method: "grpc_kit.api.test.v1.TestService.ListItems",
				},
			},
		},
	}

	cfg := makeGatewayCfg(
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.GetItem",
			Pattern:  &annotations.HttpRule_Get{Get: "/v1/items/{id}"},
		},
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.ListItems",
			Pattern:  &annotations.HttpRule_Get{Get: "/v1/items"},
		},
	)

	if err := AutoBridge(mcpSrv.MCPServer(), nil, http.DefaultClient, "http://localhost:8080", cfg, swagger, nil, "", nil, nil); err != nil {
		t.Fatalf("AutoBridge: %v", err)
	}

	httpServer := httptest.NewServer(mcpSrv.Handler())
	defer httpServer.Close()

	ctx := context.Background()
	transport := &mcp.StreamableClientTransport{Endpoint: httpServer.URL}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()

	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}

	// 期望至少注册 2 个 tool：get_item, list_items
	names := make(map[string]bool, len(tools.Tools))
	for _, tool := range tools.Tools {
		names[tool.Name] = true
	}
	if !names["get_item"] {
		t.Errorf("expected tool get_item, got: %v", names)
	}
	if !names["list_items"] {
		t.Errorf("expected tool list_items, got: %v", names)
	}
}

func TestAutoBridge_ToolAnnotations(t *testing.T) {
	mcpSrv, err := mcpserver.NewServer(true, "streamable_http")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	cfg := makeGatewayCfg(
		// GET → ReadOnly+Idempotent, DestructiveHint=false
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.GetItem",
			Pattern:  &annotations.HttpRule_Get{Get: "/v1/items/{id}"},
		},
		// POST → neither ReadOnly nor Idempotent, DestructiveHint=false
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.CreateItem",
			Pattern:  &annotations.HttpRule_Post{Post: "/v1/items"},
		},
		// DELETE → Idempotent+Destructive
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.DeleteItem",
			Pattern:  &annotations.HttpRule_Delete{Delete: "/v1/items/{id}"},
		},
	)

	if err := AutoBridge(mcpSrv.MCPServer(), nil, http.DefaultClient, "http://localhost:8080", cfg, nil, nil, "", nil, nil); err != nil {
		t.Fatalf("AutoBridge: %v", err)
	}

	httpServer := httptest.NewServer(mcpSrv.Handler())
	defer httpServer.Close()

	ctx := context.Background()
	transport := &mcp.StreamableClientTransport{Endpoint: httpServer.URL}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()

	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}

	want := map[string]struct {
		readonly    bool
		idempotent  bool
		destructive *bool
	}{
		"get_item":    {true, true, ptrBool(false)},
		"create_item": {false, false, ptrBool(false)},
		"delete_item": {false, true, ptrBool(true)},
	}

	got := make(map[string]*mcp.ToolAnnotations, len(tools.Tools))
	for _, tool := range tools.Tools {
		if tool.Annotations != nil {
			got[tool.Name] = tool.Annotations
		}
	}

	for name, exp := range want {
		ann, ok := got[name]
		if !ok {
			t.Errorf("tool %q: no annotations received", name)
			continue
		}
		if ann.ReadOnlyHint != exp.readonly {
			t.Errorf("tool %q: ReadOnlyHint = %v, want %v", name, ann.ReadOnlyHint, exp.readonly)
		}
		if ann.IdempotentHint != exp.idempotent {
			t.Errorf("tool %q: IdempotentHint = %v, want %v", name, ann.IdempotentHint, exp.idempotent)
		}
		if ann.DestructiveHint == nil {
			t.Errorf("tool %q: DestructiveHint = nil, want %v", name, *exp.destructive)
		} else if *ann.DestructiveHint != *exp.destructive {
			t.Errorf("tool %q: DestructiveHint = %v, want %v", name, *ann.DestructiveHint, *exp.destructive)
		}
		if ann.OpenWorldHint != nil {
			t.Errorf("tool %q: OpenWorldHint = %v, want nil", name, *ann.OpenWorldHint)
		}
	}
}

func TestAutoBridge_AdditionalBindings(t *testing.T) {
	mcpSrv, err := mcpserver.NewServer(true, "streamable_http")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 一个 rule 含 1 primary + 1 additional binding
	rule := &annotations.HttpRule{
		Selector: "grpc_kit.api.test.v1.TestService.GetItem",
		Pattern:  &annotations.HttpRule_Get{Get: "/v1/items/{id}"},
		AdditionalBindings: []*annotations.HttpRule{
			{Pattern: &annotations.HttpRule_Get{Get: "/api/items/{id}"}},
		},
	}

	cfg := makeGatewayCfg(rule)
	if err := AutoBridge(mcpSrv.MCPServer(), nil, http.DefaultClient, "http://localhost:8080", cfg, nil, nil, "", nil, nil); err != nil {
		t.Fatalf("AutoBridge: %v", err)
	}

	httpServer := httptest.NewServer(mcpSrv.Handler())
	defer httpServer.Close()

	ctx := context.Background()
	transport := &mcp.StreamableClientTransport{Endpoint: httpServer.URL}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()

	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}

	// 应注册 2 个 tool：baseName 和 baseName + api suffix
	names := make([]string, 0)
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
	}
	if len(names) != 2 {
		t.Fatalf("expected 2 tools (primary + additional), got %d: %v", len(names), names)
	}

	// 第一个不带后缀（baseName），第二个带 "__items" 后缀
	hasBase, hasSuffixed := false, false
	for _, n := range names {
		if n == "get_item" {
			hasBase = true
		}
		if strings.HasPrefix(n, "get_item__") {
			hasSuffixed = true
		}
	}
	if !hasBase {
		t.Errorf("expected get_item (primary), got %v", names)
	}
	if !hasSuffixed {
		t.Errorf("expected suffixed tool (additional binding), got %v", names)
	}
}

func TestAutoBridge_ToolCall(t *testing.T) {
	// mock HTTP server 模拟 gateway
	gwSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 验证 path 参数已替换
		if r.URL.Path != "/v1/items/42" {
			t.Errorf("expected /v1/items/42, got %s", r.URL.Path)
		}
		// 验证 Authorization header 已透传到 gateway
		if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
			t.Errorf("gateway: expected Authorization 'Bearer test-token', got %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"42","name":"alice"}`))
	}))
	defer gwSrv.Close()

	mcpSrv, err := mcpserver.NewServer(true, "streamable_http")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	cfg := makeGatewayCfg(
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.GetItem",
			Pattern:  &annotations.HttpRule_Get{Get: "/v1/items/{id}"},
		},
	)

	if err := AutoBridge(mcpSrv.MCPServer(), nil, &http.Client{}, gwSrv.URL, cfg, nil, nil, "", nil, nil); err != nil {
		t.Fatalf("AutoBridge: %v", err)
	}

	httpServer := httptest.NewServer(mcpSrv.Handler())
	defer httpServer.Close()

	ctx := context.Background()
	// 使用自定义 HTTPClient，通过 RoundTripper 为每个 MCP POST 请求注入 Authorization header，
	// 模拟真实 MCP 客户端携带认证凭据的场景。
	transport := &mcp.StreamableClientTransport{
		Endpoint: httpServer.URL,
		HTTPClient: &http.Client{
			Transport: &authInjectingTransport{
				base:           http.DefaultTransport,
				authorization:  "Bearer test-token",
				targetEndpoint: httpServer.URL,
			},
		},
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()

	// 调用 tool，传入 path 参数
	result, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "get_item",
		Arguments: map[string]any{"id": "42"},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError {
		t.Fatalf("unexpected error: %v", result.Content)
	}
	if len(result.Content) == 0 {
		t.Fatalf("empty result")
	}
	tc, ok := result.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("expected TextContent, got %T", result.Content[0])
	}
	if !strings.Contains(tc.Text, `"id":"42"`) {
		t.Errorf("unexpected response body: %s", tc.Text)
	}
}

func TestAutoBridge_NestedPathParam(t *testing.T) {
	type gatewayRequest struct {
		path string
		body map[string]any
	}
	requests := make(chan gatewayRequest, 1)

	gwSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode gateway request body: %v", err)
		}
		requests <- gatewayRequest{path: r.URL.Path, body: body}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"team-gemma","name":"Team Gemma"}`))
	}))
	defer gwSrv.Close()

	mcpSrv, err := mcpserver.NewServer(true, "streamable_http")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	cfg := makeGatewayCfg(&annotations.HttpRule{
		Selector: "grpc_kit.api.test.v1.TestService.UpdateModel",
		Pattern:  &annotations.HttpRule_Put{Put: "/api/models/{model.id}"},
		Body:     "*",
	})
	if err := AutoBridge(mcpSrv.MCPServer(), nil, &http.Client{}, gwSrv.URL, cfg, nil, nil, "", nil, nil); err != nil {
		t.Fatalf("AutoBridge: %v", err)
	}

	httpServer := httptest.NewServer(mcpSrv.Handler())
	defer httpServer.Close()
	ctx := context.Background()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: httpServer.URL}, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()

	result, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "update_model",
		Arguments: map[string]any{
			"model.id": "team-gemma",
			"model": map[string]any{
				"id":   "team-gemma",
				"name": "Team Gemma",
			},
		},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError {
		t.Fatalf("unexpected tool error: %v", result.Content)
	}

	got := <-requests
	if got.path != "/api/models/team-gemma" {
		t.Errorf("gateway path = %q, want /api/models/team-gemma", got.path)
	}
	if _, leaked := got.body["model.id"]; leaked {
		t.Errorf("nested path parameter leaked into body: %v", got.body)
	}
	model, _ := got.body["model"].(map[string]any)
	if model["id"] != "team-gemma" || model["name"] != "Team Gemma" {
		t.Errorf("gateway body model = %v", model)
	}

	result, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "update_model",
		Arguments: map[string]any{"model": map[string]any{"id": "team-gemma"}},
	})
	if err != nil {
		t.Fatalf("CallTool without model.id: %v", err)
	}
	if !result.IsError {
		t.Fatalf("missing model.id should return a tool error: %v", result.Content)
	}
	select {
	case unexpected := <-requests:
		t.Fatalf("gateway received request for missing model.id: %+v", unexpected)
	default:
	}
}

// authInjectingTransport 是一个 http.RoundTripper 包装器，
// 为发往 targetEndpoint 的请求注入指定的 Authorization header。
// 用于测试 MCP 客户端携带认证凭据时 AutoBridge 的透传行为。
type authInjectingTransport struct {
	base           http.RoundTripper
	authorization  string
	targetEndpoint string
}

func (t *authInjectingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// 仅对发往 MCP server 的请求注入 Authorization（不干扰 gateway 的 mock 请求）
	if req.URL.Host == "" || strings.Contains(t.targetEndpoint, req.URL.Host) {
		// 克隆请求以避免修改原始请求
		clone := req.Clone(req.Context())
		clone.Header.Set("Authorization", t.authorization)
		return t.base.RoundTrip(clone)
	}
	return t.base.RoundTrip(req)
}

func TestAutoBridge_ToolCallError(t *testing.T) {
	// mock gateway 返回 500
	gwSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"internal"}`))
	}))
	defer gwSrv.Close()

	mcpSrv, err := mcpserver.NewServer(true, "streamable_http")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	cfg := makeGatewayCfg(
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.GetItem",
			Pattern:  &annotations.HttpRule_Get{Get: "/v1/items/{id}"},
		},
	)

	if err := AutoBridge(mcpSrv.MCPServer(), nil, &http.Client{}, gwSrv.URL, cfg, nil, nil, "", nil, nil); err != nil {
		t.Fatalf("AutoBridge: %v", err)
	}

	httpServer := httptest.NewServer(mcpSrv.Handler())
	defer httpServer.Close()

	ctx := context.Background()
	transport := &mcp.StreamableClientTransport{Endpoint: httpServer.URL}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()

	result, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "get_item",
		Arguments: map[string]any{"id": "1"},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if !result.IsError {
		t.Errorf("expected IsError=true, got false; content: %v", result.Content)
	}
}

func TestAutoBridge_ToolCallMissingPathParam(t *testing.T) {
	mcpSrv, err := mcpserver.NewServer(true, "streamable_http")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	cfg := makeGatewayCfg(
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.GetItem",
			Pattern:  &annotations.HttpRule_Get{Get: "/v1/items/{id}"},
		},
	)

	if err := AutoBridge(mcpSrv.MCPServer(), nil, &http.Client{}, "http://localhost", cfg, nil, nil, "", nil, nil); err != nil {
		t.Fatalf("AutoBridge: %v", err)
	}

	httpServer := httptest.NewServer(mcpSrv.Handler())
	defer httpServer.Close()

	ctx := context.Background()
	transport := &mcp.StreamableClientTransport{Endpoint: httpServer.URL}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()

	// 缺 id 参数
	result, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "get_item",
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if !result.IsError {
		t.Errorf("expected IsError=true for missing path param, got false; content: %v", result.Content)
	}
	if len(result.Content) > 0 {
		tc, ok := result.Content[0].(*mcp.TextContent)
		if ok && !strings.Contains(tc.Text, "id") {
			t.Errorf("expected error to mention 'id', got: %s", tc.Text)
		}
	}
}

// TestAutoBridge_AuthPropagation_NoAuth 验证 MCP 客户端不携带 Authorization header 时，
// bridgeHandler 不会设置空值或 panic，gateway 收到的 Authorization 为空。
func TestAutoBridge_AuthPropagation_NoAuth(t *testing.T) {
	// mock gateway 记录收到的 Authorization
	var gwAuthHeader string
	gwSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gwAuthHeader = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"1","name":"ok"}`))
	}))
	defer gwSrv.Close()

	mcpSrv, err := mcpserver.NewServer(true, "streamable_http")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	cfg := makeGatewayCfg(
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.GetItem",
			Pattern:  &annotations.HttpRule_Get{Get: "/v1/items/{id}"},
		},
	)

	if err := AutoBridge(mcpSrv.MCPServer(), nil, &http.Client{}, gwSrv.URL, cfg, nil, nil, "", nil, nil); err != nil {
		t.Fatalf("AutoBridge: %v", err)
	}

	httpServer := httptest.NewServer(mcpSrv.Handler())
	defer httpServer.Close()

	ctx := context.Background()
	// 不注入 Authorization 的标准 transport
	transport := &mcp.StreamableClientTransport{Endpoint: httpServer.URL}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()

	result, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "get_item",
		Arguments: map[string]any{"id": "1"},
	})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if result.IsError {
		t.Fatalf("unexpected error: %v", result.Content)
	}

	// 验证 gateway 未收到 Authorization
	if gwAuthHeader != "" {
		t.Errorf("expected empty Authorization at gateway, got %q", gwAuthHeader)
	}
}

// makeSwaggerWithTags 构造一个带 tags 的 OpenAPIConfig 用于 tag 过滤测试。
// methodTags: key=method selector, value=tags 列表。
func makeSwaggerWithTags(methodTags map[string][]string) *openapiconfig.OpenAPIConfig {
	cfg := &openapiconfig.OpenAPIConfig{
		OpenapiOptions: &openapiconfig.OpenAPIOptions{
			Method: make([]*openapiconfig.OpenAPIMethodOption, 0, len(methodTags)),
		},
	}
	for method, tags := range methodTags {
		cfg.OpenapiOptions.Method = append(cfg.OpenapiOptions.Method, &openapiconfig.OpenAPIMethodOption{
			Method: method,
			Option: &options.Operation{Tags: tags},
		})
	}
	return cfg
}

// TestAutoBridge_TagFilter_Whitelist 验证 allowedTags 非空时，
// 只有 tags 命中白名单的方法才注册为 MCP tool。
func TestAutoBridge_TagFilter_Whitelist(t *testing.T) {
	mcpSrv, err := mcpserver.NewServer(true, "streamable_http")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	cfg := makeGatewayCfg(
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.GetItem",
			Pattern:  &annotations.HttpRule_Get{Get: "/v1/items/{id}"},
		},
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.ListItems",
			Pattern:  &annotations.HttpRule_Get{Get: "/v1/items"},
		},
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.DeleteItem",
			Pattern:  &annotations.HttpRule_Delete{Delete: "/v1/items/{id}"},
		},
	)

	// GetItem 有 mcp tag，ListItems 只有 admin tag，DeleteItem 无 tags
	swagger := makeSwaggerWithTags(map[string][]string{
		"grpc_kit.api.test.v1.TestService.GetItem":    {"mcp"},
		"grpc_kit.api.test.v1.TestService.ListItems":  {"admin"},
		"grpc_kit.api.test.v1.TestService.DeleteItem": {},
	})

	if err := AutoBridge(mcpSrv.MCPServer(), nil, http.DefaultClient, "http://localhost:8080", cfg, swagger, nil, "", []string{"mcp"}, nil); err != nil {
		t.Fatalf("AutoBridge: %v", err)
	}

	httpServer := httptest.NewServer(mcpSrv.Handler())
	defer httpServer.Close()

	ctx := context.Background()
	transport := &mcp.StreamableClientTransport{Endpoint: httpServer.URL}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()

	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}

	// 仅 GetItem（tag=mcp）应被注册
	if len(tools.Tools) != 1 {
		t.Fatalf("expected 1 tool (only mcp-tagged), got %d: %+v", len(tools.Tools), tools.Tools)
	}
	if tools.Tools[0].Name != "get_item" {
		t.Errorf("expected tool name 'get_item', got %q", tools.Tools[0].Name)
	}
}

// TestAutoBridge_TagFilter_EmptyWhitelist 验证 AutoBridge 内部 API：allowedTags=nil 时不过滤（暴露全部）。
// 注意：生产路径通过 AllowedTagsForMCP() 调用时永远不会返回 nil（默认值 ["mcp"]），
// 此测试仅验证 AutoBridge 函数本身的 nil 行为。
func TestAutoBridge_TagFilter_EmptyWhitelist(t *testing.T) {
	mcpSrv, err := mcpserver.NewServer(true, "streamable_http")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	cfg := makeGatewayCfg(
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.GetItem",
			Pattern:  &annotations.HttpRule_Get{Get: "/v1/items/{id}"},
		},
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.ListItems",
			Pattern:  &annotations.HttpRule_Get{Get: "/v1/items"},
		},
	)

	swagger := makeSwaggerWithTags(map[string][]string{
		"grpc_kit.api.test.v1.TestService.GetItem":   {"mcp"},
		"grpc_kit.api.test.v1.TestService.ListItems": {"admin"},
	})

	// allowedTags=nil => 不过滤，全部注册
	if err := AutoBridge(mcpSrv.MCPServer(), nil, http.DefaultClient, "http://localhost:8080", cfg, swagger, nil, "", nil, nil); err != nil {
		t.Fatalf("AutoBridge: %v", err)
	}

	httpServer := httptest.NewServer(mcpSrv.Handler())
	defer httpServer.Close()

	ctx := context.Background()
	transport := &mcp.StreamableClientTransport{Endpoint: httpServer.URL}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()

	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}

	if len(tools.Tools) != 2 {
		t.Fatalf("expected 2 tools (no filtering), got %d", len(tools.Tools))
	}
}

// TestAutoBridge_TagFilter_NilSwagger 验证 allowedTags 非空但 swaggerCfg=nil 时，
// 所有方法都无 tags 信息，因此全部被过滤（不注册任何 tool）。
func TestAutoBridge_TagFilter_NilSwagger(t *testing.T) {
	mcpSrv, err := mcpserver.NewServer(true, "streamable_http")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	cfg := makeGatewayCfg(
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.GetItem",
			Pattern:  &annotations.HttpRule_Get{Get: "/v1/items/{id}"},
		},
	)

	// swaggerCfg=nil + allowedTags=["mcp"] => 无法确定 tags => 全部被过滤
	if err := AutoBridge(mcpSrv.MCPServer(), nil, http.DefaultClient, "http://localhost:8080", cfg, nil, nil, "", []string{"mcp"}, nil); err != nil {
		t.Fatalf("AutoBridge: %v", err)
	}

	httpServer := httptest.NewServer(mcpSrv.Handler())
	defer httpServer.Close()

	ctx := context.Background()
	transport := &mcp.StreamableClientTransport{Endpoint: httpServer.URL}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()

	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}

	if len(tools.Tools) != 0 {
		t.Fatalf("expected 0 tools (nil swagger + non-empty allowedTags), got %d", len(tools.Tools))
	}
}

// TestAutoBridge_TagFilter_MultipleAllowedTags 验证 OR 语义：
// operation tags 命中白名单中任一值即注册。
func TestAutoBridge_TagFilter_MultipleAllowedTags(t *testing.T) {
	mcpSrv, err := mcpserver.NewServer(true, "streamable_http")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	cfg := makeGatewayCfg(
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.GetItem",
			Pattern:  &annotations.HttpRule_Get{Get: "/v1/items/{id}"},
		},
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.ListItems",
			Pattern:  &annotations.HttpRule_Get{Get: "/v1/items"},
		},
		&annotations.HttpRule{
			Selector: "grpc_kit.api.test.v1.TestService.DeleteItem",
			Pattern:  &annotations.HttpRule_Delete{Delete: "/v1/items/{id}"},
		},
	)

	swagger := makeSwaggerWithTags(map[string][]string{
		"grpc_kit.api.test.v1.TestService.GetItem":    {"mcp"},
		"grpc_kit.api.test.v1.TestService.ListItems":  {"admin"},
		"grpc_kit.api.test.v1.TestService.DeleteItem": {"internal"},
	})

	// allowedTags=["mcp", "admin"] => GetItem(mcp) 和 ListItems(admin) 命中
	if err := AutoBridge(mcpSrv.MCPServer(), nil, http.DefaultClient, "http://localhost:8080", cfg, swagger, nil, "", []string{"mcp", "admin"}, nil); err != nil {
		t.Fatalf("AutoBridge: %v", err)
	}

	httpServer := httptest.NewServer(mcpSrv.Handler())
	defer httpServer.Close()

	ctx := context.Background()
	transport := &mcp.StreamableClientTransport{Endpoint: httpServer.URL}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()

	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}

	if len(tools.Tools) != 2 {
		t.Fatalf("expected 2 tools (mcp + admin tagged), got %d", len(tools.Tools))
	}

	names := make(map[string]struct{}, len(tools.Tools))
	for _, tl := range tools.Tools {
		names[tl.Name] = struct{}{}
	}
	if _, ok := names["get_item"]; !ok {
		t.Error("expected tool 'get_item' to be registered")
	}
	if _, ok := names["list_items"]; !ok {
		t.Error("expected tool 'list_items' to be registered")
	}
	if _, ok := names["delete_item"]; ok {
		t.Error("tool 'delete_item' should NOT be registered (tag=internal not in whitelist)")
	}
}
