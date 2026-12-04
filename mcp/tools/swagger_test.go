package tools

import (
	"encoding/json"
	"strings"
	"testing"

	adminv1 "github.com/grpc-kit/pkg/api/known/admin/v1"
)

// loadAdminSwaggerForTest 加载仓库内的 admin.swagger.json。
func loadAdminSwaggerForTest(t *testing.T) *swaggerDoc {
	t.Helper()
	doc, err := loadSwaggerDoc(adminv1.Assets, "admin")
	if err != nil {
		t.Fatalf("loadSwaggerDoc: %v", err)
	}
	return doc
}

// TestLoadSwaggerDoc_RealAdmin 验证真实 admin.swagger.json 可解析且结构完备。
func TestLoadSwaggerDoc_RealAdmin(t *testing.T) {
	doc := loadAdminSwaggerForTest(t)
	if len(doc.Paths) == 0 {
		t.Fatal("paths empty")
	}
	if len(doc.Definitions) == 0 {
		t.Fatal("definitions empty")
	}
	// v1CreateAuthLoginRequest 必须存在且为可解析 JSON
	raw, ok := doc.Definitions["v1CreateAuthLoginRequest"]
	if !ok || len(raw) == 0 {
		t.Fatalf("v1CreateAuthLoginRequest missing")
	}
}

// TestBuildSwaggerOpIndex_Lookup 验证 (method, path) 索引与查找。
func TestBuildSwaggerOpIndex_Lookup(t *testing.T) {
	doc := loadAdminSwaggerForTest(t)
	idx := buildSwaggerOpIndex(doc)

	op := lookupSwaggerOp(idx, "POST", "/builtin/admin/api/v1/auth/login")
	if op == nil {
		t.Fatal("CreateAuthLogin op not found")
	}
	if op.OperationID != "KnownAdmin_CreateAuthLogin" {
		t.Fatalf("operationId = %q", op.OperationID)
	}
	if op.Summary != "登录认证" {
		t.Fatalf("summary = %q", op.Summary)
	}

	// 未命中返回 nil
	if lookupSwaggerOp(idx, "GET", "/no/such/path") != nil {
		t.Fatal("expected nil for unmatched")
	}
	// method 大小写不敏感
	if lookupSwaggerOp(idx, "post", "/builtin/admin/api/v1/auth/login") == nil {
		t.Fatal("lowercase method should still match")
	}
}

func TestResourceSwaggerAliasesDoNotSelectAnotherOperation(t *testing.T) {
	typeOp := &swaggerOperation{OperationID: "Service_GetType", Parameters: []swaggerParameter{{Name: "name", In: "path"}}}
	ruleOp := &swaggerOperation{OperationID: "Service_GetRule", Parameters: []swaggerParameter{{Name: "name_1", In: "path"}}}
	idx := swaggerOpIndex{"GET": {"/api/admin/logs/{name}": typeOp, "/api/admin/logs/{name_1}": ruleOp}}
	op := lookupSwaggerOp(idx, "GET", "/api/admin/logs/{name=types/*/rules/*}", "Service_GetRule")
	if op == nil || op.OperationID != ruleOp.OperationID || op.Parameters[0].Name != "name" {
		t.Fatalf("wrong operation or aliased parameter: %+v", op)
	}
	if ruleOp.Parameters[0].Name != "name_1" {
		t.Fatal("lookup mutated shared Swagger operation")
	}
}

// TestInlineSwaggerSchema_BodyStar_TitlePromotion 验证 body="*" 的核心承诺：
// $ref 展平到顶层、字段语义从 title 提升为 description、类型/format 正确、自包含无 $ref。
func TestInlineSwaggerSchema_BodyStar_TitlePromotion(t *testing.T) {
	doc := loadAdminSwaggerForTest(t)
	idx := buildSwaggerOpIndex(doc)
	op := lookupSwaggerOp(idx, "POST", "/builtin/admin/api/v1/auth/login")

	var bodySchema json.RawMessage
	for _, p := range op.Parameters {
		if p.In == "body" {
			bodySchema = p.Schema
			break
		}
	}
	if len(bodySchema) == 0 {
		t.Fatal("body param schema missing")
	}

	schema := inlineSwaggerSchema(bodySchema, doc, 4, 0, map[string]struct{}{})

	if schema["type"] != "object" {
		t.Fatalf("type = %v, want object", schema["type"])
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("properties not a map: %T", schema["properties"])
	}

	// 6 字段全部出现
	for _, f := range []string{"username", "email", "phone_number", "expires_in", "password_hash", "provider_code"} {
		if _, ok := props[f]; !ok {
			t.Errorf("missing field %q", f)
		}
	}

	// username: string + description 从 title 提升
	u := props["username"].(map[string]any)
	if u["type"] != "string" {
		t.Errorf("username.type = %v, want string", u["type"])
	}
	if desc, _ := u["description"].(string); !strings.Contains(desc, "系统识别的用户名") {
		t.Errorf("username.description = %q, want title-promoted text", desc)
	}

	// expires_in: integer + format int32
	ei := props["expires_in"].(map[string]any)
	if ei["type"] != "integer" {
		t.Errorf("expires_in.type = %v, want integer", ei["type"])
	}
	if ei["format"] != "int32" {
		t.Errorf("expires_in.format = %v, want int32", ei["format"])
	}

	// 自包含：marshal 后不含 "$ref"
	b, _ := json.Marshal(schema)
	if strings.Contains(string(b), "$ref") {
		t.Errorf("schema still contains $ref: %s", b)
	}
}

// TestInlineSwaggerSchema_BodyField 验证 body="fieldname" 时 body 参数 $ref 指向字段类型。
// CreateAuthProvider 的 body 参数 name="provider"，$ref -> v1AuthProvider（字段类型）。
func TestInlineSwaggerSchema_BodyField(t *testing.T) {
	doc := loadAdminSwaggerForTest(t)
	idx := buildSwaggerOpIndex(doc)
	op := lookupSwaggerOp(idx, "POST", "/builtin/admin/api/v1/auth/providers")

	var bodyParam *swaggerParameter
	for i := range op.Parameters {
		if op.Parameters[i].In == "body" {
			bodyParam = &op.Parameters[i]
			break
		}
	}
	if bodyParam == nil {
		t.Fatal("body param missing")
	}
	if bodyParam.Name != "provider" {
		t.Fatalf("body param name = %q, want provider", bodyParam.Name)
	}

	schema := inlineSwaggerSchema(bodyParam.Schema, doc, 4, 0, map[string]struct{}{})
	if schema["type"] != "object" {
		t.Fatalf("type = %v, want object", schema["type"])
	}
	props, _ := schema["properties"].(map[string]any)
	if len(props) == 0 {
		t.Fatal("v1AuthProvider expanded to no properties")
	}
	// 自包含
	b, _ := json.Marshal(schema)
	if strings.Contains(string(b), "$ref") {
		t.Errorf("schema still contains $ref: %s", b)
	}
}

// TestInlineSwaggerSchema_CycleSafe 验证自引用 definition（adminv1Role）不无限递归，
// 且在环处降级为 "(递归引用)" 标记。
func TestInlineSwaggerSchema_CycleSafe(t *testing.T) {
	doc := loadAdminSwaggerForTest(t)
	raw, ok := doc.Definitions["adminv1Role"]
	if !ok {
		t.Skip("adminv1Role not present")
	}
	// 直接对 definition 本体展开（模拟 body 指向它）
	schema := inlineSwaggerSchema(raw, doc, 8, 0, map[string]struct{}{})
	b, _ := json.Marshal(schema)
	if strings.Contains(string(b), "(递归引用)") {
		// 环被检测并标记
		return
	}
	// 即便没有显式标记（例如自引用字段在深度外），也必须不挂起；到达此处即说明已终止。
	t.Logf("adminv1Role expanded without cycle marker (depth-limited): %s", b)
}

// TestInlineSwaggerSchema_DepthLimit 验证 maxDepth 限制：超深 $ref 降级为 object。
func TestInlineSwaggerSchema_DepthLimit(t *testing.T) {
	// 构造 A -> B -> C -> D 链，maxDepth=1 时只展开 1 层 $ref，深处降级
	doc := &swaggerDoc{
		Definitions: map[string]json.RawMessage{
			"A": json.RawMessage(`{"type":"object","properties":{"b":{"$ref":"#/definitions/B"}}}`),
			"B": json.RawMessage(`{"type":"object","properties":{"c":{"$ref":"#/definitions/C"},"name":{"type":"string"}}}`),
			"C": json.RawMessage(`{"type":"object","properties":{"d":{"$ref":"#/definitions/D"}}}`),
			"D": json.RawMessage(`{"type":"object","properties":{"deep":{"type":"string"}}}`),
		},
	}
	// 入口 $ref: A。maxDepth=1：A 展开（depth0->1），A.b 的 $ref:B 在 depth=1，1>1 false 展开（depth1->2），
	// B.c 的 $ref:C 在 depth=2，2>1 true -> 降级为 object。
	schema := inlineSwaggerSchema(json.RawMessage(`{"$ref":"#/definitions/A"}`), doc, 1, 0, map[string]struct{}{})
	b, _ := json.Marshal(schema)
	s := string(b)
	// B 的 name 字段应可见（B 被展开）；C 的 deep 字段应不可见（C 被降级为 object）
	if !strings.Contains(s, "name") {
		t.Errorf("B.name should be visible: %s", s)
	}
	if strings.Contains(s, "deep") {
		t.Errorf("D.deep should be depth-limited away: %s", s)
	}
}

// TestPrimitiveParamSchema 验证 path/query 基本类型与数组参数 schema。
func TestPrimitiveParamSchema(t *testing.T) {
	// string 默认类型 + format + description
	s := primitiveParamSchema(swaggerParameter{Type: "integer", Format: "int32", Description: "页大小"})
	if s["type"] != "integer" || s["format"] != "int32" || s["description"] != "页大小" {
		t.Errorf("integer param = %v", s)
	}
	// type 缺省视为 string
	s2 := primitiveParamSchema(swaggerParameter{})
	if s2["type"] != "string" {
		t.Errorf("default type = %v, want string", s2["type"])
	}
	// 数组
	s3 := primitiveParamSchema(swaggerParameter{Type: "array", Items: json.RawMessage(`{"type":"string"}`)})
	if s3["type"] != "array" {
		t.Errorf("array type = %v", s3["type"])
	}
	items, ok := s3["items"].(map[string]any)
	if !ok || items["type"] != "string" {
		t.Errorf("array items = %v", s3["items"])
	}
}

// TestResolveSwaggerRef 验证 $ref 解析与边界。
func TestResolveSwaggerRef(t *testing.T) {
	doc := loadAdminSwaggerForTest(t)
	if len(resolveSwaggerRef(doc, "#/definitions/v1CreateAuthLoginRequest")) == 0 {
		t.Error("resolve v1CreateAuthLoginRequest failed")
	}
	if len(resolveSwaggerRef(doc, "#/definitions/does_not_exist")) != 0 {
		t.Error("non-existent ref should return nil")
	}
	if len(resolveSwaggerRef(doc, "https://example.com/x")) != 0 {
		t.Error("non-definitions ref should return nil")
	}
	if len(resolveSwaggerRef(nil, "#/definitions/x")) != 0 {
		t.Error("nil doc should return nil")
	}
}

// requireContains 判断 required 列表是否包含 name。
func requireContains(t *testing.T, schema map[string]any, name string, want bool) {
	t.Helper()
	arr, ok := schema["required"].([]string)
	if !ok {
		if want {
			t.Errorf("required not a []string or absent; want %q present", name)
		}
		return
	}
	for _, r := range arr {
		if r == name {
			if !want {
				t.Errorf("required should NOT contain %q, got %v", name, arr)
			}
			return
		}
	}
	if want {
		t.Errorf("required should contain %q, got %v", name, arr)
	}
}

// TestBuildInputSchemaFromSwagger_BodyStar 验证 body="*"：请求消息字段展平到顶层，
// 类型/format 正确，title 提升为 description，自包含无 $ref。
func TestBuildInputSchemaFromSwagger_BodyStar(t *testing.T) {
	doc := loadAdminSwaggerForTest(t)
	idx := buildSwaggerOpIndex(doc)
	op := lookupSwaggerOp(idx, "POST", "/builtin/admin/api/v1/auth/login")

	schema := buildInputSchemaFromSwagger(op, "*", "/builtin/admin/api/v1/auth/login", doc)

	if schema["type"] != "object" {
		t.Fatalf("type = %v", schema["type"])
	}
	props, _ := schema["properties"].(map[string]any)
	for _, f := range []string{"username", "email", "phone_number", "expires_in", "password_hash", "provider_code"} {
		if _, ok := props[f]; !ok {
			t.Errorf("missing flattened body field %q", f)
		}
	}
	ei, _ := props["expires_in"].(map[string]any)
	if ei["type"] != "integer" || ei["format"] != "int32" {
		t.Errorf("expires_in = %v, want integer/int32", ei)
	}
	u, _ := props["username"].(map[string]any)
	if desc, _ := u["description"].(string); !strings.Contains(desc, "系统识别的用户名") {
		t.Errorf("username.description not promoted from title: %q", desc)
	}
	// 无 path/query 参数，故无 required
	if _, has := schema["required"]; has {
		t.Errorf("expected no required for body-only op, got %v", schema["required"])
	}
	// 自包含
	b, _ := json.Marshal(schema)
	if strings.Contains(string(b), "$ref") {
		t.Errorf("schema contains $ref: %s", b)
	}
}

// TestBuildInputSchemaFromSwagger_Query 验证 GET 的 query 参数出现在 schema 且类型正确。
func TestBuildInputSchemaFromSwagger_Query(t *testing.T) {
	doc := loadAdminSwaggerForTest(t)
	idx := buildSwaggerOpIndex(doc)
	op := lookupSwaggerOp(idx, "GET", "/builtin/admin/api/v1/auth/providers")

	schema := buildInputSchemaFromSwagger(op, "", "/builtin/admin/api/v1/auth/providers", doc)
	props, _ := schema["properties"].(map[string]any)

	ps, _ := props["page_size"].(map[string]any)
	if ps == nil || ps["type"] != "integer" {
		t.Errorf("page_size = %v, want integer", ps)
	}
	pt, _ := props["page_token"].(map[string]any)
	if pt == nil || pt["type"] != "string" {
		t.Errorf("page_token = %v, want string", pt)
	}
	// query 参数均非必填
	requireContains(t, schema, "page_size", false)
}

// TestBuildInputSchemaFromSwagger_PathAndQuery 验证 path 参数（必填）与 query 参数（可选）分类正确。
func TestBuildInputSchemaFromSwagger_PathAndQuery(t *testing.T) {
	doc := loadAdminSwaggerForTest(t)
	idx := buildSwaggerOpIndex(doc)
	op := lookupSwaggerOp(idx, "GET", "/builtin/admin/api/v1/auth/callback/{provider_name}")

	schema := buildInputSchemaFromSwagger(op, "", "/builtin/admin/api/v1/auth/callback/{provider_name}", doc)
	props, _ := schema["properties"].(map[string]any)

	pn, _ := props["provider_name"].(map[string]any)
	if pn == nil || pn["type"] != "string" {
		t.Errorf("provider_name = %v, want string", pn)
	}
	requireContains(t, schema, "provider_name", true) // path 必填
	requireContains(t, schema, "code", false)         // query 可选
	requireContains(t, schema, "state", false)        // query 可选
}

// TestBuildInputSchemaFromSwagger_BodyField 验证 body="fieldname"：字段类型（消息）展平到顶层。
func TestBuildInputSchemaFromSwagger_BodyField(t *testing.T) {
	doc := loadAdminSwaggerForTest(t)
	idx := buildSwaggerOpIndex(doc)
	op := lookupSwaggerOp(idx, "POST", "/builtin/admin/api/v1/auth/providers")

	// gateway body="provider"；swagger body 参数 $ref -> v1AuthProvider（字段类型）
	schema := buildInputSchemaFromSwagger(op, "provider", "/builtin/admin/api/v1/auth/providers", doc)
	props, _ := schema["properties"].(map[string]any)

	// v1AuthProvider 的字段被展平（而非包在 "provider" 下）
	for _, f := range []string{"id", "code", "type", "status", "display_name"} {
		if _, ok := props[f]; !ok {
			t.Errorf("missing flattened v1AuthProvider field %q", f)
		}
	}
	if _, ok := props["provider"]; ok {
		t.Errorf("field type should be flattened, not nested under \"provider\"")
	}
	b, _ := json.Marshal(schema)
	if strings.Contains(string(b), "$ref") {
		t.Errorf("schema contains $ref: %s", b)
	}
}

// TestBuildInputSchemaFromSwagger_NilOp 验证 op=nil 降级为仅 path 参数。
func TestBuildInputSchemaFromSwagger_NilOp(t *testing.T) {
	schema := buildInputSchemaFromSwagger(nil, "", "/v1/items/{id}", nil)
	if schema["type"] != "object" {
		t.Fatalf("type = %v", schema["type"])
	}
	// 降级路径复用 buildInputSchema，其 properties 为 map[string]map[string]string
	// （与 buildInputSchemaFromSwagger 的 map[string]any 在 JSON 上等价）
	props, ok := schema["properties"].(map[string]map[string]string)
	if !ok {
		t.Fatalf("properties type = %T, want map[string]map[string]string", schema["properties"])
	}
	if _, ok := props["id"]; !ok {
		t.Errorf("path param id missing in degraded schema")
	}
	requireContains(t, schema, "id", true)
}

// TestBuildInputSchemaFromSwagger_EmptyBody 验证 body="*" 但请求消息为空对象时不新增字段。
// 构造 fixture：body schema 为 {"type":"object"}（无 properties）。
func TestBuildInputSchemaFromSwagger_EmptyBody(t *testing.T) {
	op := &swaggerOperation{
		Parameters: []swaggerParameter{
			{Name: "body", In: "body", Required: true, Schema: json.RawMessage(`{"type":"object"}`)},
		},
	}
	schema := buildInputSchemaFromSwagger(op, "*", "/v1/empty", nil)
	props, _ := schema["properties"].(map[string]any)
	if len(props) != 0 {
		t.Errorf("empty body should add no fields, got %v", props)
	}
	if _, has := schema["required"]; has {
		t.Errorf("empty body should have no required, got %v", schema["required"])
	}
}

// TestBuildInputSchemaFromSwagger_ScalarBodyField 验证 body="fieldname" 标量字段：
// schema 为基本类型时以 bodyField 为键放入顶层。
func TestBuildInputSchemaFromSwagger_ScalarBodyField(t *testing.T) {
	op := &swaggerOperation{
		Parameters: []swaggerParameter{
			{Name: "body", In: "body", Required: true, Schema: json.RawMessage(`{"type":"string"}`)},
		},
	}
	schema := buildInputSchemaFromSwagger(op, "name", "/v1/scalar", nil)
	props, _ := schema["properties"].(map[string]any)
	sub, ok := props["name"].(map[string]any)
	if !ok {
		t.Fatalf("scalar body field should be keyed by bodyField \"name\", got %v", props)
	}
	if sub["type"] != "string" {
		t.Errorf("name.type = %v, want string", sub["type"])
	}
}

// rawArgs 是构造 args map 的便捷函数。
func rawArgs(kv ...string) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = json.RawMessage(kv[i+1])
	}
	return out
}

// parseBody 将 body RawMessage 解析为 map，便于断言。
func parseBody(t *testing.T, b json.RawMessage) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("parse body %q: %v", string(b), err)
	}
	return m
}

// TestBuildRequestBody_BodyStar 验证 body="*"：非 path/query 参数作为 flat JSON body。
func TestBuildRequestBody_BodyStar(t *testing.T) {
	doc := loadAdminSwaggerForTest(t)
	idx := buildSwaggerOpIndex(doc)
	op := lookupSwaggerOp(idx, "POST", "/builtin/admin/api/v1/auth/login")

	body, ok := buildRequestBody(rawArgs("username", `"alice"`, "password_hash", `"x"`), op, "/builtin/admin/api/v1/auth/login", "*")
	if !ok {
		t.Fatal("expected ok")
	}
	m := parseBody(t, body)
	if m["username"] != "alice" || m["password_hash"] != "x" {
		t.Errorf("body = %v, want flat {username,password_hash}", m)
	}
}

// TestBuildRequestBody_BodyField_NoWrap 验证 body="fieldname"（消息字段）：flat 不包装。
// 实证（admin.pb.gw.go: Decode(&protoReq.Provider)）：body 应为字段值本身，
// 即 {"code":...,"display_name":...}，而非 {"provider":{...}}。
func TestBuildRequestBody_BodyField_NoWrap(t *testing.T) {
	doc := loadAdminSwaggerForTest(t)
	idx := buildSwaggerOpIndex(doc)
	op := lookupSwaggerOp(idx, "POST", "/builtin/admin/api/v1/auth/providers")

	body, ok := buildRequestBody(rawArgs("code", `"local"`, "display_name", `"Local"`), op, "/builtin/admin/api/v1/auth/providers", "provider")
	if !ok {
		t.Fatal("expected ok")
	}
	m := parseBody(t, body)
	if m["code"] != "local" || m["display_name"] != "Local" {
		t.Errorf("body = %v, want flat {code,display_name}", m)
	}
	if _, wrapped := m["provider"]; wrapped {
		t.Errorf("body must NOT wrap under \"provider\": %v", m)
	}
}

// TestBuildRequestBody_Empty 验证无 body 参数时返回 "{}"。
func TestBuildRequestBody_Empty(t *testing.T) {
	doc := loadAdminSwaggerForTest(t)
	idx := buildSwaggerOpIndex(doc)
	op := lookupSwaggerOp(idx, "POST", "/builtin/admin/api/v1/auth/login")

	body, ok := buildRequestBody(rawArgs(), op, "/builtin/admin/api/v1/auth/login", "*")
	if !ok {
		t.Fatal("expected ok for empty body args")
	}
	if string(body) != "{}" {
		t.Errorf("empty body = %q, want {}", string(body))
	}
}

// TestBuildRequestBody_BodyFieldEmpty 验证 bodyField="" 返回 (nil, false)。
func TestBuildRequestBody_BodyFieldEmpty(t *testing.T) {
	body, ok := buildRequestBody(rawArgs("a", `"b"`), &swaggerOperation{}, "/v1/x", "")
	if ok || body != nil {
		t.Errorf("bodyField=\"\" should return (nil,false), got (%q,%v)", string(body), ok)
	}
}

// TestBuildRequestBody_Scalar 验证 body="fieldname"（标量字段）：发送字段原始 JSON 值。
func TestBuildRequestBody_Scalar(t *testing.T) {
	op := &swaggerOperation{
		Parameters: []swaggerParameter{
			{Name: "body", In: "body", Required: true, Schema: json.RawMessage(`{"type":"string"}`)},
		},
	}
	body, ok := buildRequestBody(rawArgs("name", `"hello"`), op, "/v1/scalar", "name")
	if !ok {
		t.Fatal("expected ok")
	}
	if string(body) != `"hello"` {
		t.Errorf("scalar body = %q, want \"hello\"", string(body))
	}
}

// TestBuildRequestBody_QueryExcluded 验证 query 参数被排除出 body。
func TestBuildRequestBody_QueryExcluded(t *testing.T) {
	op := &swaggerOperation{
		Parameters: []swaggerParameter{
			{Name: "q", In: "query", Type: "string"},
			{Name: "body", In: "body", Required: true, Schema: json.RawMessage(`{"$ref":"#/definitions/X"}`)},
		},
	}
	body, ok := buildRequestBody(rawArgs("q", `"x"`, "name", `"alice"`), op, "/v1/x", "*")
	if !ok {
		t.Fatal("expected ok")
	}
	m := parseBody(t, body)
	if _, leaked := m["q"]; leaked {
		t.Errorf("query param q must not appear in body: %v", m)
	}
	if m["name"] != "alice" {
		t.Errorf("body = %v, want {name}", m)
	}
}

// TestBuildRequestBody_NilOp 验证 op=nil 退化为「非 path 即 body」。
func TestBuildRequestBody_NilOp(t *testing.T) {
	body, ok := buildRequestBody(rawArgs("foo", `"bar"`), nil, "/v1/x", "*")
	if !ok {
		t.Fatal("expected ok")
	}
	m := parseBody(t, body)
	if m["foo"] != "bar" {
		t.Errorf("body = %v, want {foo:bar}", m)
	}
}

// TestBuildRequestBody_PathExcluded 验证 path 参数被排除出 body。
func TestBuildRequestBody_PathExcluded(t *testing.T) {
	op := &swaggerOperation{
		Parameters: []swaggerParameter{
			{Name: "id", In: "path", Type: "string"},
			{Name: "body", In: "body", Required: true, Schema: json.RawMessage(`{"$ref":"#/definitions/X"}`)},
		},
	}
	body, ok := buildRequestBody(rawArgs("id", `"1"`, "name", `"alice"`), op, "/v1/x/{id}", "*")
	if !ok {
		t.Fatal("expected ok")
	}
	m := parseBody(t, body)
	if _, leaked := m["id"]; leaked {
		t.Errorf("path param id must not appear in body: %v", m)
	}
	if m["name"] != "alice" {
		t.Errorf("body = %v, want {name}", m)
	}
}

// TestBuildRequestBody_NestedPathExcluded 验证点分 path 参数不会泄漏进 body。
func TestBuildRequestBody_NestedPathExcluded(t *testing.T) {
	body, ok := buildRequestBody(
		rawArgs("model.id", `"team-gemma"`, "model", `{"id":"team-gemma","name":"Team Gemma"}`),
		nil,
		"/api/models/{model.id}",
		"*",
	)
	if !ok {
		t.Fatal("expected ok")
	}
	m := parseBody(t, body)
	if _, leaked := m["model.id"]; leaked {
		t.Errorf("nested path param model.id must not appear in body: %v", m)
	}
	model, _ := m["model"].(map[string]any)
	if model["id"] != "team-gemma" || model["name"] != "Team Gemma" {
		t.Errorf("body model = %v", model)
	}
}

func TestResourceSwaggerLookupAndParameterClassification(t *testing.T) {
	get := &swaggerOperation{OperationID: "Service_GetWhitelist", Parameters: []swaggerParameter{{Name: "name", In: "path"}}}
	deleteOp := &swaggerOperation{OperationID: "Service_DeleteWhitelist", Parameters: []swaggerParameter{{Name: "name", In: "path"}, {Name: "etag", In: "query", Required: true}}}
	patch := &swaggerOperation{OperationID: "Service_UpdateWhitelist", Parameters: []swaggerParameter{{Name: "login_whitelist.name", In: "path"}, {Name: "update_mask", In: "query"}, {Name: "login_whitelist", In: "body", Schema: json.RawMessage(`{"type":"object","properties":{"etag":{"type":"string"},"description":{"type":"string"}}}`)}}}
	idx := swaggerOpIndex{
		"GET":    {"/api/admin/{name}": get},
		"DELETE": {"/api/admin/{name}": deleteOp},
		"PATCH":  {"/api/admin/{login_whitelist.name}": patch},
	}
	for _, test := range []struct {
		method, path, id string
		want             *swaggerOperation
	}{
		{"GET", "/api/admin/{name=whitelists/*}", get.OperationID, get},
		{"DELETE", "/api/admin/{name=whitelists/*}", deleteOp.OperationID, deleteOp},
		{"PATCH", "/api/admin/{login_whitelist.name=whitelists/*}", patch.OperationID, patch},
	} {
		if op := lookupSwaggerOp(idx, test.method, test.path, test.id); op != test.want {
			t.Fatalf("operation lost for %s %s: %v", test.method, test.path, op)
		}
	}
	template := "/api/admin/{login_whitelist.name=whitelists/*}"
	args := map[string]json.RawMessage{"login_whitelist.name": json.RawMessage(`"whitelists/292"`), "update_mask": json.RawMessage(`"description"`), "etag": json.RawMessage(`"quoted-version"`), "description": json.RawMessage(`"updated"`)}
	body, ok := buildRequestBody(args, patch, template, "login_whitelist")
	if !ok || strings.Contains(string(body), "login_whitelist.name") || strings.Contains(string(body), "update_mask") || !strings.Contains(string(body), `"description":"updated"`) {
		t.Fatalf("path/query fields leaked into body: %s", body)
	}
	if query := requireQueryURL(t, "http://test/api/admin/whitelists/292", template, patch, args); query != "http://test/api/admin/whitelists/292?update_mask=description" {
		t.Fatalf("wrong query classification: %s", query)
	}
	requireContains(t, buildInputSchemaFromSwagger(deleteOp, "", "/api/admin/{name=whitelists/*}", nil), "etag", true)
}

func requireQueryURL(t *testing.T, base, pathTemplate string, op *swaggerOperation, args map[string]json.RawMessage) string {
	t.Helper()
	out, err := appendQueryParams(base, pathTemplate, op, args)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestAppendQueryParams_Basic 验证 query 参数构建（命名、值编码）。
func TestAppendQueryParams_Basic(t *testing.T) {
	op := &swaggerOperation{
		Parameters: []swaggerParameter{
			{Name: "page_size", In: "query", Type: "integer"},
			{Name: "filter", In: "query", Type: "string"},
		},
	}
	out := requireQueryURL(t, "http://x/api", "/api", op, rawArgs("page_size", "10", "filter", `"active"`))
	// url.Values.Encode 按键排序：filter,page_size
	if out != "http://x/api?filter=active&page_size=10" {
		t.Errorf("query = %q", out)
	}
}

// TestAppendQueryParams_Array 验证数组参数重复参数名。
func TestAppendQueryParams_Array(t *testing.T) {
	op := &swaggerOperation{
		Parameters: []swaggerParameter{{Name: "tag", In: "query", Type: "array"}},
	}
	out := requireQueryURL(t, "http://x/api", "/api", op, rawArgs("tag", `["a","b"]`))
	if !strings.Contains(out, "tag=a") || !strings.Contains(out, "tag=b") {
		t.Errorf("array query = %q, want tag=a&tag=b", out)
	}
}

// TestAppendQueryParams_EmptySkipped 验证空字符串与 null 被跳过。
func TestAppendQueryParams_EmptySkipped(t *testing.T) {
	op := &swaggerOperation{
		Parameters: []swaggerParameter{
			{Name: "filter", In: "query", Type: "string"},
			{Name: "page_size", In: "query", Type: "integer"},
		},
	}
	out := requireQueryURL(t, "http://x/api", "/api", op, rawArgs("filter", `""`, "page_size", "10"))
	if strings.Contains(out, "filter") {
		t.Errorf("empty filter should be skipped: %q", out)
	}
	if !strings.Contains(out, "page_size=10") {
		t.Errorf("page_size should remain: %q", out)
	}
	out2 := requireQueryURL(t, "http://x/api", "/api", op, rawArgs("filter", "null", "page_size", "10"))
	if strings.Contains(out2, "filter") {
		t.Errorf("null filter should be skipped: %q", out2)
	}
}

// TestAppendQueryParams_NilOp 验证 op=nil 时所有非 path 参数走 query。
func TestAppendQueryParams_NilOp(t *testing.T) {
	out := requireQueryURL(t, "http://x/api/{id}", "/api/{id}", nil, rawArgs("id", `"1"`, "a", "1", "b", `"x"`))
	if strings.Contains(out, "id=") {
		t.Errorf("path param id should be excluded: %q", out)
	}
	if !strings.Contains(out, "a=1") || !strings.Contains(out, "b=x") {
		t.Errorf("non-path args should be query: %q", out)
	}
}

// TestAppendQueryParams_NestedPathExcluded 验证点分 path 参数不会泄漏进 query。
func TestAppendQueryParams_NestedPathExcluded(t *testing.T) {
	out := requireQueryURL(t,
		"http://x/api/models/team-gemma",
		"/api/models/{model.id}",
		nil,
		rawArgs("model.id", `"team-gemma"`, "view", `"full"`),
	)
	if strings.Contains(out, "model.id=") || strings.Contains(out, "model.id%3D") {
		t.Errorf("nested path param must not appear in query: %q", out)
	}
	if !strings.Contains(out, "view=full") {
		t.Errorf("non-path arg should remain in query: %q", out)
	}
}

// TestAppendQueryParams_None 验证无 query 参数时 URL 原样返回。
func TestAppendQueryParams_None(t *testing.T) {
	op := &swaggerOperation{
		Parameters: []swaggerParameter{{Name: "q", In: "query", Type: "string"}},
	}
	out := requireQueryURL(t, "http://x/api", "/api", op, rawArgs())
	if out != "http://x/api" {
		t.Errorf("no query -> url unchanged, got %q", out)
	}
}

// TestLookupOpDocs_SwaggerPriority 验证 swagger 优先于 docMap。
func TestLookupOpDocs_SwaggerPriority(t *testing.T) {
	op := &swaggerOperation{Summary: "sw-sum", Description: "sw-desc", Tags: []string{"sw-tag"}}
	docMap := map[string]swaggerMethod{"svc/Method": {summary: "dm-sum", description: "dm-desc", tags: []string{"dm-tag"}}}
	sum, desc, tags := lookupOpDocs(op, docMap, "svc/Method")
	if sum != "sw-sum" || desc != "sw-desc" || len(tags) != 1 || tags[0] != "sw-tag" {
		t.Errorf("swagger should win: sum=%q desc=%q tags=%v", sum, desc, tags)
	}
}

// TestLookupOpDocs_DocMapFallback 验证 op=nil 时 docMap 兜底。
func TestLookupOpDocs_DocMapFallback(t *testing.T) {
	docMap := map[string]swaggerMethod{"svc/Method": {summary: "dm-sum", description: "dm-desc", tags: []string{"dm-tag"}}}
	sum, desc, tags := lookupOpDocs(nil, docMap, "svc/Method")
	if sum != "dm-sum" || desc != "dm-desc" || len(tags) != 1 || tags[0] != "dm-tag" {
		t.Errorf("docMap fallback: sum=%q desc=%q tags=%v", sum, desc, tags)
	}
}

// TestLookupOpDocs_PartialFallback 验证 swagger 缺失字段由 docMap 补齐。
func TestLookupOpDocs_PartialFallback(t *testing.T) {
	op := &swaggerOperation{Summary: "sw-sum"} // 无 description/tags
	docMap := map[string]swaggerMethod{"svc/Method": {description: "dm-desc", tags: []string{"dm-tag"}}}
	sum, desc, tags := lookupOpDocs(op, docMap, "svc/Method")
	if sum != "sw-sum" {
		t.Errorf("summary = %q, want sw-sum", sum)
	}
	if desc != "dm-desc" {
		t.Errorf("description = %q, want dm-desc (fallback)", desc)
	}
	if len(tags) != 1 || tags[0] != "dm-tag" {
		t.Errorf("tags = %v, want [dm-tag] (fallback)", tags)
	}
}
