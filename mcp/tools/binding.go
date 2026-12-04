package tools

import (
	"encoding/json"
	"maps"
	"net/http"
	"strings"

	"google.golang.org/genproto/googleapis/api/visibility"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

func bindingMethod(selector string) protoreflect.MethodDescriptor {
	desc, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(selector))
	if err != nil {
		return nil
	}
	method, _ := desc.(protoreflect.MethodDescriptor)
	return method
}

// bindingOperation uses generated Swagger for ordinary parameters and the
// gateway binding and descriptor for field locations and transcoding details.
func bindingOperation(swagger *swaggerOperation, request protoreflect.MessageDescriptor, method, template, body string) *swaggerOperation {
	op := &swaggerOperation{}
	documented := make(map[string]swaggerParameter)
	if swagger != nil {
		for _, p := range swagger.Parameters {
			if p.In == "body" && body != "" {
				op.Parameters = append(op.Parameters, p)
			}
			documented[p.In+":"+p.Name] = p
		}
	}

	pathFields := pathParamNames(template)
	for _, match := range pathParamRegex.FindAllStringSubmatch(template, -1) {
		name := match[1]
		param, ok := documented["path:"+name]
		if !ok {
			param = swaggerParameter{Name: name, In: "path", Type: "string"}
			if field := lookupBindingField(request, name); field != nil {
				param.Type = protoJSONType(field)
			}
		}
		op.Parameters = append(op.Parameters, param)
	}

	if body != "*" {
		query := bindingQuery{
			documented: documented,
			paths:      documentedQueryPaths(swagger),
			excluded:   maps.Clone(pathFields),
			patchMask:  method == http.MethodPatch && body != "",
			bound:      make(map[protoreflect.FieldDescriptor]bool),
		}
		query.excludeBinding(request, body)
		for path := range pathFields {
			query.excludeBinding(request, path)
		}
		query.add(op, request, "", "", false, swagger == nil, 0)
		disambiguateBodyAndQuery(op, request, body, pathFields, documented)
	}
	if body != "" && bodyParamSchemaKind(op) == "" {
		var schema map[string]any
		if body == "*" {
			schema = bindingMessageSchema(request, pathFields, "", 0)
		} else if field := lookupBindingField(request, body); field != nil && !restrictedBindingField(field) {
			schema = bindingFieldSchema(field, pathFields, body, 0)
		}
		if schema != nil {
			raw, _ := json.Marshal(schema)
			op.Parameters = append(op.Parameters, swaggerParameter{Name: body, In: "body", Schema: raw})
		}
	}
	return op
}

// Preserve the location of an existing flat argument when a named body and a
// query field share a name. Only the other field needs an explicit alias.
func disambiguateBodyAndQuery(op *swaggerOperation, request protoreflect.MessageDescriptor, body string, pathFields map[string]struct{}, documented map[string]swaggerParameter) {
	bodyField := lookupBindingField(request, body)
	if bodyField == nil || bodyField.Message() == nil || bodyField.IsList() || bodyField.IsMap() {
		return
	}

	bodyNames := make(map[string]bool)
	fields := bodyField.Message().Fields()
	for i := 0; i < fields.Len(); i++ {
		field := fields.Get(i)
		protoName := string(field.Name())
		if _, bound := pathFields[body+"."+protoName]; !bound {
			bodyNames[protoName] = true
			bodyNames[field.JSONName()] = true
		}
	}
	occupied := maps.Clone(bodyNames)
	for _, param := range op.Parameters {
		occupied[param.Name] = true
	}
	for i := range op.Parameters {
		param := &op.Parameters[i]
		if param.In != "query" || !bodyNames[param.Name] {
			continue
		}
		name := param.Name
		_, legacyQuery := documented["query:"+name]
		if legacyQuery && (param.mapQuery == nil || param.mapQuery.legacy) {
			if op.bodyAliases == nil {
				op.bodyAliases = make(map[string]string)
			}
			op.bodyAliases[name] = reserveArgumentName(occupied, body+"."+name)
			continue
		}
		param.queryName = name
		param.Name = reserveArgumentName(occupied, "query."+name)
	}
	for i := range op.Parameters {
		param := &op.Parameters[i]
		if occupied[param.queryAlias] {
			param.queryAlias = ""
		}
	}
}

func reserveArgumentName(occupied map[string]bool, base string) string {
	name := base
	for suffix := 2; occupied[name]; suffix++ {
		name = base + "_" + itoa2(suffix)
	}
	occupied[name] = true
	return name
}

func lookupBindingField(message protoreflect.MessageDescriptor, path string) protoreflect.FieldDescriptor {
	var field protoreflect.FieldDescriptor
	for _, name := range strings.Split(path, ".") {
		if message == nil {
			return nil
		}
		field = message.Fields().ByName(protoreflect.Name(name))
		if field == nil {
			return nil
		}
		message = field.Message()
	}
	return field
}

type bindingQuery struct {
	documented map[string]swaggerParameter
	paths      map[string]bool
	excluded   map[string]struct{}
	patchMask  bool
	bound      map[protoreflect.FieldDescriptor]bool
}

const fieldMaskMessage = "google.protobuf.FieldMask"

// Include parent paths so the descriptor walk can reach every explicitly
// documented parameter without lifting the inference depth limit.
func documentedQueryPaths(swagger *swaggerOperation) map[string]bool {
	paths := make(map[string]bool)
	if swagger != nil {
		for _, param := range swagger.Parameters {
			if param.In != "query" {
				continue
			}
			path, _, _ := strings.Cut(param.Name, "[")
			for path != "" {
				paths[path] = true
				end := strings.LastIndexByte(path, '.')
				if end < 0 {
					break
				}
				path = path[:end]
			}
		}
	}
	return paths
}

// A path or body binding selects its oneof members before query decoding.
func (q bindingQuery) excludeBinding(request protoreflect.MessageDescriptor, path string) {
	if path == "" {
		return
	}
	q.excluded[path] = struct{}{}
	prefix := ""
	var field protoreflect.FieldDescriptor
	for _, name := range strings.Split(path, ".") {
		if request == nil {
			return
		}
		field = request.Fields().ByName(protoreflect.Name(name))
		if field == nil {
			return
		}
		if group := field.ContainingOneof(); group != nil && !group.IsSynthetic() {
			for i := 0; i < group.Fields().Len(); i++ {
				sibling := group.Fields().Get(i).Name()
				if sibling != field.Name() {
					q.excluded[prefix+string(sibling)] = struct{}{}
				}
			}
		}
		prefix += name + "."
		request = field.Message()
	}
	q.bound[field] = true
}

func restrictedBindingField(field protoreflect.FieldDescriptor) bool {
	options := field.Options()
	if !proto.HasExtension(options, visibility.E_FieldVisibility) {
		return false
	}
	rule, _ := proto.GetExtension(options, visibility.E_FieldVisibility).(*visibility.VisibilityRule)
	return strings.TrimSpace(rule.GetRestriction()) != ""
}

func (q bindingQuery) add(op *swaggerOperation, message protoreflect.MessageDescriptor, prefix, jsonPrefix string, documentedOnly, infer bool, depth int) {
	for i := 0; i < message.Fields().Len(); i++ {
		field := message.Fields().Get(i)
		name := prefix + string(field.Name())
		jsonName := jsonPrefix + field.JSONName()
		if _, excluded := q.excluded[name]; excluded {
			continue
		}
		requireDocs := documentedOnly || depth > swaggerInlineMaxDepth || restrictedBindingField(field)
		if requireDocs && !q.paths[name] && !q.paths[jsonName] {
			continue
		}
		if field.IsMap() {
			op.Parameters = appendMapQueryParameters(op.Parameters, name, jsonName, field, q.documented)
			continue
		}
		if param, ok := q.documented["query:"+name]; ok {
			if name != jsonName {
				param.queryAlias = jsonName
			}
			op.Parameters = append(op.Parameters, param)
			continue
		}
		if param, ok := q.documented["query:"+jsonName]; ok {
			param.queryAlias = name
			op.Parameters = append(op.Parameters, param)
			continue
		}
		// The generator can omit a field at another location when the same
		// message type is also used by a path or body binding.
		inferField := infer || q.bound[field]
		fieldType := protoJSONType(field)
		if fieldType == "object" {
			if !field.IsList() {
				q.add(op, field.Message(), name+".", jsonName+".", requireDocs, inferField, depth+1)
			}
			continue
		}
		// The generator can omit the root FieldMask for a named PATCH body.
		patchMask := q.patchMask && name == "update_mask" && field.Message() != nil && field.Message().FullName() == fieldMaskMessage
		if requireDocs || (!inferField && !patchMask) {
			continue
		}
		param := swaggerParameter{Name: name, In: "query", Type: fieldType}
		if name != jsonName {
			param.queryAlias = jsonName
		}
		if field.IsList() {
			param.Type = "array"
			param.Items, _ = json.Marshal(map[string]string{"type": fieldType})
		}
		op.Parameters = append(op.Parameters, param)
	}
}

func bindingMessageSchema(message protoreflect.MessageDescriptor, pathFields map[string]struct{}, parent string, depth int) map[string]any {
	out := map[string]any{"type": "object"}
	if depth > swaggerInlineMaxDepth {
		return out
	}
	properties := make(map[string]any)
	for i := 0; i < message.Fields().Len(); i++ {
		field := message.Fields().Get(i)
		name := string(field.Name())
		path := name
		if parent != "" {
			path = parent + "." + name
		}
		if _, bound := pathFields[path]; !bound && !restrictedBindingField(field) {
			properties[name] = bindingFieldSchema(field, pathFields, path, depth)
		}
	}
	out["properties"] = properties
	return out
}

func bindingFieldSchema(field protoreflect.FieldDescriptor, pathFields map[string]struct{}, path string, depth int) map[string]any {
	if field.IsMap() {
		return map[string]any{"type": "object"}
	}
	fieldType := protoJSONType(field)
	schema := map[string]any{"type": fieldType}
	if fieldType == "object" {
		schema = bindingMessageSchema(field.Message(), pathFields, path, depth+1)
	}
	if field.IsList() {
		return map[string]any{"type": "array", "items": schema}
	}
	return schema
}

func protoJSONType(field protoreflect.FieldDescriptor) string {
	switch field.Kind() {
	case protoreflect.BoolKind:
		return "boolean"
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind, protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		return "integer"
	case protoreflect.FloatKind, protoreflect.DoubleKind:
		return "number"
	case protoreflect.MessageKind, protoreflect.GroupKind:
		switch field.Message().FullName() {
		case fieldMaskMessage, "google.protobuf.Timestamp", "google.protobuf.Duration", "google.protobuf.StringValue",
			"google.protobuf.BytesValue", "google.protobuf.Int64Value", "google.protobuf.UInt64Value":
			return "string"
		case "google.protobuf.BoolValue":
			return "boolean"
		case "google.protobuf.Int32Value", "google.protobuf.UInt32Value":
			return "integer"
		case "google.protobuf.FloatValue", "google.protobuf.DoubleValue":
			return "number"
		default:
			return "object"
		}
	default:
		return "string"
	}
}
