package tools

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"
)

type mapQueryParameter struct {
	path   string
	field  protoreflect.FieldDescriptor
	key    string
	legacy bool
}

func appendMapQueryParameters(params []swaggerParameter, name, jsonName string, field protoreflect.FieldDescriptor, documented map[string]swaggerParameter) []swaggerParameter {
	value := field.MapValue()
	if message := value.Message(); message != nil && protoJSONType(value) == "object" &&
		message.FullName() != "google.protobuf.Struct" && message.FullName() != "google.protobuf.Value" {
		return params
	}

	object := swaggerParameter{Name: name, In: "query", mapQuery: &mapQueryParameter{path: name, field: field}}
	if name != jsonName {
		object.queryAlias = jsonName
	}
	for _, index := range slices.Sorted(maps.Keys(documented)) {
		param := documented[index]
		if param.In != "query" {
			continue
		}
		if param.Name == name || param.Name == jsonName {
			object.Required = object.Required || param.Required
			object.Description = param.Description
			continue
		}
		bracket := strings.LastIndexByte(param.Name, '[')
		if bracket < 0 || (param.Name[:bracket] != name && param.Name[:bracket] != jsonName) {
			continue
		}
		key, closed := strings.CutSuffix(param.Name[bracket+1:], "]")
		if !closed {
			continue
		}
		if object.Description == "" {
			object.Description = param.Description
		}
		// Swagger may use the key type (for example, "integer") in brackets.
		// Advertise it as a legacy argument only if it is also a valid key.
		if _, err := mapQueryKey(key, field.MapKey().Kind()); err != nil {
			object.Required = object.Required || param.Required
			continue
		}
		param.mapQuery = &mapQueryParameter{path: name, field: field, key: key, legacy: true}
		params = append(params, param)
	}
	return append(params, object)
}

func (p *mapQueryParameter) schema(description string) map[string]any {
	value := p.field.MapValue()
	valueSchema := map[string]any{"type": protoJSONType(value)}
	if value.Message() != nil && value.Message().FullName() == "google.protobuf.Value" {
		valueSchema = map[string]any{}
	}
	out := map[string]any{"type": "object", "additionalProperties": valueSchema}
	if description != "" {
		out["description"] = description
	}
	return out
}

// A required map accepts the new object or the previously required bracketed arguments.
func requiredMapQuerySchemas(params []swaggerParameter) []map[string]any {
	var schemas []map[string]any
	for _, param := range params {
		if param.mapQuery == nil || param.mapQuery.legacy {
			continue
		}
		var legacyRequired []string
		for _, alias := range params {
			if alias.mapQuery != nil && alias.mapQuery.legacy && alias.mapQuery.path == param.mapQuery.path && alias.Required {
				legacyRequired = append(legacyRequired, alias.Name)
			}
		}
		required := map[string]any{"required": []string{param.Name}}
		if len(legacyRequired) > 0 {
			schemas = append(schemas, map[string]any{"anyOf": []map[string]any{required, {"required": legacyRequired}}})
		} else if param.Required {
			schemas = append(schemas, required)
		}
	}
	return schemas
}

func (p *mapQueryParameter) addValues(values url.Values, argument string, raw json.RawMessage) error {
	if p.legacy {
		return p.addEntry(values, argument, p.key, raw)
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || entries == nil {
		return fmt.Errorf("map query parameter %q must be a JSON object", argument)
	}
	for key, value := range entries {
		if err := p.addEntry(values, argument, key, value); err != nil {
			return err
		}
	}
	return nil
}

func (p *mapQueryParameter) addEntry(values url.Values, argument, key string, raw json.RawMessage) error {
	canonical, err := mapQueryKey(key, p.field.MapKey().Kind())
	if err != nil {
		return fmt.Errorf("invalid key in map query parameter %q", argument)
	}
	wireName := p.path + "[" + canonical + "]"
	if values.Has(wireName) {
		return fmt.Errorf("duplicate key in map query parameter %q", p.path)
	}
	value, ok := mapQueryValue(raw, p.field.MapValue())
	if !ok {
		return fmt.Errorf("invalid value in map query parameter %q", argument)
	}
	values.Set(wireName, value)
	return nil
}

// Normalize the key as the gateway would, so different spellings of the
// same numeric or boolean key cannot overwrite one another in the gateway.
func mapQueryKey(key string, kind protoreflect.Kind) (string, error) {
	switch kind {
	case protoreflect.StringKind:
		// An opening bracket or newline changes how Gateway parses the key.
		if strings.ContainsAny(key, "[\n") {
			return "", fmt.Errorf("key cannot be bracket-encoded")
		}
		return key, nil
	case protoreflect.BoolKind:
		value, err := strconv.ParseBool(key)
		return strconv.FormatBool(value), err
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		value, err := strconv.ParseInt(key, 10, 32)
		return strconv.FormatInt(value, 10), err
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		value, err := strconv.ParseInt(key, 10, 64)
		return strconv.FormatInt(value, 10), err
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		value, err := strconv.ParseUint(key, 10, 32)
		return strconv.FormatUint(value, 10), err
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		value, err := strconv.ParseUint(key, 10, 64)
		return strconv.FormatUint(value, 10), err
	default:
		return "", fmt.Errorf("unsupported map key type %s", kind)
	}
}

func mapQueryValue(raw json.RawMessage, field protoreflect.FieldDescriptor) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	if message := field.Message(); message != nil {
		switch message.FullName() {
		case "google.protobuf.Value":
			return string(raw), true
		case "google.protobuf.Struct":
			return string(raw), raw[0] == '{'
		}
	}
	switch raw[0] {
	case '"':
		var value string
		err := json.Unmarshal(raw, &value)
		return value, err == nil
	case '{', '[', 'n':
		return "", false
	default:
		return string(raw), true
	}
}
