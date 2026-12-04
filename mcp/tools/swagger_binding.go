package tools

import (
	"strings"

	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/reflect/protoreflect"
)

type bridgeBinding struct {
	selector     string
	rpc          protoreflect.MethodDescriptor
	method       string
	path         string
	body         string
	toolName     string
	operationIDs []string
}

func collectBridgeBindings(rules []*annotations.HttpRule, docs map[string]swaggerMethod) []bridgeBinding {
	nextIndex := make(map[string]int)
	var bindings []bridgeBinding
	for _, rule := range rules {
		selector := rule.GetSelector()
		rpc := bindingMethod(selector)
		service, method := parseSelector(selector)
		if rpc != nil {
			service, method = string(rpc.Parent().Name()), string(rpc.Name())
		}
		if service == "" || method == "" {
			continue
		}
		baseName := toSnakeCase(method)
		for i, binding := range collectHttpBindings(rule) {
			verb, path := httpRuleMethodAndPath(binding)
			if verb == "" || path == "" {
				continue
			}
			operationIDs := []string{service + "_" + method, method}
			if index := nextIndex[selector]; index > 0 {
				suffix := itoa2(index + 1)
				operationIDs[0] += suffix
				operationIDs[1] += suffix
			}
			nextIndex[selector]++
			if configured := docs[selector].operationID; configured != "" {
				operationIDs = append(operationIDs, configured)
			}

			toolName := baseName
			if i > 0 {
				suffix := sanitizePathSuffix(path, verb)
				if suffix == "" {
					suffix = "binding" + itoa2(i)
				}
				toolName += "__" + suffix
			}
			bindings = append(bindings, bridgeBinding{
				selector: selector, rpc: rpc, method: verb, path: path,
				body: binding.GetBody(), toolName: toolName, operationIDs: operationIDs,
			})
		}
	}
	return bindings
}

type swaggerBindingKey struct {
	method, operationID, shape string
}

type swaggerBindingPath struct {
	folded, expanded string
	variables        [][]string
}

func describeSwaggerBinding(path string) swaggerBindingPath {
	folded := pathParamRegex.ReplaceAllString(path, "{}")
	expanded := pathParamRegex.ReplaceAllStringFunc(path, func(token string) string {
		pattern := pathParamRegex.FindStringSubmatch(token)[2]
		if pattern == "" {
			return "{}"
		}
		segments := strings.Split(pattern, "/")
		for i, segment := range segments {
			if segment == "*" {
				segments[i] = "{}"
			}
		}
		return strings.Join(segments, "/")
	})
	return swaggerBindingPath{folded, expanded, pathParamRegex.FindAllStringSubmatch(path, -1)}
}

type swaggerBindingCandidate struct {
	index    int
	verified bool
}

type swaggerBindingMatch struct {
	path       string
	op         *swaggerOperation
	candidates []swaggerBindingCandidate
}

// Match operations before applying MCP tags. The same generated operation ID
// can belong to two RPCs, including one filtered out of MCP or Swagger.
func matchSwaggerBindings(idx swaggerOpIndex, bindings []bridgeBinding) []*swaggerOperation {
	matched := make([]*swaggerOperation, len(bindings))
	if len(idx) == 0 {
		return matched
	}
	paths := make([]swaggerBindingPath, len(bindings))
	index := make(map[swaggerBindingKey][]int)
	for i, binding := range bindings {
		path := describeSwaggerBinding(binding.path)
		paths[i] = path
		for _, id := range binding.operationIDs {
			key := swaggerBindingKey{binding.method, id, path.folded}
			if indexes := index[key]; len(indexes) == 0 || indexes[len(indexes)-1] != i {
				index[key] = append(indexes, i)
			}
			if path.expanded != path.folded {
				key.shape = path.expanded
				if indexes := index[key]; len(indexes) == 0 || indexes[len(indexes)-1] != i {
					index[key] = append(indexes, i)
				}
			}
		}
	}

	var operations []swaggerBindingMatch
	for method, byPath := range idx {
		for path, op := range byPath {
			shape := pathParamRegex.ReplaceAllString(path, "{}")
			owners := index[swaggerBindingKey{method, op.OperationID, shape}]
			match := swaggerBindingMatch{path: path, op: op}
			for _, i := range owners {
				possible, verified := matchesSwaggerPath(paths[i], shape, path, op, len(owners) > 1)
				if possible {
					match.candidates = append(match.candidates, swaggerBindingCandidate{i, verified})
				}
			}
			if len(match.candidates) != 0 {
				operations = append(operations, match)
			}
		}
	}

	for {
		claims := make(map[int][]swaggerBindingMatch)
		for _, operation := range operations {
			var owner swaggerBindingCandidate
			count := 0
			for _, candidate := range operation.candidates {
				if matched[candidate.index] == nil {
					owner = candidate
					count++
				}
			}
			if count == 1 && owner.verified {
				claims[owner.index] = append(claims[owner.index], operation)
			}
		}

		// Resolve only unique claims. A verified resource match may leave
		// an ordinary binding with its own documented operation on the next pass.
		progress := false
		for i, candidates := range claims {
			if len(candidates) == 1 {
				match := candidates[0]
				matched[i] = remapSwaggerPathParameters(match.op, match.path, bindings[i].path)
				progress = true
			}
		}
		if !progress {
			return matched
		}
	}
}

func matchesSwaggerPath(binding swaggerBindingPath, shape, path string, op *swaggerOperation, competing bool) (possible, verified bool) {
	if shape != binding.folded {
		return true, true // Complete expanded path shape already matched.
	}
	documented := pathParamRegex.FindAllStringSubmatch(path, -1)
	if len(documented) != len(binding.variables) {
		return false, false
	}
	verified = true
	for i, variable := range binding.variables {
		if variable[2] == "" || documented[i][2] == variable[2] {
			continue
		}
		// Compare the generator's pattern text. The Gateway template
		// supplies the actual path semantics, including zero segments for **.
		expected := strings.ReplaceAll(strings.ReplaceAll(variable[2], "**", ".+"), "*", "[^/]+")
		found := false
		for _, param := range op.Parameters {
			if param.In == "path" && param.Name == documented[i][1] {
				found = true
				if param.Pattern != expected && (competing || param.Pattern != "") {
					return false, false
				}
				break
			}
		}
		if !found && competing {
			verified = false
		}
	}
	return true, verified
}
