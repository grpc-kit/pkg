package mcp

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var originHostname = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

type originPattern struct {
	scheme    string
	host      string
	port      uint16
	subdomain bool
}

func parseOrigin(raw string, allowWildcard bool) (originPattern, bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		u.Path != "" || strings.ContainsAny(raw, "?#") || strings.HasSuffix(u.Host, ":") {
		return originPattern{}, false
	}
	host, subdomain := strings.CutPrefix(strings.ToLower(u.Hostname()), "*.")
	if subdomain && !allowWildcard {
		return originPattern{}, false
	}
	bracketed := strings.HasPrefix(u.Host, "[")
	if ip, err := netip.ParseAddr(host); err == nil {
		if subdomain || ip.Zone() != "" || ip.Is6() != bracketed {
			return originPattern{}, false
		}
		host = ip.String()
	} else if bracketed || len(host) > 253 || !originHostname.MatchString(host) ||
		(subdomain && !strings.Contains(host, ".")) {
		return originPattern{}, false
	}

	port := uint64(80)
	if u.Scheme == "https" {
		port = 443
	}
	if explicitPort := u.Port(); explicitPort != "" {
		port, err = strconv.ParseUint(explicitPort, 10, 16)
		if err != nil {
			return originPattern{}, false
		}
	}
	return originPattern{scheme: u.Scheme, host: host, port: uint16(port), subdomain: subdomain}, true
}

func (p originPattern) matches(origin originPattern) bool {
	if p.scheme != origin.scheme || p.port != origin.port {
		return false
	}
	if !p.subdomain {
		return p.host == origin.host
	}
	label, found := strings.CutSuffix(origin.host, "."+p.host)
	return found && label != "" && !strings.Contains(label, ".")
}

func withAllowedOrigins(next http.Handler, entries []string) (http.Handler, error) {
	if entries == nil {
		return next, nil
	}
	patterns := make([]originPattern, 0, len(entries))
	for i, entry := range entries {
		pattern, ok := parseOrigin(entry, true)
		if !ok {
			return nil, fmt.Errorf("invalid aiconnector.mcp_server.allowed_origins[%d], expected an HTTP or HTTPS origin", i)
		}
		patterns = append(patterns, pattern)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		values := r.Header.Values("Origin")
		if len(values) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		origin, valid := parseOrigin(values[0], false)
		if len(values) != 1 || !valid || !slices.ContainsFunc(patterns, func(p originPattern) bool { return p.matches(origin) }) {
			http.Error(w, "cross-origin MCP request is forbidden", http.StatusForbidden)
			return
		}

		header := w.Header()
		header.Set("Access-Control-Allow-Origin", values[0])
		header.Set("Access-Control-Allow-Credentials", "true")
		header.Set("Access-Control-Expose-Headers", "Mcp-Session-Id, MCP-Protocol-Version, WWW-Authenticate")
		if method := r.Header.Get("Access-Control-Request-Method"); r.Method == http.MethodOptions && method != "" {
			header.Add("Vary", "Access-Control-Request-Method")
			header.Add("Vary", "Access-Control-Request-Headers")
			switch method {
			case http.MethodGet, http.MethodPost, http.MethodDelete:
				header.Set("Access-Control-Allow-Methods", method)
			default:
				http.Error(w, "cross-origin MCP method is forbidden", http.StatusForbidden)
				return
			}
			if requested := r.Header.Get("Access-Control-Request-Headers"); requested != "" {
				header.Set("Access-Control-Allow-Headers", requested)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	}), nil
}
