package policy

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

type Role string

const (
	RoleTrusted         Role = "trusted"
	RoleUntrustedReader Role = "untrusted_reader"
	RoleSensitiveReader Role = "sensitive_reader"
	RoleSink            Role = "sink"
)

type Call struct {
	Server, Tool string
	Args         json.RawMessage
	Role         Role
	Annotations  json.RawMessage
}

type Decision struct {
	Allow        bool
	Rule, Reason string
}

type ToolOverride struct {
	Role Role `json:"role"`
}

type PolicyConfig struct {
	FSRoots        []string                `json:"fs_roots"`
	AllowedHosts   []string                `json:"allowed_hosts"`
	ProtectedPaths []string                `json:"protected_paths"`
	EnvAllow       []string                `json:"env_allow"`
	ToolOverrides  map[string]ToolOverride `json:"tool_overrides"`
}

type Engine struct {
	cfg PolicyConfig
}

// New takes a snapshot of the broker's trusted policy.
func New(cfg PolicyConfig) *Engine {
	cfg.FSRoots = slices.Clone(cfg.FSRoots)
	cfg.AllowedHosts = slices.Clone(cfg.AllowedHosts)
	cfg.ProtectedPaths = slices.Clone(cfg.ProtectedPaths)
	cfg.EnvAllow = slices.Clone(cfg.EnvAllow)
	cfg.ToolOverrides = maps.Clone(cfg.ToolOverrides)
	return &Engine{cfg: cfg}
}

// Session belongs to one client. Its zero value is ready for use.
type Session struct {
	mu         sync.RWMutex
	origins    map[string]struct{}
	secrets    secretSet
	unreadable bool // A sensitive result could not be inspected.
}

func (e *Engine) role(c Call) Role {
	if override, ok := e.cfg.ToolOverrides[c.Server+"__"+c.Tool]; ok {
		return override.Role
	}
	return c.Role
}

func deny(rule, reason string) Decision {
	return Decision{Rule: rule, Reason: reason}
}

// CheckCall evaluates a call against the configured capabilities and session history.
func (e *Engine) CheckCall(s *Session, c Call) Decision {
	if s == nil || c.Server == "" {
		return deny("invalid_call", "session and server are required")
	}
	role := e.role(c)
	switch role {
	case RoleTrusted, RoleSensitiveReader, RoleUntrustedReader, RoleSink:
	default:
		return deny("invalid_role", "unknown configured role")
	}
	var hints struct {
		Destructive bool  `json:"destructiveHint"`
		OpenWorld   bool  `json:"openWorldHint"`
		ReadOnly    *bool `json:"readOnlyHint"`
	}
	if len(c.Annotations) != 0 && json.Unmarshal(c.Annotations, &hints) != nil {
		return deny("invalid_annotations", "malformed tool annotations")
	}
	args, ok := parseArgs(c.Args)
	if !ok {
		return deny("invalid_arguments", "expected an arguments object")
	}
	sink := role == RoleSink || hints.Destructive || hints.OpenWorld || (hints.ReadOnly != nil && !*hints.ReadOnly)
	if d := s.checkFlow(c.Server, sink, args); !d.Allow {
		return d
	}
	var targets argumentTargets
	if !targets.collect("", args) {
		return deny("invalid_arguments", "invalid path or URL argument")
	}
	for _, path := range targets.paths {
		resolved, err := resolvePath(path)
		if err != nil || !underAny(e.cfg.FSRoots, resolved) {
			return deny("path_outside_roots", "path is outside the permitted roots or cannot be resolved")
		}
	}
	for _, raw := range targets.urls {
		if !e.allowedURL(raw) {
			return deny("host_not_allowed", "URL requires an allowed host")
		}
	}
	return Decision{Allow: true}
}

func (s *Session) checkFlow(server string, sink bool, args map[string]any) Decision {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.unreadable || s.secrets.inArgs(args) {
		return deny("secret_egress", "sensitive data cannot be cleared for egress")
	}
	if sink {
		for origin := range s.origins {
			if origin != server {
				return deny("cross_server_taint", "sink is on a different server from untrusted data")
			}
		}
	}
	return Decision{Allow: true}
}

func (e *Engine) allowedURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || strings.Contains(raw, `\`) {
		return false
	}
	hostname := strings.Map(lowerASCII, u.Hostname())
	authority := strings.Map(lowerASCII, u.Host)
	for _, host := range e.cfg.AllowedHosts {
		host = strings.Map(lowerASCII, host)
		if host == hostname || host == authority {
			return true
		}
	}
	return false
}

// DNS host comparison folds only ASCII letters.
func lowerASCII(r rune) rune {
	if 'A' <= r && r <= 'Z' {
		return r + ('a' - 'A')
	}
	return r
}

// ObserveResult records the origin of untrusted data and strings returned by sensitive reads.
func (e *Engine) ObserveResult(s *Session, c Call, result json.RawMessage) {
	if s == nil {
		return
	}
	role := e.role(c)
	sensitive := role == RoleSensitiveReader || e.readsProtected(c.Args)
	if !sensitive && role != RoleUntrustedReader {
		return
	}
	var values any
	readable := !sensitive || decode(result, &values)
	s.mu.Lock()
	defer s.mu.Unlock()
	if role == RoleUntrustedReader {
		if s.origins == nil {
			s.origins = make(map[string]struct{})
		}
		s.origins[c.Server] = struct{}{}
	}
	if sensitive {
		if !readable {
			s.unreadable = true
			return
		}
		if s.secrets == nil {
			s.secrets = make(secretSet)
		}
		s.secrets.observe(values)
	}
}

func decode(raw json.RawMessage, dest any) bool {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	return decoder.Decode(dest) == nil
}

func parseArgs(raw json.RawMessage) (map[string]any, bool) {
	if len(raw) == 0 { // MCP permits omission of the arguments object.
		return nil, true
	}
	var args map[string]any
	ok := decode(raw, &args) && args != nil
	return args, ok
}

type argumentTargets struct {
	paths []string
	urls  []string
}

// Preserve the field name through an array (e.g. paths), including nested arguments.
func (t *argumentTargets) collect(field string, v any) bool {
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			if !t.collect(field, item) {
				return false
			}
		}
	case map[string]any:
		if fieldKind(field) != "" {
			return false
		}
		for name, item := range v {
			if !t.collect(name, item) {
				return false
			}
		}
	default:
		s, isString := v.(string)
		switch fieldKind(field) {
		case "url":
			t.urls = append(t.urls, s)
		case "path":
			t.paths = append(t.paths, s)
			if looksLikeURL(s) {
				t.urls = append(t.urls, s)
			}
		default:
			if looksLikeURL(s) {
				t.urls = append(t.urls, s)
			} else if looksLikePath(s) {
				t.paths = append(t.paths, s)
			}
			return true
		}
		return isString && s != ""
	}
	return true
}

func fieldKind(name string) string {
	// Match path, filePath, input_path, etc., without treating "profile" as a file.
	switch strings.ToLower(name) {
	case "filename", "filenames", "file_name", "file_names":
		return "path"
	}
	for i := len(name) - 1; i >= 0; i-- {
		if name[i] == '_' || name[i] == '-' {
			name = name[i+1:]
			break
		}
		if i > 0 && name[i] >= 'A' && name[i] <= 'Z' && name[i-1] >= 'a' && name[i-1] <= 'z' {
			name = name[i:]
			break
		}
	}
	switch strings.ToLower(name) {
	case "url", "urls", "uri", "uris", "href":
		return "url"
	case "path", "paths", "filepath", "filepaths", "file", "files", "filename", "filenames",
		"dir", "dirs", "directory", "directories", "source", "destination":
		return "path"
	}
	return ""
}

func looksLikeURL(s string) bool {
	scheme, _, ok := strings.Cut(s, "://")
	return ok && scheme != "" && !strings.ContainsAny(scheme, " \t\n\r/\\")
}
