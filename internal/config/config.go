package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"mcp-fence/internal/opa"
)

const (
	maxConfigBytes = 1 << 20 // 1 MiB
	maxJSONDepth   = 64
)

var (
	ErrInvalidConfig = errors.New("invalid server configuration")
	serverName       = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	envVarName       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

type Config struct {
	Servers []Server `json:"servers"`
	Policy  Policy   `json:"policy"`
}

type Server struct {
	Name       string   `json:"name"`
	Command    string   `json:"command"`
	Args       []string `json:"args"`
	EnvAllow   []string `json:"env_allow"`
	Role       string   `json:"role"`
	Entrypoint string   `json:"entrypoint"`
	DepsLock   string   `json:"deps_lock"`
	// NoDepsLock explicitly opts out of dependency pinning. Without it,
	// deps_lock is required so a server cannot swap its dependencies silently.
	NoDepsLock bool `json:"no_deps_lock"`
	// Sandbox optionally confines the stdio child with OS primitives.
	Sandbox *Sandbox `json:"sandbox,omitempty"`
	// Transport is "stdio" (default) or "http" (MCP Streamable HTTP). See http.go.
	Transport string `json:"transport"`
	// URL is the Streamable HTTP endpoint (transport "http" only).
	URL string `json:"url"`
	// HeadersFromEnv maps an HTTP header name to the broker environment
	// variable holding its value (e.g. Authorization). Values never appear in
	// config, lockfile or logs.
	HeadersFromEnv map[string]string `json:"headers_from_env"`
}

// Sandbox is the per-server OS sandbox configuration. Relative read_paths and
// write_paths resolve against the config directory (ResolvePaths).
type Sandbox struct {
	Enabled    bool     `json:"enabled"`
	Network    bool     `json:"network"`
	ReadPaths  []string `json:"read_paths"`
	WritePaths []string `json:"write_paths"`
	// BestEffort lets the server start (with a warning) when the platform
	// cannot provide the requested confinement. Default false: refuse to start.
	BestEffort bool `json:"best_effort"`
	// MaxProcesses is the Windows Job Object active-process limit (0 = 16).
	MaxProcesses int `json:"max_processes"`
}

type Policy struct {
	FSRoots        []string                `json:"fs_roots"`
	AllowedHosts   []string                `json:"allowed_hosts"`
	ProtectedPaths []string                `json:"protected_paths"`
	EnvAllow       []string                `json:"env_allow"`
	ToolOverrides  map[string]ToolOverride `json:"tool_overrides"`
	// AllowValues lists exact argument values that skip the path-glob, URL and host
	// heuristics for one tool (never secret_egress, cross_server_taint or fs_roots).
	AllowValues []AllowValue `json:"allow_values"`
	// OPA optionally consults Open Policy Agent after the built-in policy allowed a call.
	// It can only add denials.
	OPA *opa.Config `json:"opa,omitempty"`
}

// AllowValue is one policy.allow_values entry: Tool is "<server>__<tool>", Key is an
// optional exact argument name, Value the exact argument value.
type AllowValue struct {
	Tool  string `json:"tool"`
	Key   string `json:"key"`
	Value string `json:"value"`
}

const (
	maxAllowValues   = 1024
	maxAllowValueLen = 4096
)

type ToolOverride struct {
	Role string `json:"role"`
}

// Load decodes and validates a single servers.json document.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open server configuration: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read server configuration: %w", err)
	}
	if len(data) > maxConfigBytes {
		return nil, fmt.Errorf("%w: configuration exceeds %d bytes", ErrInvalidConfig, maxConfigBytes)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: configuration must be valid UTF-8", ErrInvalidConfig)
	}
	if err := checkJSON(data); err != nil {
		return nil, err
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("%w: unexpected content after configuration", ErrInvalidConfig)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ResolvePaths rewrites relative fs_roots, protected_paths, entrypoint and
// deps_lock entries to be relative to baseDir (normally the directory of the
// configuration file) so behaviour does not depend on the process CWD.
// Absolute paths and empty entries are left untouched. It is a no-op for an
// empty baseDir.
func (c *Config) ResolvePaths(baseDir string) {
	if c == nil || baseDir == "" {
		return
	}
	join := func(p string) string {
		if p == "" || filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(baseDir, p)
	}
	for i := range c.Servers {
		c.Servers[i].Entrypoint = join(c.Servers[i].Entrypoint)
		c.Servers[i].DepsLock = join(c.Servers[i].DepsLock)
		if sb := c.Servers[i].Sandbox; sb != nil {
			for j, p := range sb.ReadPaths {
				sb.ReadPaths[j] = join(p)
			}
			for j, p := range sb.WritePaths {
				sb.WritePaths[j] = join(p)
			}
		}
	}
	for i, p := range c.Policy.FSRoots {
		c.Policy.FSRoots[i] = join(p)
	}
	for i, p := range c.Policy.ProtectedPaths {
		c.Policy.ProtectedPaths[i] = join(p)
	}
	c.Policy.OPA.ResolvePaths(baseDir)
}

// Validate checks server identities, executable inputs, policy targets, and configured roles.
func (c *Config) Validate() error {
	if c == nil || c.Servers == nil {
		return fmt.Errorf("%w: servers must be an array", ErrInvalidConfig)
	}
	names := make(map[string]bool, len(c.Servers))
	for i, s := range c.Servers {
		if !serverName.MatchString(s.Name) || strings.Contains(s.Name, "__") {
			return fmt.Errorf("%w: servers[%d] has an invalid name", ErrInvalidConfig, i)
		}
		if names[s.Name] {
			return fmt.Errorf("%w: duplicate server %q", ErrInvalidConfig, s.Name)
		}
		names[s.Name] = true
		if err := validateTransport(s); err != nil {
			return err
		}
		if s.Transport == TransportHTTP {
			if !knownRole(s.Role) {
				return fmt.Errorf("%w: server %q has an invalid role", ErrInvalidConfig, s.Name)
			}
			continue
		}
		if strings.TrimSpace(s.Command) == "" || hasControl(s.Command) {
			return fmt.Errorf("%w: server %q requires a valid command", ErrInvalidConfig, s.Name)
		}
		for j, arg := range s.Args {
			if hasControl(arg) {
				return fmt.Errorf("%w: server %q has control characters in args[%d]", ErrInvalidConfig, s.Name, j)
			}
		}
		for j, name := range s.EnvAllow {
			if !envVarName.MatchString(name) {
				return fmt.Errorf("%w: server %q has invalid env_allow[%d]", ErrInvalidConfig, s.Name, j)
			}
		}
		if !knownRole(s.Role) {
			return fmt.Errorf("%w: server %q has an invalid role", ErrInvalidConfig, s.Name)
		}
		if s.Entrypoint != "" && (strings.TrimSpace(s.Entrypoint) == "" || hasControl(s.Entrypoint)) {
			return fmt.Errorf("%w: server %q has an invalid entrypoint", ErrInvalidConfig, s.Name)
		}
		if s.DepsLock != "" && (strings.TrimSpace(s.DepsLock) == "" || hasControl(s.DepsLock)) {
			return fmt.Errorf("%w: server %q has an invalid deps_lock", ErrInvalidConfig, s.Name)
		}
		if s.DepsLock == "" && !s.NoDepsLock {
			return fmt.Errorf("%w: server %q requires deps_lock (or \"no_deps_lock\": true to opt out explicitly)", ErrInvalidConfig, s.Name)
		}
		if s.DepsLock != "" && s.NoDepsLock {
			return fmt.Errorf("%w: server %q sets both deps_lock and no_deps_lock", ErrInvalidConfig, s.Name)
		}
		if err := validateSandbox(s.Name, s.Sandbox); err != nil {
			return err
		}
	}
	for i, root := range c.Policy.FSRoots {
		if !validPathEntry(root) {
			return fmt.Errorf("%w: policy fs_roots[%d] is invalid", ErrInvalidConfig, i)
		}
	}
	for i, path := range c.Policy.ProtectedPaths {
		if !validPathEntry(path) {
			return fmt.Errorf("%w: policy protected_paths[%d] is invalid", ErrInvalidConfig, i)
		}
	}
	for i, host := range c.Policy.AllowedHosts {
		if !validAllowedHost(host) {
			return fmt.Errorf("%w: policy allowed_hosts[%d] is invalid", ErrInvalidConfig, i)
		}
	}
	for i, name := range c.Policy.EnvAllow {
		if !envVarName.MatchString(name) {
			return fmt.Errorf("%w: policy env_allow[%d] is invalid", ErrInvalidConfig, i)
		}
	}
	overrideKeys := make([]string, 0, len(c.Policy.ToolOverrides))
	for key := range c.Policy.ToolOverrides {
		overrideKeys = append(overrideKeys, key)
	}
	slices.Sort(overrideKeys)
	for _, key := range overrideKeys {
		server, tool, ok := strings.Cut(key, "__")
		if !ok || !names[server] || tool == "" || strings.TrimSpace(tool) != tool || hasControl(tool) {
			return fmt.Errorf("%w: tool_overrides key %q must reference a configured server and tool", ErrInvalidConfig, key)
		}
		override := c.Policy.ToolOverrides[key]
		if !knownRole(override.Role) {
			return fmt.Errorf("%w: tool %q has an invalid role", ErrInvalidConfig, key)
		}
	}
	if len(c.Policy.AllowValues) > maxAllowValues {
		return fmt.Errorf("%w: policy allow_values has more than %d entries", ErrInvalidConfig, maxAllowValues)
	}
	for i, av := range c.Policy.AllowValues {
		server, tool, ok := strings.Cut(av.Tool, "__")
		if !ok || !names[server] || tool == "" || strings.TrimSpace(tool) != tool || hasControl(tool) {
			return fmt.Errorf("%w: policy allow_values[%d] tool must be \"<server>__<tool>\" of a configured server", ErrInvalidConfig, i)
		}
		if av.Value == "" || len(av.Value) > maxAllowValueLen || hasControl(av.Value) {
			return fmt.Errorf("%w: policy allow_values[%d] value must be a non-empty string without control characters (max %d bytes)", ErrInvalidConfig, i, maxAllowValueLen)
		}
		if len(av.Key) > maxAllowValueLen || hasControl(av.Key) {
			return fmt.Errorf("%w: policy allow_values[%d] key is invalid", ErrInvalidConfig, i)
		}
	}
	if err := c.Policy.OPA.Validate(); err != nil {
		return fmt.Errorf("%w: policy.opa: %w", ErrInvalidConfig, err)
	}
	return nil
}

func validateSandbox(server string, sb *Sandbox) error {
	if sb == nil {
		return nil
	}
	if sb.MaxProcesses < 0 || sb.MaxProcesses > 4096 {
		return fmt.Errorf("%w: server %q sandbox.max_processes must be between 0 and 4096", ErrInvalidConfig, server)
	}
	if !sb.Enabled && (sb.Network || sb.BestEffort || sb.MaxProcesses != 0 || len(sb.ReadPaths) > 0 || len(sb.WritePaths) > 0) {
		// Fail closed: options on a disabled sandbox would silently do nothing.
		return fmt.Errorf("%w: server %q sets sandbox options but sandbox.enabled is false", ErrInvalidConfig, server)
	}
	for i, p := range sb.ReadPaths {
		if !validPathEntry(p) {
			return fmt.Errorf("%w: server %q sandbox.read_paths[%d] is invalid", ErrInvalidConfig, server, i)
		}
	}
	for i, p := range sb.WritePaths {
		if !validPathEntry(p) {
			return fmt.Errorf("%w: server %q sandbox.write_paths[%d] is invalid", ErrInvalidConfig, server, i)
		}
	}
	return nil
}

func knownRole(role string) bool {
	switch role {
	case "trusted", "untrusted_reader", "sink", "sensitive_reader":
		return true
	}
	return false
}

func hasControl(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
	}
	return false
}

func validPathEntry(p string) bool {
	return strings.TrimSpace(p) != "" && !hasControl(p)
}

func validAllowedHost(h string) bool {
	if h == "" || hasControl(h) {
		return false
	}
	for _, r := range h {
		if unicode.IsSpace(r) {
			return false
		}
	}
	if strings.ContainsAny(h, "/*?#@\\") {
		return false
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Zone() == ""
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		addr, err := netip.ParseAddr(h[1 : len(h)-1])
		return err == nil && addr.Is6() && addr.Zone() == ""
	}
	if strings.ContainsRune(h, ':') {
		host, port, err := net.SplitHostPort(h)
		if err != nil || host == "" || !validPort(port) {
			return false
		}
		if strings.HasPrefix(h, "[") {
			addr, err := netip.ParseAddr(host)
			return err == nil && addr.Is6() && addr.Zone() == ""
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.Is4()
		}
		return validHostname(host)
	}
	return validHostname(h)
}

func validPort(port string) bool {
	if port == "" || port[0] == '0' {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func validHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if !isASCIIAlnum(label[0]) || !isASCIIAlnum(label[len(label)-1]) {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !isASCIIAlnum(c) && c != '-' {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			return true
		}
	}
	return false
}

func isASCIIAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

type jsonSchema int

const (
	schemaAny jsonSchema = iota
	schemaRoot
	schemaServers
	schemaServer
	schemaPolicy
	schemaToolOverrides
	schemaToolOverride
	schemaAllowValues
	schemaAllowValue
	schemaSandbox
	schemaOPA
)

func checkJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkJSONValue(dec, schemaRoot, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: unexpected content after configuration", ErrInvalidConfig)
	}
	return nil
}

func walkJSONValue(dec *json.Decoder, schema jsonSchema, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("%w: configuration nesting too deep", ErrInvalidConfig)
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	switch tok {
	case json.Delim('{'):
		seen := make(map[string]struct{})
		for dec.More() {
			ktok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: %w", ErrInvalidConfig, err)
			}
			key, ok := ktok.(string)
			if !ok {
				return fmt.Errorf("%w: expected object key", ErrInvalidConfig)
			}
			folded := foldKey(key)
			if _, dup := seen[folded]; dup {
				return fmt.Errorf("%w: duplicate key %q", ErrInvalidConfig, key)
			}
			seen[folded] = struct{}{}
			childSchema, allowed := nextObjectFieldSchema(schema, key)
			if !allowed {
				return fmt.Errorf("%w: unknown or non-canonical field %q", ErrInvalidConfig, key)
			}
			if err := walkJSONValue(dec, childSchema, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return fmt.Errorf("%w: malformed object", ErrInvalidConfig)
		}
		return nil
	case json.Delim('['):
		elemSchema := schemaAny
		switch schema {
		case schemaServers:
			elemSchema = schemaServer
		case schemaAllowValues:
			elemSchema = schemaAllowValue
		}
		for dec.More() {
			if err := walkJSONValue(dec, elemSchema, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return fmt.Errorf("%w: malformed array", ErrInvalidConfig)
		}
		return nil
	case json.Delim('}'), json.Delim(']'):
		return fmt.Errorf("%w: unexpected delimiter %v", ErrInvalidConfig, tok)
	default:
		return nil
	}
}

func nextObjectFieldSchema(schema jsonSchema, key string) (jsonSchema, bool) {
	switch schema {
	case schemaRoot:
		switch key {
		case "servers":
			return schemaServers, true
		case "policy":
			return schemaPolicy, true
		default:
			return schemaAny, false
		}
	case schemaServer:
		switch key {
		case "name", "command", "args", "env_allow", "role", "entrypoint", "deps_lock", "no_deps_lock",
			"transport", "url", "headers_from_env":
			return schemaAny, true
		case "sandbox":
			return schemaSandbox, true
		default:
			return schemaAny, false
		}
	case schemaPolicy:
		switch key {
		case "fs_roots", "allowed_hosts", "protected_paths", "env_allow":
			return schemaAny, true
		case "tool_overrides":
			return schemaToolOverrides, true
		case "allow_values":
			return schemaAllowValues, true
		case "opa":
			return schemaOPA, true
		default:
			return schemaAny, false
		}
	case schemaToolOverrides:
		return schemaToolOverride, true
	case schemaToolOverride:
		if key == "role" {
			return schemaAny, true
		}
		return schemaAny, false
	case schemaOPA:
		switch key {
		case "url", "binary", "policy_files", "query", "timeout_ms":
			return schemaAny, true
		}
		return schemaAny, false
	case schemaAllowValue:
		switch key {
		case "tool", "key", "value":
			return schemaAny, true
		}
		return schemaAny, false
	case schemaSandbox:
		switch key {
		case "enabled", "network", "read_paths", "write_paths", "best_effort", "max_processes":
			return schemaAny, true
		}
		return schemaAny, false
	default:
		return schemaAny, true
	}
}

// foldKey maps every rune to the smallest rune in its strings.EqualFold equivalence class.
func foldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		lowest := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < lowest {
				lowest = f
			}
		}
		b.WriteRune(lowest)
	}
	return b.String()
}
