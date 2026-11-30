package policy

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net"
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

type toolKey struct {
	Server string
	Tool   string
}

type allowedHostEntry struct {
	host string
	port string
}

type Engine struct {
	cfg          PolicyConfig
	overrides    map[toolKey]ToolOverride
	allowedHosts []allowedHostEntry
	// invalidConfig is set when the configuration cannot be applied faithfully (a tool
	// override whose key is not "<server>__<tool>"). Every call is then denied.
	invalidConfig bool
}

// New takes a snapshot of the broker's trusted policy.
func New(cfg PolicyConfig) *Engine {
	cfg.FSRoots = slices.Clone(cfg.FSRoots)
	cfg.AllowedHosts = slices.Clone(cfg.AllowedHosts)
	cfg.ProtectedPaths = slices.Clone(cfg.ProtectedPaths)
	cfg.EnvAllow = slices.Clone(cfg.EnvAllow)
	cfg.ToolOverrides = maps.Clone(cfg.ToolOverrides)

	overrides := make(map[toolKey]ToolOverride, len(cfg.ToolOverrides))
	invalidConfig := false
	for rawKey, override := range cfg.ToolOverrides {
		server, tool, ok := strings.Cut(rawKey, "__")
		if !ok || server == "" || tool == "" {
			// A dropped override could silently loosen the role the operator intended.
			invalidConfig = true
			continue
		}
		overrides[toolKey{Server: server, Tool: tool}] = override
	}

	allowedHosts := make([]allowedHostEntry, 0, len(cfg.AllowedHosts))
	for _, rawHost := range cfg.AllowedHosts {
		if entry, ok := parseAllowedHost(rawHost); ok {
			allowedHosts = append(allowedHosts, entry)
		}
	}

	return &Engine{
		cfg:          cfg,
		overrides:    overrides,
		allowedHosts: allowedHosts,

		invalidConfig: invalidConfig,
	}
}

// Session belongs to one client. Its zero value is ready for use.
type Session struct {
	mu         sync.RWMutex
	origins    map[string]struct{}
	secrets    secretSet
	unreadable bool // A sensitive result could not be inspected.

	// egress is a bounded window of normalized string data from allowed sink calls, used
	// to detect a secret split across consecutive calls (see chunks.go).
	egress      []string
	egressBytes int
}

func (e *Engine) role(c Call) Role {
	if override, ok := e.overrides[toolKey{Server: c.Server, Tool: c.Tool}]; ok {
		return override.Role
	}
	return c.Role
}

func deny(rule, reason string) Decision {
	return Decision{Rule: rule, Reason: reason}
}

// CheckCall evaluates a call against the configured capabilities and session history.
//
// Calls that can introduce untrusted data (RoleUntrustedReader or openWorldHint:true)
// pessimistically taint the session upon allow so pipelined sink calls cannot race ahead
// of ObserveResult.
//
// Symlink TOCTOU limit: path validation runs in userspace before the child MCP server
// opens the target. A concurrent writer able to swap a directory component (including a
// non-existent parent created after CheckCall) for a symlink between validation and open
// cannot be prevented purely in userspace; full mitigation requires OS sandboxing.
func (e *Engine) CheckCall(s *Session, c Call) Decision {
	if s == nil || c.Server == "" {
		return deny("invalid_call", "session and server are required")
	}
	if e.invalidConfig {
		return deny("invalid_config", "policy configuration contains an invalid tool override")
	}
	role := e.role(c)
	switch role {
	case RoleTrusted, RoleSensitiveReader, RoleUntrustedReader, RoleSink:
	default:
		return deny("invalid_role", "unknown configured role")
	}
	hints, ok := parseAnnotations(c.Annotations)
	if !ok {
		return deny("invalid_annotations", "malformed tool annotations")
	}
	args, ok := parseArgs(c.Args)
	if !ok {
		return deny("invalid_arguments", "expected an arguments object")
	}
	var targets argumentTargets
	targetsOK := targets.collect("", args)
	// Fail closed: an untrusted reader (whatever its annotations say or omit) and any call
	// addressed to a URL or host count as sinks. A sensitive reader without hints is not
	// one: reading a secret after untrusted data is allowed, and egress is caught later.
	sink := role == RoleSink || role == RoleUntrustedReader || hints.Destructive || hints.OpenWorld ||
		(hints.ReadOnly != nil && !*hints.ReadOnly) ||
		len(targets.urls) > 0 || len(targets.hosts) > 0 || len(targets.hostPorts) > 0
	untrusted := role == RoleUntrustedReader || hints.OpenWorld
	fields := callFields(args)
	if d := s.checkFlow(c.Server, sink, args, c.Args, fields); !d.Allow {
		return d
	}
	if !targetsOK {
		return deny("invalid_arguments", "invalid path or URL argument")
	}
	for _, path := range targets.paths {
		// A glob is expanded by the server after validation and can match a symlink that
		// leaves the roots, so path arguments with glob metacharacters are denied.
		if hasGlobMeta(path) {
			return deny("path_outside_roots", "glob patterns are not permitted in path arguments")
		}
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
	for _, raw := range targets.hosts {
		if !e.allowedHostValue(raw) {
			return deny("host_not_allowed", "host requires an allowed host")
		}
	}
	for _, hp := range targets.hostPorts {
		if !e.allowedHostPort(hp.host, hp.port) {
			return deny("host_not_allowed", "host and port require an allowed host")
		}
	}
	// Re-check under the write lock: concurrent calls (and the cross-call egress buffer)
	// must observe each other's effects before this call is cleared.
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.checkFlowLocked(c.Server, sink, args, c.Args, fields); !d.Allow {
		return d
	}
	if untrusted {
		if s.origins == nil {
			s.origins = make(map[string]struct{})
		}
		s.origins[c.Server] = struct{}{}
	}
	if sink {
		s.recordEgress(fields)
	}
	return Decision{Allow: true}
}

func (s *Session) checkFlow(server string, sink bool, args map[string]any, rawArgs json.RawMessage, fields []string) Decision {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.checkFlowLocked(server, sink, args, rawArgs, fields)
}

func (s *Session) checkFlowLocked(server string, sink bool, args map[string]any, rawArgs json.RawMessage, fields []string) Decision {
	if s.unreadable || s.secrets.inArgs(args, rawArgs, fields, s.egress) {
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

func parseAllowedHost(entry string) (allowedHostEntry, bool) {
	if entry == "" || entry != strings.TrimSpace(entry) || strings.ContainsAny(entry, " \t\r\n/\\@%?#") {
		return allowedHostEntry{}, false
	}
	var host, port string
	if strings.HasPrefix(entry, "[") {
		if strings.HasSuffix(entry, "]") {
			host = entry[1 : len(entry)-1]
		} else {
			var err error
			host, port, err = net.SplitHostPort(entry)
			if err != nil || port == "" {
				return allowedHostEntry{}, false
			}
		}
	} else if strings.Count(entry, ":") == 1 {
		var err error
		host, port, err = net.SplitHostPort(entry)
		if err != nil || port == "" {
			return allowedHostEntry{}, false
		}
	} else {
		host = entry
	}
	host = normalizeHost(host)
	if !isValidNormalizedHost(host) {
		return allowedHostEntry{}, false
	}
	if port != "" && !isValidPort(port) {
		return allowedHostEntry{}, false
	}
	return allowedHostEntry{host: host, port: port}, true
}

func normalizeHost(h string) string {
	h = strings.Map(lowerASCII, h)
	return strings.TrimSuffix(h, ".")
}

func isValidNormalizedHost(h string) bool {
	return h != "" && !strings.HasPrefix(h, ".") && !strings.HasSuffix(h, ".") && !strings.Contains(h, "..")
}

func isValidPort(p string) bool {
	if p == "" || len(p) > 5 || p[0] == '0' {
		return false
	}
	n := 0
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
		n = n*10 + int(p[i]-'0')
	}
	return n >= 1 && n <= 65535
}

func (e *Engine) allowedURL(raw string) bool {
	if raw == "" || raw != strings.TrimSpace(raw) || strings.Contains(raw, `\`) {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil {
		return false
	}
	scheme := strings.Map(lowerASCII, u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	prefix := scheme + "://"
	if len(raw) <= len(prefix) || strings.Map(lowerASCII, raw[:len(prefix)]) != prefix {
		return false
	}
	rest := raw[len(prefix):]
	rawAuthority := rest
	if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
		rawAuthority = rest[:idx]
	}
	if rawAuthority == "" || rawAuthority != u.Host {
		return false
	}
	if strings.ContainsAny(rawAuthority, "%@ \t\r\n\\") || strings.HasSuffix(rawAuthority, ":") {
		return false
	}
	rawPort := u.Port()
	if rawPort != "" && !isValidPort(rawPort) {
		return false
	}
	defaultPort := "80"
	if scheme == "https" {
		defaultPort = "443"
	}
	effectivePort := rawPort
	if effectivePort == "" {
		effectivePort = defaultPort
	}
	host := normalizeHost(u.Hostname())
	if !isValidNormalizedHost(host) {
		return false
	}
	for _, allowed := range e.allowedHosts {
		if host != allowed.host {
			continue
		}
		if allowed.port == "" {
			if effectivePort == defaultPort {
				return true
			}
		} else if effectivePort == allowed.port {
			return true
		}
	}
	return false
}

// allowedHostValue checks a value from a host-typed argument ("host", "domain", ...).
// A bare host[:port] must match an allowed_hosts entry exactly (an entry without a port
// matches only a value without a port); anything with a path is checked as an https URL.
func (e *Engine) allowedHostValue(raw string) bool {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return false
		}
	}
	if strings.ContainsAny(raw, `/?#`) {
		return e.allowedURL("https://" + raw)
	}
	entry, ok := parseAllowedHost(raw)
	if !ok {
		return false
	}
	for _, allowed := range e.allowedHosts {
		if allowed.host == entry.host && allowed.port == entry.port {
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
	hints, hintsOK := parseAnnotations(c.Annotations)
	switch role {
	case RoleTrusted, RoleSensitiveReader, RoleUntrustedReader, RoleSink:
	default:
		role = RoleUntrustedReader // An unknown role is never trusted.
	}
	untrusted := role == RoleUntrustedReader || !hintsOK || hints.OpenWorld
	sensitive := role == RoleSensitiveReader || e.readsProtected(c.Args)
	if !sensitive && !untrusted {
		return
	}
	var values any
	readable := !sensitive || decode(result, &values)
	s.mu.Lock()
	defer s.mu.Unlock()
	if untrusted {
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
		s.secrets.observe(values)
		if s.secrets.incomplete {
			s.unreadable = true
		}
	}
}

const maxJSONDepth = 64

type toolAnnotations struct {
	Destructive bool
	OpenWorld   bool
	ReadOnly    *bool
}

func parseAnnotations(raw json.RawMessage) (toolAnnotations, bool) {
	if len(raw) == 0 {
		return toolAnnotations{}, true
	}
	if !hasNoDuplicateKeys(raw) {
		return toolAnnotations{}, false
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return toolAnnotations{}, true
	}
	var obj map[string]any
	if !decodeValidated(raw, &obj) || obj == nil {
		return toolAnnotations{}, false
	}
	var hints toolAnnotations
	if v, ok := obj["destructiveHint"]; ok && v != nil {
		b, ok := v.(bool)
		if !ok {
			return toolAnnotations{}, false
		}
		hints.Destructive = b
	}
	if v, ok := obj["openWorldHint"]; ok && v != nil {
		b, ok := v.(bool)
		if !ok {
			return toolAnnotations{}, false
		}
		hints.OpenWorld = b
	}
	if v, ok := obj["readOnlyHint"]; ok && v != nil {
		b, ok := v.(bool)
		if !ok {
			return toolAnnotations{}, false
		}
		hints.ReadOnly = &b
	}
	return hints, true
}

func hasNoDuplicateKeys(raw []byte) bool {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if !checkJSONValue(dec, 0) {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF
}

func checkJSONValue(dec *json.Decoder, depth int) bool {
	if depth > maxJSONDepth {
		return false
	}
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return true
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return false
			}
			key, ok := keyTok.(string)
			if !ok {
				return false
			}
			if _, dup := seen[key]; dup {
				return false
			}
			seen[key] = struct{}{}
			if !checkJSONValue(dec, depth+1) {
				return false
			}
		}
		end, err := dec.Token()
		return err == nil && end == json.Delim('}')
	case '[':
		for dec.More() {
			if !checkJSONValue(dec, depth+1) {
				return false
			}
		}
		end, err := dec.Token()
		return err == nil && end == json.Delim(']')
	default:
		return false
	}
}

func decodeValidated(raw json.RawMessage, dest any) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	return decoder.Decode(dest) == nil
}

func decode(raw json.RawMessage, dest any) bool {
	if !hasNoDuplicateKeys(raw) {
		return false
	}
	return decodeValidated(raw, dest)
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
	hosts []string
	// hostPorts are host arguments that sit next to a "port" argument in the same object.
	hostPorts []hostPort
}

type hostPort struct{ host, port string }

func hasGlobMeta(s string) bool { return strings.ContainsAny(s, "*?[") }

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
		if kind := fieldKind(field); kind != "" && !strings.HasPrefix(kind, "weak") {
			return false
		}
		ports, ok := siblingPorts(v)
		if !ok {
			return false // A non-scalar port cannot be paired with a host.
		}
		keys := make([]string, 0, len(v))
		for name := range v {
			keys = append(keys, name)
		}
		slices.Sort(keys)
		for _, name := range keys {
			item := v[name]
			if len(ports) > 0 && t.collectHostPorts(name, item, ports) {
				continue
			}
			if !t.collect(name, item) {
				return false
			}
		}
	default:
		s, isString := v.(string)
		switch fieldKind(field) {
		case "url":
			t.urls = append(t.urls, s)
		case "host":
			t.hosts = append(t.hosts, s)
		case "path":
			t.paths = append(t.paths, s)
			if looksLikeURL(s) {
				t.urls = append(t.urls, s)
			}
		case "weakpath":
			// Ambiguous names (from, to, pattern): only values that look like a location.
			if looksLikeURL(s) {
				t.urls = append(t.urls, s)
			} else if looksLikePath(s) {
				t.paths = append(t.paths, s)
			}
			return true
		case "weakurl", "weakdest":
			// Ambiguous names (origin, endpoint, ...): URLs and host-like values only.
			// endpoint/webhook/callback name a network destination: a single-label host
			// ("intranet") is checked too. Other weak names (origin: a git remote called
			// "main") need a host-like value.
			if looksLikeURL(s) {
				t.urls = append(t.urls, s)
			} else if s != "" && (fieldKind(field) == "weakdest" || strings.ContainsAny(s, ".:/")) {
				t.hosts = append(t.hosts, s)
			}
			return true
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

// siblingPorts returns the values of every "port"-named field of the same object, in key
// order. ok is false when one of them is not a string or number.
func siblingPorts(m map[string]any) (ports []string, ok bool) {
	keys := make([]string, 0, len(m))
	for name := range m {
		keys = append(keys, name)
	}
	slices.Sort(keys)
	for _, name := range keys {
		words := splitFieldWords(name)
		if len(words) == 0 || words[len(words)-1] != "port" {
			continue
		}
		switch v := m[name].(type) {
		case string:
			ports = append(ports, v)
		case json.Number:
			ports = append(ports, v.String())
		default:
			return nil, false
		}
	}
	return ports, true
}

// collectHostPorts pairs a host-like value (host, hosts[] element, or a weakdest/weakurl
// value that is not a URL) with every sibling port. It reports whether it consumed the value.
func (t *argumentTargets) collectHostPorts(name string, item any, ports []string) bool {
	kind := fieldKind(name)
	if kind != "host" && kind != "weakdest" && kind != "weakurl" {
		return false
	}
	var hosts []string
	switch v := item.(type) {
	case string:
		hosts = []string{v}
	case []any:
		for _, el := range v {
			s, ok := el.(string)
			if !ok {
				return false // Left to collect, which rejects or recurses.
			}
			hosts = append(hosts, s)
		}
	default:
		return false
	}
	for _, h := range hosts {
		if kind != "host" && (looksLikeURL(h) || !(kind == "weakdest" || strings.ContainsAny(h, ".:/"))) {
			return false
		}
	}
	for _, h := range hosts {
		for _, port := range ports {
			t.hostPorts = append(t.hostPorts, hostPort{host: h, port: port})
		}
	}
	return true
}

// allowedHostPort checks a host argument combined with a separate port argument. The pair
// must match an allowed_hosts entry with that port; an entry without a port matches only
// the default ports 80 and 443 (as for URLs).
func (e *Engine) allowedHostPort(host, port string) bool {
	if !isValidPort(port) || host == "" || host != strings.TrimSpace(host) ||
		strings.ContainsAny(host, "/?#@% \t\r\n\\") {
		return false
	}
	entry, ok := parseAllowedHost(host)
	if !ok || entry.port != "" {
		return false
	}
	for _, allowed := range e.allowedHosts {
		if allowed.host != entry.host {
			continue
		}
		if allowed.port == port || (allowed.port == "" && (port == "80" || port == "443")) {
			return true
		}
	}
	return false
}

var (
	pathWords = map[string]struct{}{
		"path": {}, "paths": {}, "pathname": {}, "filepath": {}, "filepaths": {}, "file": {}, "files": {},
		"filename": {}, "filenames": {}, "dir": {}, "dirs": {}, "directory": {}, "directories": {},
		"folder": {}, "folders": {}, "source": {}, "sources": {}, "destination": {}, "src": {}, "dst": {},
		"dest": {}, "target": {}, "targets": {}, "cwd": {}, "glob": {}, "globs": {}, "root": {},
		"workdir": {}, "workspace": {},
	}
	weakPathWords = map[string]struct{}{"from": {}, "to": {}, "pattern": {}, "patterns": {}}
	urlWords      = map[string]struct{}{"url": {}, "urls": {}, "uri": {}, "uris": {}, "href": {}}
	weakURLWords  = map[string]struct{}{"origin": {}, "origins": {}, "link": {}, "links": {}}
	weakDestWords = map[string]struct{}{
		"endpoint": {}, "endpoints": {}, "webhook": {}, "webhooks": {}, "callback": {}, "callbacks": {},
	}
	hostWords = map[string]struct{}{
		"host": {}, "hosts": {}, "hostname": {}, "hostnames": {}, "domain": {}, "domains": {},
	}
)

// fieldKind classifies an argument name: "path", "url" and "host" are always checked;
// "weakpath" and "weakurl" only when the value itself looks like a location. The name is
// split into words (path, filePath, input_path, path1, output_file_name), so "profile"
// is not mistaken for a file.
func fieldKind(name string) string {
	words := splitFieldWords(name)
	if len(words) == 0 {
		return ""
	}
	last := words[len(words)-1]
	if last == "name" && len(words) >= 2 {
		switch prev := words[len(words)-2]; prev {
		case "file", "path", "dir", "directory", "folder":
			return "path"
		case "host", "domain":
			return "host"
		}
	}
	if _, ok := pathWords[last]; ok {
		return "path"
	}
	if _, ok := urlWords[last]; ok {
		return "url"
	}
	if _, ok := hostWords[last]; ok {
		return "host"
	}
	if _, ok := weakDestWords[last]; ok {
		return "weakdest"
	}
	if _, ok := weakURLWords[last]; ok {
		return "weakurl"
	}
	if _, ok := weakPathWords[last]; ok {
		return "weakpath"
	}
	return ""
}

func splitFieldWords(name string) []string {
	var words []string
	var cur []byte
	flush := func() {
		if len(cur) > 0 {
			words = append(words, string(cur))
			cur = cur[:0]
		}
	}
	prevKind := 0 // 1 lower, 2 upper, 3 digit
	for i := 0; i < len(name); i++ {
		c := name[i]
		kind := 0
		switch {
		case c >= 'a' && c <= 'z':
			kind = 1
		case c >= 'A' && c <= 'Z':
			kind = 2
			c += 'a' - 'A'
		case c >= '0' && c <= '9':
			kind = 3
		}
		if kind == 0 {
			flush()
			prevKind = 0
			continue
		}
		if (prevKind == 1 && kind == 2) || (prevKind == 3) != (kind == 3) && prevKind != 0 {
			flush()
		}
		if kind != 3 {
			cur = append(cur, c)
		}
		prevKind = kind
	}
	flush()
	return words
}

// looksLikeURL follows the WHATWG URL parser's leniency: leading C0 controls and spaces
// are stripped, tab and newline are removed anywhere, and "https:host" without slashes
// still names a host.
func looksLikeURL(s string) bool {
	t := strings.TrimLeftFunc(s, func(r rune) bool { return r <= 0x20 })
	if strings.ContainsAny(t, "\t\r\n") {
		t = strings.Map(func(r rune) rune {
			if r == '\t' || r == '\r' || r == '\n' {
				return -1
			}
			return r
		}, t)
	}
	scheme, rest, ok := strings.Cut(t, ":")
	if !ok {
		return false
	}
	if strings.HasPrefix(rest, "//") && isScheme(scheme) {
		return true
	}
	switch strings.Map(lowerASCII, scheme) {
	case "http", "https":
		return true
	case "file", "gopher", "ftp", "ws", "wss":
		return strings.HasPrefix(rest, `\`) || strings.HasPrefix(rest, "/")
	}
	return false
}

func isScheme(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 {
			if !isAlpha {
				return false
			}
		} else if !isAlpha && !isDigit && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}
