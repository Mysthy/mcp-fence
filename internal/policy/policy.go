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

// AllowValue declares one exact argument value that skips the path-glob, URL and host
// heuristics for one tool. Tool is "<server>__<tool>". Key, when set, restricts the value
// to the argument of that exact name (arrays keep the name of the field that holds them);
// when empty the value is allowed under any name. Value is compared byte for byte.
type AllowValue struct {
	Tool  string `json:"tool"`
	Key   string `json:"key"`
	Value string `json:"value"`
}

type PolicyConfig struct {
	FSRoots        []string                `json:"fs_roots"`
	AllowedHosts   []string                `json:"allowed_hosts"`
	ProtectedPaths []string                `json:"protected_paths"`
	EnvAllow       []string                `json:"env_allow"`
	ToolOverrides  map[string]ToolOverride `json:"tool_overrides"`
	AllowValues    []AllowValue            `json:"allow_values"`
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
	allowValues  map[allowValueKey]struct{}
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
	cfg.AllowValues = slices.Clone(cfg.AllowValues)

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

	allowValues := make(map[allowValueKey]struct{}, len(cfg.AllowValues))
	for _, av := range cfg.AllowValues {
		server, tool, ok := strings.Cut(av.Tool, "__")
		if !ok || server == "" || tool == "" || av.Value == "" || len(av.Value) > MaxAllowValueLen ||
			len(av.Key) > MaxAllowValueLen || !utf8.ValidString(av.Value) || !utf8.ValidString(av.Key) {
			// A dropped entry would only tighten, but a malformed one is an operator
			// mistake that should not go unnoticed: fail closed like a bad override.
			invalidConfig = true
			continue
		}
		allowValues[allowValueKey{tool: av.Tool, key: av.Key, value: av.Value}] = struct{}{}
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
		allowValues:  allowValues,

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

	// pending holds reservations made by CheckCallPending that are neither committed nor
	// rolled back. They count as taint and egress data for every concurrent check.
	pending map[*Pending]struct{}
	// version increases on every change a flow check depends on, so a check that was
	// cleared under the read lock is not repeated under the write lock when nothing changed.
	version uint64
}

// Pending is a call cleared by CheckCallPending whose effects on the session (taint,
// egress buffer) are reserved but not yet permanent. Exactly one of Commit and Rollback
// takes effect; later calls are no-ops, and both are safe on a nil *Pending.
type Pending struct {
	s        *Session
	origin   string
	untrust  bool
	fields   []string
	sink     bool
	finished bool
}

// Commit makes the reserved taint and egress data permanent.
func (p *Pending) Commit() {
	if p == nil {
		return
	}
	s := p.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.finished {
		return
	}
	p.finished = true
	delete(s.pending, p)
	s.version++
	s.applyLocked(p.origin, p.untrust, p.sink, p.fields)
}

// Rollback discards the reservation, for a call that was cleared but never dispatched.
func (p *Pending) Rollback() {
	if p == nil {
		return
	}
	s := p.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.finished {
		return
	}
	p.finished = true
	delete(s.pending, p)
	s.version++
}

func (s *Session) applyLocked(origin string, untrusted, sink bool, fields []string) {
	if untrusted {
		if s.origins == nil {
			s.origins = make(map[string]struct{})
		}
		s.origins[origin] = struct{}{}
	}
	if sink {
		s.recordEgress(fields)
	}
}

// MaxAllowValueLen bounds an allow_values key or value, in bytes.
const MaxAllowValueLen = 4096

type allowValueKey struct{ tool, key, value string }

// allowFunc returns the allow_values matcher for a call, or nil when none applies.
func (e *Engine) allowFunc(c Call) func(field, value string) bool {
	if len(e.allowValues) == 0 {
		return nil
	}
	tool := c.Server + "__" + c.Tool
	return func(field, value string) bool {
		if _, ok := e.allowValues[allowValueKey{tool: tool, key: field, value: value}]; ok {
			return true
		}
		_, ok := e.allowValues[allowValueKey{tool: tool, value: value}]
		return ok
	}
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
	d, _ := e.check(s, c, false)
	return d
}

// CheckCallPending evaluates a call like CheckCall but does not change the session
// permanently. An allowed call returns a non-nil *Pending whose effects are reserved:
// concurrent checks already see them, but they are discarded by Rollback. The caller
// commits once the call is verifiably dispatched (the broker does it under the child's
// dispatch lock, after the lockfile generation check) and rolls back otherwise, so a call
// refused after policy evaluation (for example lockfile drift) leaves no taint behind.
// A denied call returns a nil *Pending.
func (e *Engine) CheckCallPending(s *Session, c Call) (Decision, *Pending) {
	return e.check(s, c, true)
}

func (e *Engine) check(s *Session, c Call, reserve bool) (Decision, *Pending) {
	var p *Pending
	d := e.evaluate(s, c, reserve, &p)
	if !d.Allow {
		return d, nil
	}
	return d, p
}

func (e *Engine) evaluate(s *Session, c Call, reserve bool, out **Pending) Decision {
	if s == nil || c.Server == "" {
		return deny("invalid_call", "session and server are required")
	}
	if e.invalidConfig {
		return deny("invalid_config", "policy configuration contains an invalid tool override or allow_values entry")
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
	targets := argumentTargets{allow: e.allowFunc(c)}
	targetsOK := targets.collect("", args)
	// Fail closed: an untrusted reader (whatever its annotations say or omit) and any call
	// addressed to a URL or host count as sinks. A sensitive reader without hints is not
	// one: reading a secret after untrusted data is allowed, and egress is caught later.
	sink := role == RoleSink || role == RoleUntrustedReader || hints.Destructive || hints.OpenWorld ||
		(hints.ReadOnly != nil && !*hints.ReadOnly) ||
		len(targets.urls) > 0 || len(targets.hosts) > 0 || len(targets.hostPorts) > 0
	untrusted := role == RoleUntrustedReader || hints.OpenWorld
	fields := callFields(args)
	d, seen := s.checkFlow(c.Server, sink, args, c.Args, fields)
	if !d.Allow {
		return d
	}
	if !targetsOK {
		return deny("invalid_arguments", "invalid path or URL argument")
	}
	for i, path := range targets.paths {
		// A glob is expanded by the server after validation and can match a symlink that
		// leaves the roots, so path arguments with glob metacharacters are denied, unless
		// the operator allowed this exact value (it is then taken literally). The roots
		// are enforced either way.
		if hasGlobMeta(path) && !targets.pathsAllowed[i] {
			return deny("path_outside_roots", "glob patterns are not permitted in path arguments")
		}
		resolved, err := resolvePath(path)
		if err != nil || !underAny(e.cfg.FSRoots, resolved) {
			return deny("path_outside_roots", "path is outside the permitted roots or cannot be resolved")
		}
	}
	for i, raw := range targets.urls {
		if !targets.urlsAllowed[i] && !e.allowedURL(raw) {
			return deny("host_not_allowed", "URL requires an allowed host")
		}
	}
	for i, raw := range targets.hosts {
		if !targets.hostsAllowed[i] && !e.allowedHostValue(raw) {
			return deny("host_not_allowed", "host requires an allowed host")
		}
	}
	for _, hp := range targets.hostPorts {
		if !hp.allowed && !e.allowedHostPort(hp.host, hp.port) {
			return deny("host_not_allowed", "host and port require an allowed host")
		}
	}
	// Re-check under the write lock: concurrent calls (and the cross-call egress buffer)
	// must observe each other's effects before this call is cleared.
	s.mu.Lock()
	defer s.mu.Unlock()
	// Nothing the check depends on changed since the read-locked pass: it is still valid.
	if s.version != seen {
		if d := s.checkFlowLocked(c.Server, sink, args, c.Args, fields); !d.Allow {
			return d
		}
	}
	if reserve {
		if !untrusted && !sink {
			return Decision{Allow: true} // Nothing to reserve.
		}
		p := &Pending{s: s, origin: c.Server, untrust: untrusted, fields: fields, sink: sink}
		if s.pending == nil {
			s.pending = make(map[*Pending]struct{})
		}
		s.pending[p] = struct{}{}
		s.version++
		*out = p
		return Decision{Allow: true}
	}
	if untrusted || sink {
		s.version++
	}
	s.applyLocked(c.Server, untrusted, sink, fields)
	return Decision{Allow: true}
}

func (s *Session) checkFlow(server string, sink bool, args map[string]any, rawArgs json.RawMessage, fields []string) (Decision, uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.checkFlowLocked(server, sink, args, rawArgs, fields), s.version
}

func (s *Session) checkFlowLocked(server string, sink bool, args map[string]any, rawArgs json.RawMessage, fields []string) Decision {
	buffered := s.egress
	if len(s.pending) > 0 {
		// Reserved calls count as already sent: a concurrent call must not be cleared
		// against a state that leaves them out.
		buffered = slices.Clone(s.egress)
		for p := range s.pending {
			if p.sink {
				for _, f := range p.fields {
					if len(f) > egressBufferBytes {
						f = f[len(f)-egressBufferBytes:]
					}
					buffered = append(buffered, f)
				}
			}
		}
	}
	if s.unreadable || s.secrets.inArgs(args, rawArgs, fields, buffered) {
		return deny("secret_egress", "sensitive data cannot be cleared for egress")
	}
	if sink {
		for origin := range s.origins {
			if origin != server {
				return deny("cross_server_taint", "sink is on a different server from untrusted data")
			}
		}
		for p := range s.pending {
			if p.untrust && p.origin != server {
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
	s.version++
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

	// allow reports whether the operator declared (field, value) as an allowed value. The
	// parallel *Allowed slices record the answer for each collected target. An allowed
	// value is still collected (it still makes the call a sink and a path still has to
	// resolve under fs_roots); only the glob denial and the allowed_hosts check are skipped.
	allow        func(field, value string) bool
	pathsAllowed []bool
	urlsAllowed  []bool
	hostsAllowed []bool
}

type hostPort struct {
	host, port string
	allowed    bool
}

func (t *argumentTargets) isAllowed(field, value string) bool {
	return t.allow != nil && t.allow(field, value)
}

func (t *argumentTargets) addPath(field, s string) {
	t.paths = append(t.paths, s)
	t.pathsAllowed = append(t.pathsAllowed, t.isAllowed(field, s))
}

func (t *argumentTargets) addURL(field, s string) {
	t.urls = append(t.urls, s)
	t.urlsAllowed = append(t.urlsAllowed, t.isAllowed(field, s))
}

func (t *argumentTargets) addHost(field, s string) {
	t.hosts = append(t.hosts, s)
	t.hostsAllowed = append(t.hostsAllowed, t.isAllowed(field, s))
}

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
			t.addURL(field, s)
		case "host":
			t.addHost(field, s)
		case "path":
			t.addPath(field, s)
			if looksLikeURL(s) {
				t.addURL(field, s)
			}
		case "weakpath":
			// Ambiguous names (from, to, pattern): only values that look like a location.
			if looksLikeURL(s) {
				t.addURL(field, s)
			} else if looksLikePath(s) {
				t.addPath(field, s)
			}
			return true
		case "weakurl", "weakdest":
			// Ambiguous names (origin, endpoint, ...): URLs and host-like values only.
			// endpoint/webhook/callback name a network destination: a single-label host
			// ("intranet") is checked too. Other weak names (origin: a git remote called
			// "main") need a host-like value.
			if looksLikeURL(s) {
				t.addURL(field, s)
			} else if s != "" && (fieldKind(field) == "weakdest" || strings.ContainsAny(s, ".:/")) {
				t.addHost(field, s)
			}
			return true
		default:
			if looksLikeURL(s) {
				t.addURL(field, s)
			} else if looksLikePath(s) {
				t.addPath(field, s)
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
