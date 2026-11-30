package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// Regression tests for docs/reviews/codex-policy.md (findings 1-8).

// Finding 1: a glob inside a root can expand to a symlink that leaves the root, so glob
// metacharacters in path arguments are denied.
func TestCodexFinding1GlobInPath(t *testing.T) {
	ws, outside := t.TempDir(), t.TempDir()
	mkLink(t, outside, filepath.Join(ws, "link"))
	e := New(PolicyConfig{FSRoots: []string{ws}})
	for _, pat := range []string{"*", "l*", "li?k", "[l]ink"} {
		p := filepath.Join(ws, pat)
		check(t, e, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"path": p})}, "path_outside_roots")
		check(t, e, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]any{"paths": []string{p}})}, "path_outside_roots")
	}
	check(t, e, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"path": filepath.Join(ws, "plain.txt")})}, "")
	// Globs are also treated as protected reads.
	pe := New(PolicyConfig{FSRoots: []string{ws}, ProtectedPaths: []string{filepath.Join(ws, "secret")}})
	if !pe.readsProtected(raw(t, map[string]string{"path": filepath.Join(ws, "s*")})) {
		t.Fatal("glob not treated as protected read")
	}
}

// Finding 2: a case-only difference is equivalent only when both paths are the same file.
func TestCodexFinding2CaseSensitiveEquivalence(t *testing.T) {
	if !equivalentPaths("/x/a", "/x/a", false) {
		t.Fatal("identical paths must be equivalent")
	}
	if equivalentPaths("/x/A", "/x/a", false) {
		t.Fatal("case-only difference accepted without case folding")
	}
	dir := t.TempDir()
	upper, lower := filepath.Join(dir, "Dir"), filepath.Join(dir, "dir")
	if err := os.Mkdir(upper, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(lower, 0700); err != nil {
		// Case-insensitive volume: both spellings name the same directory.
		if !equivalentPaths(upper, lower, true) {
			t.Fatal("same directory under different case must be equivalent when folding")
		}
		if equivalentPaths(filepath.Join(dir, "Missing"), filepath.Join(dir, "missing"), true) {
			t.Fatal("case-only difference accepted for paths that cannot be proven identical")
		}
		if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
			t.Skip("case-insensitive volume on a case-sensitive OS")
		}
		return
	}
	// Case-sensitive volume: two distinct directories despite the folding OS default.
	if equivalentPaths(upper, lower, true) {
		t.Fatal("distinct directories differing only by case were treated as equivalent")
	}
}

// Finding 3: a single-label endpoint is a network destination.
func TestCodexFinding3SingleLabelEndpoint(t *testing.T) {
	e := New(PolicyConfig{AllowedHosts: []string{"example.test"}})
	web := Call{Server: "web", Role: RoleUntrustedReader, Args: args(`{"q":"x"}`)}
	s := &Session{}
	check(t, e, s, web, "")
	for _, a := range []string{`{"endpoint":"intranet"}`, `{"webhook":"intranet"}`, `{"callback":"intranet"}`} {
		check(t, e, s, Call{Server: "fs", Role: RoleTrusted, Args: args(a)}, "cross_server_taint")
		check(t, e, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: args(a)}, "host_not_allowed")
	}
	ae := New(PolicyConfig{AllowedHosts: []string{"intranet"}})
	check(t, ae, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: args(`{"endpoint":"intranet"}`)}, "")
}

// Finding 4: the scan budget cuts a stable set of fields and exhausting it denies.
func TestCodexFinding4ScanBudget(t *testing.T) {
	e := New(PolicyConfig{})
	big := map[string]string{}
	for i := 0; i < 100; i++ {
		big[fmt.Sprintf("k%03d", i)] = strings.Repeat("x", 1000) + fmt.Sprint(i)
	}
	call := Call{Server: "fs", Role: RoleSink, Args: raw(t, big)}
	check(t, e, &Session{}, call, "") // No secret watched: nothing to scan for.
	for i := 0; i < 20; i++ {
		s := &Session{}
		observeSensitive(t, e, s, "hunter2hunter2")
		check(t, e, s, call, "secret_egress")
	}
	f := callFields(map[string]any{"b": "2", "a": "1", "c": map[string]any{"z": "9", "y": "8"}})
	if strings.Join(f, ",") != "a,1,b,2,c,y,8,z,9" {
		t.Fatalf("callFields order is not stable: %v", f)
	}
}

// Finding 5: host and port arguments are checked together.
func TestCodexFinding5HostAndPort(t *testing.T) {
	e := New(PolicyConfig{AllowedHosts: []string{"example.test", "api.test:8443"}})
	for _, a := range []string{
		`{"host":"example.test","port":8443}`,
		`{"host":"example.test","port":"22"}`,
		`{"host":"api.test","port":9000}`,
		`{"host":"api.test","port":443}`,
		`{"host":"example.test:443","port":8443}`,
		`{"hostname":"evil.test","port":443}`,
		`{"host":"example.test","port":"0"}`,
		`{"opts":{"host":"example.test","port":8443}}`,
	} {
		check(t, e, &Session{}, Call{Server: "net", Role: RoleTrusted, Args: args(a)}, "host_not_allowed")
	}
	for _, a := range []string{
		`{"host":"example.test","port":443}`,
		`{"host":"api.test","port":8443}`,
		`{"host":"api.test","port":"8443"}`,
	} {
		check(t, e, &Session{}, Call{Server: "net", Role: RoleTrusted, Args: args(a)}, "")
	}
}

// Finding 6: a rooted Windows name that looks like a \uXXXX escape is validated as a path.
func TestCodexFinding6AmbiguousRootedName(t *testing.T) {
	for _, s := range []string{`\uabcd`, `\u0043`, `\uABCDtail`} {
		if !looksLikePath(s) {
			t.Errorf("looksLikePath(%q) = false", s)
		}
	}
	e := New(PolicyConfig{FSRoots: []string{t.TempDir()}})
	for _, v := range []string{`\\uabcd`, `\\u0043`} {
		check(t, e, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: args(`{"note":"` + v + `"}`)}, "path_outside_roots")
	}
}

// Finding 7: embedded JSON candidates beyond the attempt limit make the result unreadable.
func TestCodexFinding7EmbeddedJSONExhaustion(t *testing.T) {
	e := New(PolicyConfig{})
	s := &Session{}
	observeSensitive(t, e, s, strings.Repeat("[", maxEmbeddedJSONAttempts+50)+" secret-behind-brackets")
	check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: args(`{"a":"b"}`)}, "secret_egress")
	// A large but well-formed embedded document is decoded once and is not unreadable.
	var parts []string
	for i := 0; i < 400; i++ {
		parts = append(parts, fmt.Sprintf("[%d]", i))
	}
	ok := &Session{}
	observeSensitive(t, e, ok, "data: ["+strings.Join(parts, ",")+"]")
	check(t, e, ok, Call{Server: "other", Role: RoleTrusted, Args: args(`{"a":"b"}`)}, "")
}

// Finding 8: only the excess is trimmed from the oldest field, not the whole field.
func TestCodexFinding8PartialEviction(t *testing.T) {
	s := &Session{}
	s.recordEgress([]string{strings.Repeat("a", 3000), strings.Repeat("b", 2000)})
	if s.egressBytes != egressBufferBytes || len(s.egress) != 2 || len(s.egress[0]) != 3000-(5000-egressBufferBytes) {
		t.Fatalf("egress = %d bytes in %d fields (first %d)", s.egressBytes, len(s.egress), len(s.egress[0]))
	}
	e := New(PolicyConfig{})
	sess := &Session{}
	observeSensitive(t, e, sess, "abcdefghij0123456789")
	first := raw(t, map[string]string{"a": strings.Repeat("y", 3500) + "abcdefghij", "b": strings.Repeat("w", 1000)})
	check(t, e, sess, Call{Server: "net", Role: RoleSink, Args: first}, "")
	check(t, e, sess, Call{Server: "net", Role: RoleSink, Args: args(`{"c":"0123456789"}`)}, "secret_egress")
}

// Concurrent fragment calls with ObserveResult (run with -race).
func TestCodexConcurrentFragmentsAndObserve(t *testing.T) {
	e := New(PolicyConfig{})
	s := &Session{}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				e.CheckCall(s, Call{Server: "net", Role: RoleSink, Args: args(fmt.Sprintf(`{"c":"fragment-%d-%d"}`, i, j))})
			}
		}(i)
		go func(i int) {
			defer wg.Done()
			res, _ := json.Marshal(fmt.Sprintf("topsecretvalue-%d", i))
			e.ObserveResult(s, Call{Server: "fs", Role: RoleSensitiveReader}, res)
		}(i)
	}
	wg.Wait()
	check(t, e, s, Call{Server: "net", Role: RoleSink, Args: args(`{"c":"topsecretvalue-3"}`)}, "secret_egress")
}
