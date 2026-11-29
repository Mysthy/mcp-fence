package lockfile

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestSaveLoad(t *testing.T) {
	entry := ServerEntry{
		Name: "s<&>", EntrypointSHA256: "ep", DepsLockSHA256: "deps", ToolsSHA256: "all",
		Tools: map[string]string{"\ufb33": "bmp", "😀": "astral"},
	}
	const canonical = `{"servers":{"s":{"deps_lock_sha256":"deps","entrypoint_sha256":"ep","name":"s<&>","tools":{"😀":"astral","דּ":"bmp"},"tools_sha256":"all"}},"version":1}`
	for _, tc := range []struct {
		name     string
		lock     *Lock
		existing bool
		want     string
	}{
		{"empty", &Lock{1, map[string]ServerEntry{}}, false, `{"servers":{},"version":1}`},
		{"create", &Lock{1, map[string]ServerEntry{"s": entry}}, false, canonical},
		{"replace", &Lock{1, map[string]ServerEntry{"s": entry}}, true, canonical},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "mcp.lock.json")
			if tc.existing {
				if err := os.WriteFile(path, []byte("old contents"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			if err := tc.lock.Save(path); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != tc.want {
				t.Fatalf("disk bytes: got %q, %v; want %q", data, err, tc.want)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			// Windows exposes the read-only bit, not POSIX owner/group modes.
			if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
				t.Errorf("mode = %o, want 0600", info.Mode().Perm())
			}
			got, err := Load(path)
			if err != nil || !reflect.DeepEqual(tc.lock, got) {
				t.Fatalf("loaded %#v, %v; want %#v", got, err, tc.lock)
			}
		})
	}
}

func TestLoadInvalid(t *testing.T) {
	for _, tc := range []struct{ name, data string }{
		{"missing file", ""},
		{"broken JSON", `{`},
		{"trailing input", `{"version":1,"servers":{}}null`},
		{"null", `null`},
		{"unsupported version", `{"version":2,"servers":{}}`},
		{"fractional version", `{"version":1.00000000000000001,"servers":{}}`},
		{"missing servers", `{"version":1}`},
		{"duplicate key", `{"version":1,"servers":{},"servers":{}}`},
		{"case alias", `{"version":1,"servers":{},"Servers":{}}`},
		{"null entry", `{"version":1,"servers":{"a":null}}`},
		{"wrong digest type", `{"version":1,"servers":{"a":{"tools":{"t":null}}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "lock.json")
			if tc.data != "" {
				if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := Load(path)
			if got != nil || !errors.Is(err, ErrLockfile) {
				t.Fatalf("got %#v, %v", got, err)
			}
		})
	}
}

func TestSaveFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		lock *Lock
	}{
		{"nil lock", nil},
		{"bad version", &Lock{2, map[string]ServerEntry{}}},
		{"invalid name", &Lock{1, map[string]ServerEntry{"\xff": {}}}},
		{"invalid digest", &Lock{1, map[string]ServerEntry{"s": {Tools: map[string]string{"t": "\xff"}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "lock.json")
			if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := tc.lock.Save(path); !errors.Is(err, ErrLockfile) {
				t.Fatalf("got %v", err)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != "old" {
				t.Fatalf("old file changed: %q, %v", data, err)
			}
		})
	}
}
