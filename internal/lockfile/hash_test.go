package lockfile

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestHashFile(t *testing.T) {
	for _, tc := range []struct{ name, contents, want string }{
		{"empty", "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"abc", "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"missing", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "entrypoint")
			if tc.name != "missing" {
				if err := os.WriteFile(path, []byte(tc.contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := HashFile(path)
			if tc.name == "missing" {
				if got != "" || !errors.Is(err, ErrHashFile) || !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("got %q, %v", got, err)
				}
			} else if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %s", got, err, tc.want)
			}
		})
	}
	t.Run("uncleaned path", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "entrypoint")
		if err := os.WriteFile(path, []byte("abc"), 0600); err != nil {
			t.Fatal(err)
		}
		sep := string(filepath.Separator)
		got, err := HashFile(dir + sep + "." + sep + "entrypoint")
		const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
		if err != nil || got != want {
			t.Fatalf("got %q, %v; want %s", got, err, want)
		}
	})
}

func TestHashFileInvalid(t *testing.T) {
	cases := []struct {
		name string
		path string
	}{
		{"empty path", ""},
		{"directory", t.TempDir()},
		{"NUL", "NUL"},
	}
	if runtime.GOOS != "windows" {
		cases = append(cases, struct{ name, path string }{"dev null", "/dev/null"})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := HashFile(tc.path)
			if got != "" || !errors.Is(err, ErrHashFile) {
				t.Fatalf("HashFile(%q) = %q, %v; want empty and ErrHashFile", tc.path, got, err)
			}
		})
	}
}

func TestHashTools(t *testing.T) {
	hash := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	const a = `{"annotations":{"a":1,"z":2},"name":"a"}`
	const b = `{"name":"b"}`
	perTool := map[string]string{"a": hash(a), "b": hash(b)}
	for _, tc := range []struct {
		name, input, canonical string
		perTool                map[string]string
	}{
		{"empty", `{ "tools": [] }`, `{"tools":[]}`, map[string]string{}},
		{"complete result", `{"tools":[{"name":"a","annotations":{"z":2.0,"a":1}},{"name":"b"}],"nextCursor":"p"}`,
			`{"nextCursor":"p","tools":[` + a + "," + b + "]}", perTool},
		{"reordered tools", `{"nextCursor":"p","tools":[{"name":"b"},{"annotations":{"z":2,"a":1},"name":"a"}]}`,
			`{"nextCursor":"p","tools":[` + b + "," + a + "]}", perTool},
	} {
		t.Run(tc.name, func(t *testing.T) {
			total, per, err := HashTools([]byte(tc.input))
			if err != nil || total != hash(tc.canonical) || !reflect.DeepEqual(per, tc.perTool) {
				t.Fatalf("got %s, %v, %v; want %s, %v", total, per, err, hash(tc.canonical), tc.perTool)
			}
		})
	}
}

func TestHashToolsInvalid(t *testing.T) {
	for _, input := range []string{
		`null`, `[]`, `{}`, `{"Tools":[]}`, `{"tools":null}`, `{"tools":{}}`, `{"result":{"tools":[]}}`,
		`{"tools":[null]}`, `{"tools":[{}]}`, `{"tools":[{"Name":"a"}]}`, `{"tools":[{"name":1}]}`,
		`{"tools":[{"name":""}]}`, `{"tools":[{"name":"x"},{"name":"\u0078"}]}`,
		`{"tools":[{"name":"a","inputSchema":{"type":1,"type":2}}]}`,
	} {
		t.Run(input, func(t *testing.T) {
			total, per, err := HashTools([]byte(input))
			if total != "" || per != nil || !errors.Is(err, ErrToolsList) {
				t.Fatalf("got %s, %v, %v", total, per, err)
			}
		})
	}
}
