package lockfile

import (
	"slices"
	"testing"
)

func TestVerify(t *testing.T) {
	want := ServerEntry{"s", "binary", "deps", "total", map[string]string{"keep": "1", "gone": "2", "edit": "3"}, ""}
	for _, tc := range []struct {
		name  string
		want  ServerEntry
		got   ServerEntry
		diffs []Drift
	}{
		{"unchanged", want, want, nil},
		{"only entrypoint", want, ServerEntry{"s", "new", "deps", "total", want.Tools, ""},
			[]Drift{{"entrypoint_sha256", "", "binary", "new"}}},
		{"all hash drift", want, ServerEntry{"s", "B", "D", "T", map[string]string{"new": "4", "edit": "5", "keep": "1"}, ""},
			[]Drift{
				{"deps_lock_sha256", "", "deps", "D"},
				{"entrypoint_sha256", "", "binary", "B"},
				{"tool", "edit", "3", "5"},
				{"tool", "gone", "2", ""},
				{"tool", "new", "", "4"},
				{"tools_sha256", "", "total", "T"},
			}},
		{"missing inventory", want, ServerEntry{"s", "binary", "deps", "total", nil, ""},
			[]Drift{{"tool", "edit", "3", ""}, {"tool", "gone", "2", ""}, {"tool", "keep", "1", ""}}},
		{"extra-only tools nil want", ServerEntry{Name: "s"}, ServerEntry{Name: "s", Tools: map[string]string{"b": "2", "a": "1"}},
			[]Drift{{"tool", "a", "", "1"}, {"tool", "b", "", "2"}}},
		{"extra-only tools empty want", ServerEntry{Name: "s", Tools: map[string]string{}}, ServerEntry{Name: "s", Tools: map[string]string{"a": "1"}},
			[]Drift{{"tool", "a", "", "1"}}},
		{"nil vs empty tools", ServerEntry{Name: "s", Tools: nil}, ServerEntry{Name: "s", Tools: map[string]string{}}, nil},
		{"empty vs nil tools", ServerEntry{Name: "s", Tools: map[string]string{}}, ServerEntry{Name: "s", Tools: nil}, nil},
		{"named entry vs empty entry", ServerEntry{Name: "s"}, ServerEntry{},
			[]Drift{{"name", "", "s", ""}}},
		{"full entry vs empty entry", want, ServerEntry{},
			[]Drift{
				{"deps_lock_sha256", "", "deps", ""},
				{"entrypoint_sha256", "", "binary", ""},
				{"name", "", "s", ""},
				{"tool", "edit", "3", ""},
				{"tool", "gone", "2", ""},
				{"tool", "keep", "1", ""},
				{"tools_sha256", "", "total", ""},
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Verify(tc.want, tc.got)
			if !slices.Equal(got, tc.diffs) {
				t.Fatalf("got %#v; want %#v", got, tc.diffs)
			}
		})
	}
}

func TestVerifyLock(t *testing.T) {
	keep := ServerEntry{Name: "keep", EntrypointSHA256: "ep", Tools: map[string]string{"t": "h"}}
	gone := ServerEntry{Name: "gone", EntrypointSHA256: "ep-g"}
	extra := ServerEntry{Name: "extra", EntrypointSHA256: "ep-e"}
	modWant := ServerEntry{Name: "mod", EntrypointSHA256: "ep1", Tools: map[string]string{"del": "h1", "same": "h0"}}
	modGot := ServerEntry{Name: "mod", EntrypointSHA256: "ep2", Tools: map[string]string{"add": "h2", "same": "h0"}}

	for _, tc := range []struct {
		name  string
		want  *Lock
		got   *Lock
		diffs []Drift
	}{
		{"unchanged", &Lock{1, map[string]ServerEntry{"keep": keep}}, &Lock{1, map[string]ServerEntry{"keep": keep}}, nil},
		{"nil locks", nil, nil, nil},
		{"nil vs empty lock", nil, &Lock{1, map[string]ServerEntry{}}, nil},
		{"nil vs empty servers map", &Lock{1, nil}, &Lock{1, map[string]ServerEntry{}}, nil},
		{"empty vs nil servers map", &Lock{1, map[string]ServerEntry{}}, &Lock{1, nil}, nil},
		{"nil vs empty tools map", &Lock{1, map[string]ServerEntry{"s": {Name: "s", Tools: nil}}},
			&Lock{1, map[string]ServerEntry{"s": {Name: "s", Tools: map[string]string{}}}}, nil},
		{"missing server", &Lock{1, map[string]ServerEntry{"keep": keep, "gone": gone}},
			&Lock{1, map[string]ServerEntry{"keep": keep}},
			[]Drift{{"server", "", "gone", ""}}},
		{"extra server", &Lock{1, map[string]ServerEntry{"keep": keep}},
			&Lock{1, map[string]ServerEntry{"keep": keep, "extra": extra}},
			[]Drift{{"server", "", "", "extra"}}},
		{"nil got lock", &Lock{1, map[string]ServerEntry{"keep": keep, "gone": gone}}, nil,
			[]Drift{{"server", "", "gone", ""}, {"server", "", "keep", ""}}},
		{"nil want lock", nil, &Lock{1, map[string]ServerEntry{"keep": keep, "extra": extra}},
			[]Drift{{"server", "", "", "extra"}, {"server", "", "", "keep"}}},
		{"missing extra and modified", &Lock{1, map[string]ServerEntry{"gone": gone, "keep": keep, "mod": modWant}},
			&Lock{1, map[string]ServerEntry{"extra": extra, "keep": keep, "mod": modGot}},
			[]Drift{
				{"server", "", "", "extra"},
				{"server", "", "gone", ""},
				{`server["mod"].entrypoint_sha256`, "", "ep1", "ep2"},
				{`server["mod"].tool`, "add", "", "h2"},
				{`server["mod"].tool`, "del", "h1", ""},
			}},
		{"newline in server name", &Lock{1, map[string]ServerEntry{"a\nb": {Name: "a\nb", Tools: map[string]string{"x\ny": "1"}}}},
			&Lock{1, map[string]ServerEntry{"a\nb": {Name: "a\nb", Tools: map[string]string{"x\ny": "2"}}}},
			[]Drift{{`server["a\nb"].tool`, "x\ny", "1", "2"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := VerifyLock(tc.want, tc.got)
			if !slices.Equal(got, tc.diffs) {
				t.Fatalf("got %#v; want %#v", got, tc.diffs)
			}
		})
	}
}

func TestFormatDiff(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input []Drift
		want  string
	}{
		{"empty", nil, ""},
		{"mixed", []Drift{
			{"tool", "z", "", "1"},
			{"tool", "b\nc", "before", "after"},
			{"tools_sha256", "", "old", "new"},
			{"tool", "a", "2", ""},
		}, "tool \"a\" removed: \"2\"\ntool \"b\\nc\" changed: \"before\" -> \"after\"\ntool \"z\" added: \"1\"\ntools_sha256: \"old\" -> \"new\""},
		{"lock servers and scoped tools", []Drift{
			{`server["mod"].tool`, "del", "h1", ""},
			{"server", "", "gone", ""},
			{`server["mod"].entrypoint_sha256`, "", "ep1", "ep2"},
			{"server", "", "", "extra"},
			{`server["mod"].tool`, "add", "", "h2"},
			{`server["a\nb"].tool`, "x\ny", "1", "2"},
		}, "server \"extra\" added\nserver \"gone\" removed\nserver[\"a\\nb\"].tool \"x\\ny\" changed: \"1\" -> \"2\"\nserver[\"mod\"].entrypoint_sha256: \"ep1\" -> \"ep2\"\nserver[\"mod\"].tool \"add\" added: \"h2\"\nserver[\"mod\"].tool \"del\" removed: \"h1\""},
		{"tie", []Drift{{"x", "", "b", "b"}, {"x", "", "a", "c"}, {"x", "", "a", "a"}},
			"x: \"a\" -> \"a\"\nx: \"a\" -> \"c\"\nx: \"b\" -> \"b\""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := slices.Clone(tc.input)
			if got := FormatDiff(tc.input); got != tc.want {
				t.Fatalf("got %q; want %q", got, tc.want)
			}
			if !slices.Equal(tc.input, before) {
				t.Fatal("FormatDiff modified caller's slice")
			}
			slices.Reverse(before)
			if got := FormatDiff(before); got != tc.want {
				t.Fatalf("reversing input produced %q", got)
			}
		})
	}
}
