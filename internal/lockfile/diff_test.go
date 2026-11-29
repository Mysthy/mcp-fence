package lockfile

import (
	"slices"
	"testing"
)

func TestVerify(t *testing.T) {
	want := ServerEntry{"s", "binary", "deps", "total", map[string]string{"keep": "1", "gone": "2", "edit": "3"}}
	for _, tc := range []struct {
		name  string
		got   ServerEntry
		diffs []Drift
	}{
		{"unchanged", want, nil},
		{"only entrypoint", ServerEntry{"s", "new", "deps", "total", want.Tools},
			[]Drift{{"entrypoint_sha256", "", "binary", "new"}}},
		{"all hash drift", ServerEntry{"s", "B", "D", "T", map[string]string{"new": "4", "edit": "5", "keep": "1"}},
			[]Drift{
				{"deps_lock_sha256", "", "deps", "D"},
				{"entrypoint_sha256", "", "binary", "B"},
				{"tool", "edit", "3", "5"},
				{"tool", "gone", "2", ""},
				{"tool", "new", "", "4"},
				{"tools_sha256", "", "total", "T"},
			}},
		{"missing inventory", ServerEntry{"s", "binary", "deps", "total", nil},
			[]Drift{{"tool", "edit", "3", ""}, {"tool", "gone", "2", ""}, {"tool", "keep", "1", ""}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Verify(want, tc.got)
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
