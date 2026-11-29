package lockfile

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// Drift contains a lockfile field and its expected and observed values.
// For the "tool" field, Tool is the tool name and an absent digest is empty.
type Drift struct {
	Field, Tool, Want, Got string
}

// Verify compares a pinned entry with an observed entry.
func Verify(want, got ServerEntry) []Drift {
	var diffs []Drift
	for _, d := range []Drift{
		{Field: "name", Want: want.Name, Got: got.Name},
		{Field: "entrypoint_sha256", Want: want.EntrypointSHA256, Got: got.EntrypointSHA256},
		{Field: "deps_lock_sha256", Want: want.DepsLockSHA256, Got: got.DepsLockSHA256},
		{Field: "tools_sha256", Want: want.ToolsSHA256, Got: got.ToolsSHA256},
	} {
		if d.Want != d.Got {
			diffs = append(diffs, d)
		}
	}
	for name, old := range want.Tools {
		if current, ok := got.Tools[name]; !ok || current != old {
			diffs = append(diffs, Drift{"tool", name, old, current})
		}
	}
	for name, current := range got.Tools {
		if _, ok := want.Tools[name]; !ok {
			diffs = append(diffs, Drift{"tool", name, "", current})
		}
	}
	slices.SortFunc(diffs, compareDrift)
	return diffs
}

func compareDrift(a, b Drift) int {
	return cmp.Or(cmp.Compare(a.Field, b.Field), cmp.Compare(a.Tool, b.Tool),
		cmp.Compare(a.Want, b.Want), cmp.Compare(a.Got, b.Got))
}

// FormatDiff returns one line per difference, independent of input order.
func FormatDiff(diffs []Drift) string {
	ordered := slices.Clone(diffs)
	slices.SortFunc(ordered, compareDrift)
	var out strings.Builder
	for i, d := range ordered {
		if i > 0 {
			out.WriteByte('\n')
		}
		if d.Field == "tool" {
			switch {
			case d.Want == "":
				fmt.Fprintf(&out, "tool %q added: %q", d.Tool, d.Got)
			case d.Got == "":
				fmt.Fprintf(&out, "tool %q removed: %q", d.Tool, d.Want)
			default:
				fmt.Fprintf(&out, "tool %q changed: %q -> %q", d.Tool, d.Want, d.Got)
			}
		} else {
			fmt.Fprintf(&out, "%s: %q -> %q", d.Field, d.Want, d.Got)
		}
	}
	return out.String()
}
