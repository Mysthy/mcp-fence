package lockfile

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// Drift contains a lockfile field and its expected and observed values.
// For tool drifts (Field == "tool" or "server[<name>].tool"), Tool is the tool
// name and an absent digest is empty. For missing or extra servers reported by
// VerifyLock, Field is "server" and the absent side is empty.
type Drift struct {
	Field, Tool, Want, Got string
}

// Verify compares a pinned entry with an observed entry.
func Verify(want, got ServerEntry) []Drift {
	var diffs []Drift
	for _, d := range []Drift{
		{Field: "name", Want: want.Name, Got: got.Name},
		{Field: "url", Want: want.URL, Got: got.URL},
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

// VerifyLock compares two locks, reporting missing and extra servers as well as
// per-server field and tool drift. Nil locks and nil server maps are treated as
// empty.
func VerifyLock(want, got *Lock) []Drift {
	var wantServers, gotServers map[string]ServerEntry
	if want != nil {
		wantServers = want.Servers
	}
	if got != nil {
		gotServers = got.Servers
	}
	var diffs []Drift
	for name, wantEntry := range wantServers {
		gotEntry, ok := gotServers[name]
		if !ok {
			diffs = append(diffs, Drift{Field: "server", Want: name})
			continue
		}
		for _, d := range Verify(wantEntry, gotEntry) {
			d.Field = fmt.Sprintf("server[%q].%s", name, d.Field)
			diffs = append(diffs, d)
		}
	}
	for name := range gotServers {
		if _, ok := wantServers[name]; !ok {
			diffs = append(diffs, Drift{Field: "server", Got: name})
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
		switch {
		case d.Field == "server" && d.Want == "" && d.Got != "":
			fmt.Fprintf(&out, "server %q added", d.Got)
		case d.Field == "server" && d.Got == "" && d.Want != "":
			fmt.Fprintf(&out, "server %q removed", d.Want)
		case d.Field == "tool" || d.Tool != "":
			switch {
			case d.Want == "":
				fmt.Fprintf(&out, "%s %q added: %q", d.Field, d.Tool, d.Got)
			case d.Got == "":
				fmt.Fprintf(&out, "%s %q removed: %q", d.Field, d.Tool, d.Want)
			default:
				fmt.Fprintf(&out, "%s %q changed: %q -> %q", d.Field, d.Tool, d.Want, d.Got)
			}
		default:
			fmt.Fprintf(&out, "%s: %q -> %q", d.Field, d.Want, d.Got)
		}
	}
	return out.String()
}
