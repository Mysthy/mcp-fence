package policy

import "sort"

// Info summarizes the session for external policy hooks (see internal/opa): the sorted
// origins that taint it, committed or reserved by other in-flight calls (never the
// reservation held by self, so a call does not see its own taint), and whether any secret
// is being watched. It never exposes secret values.
func (s *Session) Info(self *Pending) (origins []string, secretsWatched bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := make(map[string]struct{}, len(s.origins))
	for o := range s.origins {
		seen[o] = struct{}{}
	}
	for p := range s.pending {
		if p != self && p.untrust {
			seen[p.origin] = struct{}{}
		}
	}
	origins = make([]string, 0, len(seen))
	for o := range seen {
		origins = append(origins, o)
	}
	sort.Strings(origins)
	return origins, !s.secrets.empty() || len(s.secrets.chunkPatterns) > 0 || s.unreadable
}
