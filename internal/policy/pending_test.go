package policy

import "testing"

func TestPendingRollbackLeavesNoTaint(t *testing.T) {
	e := New(PolicyConfig{})
	s := &Session{}
	d, p := e.CheckCallPending(s, Call{Server: "web", Role: RoleUntrustedReader})
	if !d.Allow || p == nil {
		t.Fatalf("untrusted read: %+v pending=%v", d, p)
	}
	// The reservation is visible to concurrent calls before it is settled.
	check(t, e, s, Call{Server: "mail", Role: RoleSink}, "cross_server_taint")
	p.Rollback()
	p.Commit() // A settled reservation cannot be revived.
	if len(s.origins) != 0 {
		t.Fatalf("origins after rollback: %v", s.origins)
	}
	check(t, e, s, Call{Server: "mail", Role: RoleSink}, "")
}

func TestPendingCommitTaints(t *testing.T) {
	e := New(PolicyConfig{})
	s := &Session{}
	_, p := e.CheckCallPending(s, Call{Server: "web", Role: RoleUntrustedReader})
	p.Commit()
	p.Rollback()
	check(t, e, s, Call{Server: "mail", Role: RoleSink}, "cross_server_taint")
}

func TestPendingEgressRollback(t *testing.T) {
	e := New(PolicyConfig{})
	s := &Session{}
	observeSensitive(t, e, s, "API_KEY=zz9last0secret7value")
	call := func(v string) Call {
		return Call{Server: "net", Role: RoleSink, Args: raw(t, map[string]string{"body": v})}
	}
	_, p := e.CheckCallPending(s, call("zz9last0"))
	if p == nil {
		t.Fatal("first half was not allowed")
	}
	// A reserved first half completes a chunked secret with the second half.
	check(t, e, s, call("secret7value"), "secret_egress")
	p.Rollback()
	if len(s.egress) != 0 {
		t.Fatalf("egress after rollback: %v", s.egress)
	}
	check(t, e, s, call("secret7value"), "")
}

func TestPendingDeniedReturnsNil(t *testing.T) {
	e := New(PolicyConfig{})
	d, p := e.CheckCallPending(&Session{}, Call{Role: RoleTrusted})
	if d.Allow || p != nil {
		t.Fatalf("decision=%+v pending=%v", d, p)
	}
	p.Commit()
	p.Rollback()
}

func TestCheckCallStillCommitsImmediately(t *testing.T) {
	e := New(PolicyConfig{})
	s := &Session{}
	check(t, e, s, Call{Server: "web", Role: RoleUntrustedReader}, "")
	check(t, e, s, Call{Server: "mail", Role: RoleSink}, "cross_server_taint")
}
