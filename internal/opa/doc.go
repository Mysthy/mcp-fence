// Package opa is the optional Open Policy Agent hook. It can only add denials on top of
// the built-in policy: the broker consults it for calls the built-in engine already
// allowed, before dispatch. It talks to OPA over its REST API or runs `opa eval`; the
// OPA Go module is deliberately not a dependency.
package opa
