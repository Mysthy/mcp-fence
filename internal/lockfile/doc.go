// Package lockfile implements RFC 8785 JSON canonicalization, hashing,
// persistence, and drift verification for mcp-fence lockfiles.
//
// A lockfile holds integrity data (server names and SHA-256 digests), not
// secrets. On POSIX systems Save writes files with mode 0600; on Windows/NTFS
// POSIX permission bits are ignored and the lockfile relies on the parent
// directory's inherited ACL.
//
// See docs/CONTRACT.md.
package lockfile
