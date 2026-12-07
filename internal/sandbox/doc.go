// Package sandbox confines stdio MCP child servers with OS primitives:
// bubblewrap on Linux, sandbox-exec (SBPL) on macOS and a Job Object on Windows.
//
// Argument and profile generation (BwrapArgs, SBPLProfile, Requirements) are
// pure functions that run and are tested on every OS. Prepare ties them to the
// current OS and returns the command line to execute plus start/stop hooks.
package sandbox
