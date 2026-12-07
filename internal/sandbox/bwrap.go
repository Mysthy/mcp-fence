package sandbox

// bwrapSystemDirs are bound read-only when present so dynamically linked
// interpreters and TLS roots work. /usr is mandatory; the rest use the -try
// variant because layouts differ between distributions.
var bwrapSystemDirs = []string{
	"/lib", "/lib32", "/lib64", "/libx32", "/bin", "/sbin",
	"/etc/ssl", "/etc/ca-certificates", "/etc/pki", "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
}

// bwrapNetworkFiles are only exposed when the server may use the network.
var bwrapNetworkFiles = []string{
	"/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/host.conf",
}

// BwrapArgs returns the argument vector for bubblewrap (without argv[0]) that
// runs command (an absolute path) with args inside the sandbox described by
// spec. env entries are "KEY=VALUE"; the environment is cleared and only those
// variables are set. extraRead are additional read-only binds (for example the
// pinned entrypoint). All paths must already be absolute and symlink-resolved.
// The function is pure and deterministic.
func BwrapArgs(spec Spec, command string, args, env, extraRead []string) []string {
	a := []string{"--unshare-all"}
	if spec.Network {
		a = append(a, "--share-net")
	}
	a = append(a, "--die-with-parent", "--new-session")
	a = append(a, "--ro-bind", "/usr", "/usr")
	for _, d := range bwrapSystemDirs {
		a = append(a, "--ro-bind-try", d, d)
	}
	if spec.Network {
		for _, f := range bwrapNetworkFiles {
			a = append(a, "--ro-bind-try", f, f)
		}
	}
	a = append(a, "--tmpfs", "/tmp", "--proc", "/proc", "--dev", "/dev", "--clearenv")
	for _, kv := range env {
		k, v, ok := cutEnv(kv)
		if !ok {
			continue
		}
		a = append(a, "--setenv", k, v)
	}
	a = append(a, "--ro-bind", command, command)
	for _, p := range extraRead {
		a = append(a, "--ro-bind", p, p)
	}
	for _, p := range spec.ReadPaths {
		a = append(a, "--ro-bind", p, p)
	}
	for _, p := range spec.WritePaths {
		a = append(a, "--bind", p, p)
	}
	a = append(a, "--", command)
	return append(a, args...)
}

func cutEnv(kv string) (k, v string, ok bool) {
	for i := 1; i < len(kv); i++ { // i starts at 1: a leading '=' is not a name
		if kv[i] == '=' {
			return kv[:i], kv[i+1:], true
		}
	}
	return "", "", false
}
