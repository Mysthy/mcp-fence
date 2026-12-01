package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"mcp-fence/internal/audit"
	"mcp-fence/internal/broker"
	"mcp-fence/internal/config"
	"mcp-fence/internal/lockfile"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, &broker.ExecChildFactory{Stderr: os.Stderr})
	os.Exit(code)
}

func run(
	ctx context.Context,
	args []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	factory broker.ChildFactory,
) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "serve":
		return runServe(ctx, args[1:], stdin, stdout, stderr, factory)
	case "pin":
		return runPin(ctx, args[1:], stdout, stderr, factory)
	case "diff":
		return runDiff(ctx, args[1:], stdout, stderr, factory)
	case "-h", "--help", "help":
		printUsage(stderr)
		return 0
	default:
		fmt.Fprintf(stderr, "mcp-fence: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  mcp-fence serve --config <servers.json> --lock <mcp.lock.json> [--audit <audit.jsonl>]")
	fmt.Fprintln(w, "  mcp-fence pin   --config <servers.json> --lock <mcp.lock.json>")
	fmt.Fprintln(w, "  mcp-fence diff  --config <servers.json> --lock <mcp.lock.json>")
}

func runServe(
	ctx context.Context,
	args []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	factory broker.ChildFactory,
) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to servers.json")
	lockPath := fs.String("lock", "", "path to mcp.lock.json")
	auditPath := fs.String("audit", "", "optional path to JSONL audit log")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "mcp-fence serve: unexpected arguments: %v\n", fs.Args())
		return 2
	}
	if *configPath == "" || *lockPath == "" {
		fmt.Fprintln(stderr, "mcp-fence serve: --config and --lock are required")
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-fence serve: load config: %v\n", err)
		return 1
	}
	baseDir := configBaseDir(*configPath)
	cfg.ResolvePaths(baseDir)
	lock, err := lockfile.Load(*lockPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-fence serve: load lockfile: %v\n", err)
		return 1
	}

	var auditLogger *audit.Logger
	if *auditPath != "" {
		f, err := os.OpenFile(*auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			fmt.Fprintf(stderr, "mcp-fence serve: open audit log: %v\n", err)
			return 1
		}
		defer f.Close()
		auditLogger = audit.New(f)
	}

	b, err := broker.New(broker.Options{
		Config:  cfg,
		Lock:    lock,
		Factory: factory,
		Audit:   auditLogger,
		BaseDir: baseDir,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mcp-fence serve: init broker: %v\n", err)
		return 1
	}

	err = b.Serve(ctx, stdin, stdout)
	fmt.Fprintf(stderr, "mcp-fence: %s\n", b.Counters().Summary())
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "mcp-fence serve: %v\n", err)
		return 1
	}
	return 0
}

func runPin(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	factory broker.ChildFactory,
) int {
	fs := flag.NewFlagSet("pin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to servers.json")
	lockPath := fs.String("lock", "", "path to mcp.lock.json")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "mcp-fence pin: unexpected arguments: %v\n", fs.Args())
		return 2
	}
	if *configPath == "" || *lockPath == "" {
		fmt.Fprintln(stderr, "mcp-fence pin: --config and --lock are required")
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-fence pin: load config: %v\n", err)
		return 1
	}
	baseDir := configBaseDir(*configPath)
	cfg.ResolvePaths(baseDir)
	lock, err := broker.Inspect(ctx, cfg, broker.Options{Factory: factory, BaseDir: baseDir})
	if err != nil {
		fmt.Fprintf(stderr, "mcp-fence pin: inspect servers: %v\n", err)
		return 1
	}
	if err := lock.Save(*lockPath); err != nil {
		fmt.Fprintf(stderr, "mcp-fence pin: save lockfile: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "pinned %d server(s) to %s\n", len(lock.Servers), *lockPath)
	return 0
}

func runDiff(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	factory broker.ChildFactory,
) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to servers.json")
	lockPath := fs.String("lock", "", "path to mcp.lock.json")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "mcp-fence diff: unexpected arguments: %v\n", fs.Args())
		return 2
	}
	if *configPath == "" || *lockPath == "" {
		fmt.Fprintln(stderr, "mcp-fence diff: --config and --lock are required")
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-fence diff: load config: %v\n", err)
		return 2
	}
	baseDir := configBaseDir(*configPath)
	cfg.ResolvePaths(baseDir)
	want, err := lockfile.Load(*lockPath)
	if err != nil {
		fmt.Fprintf(stderr, "mcp-fence diff: load lockfile: %v\n", err)
		return 2
	}
	got, err := broker.Inspect(ctx, cfg, broker.Options{Factory: factory, BaseDir: baseDir})
	if err != nil {
		fmt.Fprintf(stderr, "mcp-fence diff: inspect servers: %v\n", err)
		return 2
	}

	diffs := broker.Diff(want, got)
	if len(diffs) > 0 {
		fmt.Fprintln(stdout, broker.FormatServerDiffs(diffs))
		return 1
	}
	fmt.Fprintln(stdout, "no drift detected")
	return 0
}

// configBaseDir returns the absolute directory of the configuration file.
// Relative paths in the configuration are resolved against it, not the CWD.
func configBaseDir(configPath string) string {
	abs, err := filepath.Abs(configPath)
	if err != nil {
		abs = configPath
	}
	return filepath.Dir(abs)
}
