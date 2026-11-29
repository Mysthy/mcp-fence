package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

var (
	ErrInvalidConfig = errors.New("invalid server configuration")
	serverName       = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
)

type Config struct {
	Servers []Server `json:"servers"`
	Policy  Policy   `json:"policy"`
}

type Server struct {
	Name       string   `json:"name"`
	Command    string   `json:"command"`
	Args       []string `json:"args"`
	EnvAllow   []string `json:"env_allow"`
	Role       string   `json:"role"`
	Entrypoint string   `json:"entrypoint"`
	DepsLock   string   `json:"deps_lock"`
}

type Policy struct {
	FSRoots        []string                `json:"fs_roots"`
	AllowedHosts   []string                `json:"allowed_hosts"`
	ProtectedPaths []string                `json:"protected_paths"`
	EnvAllow       []string                `json:"env_allow"`
	ToolOverrides  map[string]ToolOverride `json:"tool_overrides"`
}

type ToolOverride struct {
	Role string `json:"role"`
}

// Load decodes and validates a single servers.json document.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open server configuration: %w", err)
	}
	defer f.Close()

	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("%w: unexpected content after configuration", ErrInvalidConfig)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks server identities, executable names and configured roles.
func (c *Config) Validate() error {
	if c == nil || c.Servers == nil {
		return fmt.Errorf("%w: servers must be an array", ErrInvalidConfig)
	}
	names := make(map[string]bool, len(c.Servers))
	for i, s := range c.Servers {
		if !serverName.MatchString(s.Name) {
			return fmt.Errorf("%w: servers[%d] has an invalid name", ErrInvalidConfig, i)
		}
		if names[s.Name] {
			return fmt.Errorf("%w: duplicate server %q", ErrInvalidConfig, s.Name)
		}
		names[s.Name] = true
		if strings.TrimSpace(s.Command) == "" {
			return fmt.Errorf("%w: server %q requires a command", ErrInvalidConfig, s.Name)
		}
		if !knownRole(s.Role) {
			return fmt.Errorf("%w: server %q has an invalid role", ErrInvalidConfig, s.Name)
		}
	}
	for tool, override := range c.Policy.ToolOverrides {
		if !knownRole(override.Role) {
			return fmt.Errorf("%w: tool %q has an invalid role", ErrInvalidConfig, tool)
		}
	}
	return nil
}

func knownRole(role string) bool {
	switch role {
	case "trusted", "untrusted_reader", "sink", "sensitive_reader":
		return true
	}
	return false
}
