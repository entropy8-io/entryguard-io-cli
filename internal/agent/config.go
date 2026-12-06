package agent

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var (
	DefaultConfigPath string
	DefaultShell      string
)

func init() {
	if runtime.GOOS == "windows" {
		DefaultConfigPath = `C:\eg-agent\config.yml`
		DefaultShell = "powershell.exe"
	} else {
		DefaultConfigPath = "/etc/eg-agent/config.yml"
		DefaultShell = "/bin/bash"
	}
}

type Config struct {
	Server    ServerConfig    `yaml:"server"`
	Agent     AgentConfig     `yaml:"agent"`
	Execution ExecutionConfig `yaml:"execution"`
	Tunnel    TunnelConfig    `yaml:"tunnel"`
	// ForwardAuth turns the agent into the decision service of an HTTP gateway.
	ForwardAuth ForwardAuthConfig `yaml:"forward_auth"`
}

type ForwardAuthConfig struct {
	Enabled bool `yaml:"enabled"`
	// Listen is the address the gateway calls, e.g. ":9000".
	Listen string `yaml:"listen"`
	// ClientIPHeader is the header in which the gateway passes the client address.
	// The last entry of a comma-separated list is used.
	ClientIPHeader string        `yaml:"client_ip_header"`
	SyncInterval   time.Duration `yaml:"sync_interval"`
	// DenyResponse is what a refused request gets back: "minimal" (default, a bare status with
	// nothing that names EntryGuard or the policy) or "detailed" (JSON with reason, policy and
	// the client address seen, for setting a gateway up).
	DenyResponse string `yaml:"deny_response"`
	// AppURL is the EntryGuard app browsers are sent to for sign-in (policies in a sign-in mode).
	// Defaults to server.url without its /api/v1 suffix.
	AppURL string `yaml:"app_url"`
	// RedirectStatus is how the sign-in redirect is answered: 302 (default) for gateways that pass
	// the agent's answer to the client, 401 for nginx auth_request (see the docs for its config).
	RedirectStatus int `yaml:"redirect_status"`
}

type ServerConfig struct {
	URL    string `yaml:"url"`
	APIKey string `yaml:"api_key"`
}

type AgentConfig struct {
	Name              string        `yaml:"name"`
	PollInterval      time.Duration `yaml:"poll_interval"`
	HeartbeatInterval time.Duration `yaml:"heartbeat_interval"`
}

type ExecutionConfig struct {
	Timeout time.Duration `yaml:"timeout"`
	Shell   string        `yaml:"shell"`
}

type TunnelConfig struct {
	Enabled bool   `yaml:"enabled"`
	EdgeURL string `yaml:"edge_url"`
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file %s: %w", path, err)
	}

	cfg := &Config{
		Agent: AgentConfig{
			PollInterval:      3 * time.Second,
			HeartbeatInterval: 30 * time.Second,
		},
		Execution: ExecutionConfig{
			Timeout: 30 * time.Second,
			Shell:   DefaultShell,
		},
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}

	// Apply defaults for zero values (YAML unmarshalling overrides struct defaults)
	if cfg.Agent.PollInterval <= 0 {
		cfg.Agent.PollInterval = 3 * time.Second
	}
	if cfg.Agent.HeartbeatInterval <= 0 {
		cfg.Agent.HeartbeatInterval = 30 * time.Second
	}
	if cfg.Execution.Timeout <= 0 {
		cfg.Execution.Timeout = 30 * time.Second
	}
	if cfg.Execution.Shell == "" {
		cfg.Execution.Shell = DefaultShell
	}

	if cfg.ForwardAuth.Listen == "" {
		cfg.ForwardAuth.Listen = ":9000"
	}
	if cfg.ForwardAuth.ClientIPHeader == "" {
		cfg.ForwardAuth.ClientIPHeader = "X-Forwarded-For"
	}
	switch cfg.ForwardAuth.DenyResponse {
	case "":
		cfg.ForwardAuth.DenyResponse = "minimal"
	case "minimal", "detailed":
	default:
		return nil, fmt.Errorf("forward_auth.deny_response must be \"minimal\" or \"detailed\", got %q", cfg.ForwardAuth.DenyResponse)
	}
	switch cfg.ForwardAuth.RedirectStatus {
	case 0:
		cfg.ForwardAuth.RedirectStatus = 302
	case 302, 303, 401:
	default:
		return nil, fmt.Errorf("forward_auth.redirect_status must be 302, 303 or 401, got %d", cfg.ForwardAuth.RedirectStatus)
	}
	if cfg.ForwardAuth.SyncInterval <= 0 {
		cfg.ForwardAuth.SyncInterval = 3 * time.Second
	}
	if cfg.ForwardAuth.SyncInterval < time.Second {
		cfg.ForwardAuth.SyncInterval = time.Second
	}

	applyEnv(cfg)

	if cfg.Server.URL == "" {
		return nil, fmt.Errorf("server.url is required")
	}
	if cfg.ForwardAuth.AppURL == "" {
		cfg.ForwardAuth.AppURL = strings.TrimSuffix(strings.TrimRight(cfg.Server.URL, "/"), "/api/v1")
	}
	if cfg.Server.APIKey == "" {
		return nil, fmt.Errorf("server.api_key is required")
	}
	if cfg.Agent.Name == "" {
		return nil, fmt.Errorf("agent.name is required")
	}

	return cfg, nil
}

// applyEnv lets a container take its secret and identity from the environment (a Kubernetes
// Secret, for instance) instead of the mounted config file.
func applyEnv(cfg *Config) {
	if v := os.Getenv("EG_AGENT_SERVER_URL"); v != "" {
		cfg.Server.URL = v
	}
	if v := os.Getenv("EG_AGENT_API_KEY"); v != "" {
		cfg.Server.APIKey = v
	}
	if v := os.Getenv("EG_AGENT_NAME"); v != "" {
		cfg.Agent.Name = v
	}
}

func WriteConfig(path string, cfg *Config) error {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	dir := path[:len(path)-len("/config.yml")]
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}

	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}

	return nil
}
