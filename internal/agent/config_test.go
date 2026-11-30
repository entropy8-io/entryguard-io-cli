package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestForwardAuthDefaults(t *testing.T) {
	cfg, err := LoadConfig(writeConfig(t, "server:\n  url: https://x/api/v1\n  api_key: k\nagent:\n  name: a\n"))
	if err != nil {
		t.Fatal(err)
	}
	fa := cfg.ForwardAuth
	if fa.Enabled || fa.Listen != ":9000" || fa.ClientIPHeader != "X-Forwarded-For" || fa.SyncInterval != 3*time.Second {
		t.Fatalf("defaults: %+v", fa)
	}
}

func TestForwardAuthConfigAndEnvOverrides(t *testing.T) {
	t.Setenv("EG_AGENT_API_KEY", "from-env")
	t.Setenv("EG_AGENT_NAME", "gateway")
	// The key may be left out of the file entirely when it comes from a secret
	cfg, err := LoadConfig(writeConfig(t, `
server:
  url: https://x/api/v1
forward_auth:
  enabled: true
  listen: "127.0.0.1:9100"
  client_ip_header: X-Real-IP
  sync_interval: 100ms
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.APIKey != "from-env" || cfg.Agent.Name != "gateway" {
		t.Fatalf("env not applied: %+v %+v", cfg.Server, cfg.Agent)
	}
	fa := cfg.ForwardAuth
	if !fa.Enabled || fa.Listen != "127.0.0.1:9100" || fa.ClientIPHeader != "X-Real-IP" {
		t.Fatalf("forward_auth: %+v", fa)
	}
	if fa.SyncInterval != time.Second {
		t.Fatalf("sync interval must not go below one second, got %s", fa.SyncInterval)
	}
}
