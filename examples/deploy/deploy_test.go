// Package deploy tests the deployment examples: the gate accepts every config,
// all YAML parses, the pieces fit together, and the alert rules use metrics
// that exist.
package deploy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"gopkg.in/yaml.v3"

	"github.com/armanfatemi/inbound-gate/internal/audit"
	"github.com/armanfatemi/inbound-gate/internal/config"
	"github.com/armanfatemi/inbound-gate/internal/gate"
)

func read(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

var secretFile = regexp.MustCompile(`(secret_file: )(/\S+)`)

// load runs a shipped config through the parser and the policy compiler, as
// "gate validate" does, with made-up secrets in place of its secret files.
func load(t *testing.T, path string) *config.Config {
	t.Helper()
	dir := t.TempDir()
	raw := secretFile.ReplaceAllFunc(read(t, path), func(m []byte) []byte {
		parts := secretFile.FindSubmatch(m)
		name := filepath.Join(dir, filepath.Base(string(parts[2])))
		if err := os.WriteFile(name, []byte("secret of "+filepath.Base(name)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return append(slices.Clone(parts[1]), "'"+name+"'"...)
	})
	cfg, err := config.Parse(raw, func(name string) string { return "value of " + name })
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	if _, err := gate.New(cfg, nil, gate.Options{}); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return cfg
}

func TestConfigs(t *testing.T) {
	for path, secrets := range map[string]string{
		"compose/gate/gate.yaml": "/run/gate-secrets",
		"kubernetes/gate.yaml":   "/run/gate-secrets",
		"systemd/gate.yaml":      "/etc/gate/secrets",
	} {
		t.Run(path, func(t *testing.T) {
			cfg := load(t, path)
			if cfg.Storage.Path != "/var/lib/gate/gate.db" {
				t.Errorf("storage.path %q is not on the writable volume", cfg.Storage.Path)
			}
			if len(cfg.Server.TrustedPrefixes) == 0 {
				t.Error("no trusted_proxies, so all clients would share the proxy's rate limit")
			}
			files := secretFile.FindAllSubmatch(read(t, path), -1)
			if len(files) != 2 {
				t.Errorf("%d secret files, want 2", len(files))
			}
			for _, m := range files {
				if filepath.ToSlash(filepath.Dir(string(m[2]))) != secrets {
					t.Errorf("%s is not in %s, where the deployment puts secrets", m[2], secrets)
				}
			}
		})
	}
}

func TestAllYAMLParses(t *testing.T) {
	n := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".yaml" {
			return err
		}
		n++
		dec := yaml.NewDecoder(bytes.NewReader(read(t, path)))
		for docs := 0; ; docs++ {
			var doc map[string]any
			err := dec.Decode(&doc)
			if errors.Is(err, io.EOF) && docs > 0 {
				return nil
			}
			if err != nil || len(doc) == 0 {
				t.Errorf("%s, document %d: empty or invalid: %v", path, docs+1, err)
				return nil
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 10 {
		t.Fatalf("only %d YAML files found", n)
	}
}

// Only the proxy may publish ports, and the addresses in the gate's config
// are the ones compose assigns.
func TestCompose(t *testing.T) {
	var c struct {
		Services map[string]struct {
			Image    string
			Ports    []string
			ReadOnly bool `yaml:"read_only"`
			Networks map[string]struct {
				Address string `yaml:"ipv4_address"`
			}
		}
	}
	if err := yaml.Unmarshal(read(t, "compose/compose.yaml"), &c); err != nil {
		t.Fatal(err)
	}
	cfg := load(t, "compose/gate/gate.yaml")
	g, caddy := c.Services["gate"], c.Services["caddy"]
	if len(g.Ports) != 0 || !g.ReadOnly {
		t.Errorf("the gate must publish no ports and be read-only: %+v", g)
	}
	if got, want := cfg.Server.AdminListen, g.Networks["monitoring"].Address+":9090"; got != want {
		t.Errorf("admin_listen %s, compose has %s", got, want)
	}
	if got, want := cfg.Server.TrustedProxies, caddy.Networks["proxy"].Address+"/32"; !slices.Equal(got, []string{want}) {
		t.Errorf("trusted_proxies %v, compose has %s", got, want)
	}
	for name, s := range c.Services {
		if s.Image == "" || strings.HasSuffix(s.Image, ":latest") {
			t.Errorf("%s: image %q is not pinned", name, s.Image)
		}
	}
}

// descriptions collects what the gate registers: metric name to label names.
func descriptions(t *testing.T) map[string][]string {
	t.Helper()
	m := audit.NewMetrics()
	m.WatchQuarantine(func(context.Context) (int, time.Time, error) { return 0, time.Time{}, nil })
	ch := make(chan *prometheus.Desc)
	go func() { m.Registry.Describe(ch); close(ch) }()
	// Desc has no accessors, only this text form.
	form := regexp.MustCompile(`fqName: "([^"]+)".*variableLabels: \{([^}]*)\}`)
	out := map[string][]string{}
	for d := range ch {
		parts := form.FindStringSubmatch(d.String())
		if parts == nil {
			t.Fatalf("cannot read %s", d)
		}
		out[parts[1]] = strings.Split(parts[2], ",")
	}
	return out
}

func TestAlertRulesUseRealMetrics(t *testing.T) {
	var file struct {
		Groups []struct {
			Rules []struct {
				Alert string
				Expr  string
			}
		}
	}
	if err := yaml.Unmarshal(read(t, "prometheus/gate.rules.yaml"), &file); err != nil {
		t.Fatal(err)
	}
	known := descriptions(t)
	metric := regexp.MustCompile(`\b(gate_\w+)(?:\{([^}]*)\})?`)
	label := regexp.MustCompile(`(\w+)\s*(?:=~|!~|!=|=)\s*"`)
	used := map[string]bool{}
	for _, g := range file.Groups {
		for _, r := range g.Rules {
			if r.Alert == "" || r.Expr == "" {
				t.Errorf("rule without a name or expression: %+v", r)
			}
			for _, m := range metric.FindAllStringSubmatch(r.Expr, -1) {
				labels, ok := known[m[1]]
				if !ok {
					t.Errorf("%s: the gate has no metric %s", r.Alert, m[1])
					continue
				}
				used[m[1]] = true
				for _, l := range label.FindAllStringSubmatch(m[2], -1) {
					if !slices.Contains(labels, l[1]) {
						t.Errorf("%s: %s has no label %s, only %v", r.Alert, m[1], l[1], labels)
					}
				}
			}
		}
	}
	if len(used) < 6 {
		t.Fatalf("only %d metrics found in the rules: %v", len(used), used)
	}
}
