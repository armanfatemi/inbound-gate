// Package githubactions tests the example's prompt script. The test skips
// when python3 is not installed.
package githubactions

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestPrompt(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	raw, err := os.ReadFile("../consumers/testdata/envelope.json")
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("python3", "prompt.py", "../consumers/testdata/envelope.json").Output()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(regexp.MustCompile(`(?m)^DATA-[0-9a-f]{32}$`).FindAll(out, -1)); n != 2 {
		t.Fatalf("%d markers in:\n%s", n, out)
	}
	if !strings.Contains(string(out), `"trust": "external"`) {
		t.Fatalf("author trust missing:\n%s", out)
	}

	held := filepath.Join(t.TempDir(), "held.json")
	text := regexp.MustCompile(`"action":\s*"deliver"`).ReplaceAll(raw, []byte(`"action":"quarantine"`))
	if err := os.WriteFile(held, text, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("python3", "prompt.py", held).Output(); err == nil || len(out) != 0 {
		t.Fatalf("a held envelope must be refused: %v %s", err, out)
	}
}
