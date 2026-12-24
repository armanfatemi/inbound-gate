package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Stands in for a released gate: holds, delivers or fails as told.
const fakeGate = `#!/bin/sh
[ "$2" = -h ] && exit 0
[ "$FAKE_EXIT" = 1 ] && exit 1
if [ "$FAKE_EXIT" = 0 ]; then echo action=deliver; echo deliver=true; else echo action=quarantine; echo deliver=false; fi
exit "$FAKE_EXIT"
`

const fakeCurl = `#!/bin/sh
while [ $# -gt 1 ]; do [ "$1" = -o ] && out=$2; shift; done
exec cp "$FAKE_RELEASE/${1##*/}" "$out"
`

func tarGz(t *testing.T, name, content string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte(content))
	_ = tw.Close()
	_ = gz.Close()
	return b.Bytes()
}

// The action's script, with a local folder in place of the release download.
// CI runs the real action, including the build from source.
func TestActionScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a Unix shell")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	action, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	const base = "inbound-gate_9.9.9_linux_amd64"
	good := tarGz(t, base+"/gate", fakeGate)
	sums := func(b []byte) string { return fmt.Sprintf("%x  %s.tar.gz\n", sha256.Sum256(b), base) }

	for _, tc := range []struct {
		name      string
		archive   []byte
		checksums string
		env       []string
		code      int
		deliver   string
		log       string
	}{
		{"deliver", good, sums(good), []string{"FAKE_EXIT=0"}, 0, "true", "action=deliver"},
		{"held", good, sums(good), []string{"FAKE_EXIT=3"}, 0, "false", "not delivered"},
		{"fail on hold", good, sums(good), []string{"FAKE_EXIT=3", "GATE_INPUT_FAIL_ON_HOLD=true"}, 1, "false", "fail-on-hold is true"},
		{"gate error", good, sums(good), []string{"FAKE_EXIT=1"}, 1, "false", "could not decide"},
		{"tampered archive", tarGz(t, base+"/gate", fakeGate+"#"), sums(good), nil, 1, "false", "does not match its checksum"},
		{"not in checksums", good, "", nil, 1, "false", "no single entry"},
		{"listed twice", good, sums(good) + sums(good), nil, 1, "false", "no single entry"},
		{"release without check", tarGz(t, base+"/gate", "#!/bin/sh\nexit 2\n"), "", nil, 1, "false", "has no check command"},
		{"bad version", good, sums(good), []string{"GATE_INPUT_VERSION=latest"}, 1, "false", "version must be"},
		{"bad fail-on-hold", good, sums(good), []string{"GATE_INPUT_FAIL_ON_HOLD=yes"}, 1, "false", "must be true or false"},
		{"no such platform", good, sums(good), []string{"RUNNER_ARCH=ARM"}, 1, "false", "no release for this runner"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.checksums == "" && tc.name == "release without check" {
				tc.checksums = sums(tc.archive)
			}
			writeFile(t, dir, base+".tar.gz", string(tc.archive))
			writeFile(t, dir, "checksums.txt", tc.checksums)
			bin := filepath.Join(dir, "bin")
			if err := os.Mkdir(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(fakeCurl), 0o700); err != nil { //nolint:gosec // must be executable
				t.Fatal(err)
			}
			out, sum := writeFile(t, dir, "output", ""), writeFile(t, dir, "summary", "")
			cmd := exec.Command("bash", filepath.Join(action, "scripts", "action.sh"))
			cmd.Env = append(os.Environ(),
				"PATH="+bin+":"+os.Getenv("PATH"), "FAKE_RELEASE="+dir, "RUNNER_TEMP="+dir,
				"RUNNER_OS=Linux", "RUNNER_ARCH=X64", "GITHUB_ACTION_PATH="+action, "GITHUB_OUTPUT="+out, "GITHUB_STEP_SUMMARY="+sum,
				"GITHUB_EVENT_NAME=issues", "GITHUB_EVENT_PATH=x", "GATE_ACTION_REF=", "GATE_INPUT_CONFIG=", "GATE_INPUT_SOURCE=",
				"GATE_INPUT_VERSION=v9.9.9", "GATE_INPUT_FAIL_ON_HOLD=false", "GATE_INPUT_EVENT_NAME=", "GATE_INPUT_EVENT_PATH=")
			cmd.Env = append(cmd.Env, tc.env...)
			b, _ := cmd.CombinedOutput()
			if code := cmd.ProcessState.ExitCode(); code != tc.code || !strings.Contains(string(b), tc.log) {
				t.Fatalf("exit %d, want %d and %q:\n%s", code, tc.code, tc.log, b)
			}
			// The runner uses the last value written for each output.
			outputs := mustRead(t, out)
			if i := strings.LastIndex(outputs, "deliver="); !strings.HasPrefix(outputs[i:], "deliver="+tc.deliver+"\n") {
				t.Fatalf("outputs:\n%s", outputs)
			}
			if tc.log != "action=deliver" && tc.code != 0 && tc.name != "fail on hold" && !strings.Contains(mustRead(t, sum), "no decision was made") {
				t.Fatal("the summary should state the error")
			}
		})
	}
}
