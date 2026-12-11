package main

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeTerminal makes setup see input as typed (interactive) or piped, with
// hidden returned by the hidden-input prompt.
func fakeTerminal(t *testing.T, interactive bool, input, hidden string) {
	t.Helper()
	oldIn, oldTerm, oldHidden := stdin, stdinIsTerminal, readHidden
	t.Cleanup(func() { stdin, stdinIsTerminal, readHidden = oldIn, oldTerm, oldHidden })
	stdin = strings.NewReader(input)
	stdinIsTerminal = func() bool { return interactive }
	readHidden = func() (string, error) {
		if !interactive {
			return "", errors.New("readHidden called without a terminal")
		}
		return hidden, nil
	}
}

func readConfig(t *testing.T, home, name string) string {
	t.Helper()
	path := filepath.Join(home, ".config", "aws-gate", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 600", name, info.Mode().Perm())
		}
	}
	return strings.TrimSpace(string(data))
}

// setupGate is a fake gate for setup: it answers /cli with status and body.
func setupGate(t *testing.T, status int, body string) (url, home string) {
	t.Helper()
	got := fakeGate(t, status, body)
	url = os.Getenv("AWS_GATE_URL")
	home = isolate(t)
	t.Cleanup(func() {
		for _, r := range *got {
			if r.path != "/cli" || len(r.args) != 1 || r.args[0] != "--version" || r.auth != "Bearer "+testToken {
				t.Errorf("unexpected check request %+v", r)
			}
		}
	})
	return url, home
}

func TestSetupNonInteractive(t *testing.T) {
	url, home := setupGate(t, http.StatusOK, cliBody("aws-cli/1.0\n", "", 0))
	fakeTerminal(t, false, testToken+"\n", "")
	code, stdout, stderr := runClient("setup", "--url", url)
	if code != 0 || !strings.Contains(stdout, "Saved") || !strings.Contains(stderr, "proxy works") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if got := readConfig(t, home, "token"); got != testToken {
		t.Errorf("token = %q", got)
	}
	if got := readConfig(t, home, "url"); got != strings.TrimRight(url, "/") {
		t.Errorf("url = %q", got)
	}
}

func TestSetupInteractiveHidesToken(t *testing.T) {
	url, home := setupGate(t, http.StatusOK, cliBody("", "", 0))
	fakeTerminal(t, true, url+"\n", testToken)
	code, _, stderr := runClient("setup")
	if code != 0 || !strings.Contains(stderr, "Gate URL: ") || !strings.Contains(stderr, "Token (input hidden): ") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if got := readConfig(t, home, "token"); got != testToken {
		t.Errorf("token = %q", got)
	}
}

func TestSetupFromEnvironment(t *testing.T) {
	url, home := setupGate(t, http.StatusOK, cliBody("", "", 0))
	fakeTerminal(t, false, "", "")
	t.Setenv("AWS_GATE_URL", url)
	t.Setenv("AWS_GATE_TOKEN", testToken)
	if code, _, stderr := runClient("setup"); code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if got := readConfig(t, home, "url"); got != strings.TrimRight(url, "/") {
		t.Errorf("url = %q", got)
	}
}

func TestSetupVendOnlyToken(t *testing.T) {
	url, _ := setupGate(t, http.StatusForbidden, `{"error":"GateForbiddenMode","message":"token does not allow cli mode"}`)
	fakeTerminal(t, false, testToken, "")
	code, _, stderr := runClient("setup", "--url", url)
	if code != 0 || !strings.Contains(stderr, "vend only") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestSetupRefusedTokenSavesNothing(t *testing.T) {
	url, home := setupGate(t, http.StatusUnauthorized, `{"error":"GateUnauthorized","message":"invalid token"}`)
	fakeTerminal(t, false, testToken, "")
	code, _, stderr := runClient("setup", "--url", url)
	if code != 255 || !strings.Contains(stderr, "GateUnauthorized: invalid token") || !strings.Contains(stderr, "nothing was saved") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "aws-gate")); !os.IsNotExist(err) {
		t.Errorf("config dir exists after a refused token: %v", err)
	}
}

func TestSetupNoCheckMakesNoRequest(t *testing.T) {
	home := isolate(t)
	fakeTerminal(t, false, testToken, "")
	code, _, stderr := runClient("setup", "--no-check", "--url", "https://gate.example.com/")
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if got := readConfig(t, home, "url"); got != "https://gate.example.com" {
		t.Errorf("url = %q", got)
	}
}

func TestSetupRejectsBadInput(t *testing.T) {
	cases := []struct {
		name, input string
		args        []string
		want        string
	}{
		{"no url when piped", testToken, nil, "no gate URL"},
		{"http url", testToken, []string{"--url", "http://gate.example.com"}, "must be an https:// URL"},
		{"not a token", "hello", []string{"--url", "https://gate.example.com"}, "doesn't look like an aws-gate token"},
		{"empty token", "", []string{"--url", "https://gate.example.com"}, "doesn't look like an aws-gate token"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			isolate(t)
			fakeTerminal(t, false, c.input, "")
			code, _, stderr := runClient(append([]string{"setup"}, c.args...)...)
			if code != 255 || !strings.Contains(stderr, c.want) {
				t.Fatalf("code=%d stderr=%q, want %q", code, stderr, c.want)
			}
		})
	}
}

func TestSetupUsage(t *testing.T) {
	isolate(t)
	fakeTerminal(t, false, "", "")
	if code, stdout, _ := runClient("setup", "--help"); code != 0 || !strings.Contains(stdout, "aws-gate setup --url URL") {
		t.Fatalf("code=%d stdout=%q", code, stdout)
	}
	if code, _, stderr := runClient("setup", "extra"); code != 2 || !strings.Contains(stderr, "Usage:") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}
