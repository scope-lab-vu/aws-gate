package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"
)

const setupUsage = `Usage:
  aws-gate setup                       prompt for the gate URL and token
  aws-gate setup --url URL < token     non-interactive: the token comes from stdin
                                       (or AWS_GATE_TOKEN), the URL from --url (or AWS_GATE_URL)

Options:
  --url URL     the gate URL from whoever issued your token
  --no-check    save without checking the URL and token against the gate
`

// Terminal access, replaced in tests.
var (
	stdin           io.Reader = os.Stdin
	stdinIsTerminal           = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
	readHidden                = func() (string, error) {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		return string(b), err
	}
)

// setup saves the gate URL and token to ~/.config/aws-gate after checking them
// against the gate. The token is never taken as an argument, so it stays out of
// shell history and ps.
func setup(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("setup", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	rawURL := flags.String("url", "", "")
	noCheck := flags.Bool("no-check", false, "")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, setupUsage)
			return 0
		}
		fmt.Fprint(stderr, setupUsage)
		return 2
	}

	g := gate{url: strings.TrimSpace(*rawURL), token: strings.TrimSpace(os.Getenv("AWS_GATE_TOKEN"))}
	if g.url == "" {
		g.url = strings.TrimSpace(os.Getenv("AWS_GATE_URL"))
	}
	interactive := stdinIsTerminal()
	lines := bufio.NewReader(stdin)
	if g.url == "" {
		if !interactive {
			return fail(stderr, errors.New("no gate URL: pass --url or set AWS_GATE_URL"))
		}
		fmt.Fprint(stderr, "Gate URL: ")
		line, _ := lines.ReadString('\n')
		g.url = strings.TrimSpace(line)
	}
	if err := checkURL(g.url); err != nil {
		return fail(stderr, err)
	}
	g.url = strings.TrimRight(g.url, "/")

	if g.token == "" {
		if interactive {
			fmt.Fprint(stderr, "Token (input hidden): ")
			secret, err := readHidden()
			fmt.Fprintln(stderr)
			if err != nil {
				return fail(stderr, err)
			}
			g.token = strings.TrimSpace(secret)
		} else {
			line, _ := lines.ReadString('\n')
			g.token = strings.TrimSpace(line)
		}
	}
	if !strings.HasPrefix(g.token, "gk_") || !strings.Contains(g.token, ".") {
		return fail(stderr, errors.New("that doesn't look like an aws-gate token (gk_….…)"))
	}

	if !*noCheck {
		modes, err := checkGate(g)
		if err != nil {
			return fail(stderr, fmt.Errorf("%w\nnothing was saved; pass --no-check to save anyway", err))
		}
		fmt.Fprintf(stderr, "aws-gate: the gate accepted the token (%s)\n", modes)
	}

	dir, err := writeConfig(g)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "Saved the gate URL and token in %s\n", dir)
	return 0
}

// checkGate asks the gate for its AWS CLI version, which any valid token may do in
// proxy mode, and reports which modes the token allows as far as this shows.
func checkGate(g gate) (string, error) {
	body, _ := json.Marshal(map[string][]string{"args": {"--version"}})
	status, resp, err := g.post("/cli", body)
	if err != nil {
		return "", err
	}
	if status == http.StatusOK {
		return "proxy works", nil
	}
	var e gateError
	if json.Unmarshal(resp, &e) == nil && e.Error == "GateForbiddenMode" {
		return "vend only", nil
	}
	return "", gateFailure(status, resp)
}

// writeConfig writes the url and token files readable by the owner only.
func writeConfig(g gate) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".config", "aws-gate")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	for name, value := range map[string]string{"url": g.url, "token": g.token} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
			return "", err
		}
		if err := os.Chmod(path, 0o600); err != nil { // an existing file keeps its old mode
			return "", err
		}
	}
	return dir, nil
}
