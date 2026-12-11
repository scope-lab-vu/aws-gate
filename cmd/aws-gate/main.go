// Command aws-gate runs AWS CLI commands through an aws-gate deployment, or vends
// temporary credentials for credential_process.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const (
	exitGateError = 255
	docsURL       = "https://github.com/scope-lab-vu/aws-gate/blob/main/docs/client.md"
	referenceURL  = "https://docs.aws.amazon.com/cli/v1/reference/"
)

var httpClient = &http.Client{Timeout: 60 * time.Second}

const usage = `aws-gate runs AWS CLI commands through an aws-gate deployment.

Usage:
  aws-gate <service> <operation> [options]   run an AWS CLI v1 command through the gate
  aws-gate vend                              print temporary credentials (credential_process)
  aws-gate setup                             save the gate URL and token (aws-gate setup --help)
  aws-gate --version                         print the client and gate AWS CLI versions
  aws-gate help                              show this help

Commands and options follow the AWS CLI v1 reference:
  ` + referenceURL + `

Configuration (aws-gate setup writes the files):
  token  AWS_GATE_TOKEN, or the file ~/.config/aws-gate/token
  URL    AWS_GATE_URL, or the file ~/.config/aws-gate/url

Client guide: ` + docsURL + `
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (len(args) == 1 && args[0] == "help") {
		fmt.Fprint(stdout, usage)
		return 0
	}
	switch args[0] {
	case "setup":
		return setup(args[1:], stdout, stderr)
	case "vend":
		if len(args) > 1 {
			return fail(stderr, errors.New("vend takes no arguments"))
		}
		return vend(stdout, stderr)
	case "--version":
		fmt.Fprintf(stdout, "aws-gate %s\n", version)
		if _, err := loadGate(io.Discard); err != nil {
			return 0 // not set up yet: the client version is all there is to show
		}
	}
	return forward(args, stdout, stderr)
}

// gate holds the resolved endpoint and bearer token.
type gate struct {
	url, token string
}

// gateError is the body of every non-200 gate response.
type gateError struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// cliResult is the body of a 200 /cli response.
type cliResult struct {
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode *int   `json:"exit_code"`
}

func forward(args []string, stdout, stderr io.Writer) int {
	g, err := loadGate(stderr)
	if err != nil {
		return fail(stderr, err)
	}
	args, err = substituteFiles(args)
	if err != nil {
		return fail(stderr, err)
	}
	body, err := json.Marshal(map[string][]string{"args": args})
	if err != nil {
		return fail(stderr, err)
	}
	status, resp, err := g.post("/cli", body)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			err = fmt.Errorf("%w (the command may still have run; check before retrying)", err)
		}
		return fail(stderr, err)
	}
	if status != http.StatusOK {
		return fail(stderr, gateFailure(status, resp))
	}
	var r cliResult
	if json.Unmarshal(resp, &r) != nil || r.ExitCode == nil {
		return fail(stderr, errors.New("gate returned an unreadable response"))
	}
	io.WriteString(stdout, r.Stdout)
	io.WriteString(stderr, r.Stderr)
	if *r.ExitCode < 0 || *r.ExitCode > 255 {
		return exitGateError
	}
	return *r.ExitCode
}

func vend(stdout, stderr io.Writer) int {
	g, err := loadGate(stderr)
	if err != nil {
		return fail(stderr, err)
	}
	status, resp, err := g.post("/vend", nil)
	if err != nil {
		return fail(stderr, err)
	}
	if status != http.StatusOK {
		return fail(stderr, gateFailure(status, resp))
	}
	stdout.Write(resp)
	return 0
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintf(stderr, "aws-gate: %s\n", err)
	return exitGateError
}

// gateFailure turns a non-200 response into the error the user sees.
func gateFailure(status int, body []byte) error {
	if status == http.StatusTooManyRequests {
		return errors.New("the gate is busy; retry shortly")
	}
	var e gateError
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		if e.Message == "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("%s: %s", e.Error, e.Message)
	}
	return fmt.Errorf("gate returned HTTP %d", status)
}

func (g gate) post(path string, body []byte) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodPost, g.url+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("User-Agent", "aws-gate/"+version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("cannot reach the gate: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, data, nil
}

// loadGate reads the token and URL from the environment or ~/.config/aws-gate.
func loadGate(stderr io.Writer) (gate, error) {
	token, err := setting("AWS_GATE_TOKEN", "token", stderr)
	if err != nil {
		return gate{}, err
	}
	raw, err := setting("AWS_GATE_URL", "url", nil)
	if err != nil {
		return gate{}, err
	}
	if err := checkURL(raw); err != nil {
		return gate{}, err
	}
	return gate{url: strings.TrimRight(raw, "/"), token: token}, nil
}

// checkURL requires https, so the bearer token never travels in clear text;
// plain http is allowed only to a loopback address.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err == nil && u.Host != "" {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback())) {
			return nil
		}
	}
	return fmt.Errorf("the gate URL must be an https:// URL, got %q", raw)
}

// setting returns the trimmed value of env, else of ~/.config/aws-gate/<name>.
// When warn is non-nil, a group- or world-readable file draws a warning on Unix.
func setting(env, name string, warn io.Writer) (string, error) {
	if v := strings.TrimSpace(os.Getenv(env)); v != "" {
		return v, nil
	}
	missing := fmt.Errorf("no %s configured: run aws-gate setup, or set %s", name, env)
	home, err := os.UserHomeDir()
	if err != nil {
		return "", missing
	}
	path := filepath.Join(home, ".config", "aws-gate", name)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", missing
	}
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(data))
	if v == "" {
		return "", missing
	}
	if warn != nil && runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o044 != 0 {
			fmt.Fprintf(warn, "aws-gate: warning: %s is readable by other users; run chmod 600 %s\n", path, path)
		}
	}
	return v, nil
}

// substituteFiles replaces file:// values (whole arguments, or the value of an
// --opt=value argument) with the file's contents, and refuses fileb://.
func substituteFiles(args []string) ([]string, error) {
	for _, arg := range args {
		if _, value := splitOpt(arg); strings.HasPrefix(value, "fileb://") {
			return nil, fmt.Errorf("fileb:// isn't supported through the proxy. If your token allows vend, "+
				"run the same arguments as aws --profile gate ... with AWS CLI v2 (see %s#vend)", docsURL)
		}
	}
	out := make([]string, len(args))
	for i, arg := range args {
		prefix, value := splitOpt(arg)
		if path, ok := strings.CutPrefix(value, "file://"); ok {
			data, err := os.ReadFile(expandHome(path))
			if err != nil {
				return nil, err
			}
			value = string(data)
		}
		out[i] = prefix + value
	}
	return out, nil
}

// splitOpt splits "--opt=value" into "--opt=" and "value"; any other argument
// is all value.
func splitOpt(arg string) (prefix, value string) {
	if strings.HasPrefix(arg, "--") {
		if opt, v, ok := strings.Cut(arg, "="); ok {
			return opt + "=", v
		}
	}
	return "", arg
}

func expandHome(path string) string {
	if path != "~" && !strings.HasPrefix(path, "~/") && !strings.HasPrefix(path, "~"+string(filepath.Separator)) {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	return filepath.Join(home, path[1:])
}
