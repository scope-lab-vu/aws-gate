package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Low entropy on purpose, so secret scanners do not flag it.
const testToken = "gk_aaaaaaaaaaaaaaaaaaaa.x"

// request is what the fake gate received.
type request struct {
	method, path, auth string
	args               []string
}

// fakeGate starts a gate that answers every request with status and body,
// points the client at it, and returns the requests it received.
func fakeGate(t *testing.T, status int, body string) *[]request {
	t.Helper()
	var got []request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		req := request{method: r.Method, path: r.URL.Path, auth: r.Header.Get("Authorization")}
		if len(data) > 0 {
			var b struct{ Args []string }
			if err := json.Unmarshal(data, &b); err != nil {
				t.Errorf("request body is not JSON: %q", data)
			}
			req.args = b.Args
		}
		got = append(got, req)
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	isolate(t)
	t.Setenv("AWS_GATE_URL", srv.URL+"/")
	t.Setenv("AWS_GATE_TOKEN", testToken)
	return &got
}

// isolate gives the test an empty home and no gate settings, and returns the home.
func isolate(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("AWS_GATE_URL", "")
	t.Setenv("AWS_GATE_TOKEN", "")
	return home
}

func runClient(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func writeFile(t *testing.T, path, content string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil { // WriteFile's perm is subject to umask
		t.Fatal(err)
	}
}

func cliBody(stdout, stderr string, exitCode int) string {
	b, _ := json.Marshal(map[string]any{"stdout": stdout, "stderr": stderr, "exit_code": exitCode})
	return string(b)
}

func TestForwardsArgsAndReproducesResult(t *testing.T) {
	got := fakeGate(t, 200, cliBody("out\n", "warn\n", 3))
	args := []string{"ec2", "start-instances", "--instance-ids", "i-1", "--query", "x[?a=='b c']", "--output=text"}

	code, stdout, stderr := runClient(args...)

	if code != 3 || stdout != "out\n" || stderr != "warn\n" {
		t.Fatalf("got code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	want := request{method: "POST", path: "/cli", auth: "Bearer " + testToken, args: args}
	if len(*got) != 1 || !equalRequest((*got)[0], want) {
		t.Fatalf("gate received %+v, want %+v", *got, want)
	}
}

func equalRequest(a, b request) bool {
	return a.method == b.method && a.path == b.path && a.auth == b.auth && strings.Join(a.args, "\x00") == strings.Join(b.args, "\x00")
}

func TestFileSubstitution(t *testing.T) {
	got := fakeGate(t, 200, cliBody("", "", 0))
	home := os.Getenv("HOME")
	writeFile(t, filepath.Join(home, "desc.txt"), "from home", 0o600)
	abs := filepath.Join(t.TempDir(), "ids.txt")
	writeFile(t, abs, "i-2", 0o600)

	code, _, stderr := runClient("ec2", "create-security-group",
		"--description", "file://~/desc.txt",
		"--group-name=file://"+abs,
		"--instance-ids", "i-1", "file://"+abs,
		"--tags", "Key=k,Value=file://"+abs)

	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	want := []string{"ec2", "create-security-group",
		"--description", "from home",
		"--group-name=i-2",
		"--instance-ids", "i-1", "i-2",
		"--tags", "Key=k,Value=file://" + abs}
	if len(*got) != 1 || strings.Join((*got)[0].args, "|") != strings.Join(want, "|") {
		t.Fatalf("gate received %+v, want args %q", *got, want)
	}
}

func TestFileSubstitutionMissingFile(t *testing.T) {
	got := fakeGate(t, 200, cliBody("", "", 0))

	code, _, stderr := runClient("ec2", "x", "--a", "file:///nonexistent/aws-gate-test")

	if code != 255 || !strings.HasPrefix(stderr, "aws-gate: ") || !strings.Contains(stderr, "/nonexistent/aws-gate-test") {
		t.Fatalf("got code=%d stderr=%q", code, stderr)
	}
	if len(*got) != 0 {
		t.Fatal("request sent despite unreadable file")
	}
}

func TestFilebRefused(t *testing.T) {
	for _, arg := range []string{"fileb://blob", "--body=fileb://blob"} {
		got := fakeGate(t, 200, cliBody("", "", 0))

		// The file:// before it must not be read: refusal comes first.
		code, _, stderr := runClient("s3api", "put-object", "--key", "file:///nonexistent/aws-gate-test", arg)

		if code != 255 || !strings.Contains(stderr, "fileb:// isn't supported") || !strings.Contains(stderr, "aws --profile gate") {
			t.Fatalf("%s: got code=%d stderr=%q", arg, code, stderr)
		}
		if len(*got) != 0 {
			t.Fatalf("%s: request sent", arg)
		}
	}
}

func TestGateErrors(t *testing.T) {
	cases := []struct {
		name, body, want string
		status           int
	}{
		{"error JSON", `{"error":"GateUnauthorized","message":"invalid token"}`, "aws-gate: GateUnauthorized: invalid token\n", 401},
		{"non-JSON 502", "Internal Server Error", "aws-gate: gate returned HTTP 502\n", 502},
		{"busy", `{"Message":"Rate Exceeded."}`, "aws-gate: the gate is busy; retry shortly\n", 429},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for _, verb := range [][]string{{"ec2", "describe-instances"}, {"vend"}} {
				fakeGate(t, c.status, c.body)

				code, stdout, stderr := runClient(verb...)

				if code != 255 || stdout != "" || stderr != c.want {
					t.Fatalf("%v: got code=%d stdout=%q stderr=%q", verb, code, stdout, stderr)
				}
			}
		})
	}
}

func TestUnreadable200(t *testing.T) {
	for _, body := range []string{"not json", `{"stdout":"x"}`} {
		fakeGate(t, 200, body)

		code, stdout, stderr := runClient("ec2", "describe-instances")

		if code != 255 || stdout != "" || stderr != "aws-gate: gate returned an unreadable response\n" {
			t.Fatalf("%s: got code=%d stdout=%q stderr=%q", body, code, stdout, stderr)
		}
	}
}

func TestOutOfRangeExitCode(t *testing.T) {
	fakeGate(t, 200, cliBody("", "", 256))

	if code, _, _ := runClient("ec2", "describe-instances"); code != 255 {
		t.Fatalf("exit %d, want 255", code)
	}
}

func TestUnreachableGate(t *testing.T) {
	fakeGate(t, 200, "")
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	t.Setenv("AWS_GATE_URL", srv.URL)

	for _, verb := range [][]string{{"ec2", "describe-instances"}, {"vend"}} {
		code, _, stderr := runClient(verb...)

		if code != 255 || !strings.HasPrefix(stderr, "aws-gate: cannot reach the gate: ") || strings.Contains(stderr, testToken) {
			t.Fatalf("%v: got code=%d stderr=%q", verb, code, stderr)
		}
	}
}

func TestTimeoutWarnsCommandMayHaveRun(t *testing.T) {
	isolate(t)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	t.Cleanup(func() { close(release); srv.Close() })
	t.Setenv("AWS_GATE_URL", srv.URL)
	t.Setenv("AWS_GATE_TOKEN", testToken)
	saved := httpClient
	httpClient = &http.Client{Timeout: 50 * time.Millisecond}
	t.Cleanup(func() { httpClient = saved })

	code, _, stderr := runClient("ec2", "stop-instances", "--instance-ids", "i-1")

	if code != 255 || !strings.Contains(stderr, "the command may still have run") {
		t.Fatalf("got code=%d stderr=%q", code, stderr)
	}
}

func TestGateURLMustBeHTTPS(t *testing.T) {
	got := fakeGate(t, 200, "")
	for _, u := range []string{"http://gate.example.com", "gate.example.com", "ftp://gate.example.com"} {
		t.Setenv("AWS_GATE_URL", u)

		code, _, stderr := runClient("ec2", "describe-instances")

		if code != 255 || !strings.Contains(stderr, "must be an https:// URL") {
			t.Fatalf("%s: got code=%d stderr=%q", u, code, stderr)
		}
	}
	if len(*got) != 0 {
		t.Fatal("request sent")
	}
}

func TestVend(t *testing.T) {
	creds := `{"Version":1,"AccessKeyId":"AKIA","SecretAccessKey":"s","SessionToken":"t","Expiration":"2026-12-10T00:00:00Z"}`
	got := fakeGate(t, 200, creds)

	code, stdout, stderr := runClient("vend")

	if code != 0 || stdout != creds || stderr != "" {
		t.Fatalf("got code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	want := request{method: "POST", path: "/vend", auth: "Bearer " + testToken}
	if len(*got) != 1 || !equalRequest((*got)[0], want) {
		t.Fatalf("gate received %+v", *got)
	}
}

func TestVendRejectsArguments(t *testing.T) {
	got := fakeGate(t, 200, "{}")

	code, _, stderr := runClient("vend", "x")

	if code != 255 || stderr != "aws-gate: vend takes no arguments\n" || len(*got) != 0 {
		t.Fatalf("got code=%d stderr=%q requests=%d", code, stderr, len(*got))
	}
}

func TestVersion(t *testing.T) {
	got := fakeGate(t, 200, cliBody("aws-cli/1.46.3 Python/3.12\n", "", 0))

	code, stdout, _ := runClient("--version")

	if code != 0 || stdout != "aws-gate dev\naws-cli/1.46.3 Python/3.12\n" {
		t.Fatalf("got code=%d stdout=%q", code, stdout)
	}
	if len(*got) != 1 || strings.Join((*got)[0].args, " ") != "--version" {
		t.Fatalf("gate received %+v", *got)
	}
}

func TestVersionWithoutConfig(t *testing.T) {
	isolate(t)

	code, stdout, stderr := runClient("--version")

	if code != 0 || stdout != "aws-gate dev\n" || stderr != "" {
		t.Fatalf("got code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestHelpMakesNoRequest(t *testing.T) {
	for _, args := range [][]string{nil, {"help"}} {
		got := fakeGate(t, 500, "")

		code, stdout, _ := runClient(args...)

		if code != 0 || !strings.Contains(stdout, referenceURL) || len(*got) != 0 {
			t.Fatalf("%v: got code=%d requests=%d stdout=%q", args, code, len(*got), stdout)
		}
	}
}

func TestMissingConfig(t *testing.T) {
	isolate(t)
	code, _, stderr := runClient("ec2", "describe-instances")
	if code != 255 || !strings.Contains(stderr, "no token configured: run aws-gate setup, or set AWS_GATE_TOKEN") {
		t.Fatalf("got code=%d stderr=%q", code, stderr)
	}

	t.Setenv("AWS_GATE_TOKEN", testToken)
	code, _, stderr = runClient("vend")
	if code != 255 || !strings.Contains(stderr, "no url configured: run aws-gate setup, or set AWS_GATE_URL") {
		t.Fatalf("got code=%d stderr=%q", code, stderr)
	}
}

func TestConfigFiles(t *testing.T) {
	got := fakeGate(t, 200, cliBody("", "", 0))
	url := os.Getenv("AWS_GATE_URL")
	home := isolate(t)
	dir := filepath.Join(home, ".config", "aws-gate")
	writeFile(t, filepath.Join(dir, "token"), "  "+testToken+"\n", 0o600)
	writeFile(t, filepath.Join(dir, "url"), url+"\n", 0o644)

	code, _, stderr := runClient("ec2", "describe-instances")

	if code != 0 || stderr != "" {
		t.Fatalf("got code=%d stderr=%q", code, stderr)
	}
	if len(*got) != 1 || (*got)[0].auth != "Bearer "+testToken || (*got)[0].path != "/cli" {
		t.Fatalf("gate received %+v", *got)
	}
}

func TestEnvOverridesConfigFiles(t *testing.T) {
	got := fakeGate(t, 200, cliBody("", "", 0))
	dir := filepath.Join(os.Getenv("HOME"), ".config", "aws-gate")
	writeFile(t, filepath.Join(dir, "token"), "gk_fromfile.x", 0o600)
	writeFile(t, filepath.Join(dir, "url"), "https://unused.example.com", 0o600)

	if code, _, stderr := runClient("ec2", "describe-instances"); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if len(*got) != 1 || (*got)[0].auth != "Bearer "+testToken {
		t.Fatalf("gate received %+v", *got)
	}
}

func TestTokenFilePermissionWarning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix permissions")
	}
	fakeGate(t, 200, cliBody("", "", 0))
	path := filepath.Join(os.Getenv("HOME"), ".config", "aws-gate", "token")
	writeFile(t, path, testToken, 0o640)
	t.Setenv("AWS_GATE_TOKEN", "")

	code, _, stderr := runClient("ec2", "describe-instances")

	if code != 0 || !strings.Contains(stderr, "warning: "+path+" is readable by other users") {
		t.Fatalf("got code=%d stderr=%q", code, stderr)
	}
}
