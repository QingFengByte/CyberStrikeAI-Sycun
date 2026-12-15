package update

import (
	"context"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidRemoteURLAcceptsSCPSSHAndMirrors(t *testing.T) {
	accepted := []string{
		"git@github.com:Sycun/CyberStrikeAI.git",
		"deploy_user@192.168.0.110:sunyc/CyberStrikeAI.git",
		"git@git.example.internal:~/repos/csai.git",
		"https://ghfast.top/https://github.com/Sycun/CyberStrikeAI.git",
		"ssh://git@ssh.github.com:443/Sycun/CyberStrikeAI.git",
	}
	for _, u := range accepted {
		if !ValidRemoteURL(u) {
			t.Errorf("ValidRemoteURL(%q) = false, want true", u)
		}
	}

	rejected := []string{
		"-oProxyCommand=evil@github.com:Sycun/CyberStrikeAI.git",
		"git@-oProxyCommand=evil:Sycun/CyberStrikeAI.git",
		"git@github.com:-oEvil/repo.git",
		"git@github.com:",
		"git@github.com:Sycun/repo with space.git",
		"ext::sh -c id",
		"git@github.com::Sycun/CyberStrikeAI.git",
	}
	for _, u := range rejected {
		if ValidRemoteURL(u) {
			t.Errorf("ValidRemoteURL(%q) = true, want false", u)
		}
	}
}

func TestValidProxyURLAndRedaction(t *testing.T) {
	valid := []string{
		"http://192.168.1.2:7890",
		"https://proxy.corp.local:8443",
		"socks5://127.0.0.1:1080",
		"socks5h://alice:s3cr3t@10.0.0.1:1080",
		"http://proxy.corp.local",
	}
	for _, p := range valid {
		if !ValidProxyURL(p) {
			t.Errorf("ValidProxyURL(%q) = false, want true", p)
		}
	}

	invalid := []string{
		"",
		"-http://127.0.0.1:7890",
		"file:///tmp/proxy.sock",
		"ftp://127.0.0.1:21",
		"http://127.0.0.1:0",
		"http://127.0.0.1:70000",
		"http://127.0.0.1:",
		"http://127.0.0.1:7890/subpath",
		"http://127.0.0.1:7890?foo=bar",
		"http://127.0.0.1:7890#frag",
		"http://127.0.0.1:7890\nevil",
		" http://127.0.0.1:7890",
	}
	for _, p := range invalid {
		if ValidProxyURL(p) {
			t.Errorf("ValidProxyURL(%q) = true, want false", p)
		}
	}

	if got := RedactProxyURL("http://192.168.1.2:7890"); got != "http://192.168.1.2:7890" {
		t.Fatalf("RedactProxyURL without credentials = %q", got)
	}
	if got := RedactProxyURL("http://alice:s3cr3t@192.168.1.2:7890"); got != "http://********@192.168.1.2:7890" {
		t.Fatalf("RedactProxyURL with credentials = %q, want masked userinfo", got)
	}
	leaked := "fatal: unable to connect via http://alice:s3cr3t@192.168.1.2:7890 (user alice:s3cr3t@host)"
	cleaned := sanitizeProxyOutput(leaked, "http://alice:s3cr3t@192.168.1.2:7890")
	if strings.Contains(cleaned, "s3cr3t") || strings.Contains(cleaned, "alice") {
		t.Fatalf("sanitizeProxyOutput leaked credentials: %q", cleaned)
	}
}

func TestGitNetworkCmdRetriesOnGnuTLSHandshakeFailureWithHTTP11AndEnvProxy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell wrapper fixture")
	}
	requireGit(t)
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}

	origBackoffs := networkRetryBackoffs
	networkRetryBackoffs = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}
	defer func() { networkRetryBackoffs = origBackoffs }()

	binDir := t.TempDir()
	counterFile := filepath.Join(binDir, "ls_remote_calls")
	fakeGit := filepath.Join(binDir, "git")
	script := "#!/bin/sh\n" +
		"for arg in \"$@\"; do\n" +
		"  case \"$arg\" in *s3cr3t*) echo 'credential leaked in argv' >&2; exit 99 ;; esac\n" +
		"done\n" +
		"case \"$*\" in\n" +
		"  *ls-remote*)\n" +
		"    if [ \"$GIT_TERMINAL_PROMPT\" != \"0\" ]; then echo 'missing GIT_TERMINAL_PROMPT=0' >&2; exit 98; fi\n" +
		"    if [ \"$HTTPS_PROXY\" != \"http://alice:s3cr3t@192.168.1.2:7890\" ]; then echo \"unexpected HTTPS_PROXY=$HTTPS_PROXY\" >&2; exit 97; fi\n" +
		"    if [ ! -f \"" + counterFile + "\" ]; then\n" +
		"      echo 1 > \"" + counterFile + "\"\n" +
		"      echo \"fatal: unable to access 'https://github.com/Sycun/CyberStrikeAI.git/': GnuTLS, handshake failed: The TLS connection was non-properly terminated.\" >&2\n" +
		"      exit 128\n" +
		"    fi\n" +
		"    case \"$*\" in\n" +
		"      *http.version=HTTP/1.1*)\n" +
		"        printf 'ref: refs/heads/main\\tHEAD\\n0123456789abcdef0123456789abcdef01234567\\tHEAD\\n0123456789abcdef0123456789abcdef01234567\\trefs/heads/main\\n'\n" +
		"        exit 0\n" +
		"        ;;\n" +
		"      *)\n" +
		"        echo 'expected HTTP/1.1 downgrade on retry' >&2\n" +
		"        exit 96\n" +
		"        ;;\n" +
		"    esac\n" +
		"    ;;\n" +
		"esac\n" +
		"exec \"" + realGit + "\" \"$@\"\n"
	if err := os.WriteFile(fakeGit, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	tr := newTree(t)
	defaultBranch, branches, err := ListBranches(context.Background(), Options{
		Root:  tr.install,
		Repo:  "https://github.com/Sycun/CyberStrikeAI.git",
		Proxy: "http://alice:s3cr3t@192.168.1.2:7890",
	})
	if err != nil {
		t.Fatalf("ListBranches should recover via HTTP/1.1 retry, got error: %v", err)
	}
	if defaultBranch != "main" || len(branches) != 1 || branches[0] != "main" {
		t.Fatalf("defaultBranch=%q branches=%v, want main/[main]", defaultBranch, branches)
	}
}

func TestPersistentGnuTLSAndLocalhostProxyErrorsProduceActionableDiagnostics(t *testing.T) {
	errGnuTLS := formatRemoteAccessError(
		"无法访问更新源仓库",
		"https://github.com/Sycun/CyberStrikeAI.git",
		"",
		&Error{Message: "git ls-remote: fatal: unable to access 'https://github.com/Sycun/CyberStrikeAI.git/': GnuTLS, handshake failed: The TLS connection was non-properly terminated."},
	)
	for _, want := range []string{"TLS 握手被中断", "更新代理", "镜像加速源"} {
		if !strings.Contains(errGnuTLS, want) {
			t.Errorf("direct GitHub GnuTLS message missing %q: %s", want, errGnuTLS)
		}
	}

	errLocalProxy := formatRemoteAccessError(
		"无法访问更新源仓库",
		"https://github.com/Sycun/CyberStrikeAI.git",
		"http://alice:s3cr3t@127.0.0.1:7890",
		&Error{Message: "git ls-remote: fatal: unable to access 'https://github.com/Sycun/CyberStrikeAI.git/': Failed to connect to 127.0.0.1 port 7890: Connection refused (http://alice:s3cr3t@127.0.0.1:7890)"},
	)
	if strings.Contains(errLocalProxy, "s3cr3t") || strings.Contains(errLocalProxy, "alice") {
		t.Fatalf("diagnostic leaked proxy credentials: %s", errLocalProxy)
	}
	for _, want := range []string{"http://********@127.0.0.1:7890", "虚拟机或 WSL", "允许局域网连接"} {
		if !strings.Contains(errLocalProxy, want) {
			t.Errorf("localhost proxy diagnostic missing %q: %s", want, errLocalProxy)
		}
	}
}

func TestRealGitSmartHTTPThroughConfiguredUpdateProxy(t *testing.T) {
	requireGit(t)
	execPathOut, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Skip("git --exec-path unavailable")
	}
	httpBackend := filepath.Join(strings.TrimSpace(string(execPathOut)), "git-http-backend")
	if runtime.GOOS == "windows" {
		httpBackend += ".exe"
	}
	if _, err := os.Stat(httpBackend); err != nil {
		t.Skipf("git-http-backend not installed at %s", httpBackend)
	}

	tr := newTree(t)
	tr.upstreamCommit(t, "second: delivered over HTTP proxy", map[string]string{
		"internal_service.go": "package service\n\nconst Version = \"proxied-2\"\n",
	})

	projectRoot := filepath.Dir(tr.upstream)
	repoBase := filepath.Base(tr.upstream)
	backendHandler := &cgi.Handler{
		Path: httpBackend,
		Env: []string{
			"GIT_PROJECT_ROOT=" + projectRoot,
			"GIT_HTTP_EXPORT_ALL=1",
		},
	}

	var proxiedRequests atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Standard HTTP proxy request to http://repo.invalid/<repoBase>/...
		if r.Host != "repo.invalid" && r.URL.Host != "repo.invalid" {
			http.Error(w, "unexpected host: "+r.Host, http.StatusBadGateway)
			return
		}
		proxiedRequests.Add(1)
		r2 := r.Clone(r.Context())
		r2.URL.Scheme = ""
		r2.URL.Host = ""
		r2.RequestURI = r2.URL.RequestURI()
		backendHandler.ServeHTTP(w, r2)
	}))
	defer proxySrv.Close()

	// Ensure NO_PROXY does not bypass anything in the test environment.
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	remoteURL := "http://repo.invalid/" + repoBase
	opts := Options{
		Root:       tr.install,
		Repo:       remoteURL,
		Proxy:      proxySrv.URL,
		BinaryName: "none",
	}

	defBranch, branches, err := ListBranches(context.Background(), opts)
	if err != nil {
		t.Fatalf("ListBranches via real HTTP proxy failed: %v", err)
	}
	if defBranch != "main" || len(branches) == 0 {
		t.Fatalf("ListBranches via proxy returned default=%q branches=%v", defBranch, branches)
	}

	snap, err := Check(context.Background(), opts)
	if err != nil {
		t.Fatalf("Check via real HTTP proxy returned error: %v", err)
	}
	if snap.CheckError != "" {
		t.Fatalf("Check via real HTTP proxy reported CheckError: %s", snap.CheckError)
	}
	if !snap.UpdateAvailable || snap.Behind != 1 {
		t.Fatalf("Behind=%d UpdateAvailable=%v, want 1/true", snap.Behind, snap.UpdateAvailable)
	}
	if proxiedRequests.Load() < 2 {
		t.Fatalf("expected git ls-remote and fetch to traverse proxy, got %d requests", proxiedRequests.Load())
	}
}
