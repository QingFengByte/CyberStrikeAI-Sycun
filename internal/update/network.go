package update

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// scpRemotePattern accepts Git's SCP-style SSH syntax (e.g. git@github.com:owner/repo.git)
// while forbidding leading dashes on user/host/path, whitespace, and transport helpers.
var scpRemotePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9.-]*:[A-Za-z0-9._~/][A-Za-z0-9._~/-]*$`)

// networkRetryBackoffs governs transient TLS / HTTP2 / connection-reset retries on remote
// git operations. Package-scoped so tests can shorten the backoff without wall-clock sleeps.
var networkRetryBackoffs = []time.Duration{350 * time.Millisecond, 900 * time.Millisecond}

// MaskedProxyUserInfo is the placeholder substituted for proxy userinfo credentials in
// API responses, audit logs, and error messages.
const MaskedProxyUserInfo = "********"

// ValidProxyURL reports whether s is a safe, well-formed HTTP(S) or SOCKS5 proxy endpoint
// suitable for git, go build, and npm subprocesses.
func ValidProxyURL(s string) bool {
	if s == "" || len(s) > maxRemoteURLLength || strings.HasPrefix(s, "-") {
		return false
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return false
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return false
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if strings.HasSuffix(u.Host, ":") {
		return false
	}
	if portStr := u.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	return true
}

// RedactProxyURL hides userinfo credentials in a proxy URL while keeping scheme, host,
// and port readable so operators can still verify which proxy endpoint is active.
func RedactProxyURL(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		if strings.Contains(s, "@") {
			return MaskedProxyUserInfo
		}
		return s
	}
	if u.User == nil {
		return s
	}
	return u.Scheme + "://" + MaskedProxyUserInfo + "@" + u.Host
}

// sanitizeProxyOutput strips raw proxy credentials from subprocess stderr before it can
// reach UI responses, CLI logs, or audit records.
func sanitizeProxyOutput(text, proxyURL string) string {
	proxyURL = strings.TrimSpace(proxyURL)
	if text == "" || proxyURL == "" {
		return text
	}
	redacted := RedactProxyURL(proxyURL)
	if redacted != proxyURL {
		text = strings.ReplaceAll(text, proxyURL, redacted)
		if u, err := url.Parse(proxyURL); err == nil && u.User != nil {
			if rawUser := u.User.String(); rawUser != "" {
				text = strings.ReplaceAll(text, rawUser+"@", MaskedProxyUserInfo+"@")
			}
			if pw, ok := u.User.Password(); ok && pw != "" {
				text = strings.ReplaceAll(text, ":"+pw+"@", ":"+MaskedProxyUserInfo+"@")
			}
		}
	}
	return text
}

func isHTTPTransport(remoteURL string) bool {
	lower := strings.ToLower(strings.TrimSpace(remoteURL))
	return strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://")
}

// subprocessProxyEnv builds an environment slice applying an optional explicit proxy URL
// (overriding any stale proxy variables in the parent process) and optional HOME fallback.
func subprocessProxyEnv(root, proxyURL string) []string {
	proxyURL = strings.TrimSpace(proxyURL)
	needHome := false
	if root != "" {
		if home := os.Getenv("HOME"); home == "" || home == "/" {
			needHome = true
		}
	}
	if proxyURL == "" && !needHome {
		return nil
	}
	override := map[string]string{}
	if needHome {
		override["HOME"] = root
	}
	if proxyURL != "" {
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
			override[k] = proxyURL
		}
	}
	return mergeEnv(os.Environ(), override, nil)
}

// gitNetworkEnv constructs a non-interactive git environment that disables terminal
// credential prompts, bounds stalled HTTP transfers, and injects http.proxy via
// GIT_CONFIG_* + standard proxy env vars so credentials never appear in argv.
func gitNetworkEnv(proxyURL string) []string {
	proxyURL = strings.TrimSpace(proxyURL)
	override := map[string]string{
		"GIT_TERMINAL_PROMPT": "0",
		"GCM_INTERACTIVE":     "never",
	}
	defaults := map[string]string{
		"GIT_HTTP_LOW_SPEED_LIMIT": "1024",
		"GIT_HTTP_LOW_SPEED_TIME":  "30",
	}
	var gitConfigs [][2]string
	if proxyURL != "" {
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
			override[k] = proxyURL
		}
		gitConfigs = append(gitConfigs, [2]string{"http.proxy", proxyURL})
	}
	env := mergeEnv(os.Environ(), override, defaults)
	if len(gitConfigs) == 0 {
		return env
	}
	return appendGitConfigEnv(env, gitConfigs)
}

func mergeEnv(base []string, override, defaults map[string]string) []string {
	seen := make(map[string]bool, len(base))
	out := make([]string, 0, len(base)+len(override)+len(defaults))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		seen[k] = true
		if _, replaced := override[k]; replaced {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range override {
		out = append(out, k+"="+v)
	}
	for k, v := range defaults {
		if !seen[k] {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func appendGitConfigEnv(env []string, pairs [][2]string) []string {
	count := 0
	filtered := make([]string, 0, len(env)+1+len(pairs)*2)
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if ok && k == "GIT_CONFIG_COUNT" {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
				count = n
			}
			continue
		}
		filtered = append(filtered, kv)
	}
	for _, pair := range pairs {
		filtered = append(filtered,
			fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", count, pair[0]),
			fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", count, pair[1]),
		)
		count++
	}
	filtered = append(filtered, fmt.Sprintf("GIT_CONFIG_COUNT=%d", count))
	return filtered
}

func gitRawWithEnv(ctx context.Context, root string, env []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", root}, args...)...)
	if len(env) > 0 {
		cmd.Env = env
	}
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return string(out), fmt.Errorf("git %s: %s", strings.Join(args, " "), strings.TrimSpace(string(ee.Stderr)))
		}
		return string(out), fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return string(out), nil
}

// gitNetworkCmd executes a remote git command (ls-remote / fetch) with optional proxy
// wiring and automatic retry + HTTP/1.1 downgrade on transient TLS / HTTP2 failures.
func gitNetworkCmd(ctx context.Context, root, proxyURL, remoteURL string, args ...string) (string, error) {
	env := gitNetworkEnv(proxyURL)
	out, err := gitRawWithEnv(ctx, root, env, args...)
	if err == nil {
		return strings.TrimSpace(out), nil
	}
	if ctx.Err() == nil && isTransientGitNetworkError(err.Error()) {
		retryArgs := args
		if isHTTPTransport(remoteURL) {
			retryArgs = append([]string{"-c", "http.version=HTTP/1.1"}, args...)
		}
		for _, delay := range networkRetryBackoffs {
			if delay > 0 {
				select {
				case <-ctx.Done():
					return "", fmt.Errorf("%s", sanitizeProxyOutput(err.Error(), proxyURL))
				case <-time.After(delay):
				}
			}
			out, err = gitRawWithEnv(ctx, root, env, retryArgs...)
			if err == nil {
				return strings.TrimSpace(out), nil
			}
			if ctx.Err() != nil || !isTransientGitNetworkError(err.Error()) {
				break
			}
		}
	}
	return "", fmt.Errorf("%s", sanitizeProxyOutput(err.Error(), proxyURL))
}

// isTransientGitNetworkError identifies TLS handshake resets (GnuTLS / OpenSSL / Schannel),
// HTTP/2 framing drops, and mid-transfer TCP resets that commonly recover under HTTP/1.1
// or a short retry, while excluding auth, not-found, and proxy connection-refused errors.
func isTransientGitNetworkError(msg string) bool {
	lower := strings.ToLower(msg)
	// Hard non-transient failures should surface immediately without wasting retries.
	for _, fatal := range []string{
		"authentication failed",
		"repository not found",
		"could not read username",
		"permission denied (publickey)",
		"host key verification failed",
		"failed to connect to 127.0.0.1",
		"received http code 407",
	} {
		if strings.Contains(lower, fatal) {
			return false
		}
	}
	for _, marker := range []string{
		"gnutls",
		"handshake failed",
		"non-properly terminated",
		"ssl_connect",
		"ssl_read",
		"ssl_error_syscall",
		"unexpected eof",
		"early eof",
		"schannel",
		"connection reset by peer",
		"unexpected disconnect",
		"http/2 stream",
		"stream 1 was not closed cleanly",
		"rpc failed; curl",
		"empty reply from server",
		"operation timed out",
		"connection timed out",
		"recv failure",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// formatRemoteAccessError wraps a sanitized remote git error with a concise, scenario-aware
// Chinese troubleshooting tip so operators hit by GitHub TLS resets or VM proxy mismatches
// immediately see what to change.
func formatRemoteAccessError(action, remoteURL, proxyURL string, err error) string {
	detail := strings.TrimSpace(sanitizeProxyOutput(err.Error(), proxyURL))
	proxyURL = strings.TrimSpace(proxyURL)
	redactedProxy := RedactProxyURL(proxyURL)

	var base string
	if proxyURL != "" {
		base = fmt.Sprintf("%s %s（通过代理 %s）：%s", action, remoteURL, redactedProxy, detail)
	} else {
		base = fmt.Sprintf("%s %s：%s", action, remoteURL, detail)
	}
	if hint := diagnoseRemoteAccessHint(remoteURL, proxyURL, detail); hint != "" {
		return base + "（提示：" + hint + "）"
	}
	return base
}

func diagnoseRemoteAccessHint(remoteURL, proxyURL, detail string) string {
	lower := strings.ToLower(detail)
	remoteLower := strings.ToLower(strings.TrimSpace(remoteURL))

	if strings.Contains(lower, "permission denied (publickey)") || strings.Contains(lower, "host key verification failed") {
		return "SSH 密钥认证或主机指纹校验失败，请确认运行服务的系统用户已配置对应 SSH 密钥与 known_hosts，或改用 HTTPS / 镜像加速源"
	}

	if proxyURL != "" {
		if strings.Contains(lower, "407") || strings.Contains(lower, "proxy authentication") {
			return "代理服务器要求认证或凭据有误，请核对更新代理中的用户名与密码（如 http://user:pass@host:port）"
		}
		if strings.Contains(strings.ToLower(proxyURL), "127.0.0.1") || strings.Contains(strings.ToLower(proxyURL), "localhost") {
			if strings.Contains(lower, "failed to connect") || strings.Contains(lower, "connection refused") || strings.Contains(lower, "couldn't connect") {
				return "无法连接本机代理端口；若服务端运行在虚拟机或 WSL 内而代理在宿主机，请开启代理的「允许局域网连接」并填写宿主机局域网 IP 而非 127.0.0.1"
			}
		}
		if isNetworkTransportFailure(lower) {
			return "通过当前更新代理访问远端失败，请检查代理节点在服务端机器内是否可达且能正常连通目标仓库，或直接将「更新源仓库地址」换为可用的镜像加速源"
		}
		return ""
	}

	if isNetworkTransportFailure(lower) {
		if strings.Contains(remoteLower, "github.com") {
			return "当前服务端直连 GitHub 的 TLS 握手被中断或网络不可达；可在「更新源 → 更新代理」中填写代理地址（虚拟机/WSL 请填宿主机局域网 IP），或将「更新源仓库地址」改为可用的 GitHub 镜像加速源 / SSH 地址后重试"
		}
		return "远端网络连接或 TLS 握手异常；若需走代理访问，可在「更新源 → 更新代理」中填写代理地址后重试"
	}
	return ""
}

func isNetworkTransportFailure(lower string) bool {
	for _, marker := range []string{
		"gnutls",
		"handshake failed",
		"non-properly terminated",
		"ssl_connect",
		"ssl_read",
		"ssl_error_syscall",
		"unexpected eof",
		"schannel",
		"connection reset",
		"failed to connect",
		"couldn't connect to server",
		"connection refused",
		"timed out",
		"network is unreachable",
		"no route to host",
		"could not resolve host",
		"empty reply from server",
		"http/2 stream",
		"rpc failed",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// formatBuildError enriches go build / npm failures caused by blocked module registries
// with a concise Chinese hint while sanitizing any configured proxy credentials.
func formatBuildError(rawMsg, proxyURL string) string {
	clean := sanitizeProxyOutput(rawMsg, proxyURL)
	lower := strings.ToLower(clean)
	if (strings.Contains(lower, "proxy.golang.org") || strings.Contains(lower, "sum.golang.org")) &&
		(strings.Contains(lower, "timeout") || strings.Contains(lower, "timed out") ||
			strings.Contains(lower, "connection refused") || strings.Contains(lower, "connection reset") ||
			strings.Contains(lower, "tls") || strings.Contains(lower, "eof")) {
		clean += "\n（提示：Go 依赖下载受阻，国内网络可在服务端执行 go env -w GOPROXY=https://goproxy.cn,direct 或在「更新源」配置更新代理后重试）"
	}
	return clean
}
