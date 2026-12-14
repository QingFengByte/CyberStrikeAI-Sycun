package project

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/surfaceingest"
)

// ScopeCheckMode classifies how a tool interacts with target scope enforcement.
type ScopeCheckMode int

const (
	// ScopeCheckFull enforces both exclusion rules and optional strict target allowlists.
	ScopeCheckFull ScopeCheckMode = iota
	// ScopeCheckExcludeOnly enforces exclusion rules without blocking public reference lookups under strict allowlist mode.
	ScopeCheckExcludeOnly
	// ScopeCheckSkip bypasses target host checks for pure local metadata/recording/filesystem tools.
	ScopeCheckSkip
)

// ScopeViolation reports a deterministic target-scope block before execution.
type ScopeViolation struct {
	Kind    string `json:"kind"` // "excluded" | "outside_allowlist"
	Matched string `json:"matched"`
	Rule    string `json:"rule"`
}

func (v *ScopeViolation) Error() string {
	if v == nil {
		return ""
	}
	if v.Kind == "outside_allowlist" {
		return fmt.Sprintf("目标范围硬门禁拦截：%q 不在项目允许测试白名单（targets）内", v.Matched)
	}
	return fmt.Sprintf("目标范围硬门禁拦截：%q 命中排除范围 (%s)", v.Matched, v.Rule)
}

type hostRuleSet struct {
	domains []string
	ips     map[string]bool
	cidrs   []netip.Prefix
	seenDom map[string]bool
	seenNet map[string]bool
}

func newHostRuleSet() hostRuleSet {
	return hostRuleSet{
		ips:     map[string]bool{},
		seenDom: map[string]bool{},
		seenNet: map[string]bool{},
	}
}

func (s *hostRuleSet) empty() bool {
	return len(s.domains) == 0 && len(s.ips) == 0 && len(s.cidrs) == 0
}

func (s *hostRuleSet) addDomain(d string) {
	d = strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), "."), "*.")
	if d == "" || s.seenDom[d] {
		return
	}
	s.seenDom[d] = true
	s.domains = append(s.domains, d)
}

func (s *hostRuleSet) addIP(raw string) {
	if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
		s.ips[addr.Unmap().String()] = true
	}
}

func (s *hostRuleSet) addCIDR(raw string) {
	if pfx, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
		masked := pfx.Masked()
		norm := masked.String()
		if !s.seenNet[norm] {
			s.seenNet[norm] = true
			s.cidrs = append(s.cidrs, masked)
		}
	}
}

func (s *hostRuleSet) addText(raw string) {
	if strings.TrimSpace(raw) == "" {
		return
	}
	for _, m := range scopeCIDRRe.FindAllString(raw, 64) {
		s.addCIDR(m)
	}
	for _, m := range scopeWildcardRe.FindAllStringSubmatch(raw, 64) {
		if len(m) == 2 {
			s.addDomain(m[1])
		}
	}
	for _, hit := range surfaceingest.ExtractDeclaredTargets(raw) {
		if hit.Domain != "" {
			s.addDomain(hit.Domain)
		}
		if hit.IP != "" {
			s.addIP(hit.IP)
		}
	}
}

func (s *hostRuleSet) addSeed(seed surfaceingest.ScopeSeed) {
	if seed.Domain != "" {
		s.addDomain(seed.Domain)
	}
	if seed.Host != "" {
		if _, err := netip.ParseAddr(seed.Host); err == nil {
			s.addIP(seed.Host)
		} else {
			s.addDomain(seed.Host)
		}
	}
	if seed.IP != "" {
		s.addIP(seed.IP)
	}
}

func (s *hostRuleSet) match(candidate string) (matched string, rule string, ok bool) {
	if s.empty() {
		return "", "", false
	}
	c := normalizeCandidateHost(candidate)
	if c == "" {
		return "", "", false
	}
	if addr, err := netip.ParseAddr(c); err == nil {
		unmapped := addr.Unmap()
		if s.ips[unmapped.String()] {
			return unmapped.String(), "ip:" + unmapped.String(), true
		}
		for _, pfx := range s.cidrs {
			if pfx.Contains(unmapped) {
				return unmapped.String(), "cidr:" + pfx.String(), true
			}
		}
		return "", "", false
	}
	for _, dom := range s.domains {
		if c == dom || strings.HasSuffix(c, "."+dom) {
			return c, "domain:" + dom, true
		}
	}
	return "", "", false
}

// TargetScopeGuard enforces project/task target scope rules across all CSAI entry points.
// Exclusions are always enforced when present; allowlist enforcement activates when StrictTargets is true and at least one allowed target exists.
type TargetScopeGuard struct {
	exclude       hostRuleSet
	allow         hostRuleSet
	strictTargets bool
}

var (
	scopeCIDRRe     = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3}/\d{1,2}|[0-9a-fA-F:]+/\d{1,3})\b`)
	scopeWildcardRe = regexp.MustCompile(`(?i)\*\.((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,24})`)
	scopeURLRe      = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftp|ssh|tcp|udp)://[^\s"'<>\])]+`)
	scopeIPRe       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	scopeHostRe     = regexp.MustCompile(`(?i)\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b`)
)

// nonHostExtensions prevents strict allowlist mode from mistaking common source/report/archive filenames for remote hostnames.
var nonHostExtensions = map[string]bool{
	"py": true, "js": true, "mjs": true, "cjs": true, "ts": true, "tsx": true, "jsx": true,
	"go": true, "rb": true, "pl": true, "php": true, "sh": true, "bash": true, "zsh": true,
	"ps1": true, "bat": true, "cmd": true, "yaml": true, "yml": true, "json": true, "jsonl": true,
	"toml": true, "ini": true, "cfg": true, "conf": true, "xml": true, "html": true, "htm": true,
	"css": true, "scss": true, "md": true, "txt": true, "log": true, "csv": true, "tsv": true,
	"sql": true, "db": true, "sqlite": true, "bin": true, "exe": true, "dll": true, "so": true,
	"dylib": true, "jar": true, "war": true, "class": true, "java": true, "c": true, "h": true,
	"cpp": true, "hpp": true, "rs": true, "zip": true, "tar": true, "gz": true, "tgz": true,
	"bz2": true, "xz": true, "7z": true, "rar": true, "pdf": true, "doc": true, "docx": true,
	"xls": true, "xlsx": true, "ppt": true, "pptx": true, "png": true, "jpg": true, "jpeg": true,
	"gif": true, "svg": true, "webp": true, "ico": true, "pem": true, "crt": true, "cer": true,
	"key": true, "pub": true, "p12": true, "pfx": true, "pcap": true, "pcapng": true, "har": true,
	"http": true, "req": true, "resp": true, "out": true, "err": true, "tmp": true, "bak": true,
	"orig": true, "lock": true, "env": true, "example": true, "sample": true, "dist": true,
	"min": true, "map": true, "wasm": true, "pyc": true, "whl": true, "deb": true, "rpm": true,
	"apk": true, "ipa": true, "dmg": true, "iso": true, "img": true, "enc": true, "local": true,
}

func NewTargetScopeGuard() *TargetScopeGuard {
	return &TargetScopeGuard{
		exclude: newHostRuleSet(),
		allow:   newHostRuleSet(),
	}
}

// BuildTargetScopeGuardFromScopeJSON parses project scope_json into a unified guard.
func BuildTargetScopeGuardFromScopeJSON(scopeJSON string) *TargetScopeGuard {
	g := NewTargetScopeGuard()
	raw := strings.TrimSpace(scopeJSON)
	if raw == "" {
		return g
	}
	var payload projectScopePayload
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		// Fail-safe: still extract explicit exclusion lines from non-JSON notes.
		for _, seed := range surfaceingest.ExcludedTargets("", raw) {
			g.exclude.addSeed(seed)
		}
		return g
	}
	for _, ex := range FilterScopeEntries(payload.Exclude) {
		g.exclude.addText(ex)
	}
	for _, target := range FilterScopeEntries(payload.Targets) {
		g.allow.addText(target)
	}
	for _, c := range payload.Constraints {
		if strings.EqualFold(c.Kind, "deny") {
			g.exclude.addText(c.Text)
		} else if strings.EqualFold(c.Kind, "allow") && strings.EqualFold(c.Origin, "human") {
			g.allow.addText(c.Text)
		}
	}
	g.strictTargets = payload.StrictTargets && !g.allow.empty()
	return g
}

// BuildTargetScopeGuardFromProject builds a guard from a project record.
func BuildTargetScopeGuardFromProject(proj *database.Project) *TargetScopeGuard {
	if proj == nil {
		return NewTargetScopeGuard()
	}
	return BuildTargetScopeGuardFromScopeJSON(proj.ScopeJSON)
}

func (g *TargetScopeGuard) AddExcludeText(raw string) {
	if g == nil {
		return
	}
	g.exclude.addText(raw)
}

func (g *TargetScopeGuard) AddExcludeSeed(seed surfaceingest.ScopeSeed) {
	if g == nil {
		return
	}
	g.exclude.addSeed(seed)
}

func (g *TargetScopeGuard) AddAllowText(raw string) {
	if g == nil {
		return
	}
	g.allow.addText(raw)
}

func (g *TargetScopeGuard) AddAllowSeed(seed surfaceingest.ScopeSeed) {
	if g == nil {
		return
	}
	g.allow.addSeed(seed)
}

func (g *TargetScopeGuard) EnableStrictTargets(strict bool) {
	if g == nil {
		return
	}
	g.strictTargets = strict && !g.allow.empty()
}

func (g *TargetScopeGuard) StrictTargetsEnabled() bool {
	return g != nil && g.strictTargets && !g.allow.empty()
}

func (g *TargetScopeGuard) Empty() bool {
	return g == nil || (g.exclude.empty() && !g.StrictTargetsEnabled())
}

func normalizeCandidateHost(candidate string) string {
	c := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(candidate)), ".")
	if strings.HasPrefix(c, "[") && strings.HasSuffix(c, "]") {
		c = c[1 : len(c)-1]
	}
	return c
}

func looksLikeFilename(host string) bool {
	idx := strings.LastIndexByte(host, '.')
	if idx <= 0 || idx >= len(host)-1 {
		return false
	}
	return nonHostExtensions[host[idx+1:]]
}

func decodeSimplePercent(s string) string {
	for i := 0; i < 2; i++ {
		if !strings.Contains(s, "%") {
			break
		}
		if u, err := url.QueryUnescape(s); err == nil && u != s {
			s = u
		} else {
			break
		}
	}
	return s
}

func (g *TargetScopeGuard) CheckHostOrIP(candidate string) *ScopeViolation {
	return g.checkHostOrIPWithMode(candidate, ScopeCheckFull)
}

func (g *TargetScopeGuard) checkHostOrIPWithMode(candidate string, mode ScopeCheckMode) *ScopeViolation {
	if g == nil || mode == ScopeCheckSkip {
		return nil
	}
	c := normalizeCandidateHost(candidate)
	if c == "" {
		return nil
	}
	if matched, rule, ok := g.exclude.match(c); ok {
		return &ScopeViolation{Kind: "excluded", Matched: matched, Rule: "excluded_" + rule}
	}
	if mode == ScopeCheckFull && g.StrictTargetsEnabled() {
		if _, _, ok := g.allow.match(c); !ok {
			return &ScopeViolation{Kind: "outside_allowlist", Matched: c, Rule: "strict_targets"}
		}
	}
	return nil
}

func (g *TargetScopeGuard) CheckText(text string) *ScopeViolation {
	return g.CheckTextWithMode(text, ScopeCheckFull)
}

func (g *TargetScopeGuard) CheckTextWithMode(text string, mode ScopeCheckMode) *ScopeViolation {
	if g.Empty() || mode == ScopeCheckSkip || strings.TrimSpace(text) == "" {
		return nil
	}
	decoded := decodeSimplePercent(text)

	// 1. Always inspect explicit URLs first (highest signal).
	for _, raw := range scopeURLRe.FindAllString(decoded, 64) {
		if u, err := url.Parse(strings.TrimRight(raw, `.,;:!)'"`)); err == nil && u.Hostname() != "" {
			if v := g.checkHostOrIPWithMode(u.Hostname(), mode); v != nil {
				return v
			}
		}
	}

	// 2. Inspect IPv4 addresses (skip version-prefixed tokens like v1.2.3.4 in strict mode).
	for _, loc := range scopeIPRe.FindAllStringIndex(decoded, 64) {
		ip := decoded[loc[0]:loc[1]]
		if _, err := netip.ParseAddr(ip); err != nil {
			continue
		}
		if loc[0] > 0 && (decoded[loc[0]-1] == 'v' || decoded[loc[0]-1] == 'V') {
			// Still check exclusion, skip allowlist false positive on semver-like v1.2.3.4
			if v := g.checkHostOrIPWithMode(ip, ScopeCheckExcludeOnly); v != nil {
				return v
			}
			continue
		}
		if v := g.checkHostOrIPWithMode(ip, mode); v != nil {
			return v
		}
	}

	// 3. Inspect bare hostnames; filter out code/document filenames & path segments for strict allowlist.
	for _, loc := range scopeHostRe.FindAllStringSubmatchIndex(decoded, 64) {
		if len(loc) < 4 {
			continue
		}
		host := decoded[loc[2]:loc[3]]
		// Always check exclusions on every extracted host token.
		if v := g.checkHostOrIPWithMode(host, ScopeCheckExcludeOnly); v != nil {
			return v
		}
		if mode == ScopeCheckFull && g.StrictTargetsEnabled() {
			if looksLikeFilename(strings.ToLower(host)) {
				continue
			}
			// Skip path-prefixed segments like /etc/hosts.allow or ./foo.bar
			if loc[2] > 0 && (decoded[loc[2]-1] == '/' || decoded[loc[2]-1] == '\\') {
				continue
			}
			if v := g.checkHostOrIPWithMode(host, ScopeCheckFull); v != nil {
				return v
			}
		}
	}
	return nil
}

func (g *TargetScopeGuard) CheckValue(val any) *ScopeViolation {
	return g.CheckValueWithMode(val, ScopeCheckFull)
}

func (g *TargetScopeGuard) CheckValueWithMode(val any, mode ScopeCheckMode) *ScopeViolation {
	if g.Empty() || mode == ScopeCheckSkip || val == nil {
		return nil
	}
	raw, err := json.Marshal(val)
	if err != nil {
		return g.CheckTextWithMode(fmt.Sprint(val), mode)
	}
	return g.CheckTextWithMode(string(raw), mode)
}

// ScopeToolPolicy classifies how a named tool should be evaluated against TargetScopeGuard.
func ScopeToolPolicy(toolName string) ScopeCheckMode {
	name := strings.TrimSpace(toolName)
	if name == "" {
		return ScopeCheckFull
	}
	if strings.HasPrefix(name, "assessment_") ||
		strings.HasPrefix(name, "project_") ||
		strings.HasPrefix(name, "blackboard_") ||
		strings.HasPrefix(name, "memory_") ||
		strings.HasPrefix(name, "knowledge_") {
		return ScopeCheckSkip
	}
	switch name {
	case "record_vulnerability", "list_vulnerabilities", "get_vulnerability", "update_vulnerability_status",
		"create_asset", "get_asset", "update_asset", "query_assets", "list_assets", "delete_asset", "complete_asset_scan",
		"get_project_scope", "upsert_project_fact", "get_project_fact", "list_project_facts", "search_project_facts",
		"deprecate_project_fact", "restore_project_fact", "project_credentials",
		"list_knowledge_risk_types", "search_knowledge_base", "lookup_security_taxonomy",
		"get_tool_execution", "wait_tool_execution", "cancel_tool_execution",
		"batch_task_list", "batch_task_get", "deep_assessment_list", "deep_assessment_review",
		"record_coverage",
		"read_http_evidence", "bind_http_evidence",
		"read_file", "write_file", "edit_file", "ls", "glob", "grep",
		"TaskCreate", "TaskUpdate", "TaskGet", "TaskList", "write_todos", "skill", "tool_search", "task", "exit", "transfer_to_agent",
		"analyze_image", "manage_webshell_list", "c2_list_listeners", "c2_list_sessions":
		return ScopeCheckSkip
	case "web_search", "web_fetch":
		return ScopeCheckExcludeOnly
	default:
		return ScopeCheckFull
	}
}

// EvaluateProjectScope enforces the bound project's target scope policy for a tool invocation.
// Works uniformly across chat, multi-agent, deep assessment, workflows, batch tasks, robots, MCP and manual repeater.
func EvaluateProjectScope(db *database.DB, ctx context.Context, projectID, conversationID, toolName string, args any) error {
	if db == nil {
		return nil
	}
	mode := ScopeToolPolicy(toolName)
	if mode == ScopeCheckSkip {
		return nil
	}
	pid := strings.TrimSpace(projectID)
	if pid == "" && strings.TrimSpace(conversationID) != "" {
		if resolved, err := db.GetConversationProjectID(strings.TrimSpace(conversationID)); err == nil {
			pid = strings.TrimSpace(resolved)
		}
	}
	if pid == "" {
		return nil
	}
	proj, err := db.GetProject(pid)
	if err != nil || proj == nil {
		return nil
	}
	guard := BuildTargetScopeGuardFromProject(proj)
	if v := guard.CheckValueWithMode(args, mode); v != nil {
		return v
	}
	return nil
}
