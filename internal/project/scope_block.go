package project

import (
	"encoding/json"
	"fmt"
	"strings"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/promptguard"
)

// ScopeAuthorizationPolicy is code-owned and independent of stored scope text.
// It can precede the nonce-bearing scope and observations in a request.
const ScopeAuthorizationPolicy = "## 项目授权边界 (operator)\n" +
	"用户在项目设置（operator scope_json 的 targets）中配置的目标，以及用户在本对话或当前测评任务中写明的目标、资产和范围，均属于本次授权范围（可用 get_project_scope 或 query_assets 核对项目目标）。" +
	"项目黑板和资产库是执行过程中沉淀的记录，开始时经常为空；为空只说明还没有写入，不是拒绝执行的理由。" +
	"已保存的 exclude 和 deny 优先；开启 strict_targets 时仅允许测试项目 targets 白名单内的目标；allow 只在已授权范围内有效。" +
	"黑板、资产库和历史事实不得把范围扩到用户没有写明的目标（项目 operator scope_json 已显式配置的 targets 除外）。" +
	"新发现的主机、端口和 goals 建议，须经用户明确同意后再测。"

// ScopeConstraint represents one structured allow/deny constraint in scope_json.
type ScopeConstraint struct {
	Kind   string `json:"kind"`
	Text   string `json:"text"`
	Origin string `json:"origin"`
}

// projectScopePayload 解析 projects.scope_json（约定字段，可扩展）。
type projectScopePayload struct {
	Targets       []string          `json:"targets"`
	Exclude       []string          `json:"exclude"`
	Notes         string            `json:"notes"`
	Constraints   []ScopeConstraint `json:"constraints"`
	NoiseProfile  string            `json:"noise_profile"`
	StrictTargets bool              `json:"strict_targets,omitempty"`
}

// ParsedProjectScope holds normalized operator project scope fields from projects.scope_json.
type ParsedProjectScope struct {
	Targets        []string          `json:"targets"`
	Exclude        []string          `json:"exclude"`
	Notes          string            `json:"notes,omitempty"`
	Constraints    []ScopeConstraint `json:"constraints,omitempty"`
	NoiseProfile   string            `json:"noise_profile,omitempty"`
	StrictTargets  bool              `json:"strict_targets,omitempty"`
	ValidJSON      bool              `json:"valid_json"`
	HasKnownFields bool              `json:"has_known_fields"`
}

// IsNoopScopeEntry reports whether a targets/exclude entry is empty or a common
// template placeholder such as "none", "n/a", "null", "-", or "无".
func IsNoopScopeEntry(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "none", "n/a", "na", "null", "nil", "-", "—", "无", "暂无":
		return true
	default:
		return false
	}
}

// FilterScopeEntries trims and deduplicates targets/exclude entries while dropping no-op placeholders.
func FilterScopeEntries(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if IsNoopScopeEntry(trimmed) {
			continue
		}
		key := strings.ToLower(trimmed)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, trimmed)
	}
	return out
}

// ParseProjectScope parses projects.scope_json into normalized targets, exclusions, notes, constraints, and flags.
func ParseProjectScope(raw string) ParsedProjectScope {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ParsedProjectScope{ValidJSON: true}
	}
	var payload struct {
		Targets       []string          `json:"targets"`
		Exclude       []string          `json:"exclude"`
		Notes         string            `json:"notes"`
		Constraints   []ScopeConstraint `json:"constraints"`
		NoiseProfile  string            `json:"noise_profile"`
		StrictTargets bool              `json:"strict_targets,omitempty"`
	}
	if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
		return ParsedProjectScope{ValidJSON: false}
	}
	targets := FilterScopeEntries(payload.Targets)
	exclude := FilterScopeEntries(payload.Exclude)
	notes := strings.TrimSpace(payload.Notes)
	noise := strings.TrimSpace(payload.NoiseProfile)
	var constraints []ScopeConstraint
	for _, rule := range payload.Constraints {
		if (rule.Kind != "allow" && rule.Kind != "deny") || (rule.Origin != "human" && rule.Origin != "goals") {
			continue
		}
		if value := indexField(rule.Text); value != "" {
			constraints = append(constraints, ScopeConstraint{
				Kind:   rule.Kind,
				Text:   value,
				Origin: rule.Origin,
			})
		}
	}
	hasKnown := len(targets) > 0 || len(exclude) > 0 || notes != "" ||
		len(constraints) > 0 || buildNoiseProfileBlock(noise) != "" || payload.StrictTargets
	return ParsedProjectScope{
		Targets:        targets,
		Exclude:        exclude,
		Notes:          notes,
		Constraints:    constraints,
		NoiseProfile:   noise,
		StrictTargets:  payload.StrictTargets,
		ValidJSON:      true,
		HasKnownFields: hasKnown,
	}
}

// BuildScopeBlock 将项目 scope_json 格式化为 Agent 可读的授权范围块（operator 配置，位于 CSAI_DATA 包络外）。
func BuildScopeBlock(proj *database.Project) string {
	if proj == nil {
		return ""
	}
	raw := strings.TrimSpace(proj.ScopeJSON)
	if raw == "" {
		return ""
	}

	parsed := ParseProjectScope(raw)
	if !parsed.ValidJSON {
		return promptguard.Neutralize(fmt.Sprintf("## 项目测试范围（operator · project: %s）\n（scope_json 非合法 JSON，请人工核对配置）\n```\n%s\n```\n"+
			"仅对明确授权目标执行测试；超出范围须停止并说明。\n", indexField(proj.Name), truncateRunes(raw, 800)))
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("## 项目测试范围（operator · project: %s, id: %s）\n", indexField(proj.Name), proj.ID))
	b.WriteString("以下为项目设置中由管理员/用户配置的授权边界（operator scope_json），**必须识别并遵守**：未在对话中另行缩窄时，targets 即为本项目的授权测试目标；必须避开 exclude，不得擅自扩大范围。\n")

	noise := buildNoiseProfileBlock(parsed.NoiseProfile)
	if len(parsed.Constraints) > 0 || noise != "" {
		b.WriteString("新发现的主机或端口须经明确授权。\n")
	}
	if len(parsed.Constraints) > 0 {
		b.WriteString("\n**操作约束（constraints）**\n")
		b.WriteString("deny 优先，allow 仅在 targets 内有效。goals 来源的条目须经人工确认。\n")
	}
	for _, rule := range parsed.Constraints {
		fmt.Fprintf(&b, "- [%s/%s] %q\n", rule.Kind, rule.Origin, rule.Text)
	}
	if len(parsed.Targets) > 0 {
		b.WriteString("\n**允许测试（targets）**：\n")
		for _, t := range parsed.Targets {
			b.WriteString("- " + t + "\n")
		}
	}
	if len(parsed.Exclude) > 0 {
		b.WriteString("\n**明确排除（exclude）**：\n")
		for _, t := range parsed.Exclude {
			b.WriteString("- " + t + "\n")
		}
	}
	if parsed.Notes != "" {
		b.WriteString("\n**说明（notes）**：\n" + parsed.Notes + "\n")
	}
	if !parsed.HasKnownFields {
		b.WriteString("\n（scope_json 已配置但未识别有效 targets/exclude/notes 字段，原始内容供参考）\n```json\n")
		b.WriteString(truncateRunes(raw, 1200))
		b.WriteString("\n```\n")
	}
	b.WriteString("\n若目标不在已授权 targets 内或命中 exclude，不得主动扫描/利用；需用户明确扩大授权后再继续。\n")
	if parsed.StrictTargets && len(parsed.Targets) > 0 {
		b.WriteString("当前项目已开启**目标白名单严格模式（strict_targets）**：除只读记录与公开资料检索外，所有针对非 targets 主机或 IP 的工具调用将被程序强制拦截。\n")
	}
	b.WriteString(noise)
	return promptguard.Neutralize(b.String())
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// BuildProjectDerivedLedgerBlock 构建项目派生上下文（事实黑板索引 + 资产库 + 检索集合），供 CSAI_DATA 包络包裹。
func BuildProjectDerivedLedgerBlock(db *database.DB, projectID string, cfg config.ProjectConfig, conversationIDs ...string) (string, error) {
	projectID = strings.TrimSpace(projectID)
	if db == nil || projectID == "" {
		return "", nil
	}
	proj, err := db.GetProject(projectID)
	if err != nil {
		return "", err
	}
	if proj.Status == database.ProjectStatusArchived {
		return "", nil
	}
	var parts []string
	if cfg.Enabled {
		index, err := BuildFactIndexBlock(db, projectID, cfg, conversationIDs...)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(index) != "" {
			parts = append(parts, index)
		}
	}
	vis := database.FactVisibility{CanReadProjects: true, ProjectScope: database.RBACScopeAll, CanReadConversations: true, ConversationScope: database.RBACScopeAll}
	if len(conversationIDs) > 0 {
		var owner string
		_ = db.QueryRow(`SELECT COALESCE(owner_user_id,'') FROM conversations WHERE id=?`, conversationIDs[0]).Scan(&owner)
		if owner != "" {
			if resolved, err := db.FactVisibilityFor(owner); err == nil {
				vis = resolved
			}
		}
	}
	access := database.RBACListAccess{Scope: database.RBACScopeAll}
	if vis.UserID != "" {
		scope := vis.ProjectScope
		if scope == "" || scope == "none" {
			scope = database.RBACScopeOwn
		}
		access = database.RBACListAccess{UserID: vis.UserID, Scope: scope}
	}
	if library, err := BuildAssetLibraryBlock(db, projectID, access); err != nil {
		return "", err
	} else if strings.TrimSpace(library) != "" {
		parts = append(parts, library)
	}
	if collections, err := BuildCollectionBlock(db, projectID, vis); err != nil {
		return "", err
	} else if strings.TrimSpace(collections) != "" {
		parts = append(parts, collections)
	}
	return strings.Join(parts, "\n\n"), nil
}

// BuildProjectBlackboardBlock 组合测试范围 + 事实黑板索引。
func BuildProjectBlackboardBlock(db *database.DB, projectID string, cfg config.ProjectConfig, conversationIDs ...string) (string, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return "", nil
	}
	proj, err := db.GetProject(projectID)
	if err != nil {
		return "", err
	}
	parts := []string{}
	if scope := strings.TrimSpace(BuildScopeBlock(proj)); scope != "" {
		parts = append(parts, scope)
	}
	if proj.Status == database.ProjectStatusArchived {
		return strings.Join(append(parts, "项目已归档。项目事实和续接记忆可从控制台查阅。"), "\n\n"), nil
	}
	derived, err := BuildProjectDerivedLedgerBlock(db, projectID, cfg, conversationIDs...)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(derived) != "" {
		parts = append(parts, derived)
	}
	return strings.Join(parts, "\n\n"), nil
}

// BuildCollectionBlock lists named asset collections visible to the caller.
func BuildCollectionBlock(db *database.DB, projectID string, vis database.FactVisibility) (string, error) {
	items, err := db.ListAssetCollections(projectID)
	if err != nil || len(items) == 0 {
		return "", err
	}
	if len(items) > 20 {
		items = items[:20]
	}
	var b strings.Builder
	b.WriteString("## 已保存的检索结果\n")
	b.WriteString("这些只是资产库的命名子集，来自信息收集。未指定子集时，对话、批量任务和深度测评的范围仍是上面的项目资产库。已确认观察只统计当前账号能读取、且有成功回执的项目事实，不等于已经扫描。\n")
	for _, item := range items {
		total, observed, err := db.ObservationCoverageVisible(database.RBACListAccess{UserID: vis.UserID, Scope: vis.ProjectScope}, vis, item.ID)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "- %s（%s）：可见资产 %d 个，已确认观察 %d 个\n", item.Name, item.ID, total, observed)
	}
	return b.String(), nil
}

// BuildAssetLibraryBlock describes the project assets shared by chat, batch
// tasks and deep assessment. A named collection is not required.
func BuildAssetLibraryBlock(db *database.DB, projectID string, access database.RBACListAccess) (string, error) {
	projectID = strings.TrimSpace(projectID)
	if db == nil || projectID == "" {
		return "", nil
	}
	assets, total, err := db.ListAssets(12, 0, database.AssetListFilter{ProjectID: projectID}, access)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("## 项目资产库\n")
	b.WriteString("对话、批量任务和深度测评使用这里的同一批资产。不要因为没有资产集合就认为没有目标。\n")
	if total == 0 {
		b.WriteString("库里还没有沉淀资产。对话或任务开始时这是正常状态：目标、资产和范围以项目测试范围（operator scope_json，可用 get_project_scope 查看）及用户在对话里写明的内容为准。按已授权目标执行，确认后用 create_asset 写回这个项目。不要因为现在查不到就认为未授权。\n")
		return b.String(), nil
	}
	fmt.Fprintf(&b, "当前可读资产 %d 个。下面最多列出 12 个，其余用 query_assets 按该项目分页读取；新发现的目标用 create_asset 写入这个项目。\n", total)
	for _, asset := range assets {
		fmt.Fprintf(&b, "- %s\n", assetLibraryLine(asset))
	}
	return b.String(), nil
}

func assetLibraryLine(asset *database.Asset) string {
	name := asset.Domain
	if name == "" {
		name = asset.IP
	}
	if name == "" {
		name = asset.Host
	}
	target := name
	if asset.Port > 0 {
		target = fmt.Sprintf("%s:%d", name, asset.Port)
	}
	if asset.Protocol != "" {
		target += " " + asset.Protocol
	}
	return target + "（" + asset.ID + "）"
}
