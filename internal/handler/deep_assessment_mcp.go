package handler

import (
	"context"
	"fmt"
	"strings"
	"time"

	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/deepassessment"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/mcp/builtin"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

// RegisterDeepAssessmentMCPTools registers main-chat / MCP tools for listing, reviewing,
// creating, and steering/reopening deep assessments with fail-closed RBAC checks.
func RegisterDeepAssessmentMCPTools(mcpServer *mcp.Server, h *AgentHandler, logger *zap.Logger) {
	if mcpServer == nil || h == nil || logger == nil {
		return
	}

	rejectWorkerRecursion := func(ctx context.Context) error {
		if h.db == nil {
			return nil
		}
		if convID := strings.TrimSpace(mcp.MCPConversationIDFromContext(ctx)); convID != "" {
			if _, inAssessment, err := h.db.AssessmentIDForConversation(convID); err == nil && inAssessment {
				return fmt.Errorf("深度测评 Worker 会话内禁止递归编排其他深度测评")
			}
		}
		return nil
	}

	// 1. deep_assessment_list
	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolDeepAssessmentList,
		Description:      "分页列出当前账号有权限读取的「深度测评」任务列表（含状态、规划轮次、Token 用量与待核对计数）。仅在用户提及深度测评进展、任务列表或复盘时调用。",
		ShortDescription: "列出深度测评任务",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"status":   map[string]interface{}{"type": "string", "description": "状态过滤（可选）：draft, running, paused, waiting_progress, stopped_no_yield, completed, cancelled"},
				"keyword":  map[string]interface{}{"type": "string", "description": "按名称或 ID 搜索"},
				"archived": map[string]interface{}{"type": "boolean", "description": "是否查看归档测评（默认 false）"},
				"limit":    map[string]interface{}{"type": "integer", "description": "条数（1..50，默认 20）"},
				"offset":   map[string]interface{}{"type": "integer", "description": "分页偏移（默认 0）"},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		principal, ok := authctx.PrincipalFromContext(ctx)
		if !ok || principal.UserID == "" || !principal.HasPermission("assessments:read") {
			return batchMCPTextResult("缺少 assessments:read 认证权限", true), nil
		}
		if h.deepAssessments == nil {
			return batchMCPTextResult("深度测评引擎未初始化", true), nil
		}
		limit := int(mcpArgFloat(args, "limit"))
		if limit <= 0 || limit > 50 {
			limit = 20
		}
		offset := max(0, int(mcpArgFloat(args, "offset")))
		archived, _ := args["archived"].(bool)
		list, err := h.deepAssessments.Store.List(principal.UserID, principal.ScopeFor("assessments:read"), mcpArgString(args, "status"), mcpArgString(args, "keyword"), limit+1, offset, archived)
		if err != nil {
			return batchMCPTextResult(fmt.Sprintf("读取深度测评列表失败: %v", err), true), nil
		}
		hasMore := len(list) > limit
		if hasMore {
			list = list[:limit]
		}
		return batchMCPJSONResult(map[string]interface{}{
			"tasks":       list,
			"offset":      offset,
			"next_offset": offset + len(list),
			"has_more":    hasMore,
		})
	})

	// 2. deep_assessment_review (read-only comprehensive task review)
	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolDeepAssessmentReview,
		Description:      "只读审阅指定「深度测评」的完整进展、意图队列摘要、假设与利用能力双账本、覆盖缺口、逐项验收矩阵与关联漏洞统计（严格遵守当前用户权限，不会启动或修改任务）。",
		ShortDescription: "只读复盘深度测评进展与产出",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"assessment_id": map[string]interface{}{"type": "string", "description": "深度测评任务 ID"},
				"step_offset":   map[string]interface{}{"type": "integer", "description": "意图分页偏移（默认 0）"},
			},
			"required": []string{"assessment_id"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		principal, ok := authctx.PrincipalFromContext(ctx)
		if !ok || principal.UserID == "" || !principal.HasPermission("assessments:read") {
			return batchMCPTextResult("缺少 assessments:read 认证权限", true), nil
		}
		id := mcpArgString(args, "assessment_id")
		if id == "" || h.db == nil || !h.db.UserCanAccessResource(principal.UserID, principal.ScopeFor("assessments:read"), "deep_assessment", id) {
			return batchMCPTextResult("深度测评不存在或无权读取", true), nil
		}
		t, err := h.deepAssessments.Store.Get(id)
		if err != nil {
			return batchMCPTextResult("读取深度测评失败: "+err.Error(), true), nil
		}
		stepOffset := max(0, int(mcpArgFloat(args, "step_offset")))
		intents := intentPage(t, "", stepOffset)
		hyps, _ := h.deepAssessments.Store.ListHypotheses(id, "", 0, 20)
		caps, _ := h.deepAssessments.Store.ListCapabilities(id, "", 0, 20)
		cov, _ := h.deepAssessments.Store.Coverage(id)
		matrix, _ := h.deepAssessments.Store.AcceptanceMatrix(t)

		out := map[string]interface{}{
			"id":                t.ID,
			"name":              t.Name,
			"status":            t.Status,
			"revision":          t.Revision,
			"objective":         t.Objective,
			"scope":             t.Scope,
			"criteria":          t.Criteria,
			"strategy":          deepassessment.Clip(t.Strategy, 2000),
			"summary":           deepassessment.Clip(t.Summary, 2000),
			"rounds":            t.Rounds,
			"tokens_used":       t.TokensUsed,
			"concurrency":       t.Concurrency,
			"capability_policy": t.CapabilityPolicy,
			"proxy_mode":        t.ProxyMode,
			"no_yield_minutes":  t.NoYieldMinutes,
			"intents":           intents,
			"hypotheses":        hyps,
			"capabilities":      caps,
			"coverage_counts":   cov.Counts,
			"coverage_gaps":     cov.Gaps,
			"acceptance":        matrix,
			"stall_diagnostic":  t.StallDiagnostic(),
		}
		if principal.HasPermission("vulnerability:read") {
			access := database.RBACListAccess{UserID: principal.UserID, Scope: principal.ScopeFor("vulnerability:read")}
			distinct, raw, _ := h.db.CountDistinctAssessmentFindings(id, "", access)
			cases, _ := h.db.ListAssessmentCases(id, access)
			out["findings_distinct_total"] = distinct
			out["findings_raw_total"] = raw
			out["finding_cases"] = cases
		}
		return batchMCPJSONResult(out)
	})

	// 3. deep_assessment_create
	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolDeepAssessmentCreate,
		Description:      "创建一条新的「深度测评」任务（支持设置目标、排除范围、逐行验收条件、并发数、能力账本模式、无成果止损与代理模式；auto_start=true 时直接启动执行）。",
		ShortDescription: "创建深度测评任务",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"name":              map[string]interface{}{"type": "string", "description": "任务名称"},
				"objective":         map[string]interface{}{"type": "string", "description": "测评目标（必填）"},
				"scope":             map[string]interface{}{"type": "string", "description": "补充限制与排除范围"},
				"criteria":          map[string]interface{}{"type": "string", "description": "验收条件（建议每行一条；留空则沿用目标）"},
				"project_id":        map[string]interface{}{"type": "string", "description": "可选：关联项目 ID"},
				"concurrency":       map[string]interface{}{"type": "integer", "description": "Worker 并发数（1..16，默认 2）"},
				"capability_policy": map[string]interface{}{"type": "string", "enum": []string{"shadow", "strict"}, "description": "能力账本门禁策略（默认 shadow）"},
				"no_yield_minutes":  map[string]interface{}{"type": "integer", "description": "可选无成果止损分钟数（0 关闭）"},
				"proxy_mode":        map[string]interface{}{"type": "string", "enum": []string{"inherit", "direct", "fixed", "pool"}, "description": "任务级 HTTP 出口代理模式"},
				"proxy_url":         map[string]interface{}{"type": "string", "description": "proxy_mode=fixed 时的代理地址"},
				"auto_start":        map[string]interface{}{"type": "boolean", "description": "创建后是否立即开始执行（默认 false 保存草稿）"},
			},
			"required": []string{"objective"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if err := rejectWorkerRecursion(ctx); err != nil {
			return batchMCPTextResult(err.Error(), true), nil
		}
		principal, ok := authctx.PrincipalFromContext(ctx)
		if !ok || principal.UserID == "" || !principal.HasPermission("assessments:write") {
			return batchMCPTextResult("缺少 assessments:write 权限", true), nil
		}
		autoStart, _ := args["auto_start"].(bool)
		if autoStart && !principal.HasPermission("agent:execute") {
			return batchMCPTextResult("auto_start 需要 agent:execute 权限", true), nil
		}
		objective := strings.TrimSpace(mcpArgString(args, "objective"))
		if objective == "" {
			return batchMCPTextResult("objective 不能为空", true), nil
		}
		name := strings.TrimSpace(mcpArgString(args, "name"))
		if name == "" {
			name = deepassessment.Clip(objective, 80)
		}
		projectID, resolveErr := h.resolveMCPToolProjectID(ctx, mcpArgString(args, "project_id"), "project:read", false)
		if resolveErr != nil {
			return batchMCPTextResult(resolveErr.Error(), true), nil
		}
		if projectID != "" {
			if !principal.HasPermission("project:read") || !h.db.UserCanAccessResource(principal.UserID, principal.ScopeFor("project:read"), "project", projectID) {
				return batchMCPTextResult("无权访问指定项目", true), nil
			}
		}
		conc := int(mcpArgFloat(args, "concurrency"))
		if conc == 0 {
			conc = 2
		}
		criteria := strings.TrimSpace(mcpArgString(args, "criteria"))
		mode := ""
		if criteria == "" {
			criteria = objective
		} else if criteria != objective {
			mode = deepassessment.AcceptanceModePerItem
		}
		proxyMode := strings.ToLower(strings.TrimSpace(mcpArgString(args, "proxy_mode")))
		if proxyMode == "inherit" {
			proxyMode = ""
		}
		var proxyPol *config.ProxyConfig
		if proxyMode == "fixed" {
			proxyPol = &config.ProxyConfig{Mode: "fixed", URL: strings.TrimSpace(mcpArgString(args, "proxy_url"))}
		}
		now := time.Now().UTC()
		t := &deepassessment.Task{
			ID:               uuid.NewString(),
			OwnerID:          principal.UserID,
			ExecutorID:       principal.UserID,
			ProjectID:        projectID,
			Name:             name,
			Objective:        objective,
			Scope:            strings.TrimSpace(mcpArgString(args, "scope")),
			Criteria:         criteria,
			AcceptanceMode:   mode,
			Concurrency:      conc,
			AutoResume:       true,
			DecomposeGoals:   true,
			CapabilityPolicy: strings.ToLower(strings.TrimSpace(mcpArgString(args, "capability_policy"))),
			NoYieldMinutes:   int(mcpArgFloat(args, "no_yield_minutes")),
			ProxyMode:        proxyMode,
			ProxyPolicy:      proxyPol,
			Status:           "draft",
			Steps:            []deepassessment.Step{},
			Guidance:         []string{},
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		if err := h.deepAssessments.Store.Create(t); err != nil {
			return batchMCPTextResult("创建深度测评失败: "+err.Error(), true), nil
		}
		_ = h.syncAssessmentAssets(assessmentActorFromPrincipal(principal), t)
		if autoStart {
			latest, _ := h.deepAssessments.Store.Get(t.ID)
			if latest != nil {
				if err := h.deepAssessments.Start(t.ID, principal.UserID, latest.Revision); err != nil {
					return batchMCPJSONResult(map[string]interface{}{"task_id": t.ID, "status": "draft", "start_error": err.Error()})
				}
				t, _ = h.deepAssessments.Store.Get(t.ID)
			}
		}
		return batchMCPJSONResult(map[string]interface{}{"task_id": t.ID, "name": t.Name, "status": t.Status, "revision": t.Revision})
	})

	// 4. deep_assessment_steer (start/pause/cancel/reopen/resolve_deadlock/guidance/add_intent/set_proxy/set_concurrency)
	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolDeepAssessmentSteer,
		Description:      "控制或引导已有「深度测评」任务：支持 start、pause、cancel、reopen（原地重开已完成/已停止测评并追加目标/验收项）、resolve_deadlock（一键解除前置依赖死锁并撤下受阻分支继续执行）、guidance（补充方向）、add_intent（直接注入新探索意图）、runtime_config（热改并发、无成果止损或出口代理策略）。",
		ShortDescription: "控制、原地重开或热调深度测评",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"assessment_id":      map[string]interface{}{"type": "string", "description": "深度测评任务 ID"},
				"action":             map[string]interface{}{"type": "string", "enum": []string{"start", "pause", "cancel", "continue_stopped", "reopen", "resolve_deadlock", "guidance", "add_intent", "runtime_config"}, "description": "执行动作"},
				"message":            map[string]interface{}{"type": "string", "description": "补充线索/方向说明（guidance 或 reopen 时使用）"},
				"append_objective":   map[string]interface{}{"type": "string", "description": "reopen 时追加的新目标"},
				"append_criteria":    map[string]interface{}{"type": "string", "description": "reopen 时追加的验收条件"},
				"intent_title":       map[string]interface{}{"type": "string", "description": "add_intent 或 reopen 注入的新意图标题"},
				"intent_instruction": map[string]interface{}{"type": "string", "description": "add_intent 或 reopen 注入的新意图具体指令"},
				"priority":           map[string]interface{}{"type": "integer", "description": "新意图优先级（1..1000，越小越优先）"},
				"concurrency":        map[string]interface{}{"type": "integer", "description": "runtime_config 时调整的并发数（1..16）"},
				"proxy_mode":         map[string]interface{}{"type": "string", "enum": []string{"inherit", "direct", "fixed", "pool"}, "description": "runtime_config 时切换任务出口代理模式"},
				"proxy_url":          map[string]interface{}{"type": "string", "description": "proxy_mode=fixed 时的代理地址"},
				"no_yield_minutes":   map[string]interface{}{"type": "integer", "description": "runtime_config 时调整无成果止损分钟数（0 关闭）"},
			},
			"required": []string{"assessment_id", "action"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if err := rejectWorkerRecursion(ctx); err != nil {
			return batchMCPTextResult(err.Error(), true), nil
		}
		principal, ok := authctx.PrincipalFromContext(ctx)
		if !ok || principal.UserID == "" || !principal.HasPermission("assessments:write") {
			return batchMCPTextResult("缺少 assessments:write 权限", true), nil
		}
		id := mcpArgString(args, "assessment_id")
		if id == "" || h.db == nil || !h.db.UserCanAccessResource(principal.UserID, principal.ScopeFor("assessments:write"), "deep_assessment", id) {
			return batchMCPTextResult("深度测评不存在或无权操作", true), nil
		}
		t, err := h.deepAssessments.Store.Get(id)
		if err != nil {
			return batchMCPTextResult("读取测评失败: "+err.Error(), true), nil
		}
		action := strings.ToLower(strings.TrimSpace(mcpArgString(args, "action")))
		switch action {
		case "start":
			if !principal.HasPermission("agent:execute") {
				return batchMCPTextResult("缺少 agent:execute 权限", true), nil
			}
			err = h.deepAssessments.Start(id, principal.UserID, t.Revision)
		case "continue_stopped":
			if !principal.HasPermission("agent:execute") {
				return batchMCPTextResult("缺少 agent:execute 权限", true), nil
			}
			err = h.deepAssessments.ContinueStopped(id, principal.UserID, t.Revision)
		case "resolve_deadlock":
			if !principal.HasPermission("agent:execute") {
				return batchMCPTextResult("缺少 agent:execute 权限", true), nil
			}
			_ = h.syncAssessmentAssets(assessmentActorFromPrincipal(principal), t)
			_, _, err = h.deepAssessments.ResolveDeadlock(id, principal.UserID, t.Revision, true)
		case "pause":
			err = h.deepAssessments.Stop(id, t.Revision, false)
		case "cancel":
			err = h.deepAssessments.Stop(id, t.Revision, true)
		case "guidance":
			note := strings.TrimSpace(mcpArgString(args, "message"))
			if note == "" {
				return batchMCPTextResult("guidance 需要提供 message", true), nil
			}
			err = h.deepAssessments.Store.Change(id, "", "guidance", note, func(cur *deepassessment.Task) error {
				if cur.Archived || cur.Status == "completed" || cur.Status == "cancelled" {
					return fmt.Errorf("当前测评已结束，请使用 action=reopen 追加方向唤醒")
				}
				cur.Guidance = append(cur.Guidance, note)
				return nil
			})
			if err == nil && h.deepAssessmentRuntime != nil {
				h.deepAssessmentRuntime.steer(id, note)
			}
		case "add_intent", "reopen":
			if !principal.HasPermission("agent:execute") {
				return batchMCPTextResult("缺少 agent:execute 权限", true), nil
			}
			var ns *deepassessment.Step
			title := strings.TrimSpace(mcpArgString(args, "intent_title"))
			inst := strings.TrimSpace(mcpArgString(args, "intent_instruction"))
			if action == "add_intent" && (title == "" || inst == "") {
				return batchMCPTextResult("add_intent 需要同时提供 intent_title 与 intent_instruction", true), nil
			}
			if title != "" && inst != "" {
				prio := int(mcpArgFloat(args, "priority"))
				if prio <= 0 {
					prio = 50
				}
				ns = &deepassessment.Step{
					ID:          fmt.Sprintf("chat-%d", len(t.Steps)+1),
					Title:       title,
					Instruction: inst,
					Priority:    prio,
					DependsOn:   []string{},
				}
			}
			if action == "add_intent" && deepassessment.Active(t.Status) {
				err = h.deepAssessments.Store.Change(id, "", "intent_added", title, func(cur *deepassessment.Task) error {
					return deepassessment.ApplyProposal(cur, deepassessment.Proposal{
						Strategy: cur.Strategy,
						Summary:  "对话追加新探索意图: " + title,
						Steps:    []deepassessment.Step{*ns},
						Question: cur.Question,
					})
				})
			} else {
				err = h.deepAssessments.ReopenTask(id, principal.UserID, t.Revision, deepassessment.ReopenInput{
					AppendObjective: mcpArgString(args, "append_objective"),
					AppendCriteria:  mcpArgString(args, "append_criteria"),
					Guidance:        mcpArgString(args, "message"),
					NewStep:         ns,
					AutoStart:       action == "reopen",
				})
			}
		case "runtime_config":
			var upd deepassessment.RuntimeConfigUpdate
			if _, ok := args["concurrency"]; ok {
				c := int(mcpArgFloat(args, "concurrency"))
				upd.Concurrency = &c
			}
			if _, ok := args["no_yield_minutes"]; ok {
				ny := int(mcpArgFloat(args, "no_yield_minutes"))
				upd.NoYieldMinutes = &ny
			}
			if pm := mcpArgString(args, "proxy_mode"); pm != "" {
				upd.ProxyMode = &pm
				if pm == "fixed" {
					upd.ProxyPolicy = &config.ProxyConfig{Mode: "fixed", URL: strings.TrimSpace(mcpArgString(args, "proxy_url"))}
				}
			}
			err = h.deepAssessments.UpdateRuntimeConfig(id, t.Revision, upd)
		default:
			return batchMCPTextResult("未知操作: "+action, true), nil
		}
		if err != nil {
			return batchMCPTextResult("操作失败: "+err.Error(), true), nil
		}
		updated, _ := h.deepAssessments.Store.Get(id)
		return batchMCPJSONResult(map[string]interface{}{
			"assessment_id": id,
			"status":        updated.Status,
			"revision":      updated.Revision,
			"concurrency":   updated.Concurrency,
			"proxy_mode":    updated.ProxyMode,
			"step_count":    len(updated.Steps),
		})
	})
}
