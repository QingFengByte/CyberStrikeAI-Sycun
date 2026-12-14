package handler

import (
	"context"
	"fmt"
	"strings"

	"cyberstrike-ai/internal/agent"
	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/project"
	"cyberstrike-ai/internal/promptguard"
	"go.uber.org/zap"
)

// agentSessionContextBlock 注入会话工作目录与项目黑板（用于 system prompt 追加块）。
// 用户输入由 message history 承载；压缩后由 summarization 摘要指令保留关键约束。
func (h *AgentHandler) agentSessionContextBlock(conversationID string) string {
	var parts []string
	if ws := h.buildWorkspaceBlock(conversationID); ws != "" {
		parts = append(parts, ws)
	}
	if bb := h.projectBlackboardBlock(conversationID); bb != "" {
		parts = append(parts, bb)
	}
	return strings.Join(parts, "\n\n")
}

func (h *AgentHandler) buildWorkspaceBlock(conversationID string) string {
	if h == nil || h.config == nil {
		return ""
	}
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return ""
	}
	projectID := h.conversationProjectID(conversationID)
	rel := project.WorkspaceRootDir(h.config.Agent.WorkspaceRootDir, projectID, conversationID)
	abs, err := project.EnsureWorkspace(rel)
	if err != nil {
		if h.logger != nil {
			h.logger.Warn("创建会话工作目录失败",
				zap.String("conversationId", conversationID),
				zap.String("projectId", projectID),
				zap.String("path", rel),
				zap.Error(err))
		}
		return ""
	}
	return project.BuildWorkspaceBlock(abs) + "\n\n" + project.BuildWorkspaceInventoryBlock(abs)
}

// projectBlackboardBlock 根据对话 ID 构建项目测试范围与事实索引块（用于注入 system prompt）。
// 注意：项目 scope_json 属于管理员/用户配置的 operator 授权范围，必须置于 CSAI_DATA 不可信数据包络之外，
// 且不受 project.enabled 开关屏蔽（与全入口 EvaluateProjectScope 硬门禁保持一致）；
// 事实黑板、资产库、检索集合和处置经验属于运行期派生数据，继续使用 CSAI_DATA 包络隔离。
func (h *AgentHandler) projectBlackboardBlock(conversationID string) string {
	if h == nil || h.db == nil || h.config == nil {
		return ""
	}
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return ""
	}
	projectID, err := h.db.GetConversationProjectID(conversationID)
	if err != nil || strings.TrimSpace(projectID) == "" {
		return ""
	}
	projectID = strings.TrimSpace(projectID)
	proj, err := h.db.GetProject(projectID)
	if err != nil || proj == nil {
		return ""
	}

	var sections []string
	if operatorScope := strings.TrimSpace(project.BuildScopeBlock(proj)); operatorScope != "" {
		sections = append(sections, operatorScope)
	}
	if proj.Status == database.ProjectStatusArchived {
		if h.config.Project.Enabled || len(sections) > 0 {
			sections = append(sections, "项目已归档。项目事实和续接记忆可从控制台查阅。")
		}
		return strings.Join(sections, "\n\n")
	}
	if !h.config.Project.Enabled {
		return strings.Join(sections, "\n\n")
	}

	derived, err := project.BuildProjectDerivedLedgerBlock(h.db, projectID, h.config.Project, conversationID)
	if err != nil {
		if h.logger != nil {
			h.logger.Warn("构建项目黑板索引失败", zap.String("conversationId", conversationID), zap.Error(err))
		}
		return strings.Join(sections, "\n\n")
	}
	derived = strings.TrimSpace(derived)
	lessons, lessonErr := h.db.BuildProjectLessonsPrompt(projectID, conversationID)
	if lessonErr != nil && h.logger != nil {
		h.logger.Warn("构建项目经验块失败", zap.String("projectId", projectID), zap.Error(lessonErr))
	}
	lessons = strings.TrimSpace(lessons)
	if derived == "" && lessons == "" {
		return strings.Join(sections, "\n\n")
	}

	env := promptguard.NewEnvelope()
	var framed []string
	framed = append(framed, env.Intro())
	if derived != "" {
		framed = append(framed, env.Wrap("project_blackboard", derived))
	}
	if lessons != "" {
		framed = append(framed, env.Wrap("project_lessons", lessons))
	}
	sections = append(sections, strings.Join(framed, "\n"))
	return strings.Join(sections, "\n\n")
}

// conversationProjectID 返回对话绑定的项目 ID；未绑定或查询失败时返回空字符串。
func (h *AgentHandler) conversationProjectID(conversationID string) string {
	if h == nil || h.db == nil {
		return ""
	}
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return ""
	}
	projectID, err := h.db.GetConversationProjectID(conversationID)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(projectID)
}

// resolveMCPToolProjectID resolves the target project for task/assessment creation tools:
// - Bound conversations automatically inherit their bound project (and reject cross-project overrides).
// - Unbound conversations resolve an explicit project ID or unique accessible project name,
//   or optionally fall back to config.project.default_project_id.
func (h *AgentHandler) resolveMCPToolProjectID(ctx context.Context, explicitRaw, permission string, useDefaultIfUnbound bool) (string, error) {
	if h == nil || h.db == nil {
		return strings.TrimSpace(explicitRaw), nil
	}
	boundID := strings.TrimSpace(mcp.MCPProjectIDFromContext(ctx))
	if boundID == "" {
		convID := strings.TrimSpace(agent.ConversationIDFromContext(ctx))
		if convID == "" {
			convID = strings.TrimSpace(mcp.MCPConversationIDFromContext(ctx))
		}
		if convID != "" {
			boundID = h.conversationProjectID(convID)
		}
	}
	explicit := strings.TrimSpace(explicitRaw)
	if boundID != "" {
		if explicit != "" && explicit != boundID {
			if proj, err := h.db.GetProject(boundID); err != nil || proj == nil || !strings.EqualFold(strings.TrimSpace(proj.Name), explicit) {
				return "", fmt.Errorf("当前对话已绑定项目 %s，不能跨项目指定 %s", boundID, explicit)
			}
		}
		return boundID, nil
	}
	if explicit != "" {
		if _, err := h.db.GetProject(explicit); err == nil {
			return explicit, nil
		}
		userID := ""
		scope := database.RBACScopeAll
		if principal, ok := authctx.PrincipalFromContext(ctx); ok {
			userID = principal.UserID
			if permission != "" {
				scope = principal.ScopeFor(permission)
			}
		}
		if candidates, err := h.db.ListProjectsForAccess("", explicit, 50, 0, userID, scope); err == nil {
			var exact []*database.Project
			for _, p := range candidates {
				if p != nil && strings.EqualFold(strings.TrimSpace(p.Name), explicit) {
					exact = append(exact, p)
				}
			}
			if len(exact) == 1 {
				return exact[0].ID, nil
			}
		}
		return explicit, nil
	}
	if useDefaultIfUnbound {
		return strings.TrimSpace(effectiveProjectID(h.config, "")), nil
	}
	return "", nil
}
