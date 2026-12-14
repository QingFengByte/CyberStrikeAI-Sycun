package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"cyberstrike-ai/internal/agent"
	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/mcp/builtin"
	"cyberstrike-ai/internal/project"
)

func mcpToolAuthorizer(db *database.DB) func(context.Context, string, map[string]interface{}) error {
	return func(ctx context.Context, toolName string, args map[string]interface{}) error {
		principal, ok := authctx.PrincipalFromContext(ctx)
		if !ok {
			return fmt.Errorf("missing authenticated principal")
		}
		require := func(permission string) error {
			if !principal.HasPermission(permission) {
				return fmt.Errorf("missing permission %s", permission)
			}
			return nil
		}
		resource := func(permission, resourceType, argument string) error {
			if err := require(permission); err != nil {
				return err
			}
			id := mcpAuthorizationString(args, argument)
			if id == "" || db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), resourceType, id) {
				return fmt.Errorf("no access to %s %s", resourceType, id)
			}
			if err := authorizeMCPProjectResourceBoundary(ctx, db, resourceType, id); err != nil {
				return err
			}
			return nil
		}
		toolExecutionResource := func(permission string) error {
			if err := require(permission); err != nil {
				return err
			}
			id := mcpAuthorizationString(args, "execution_id")
			if id == "" || db == nil || !db.UserCanAccessToolExecution(principal.UserID, principal.ScopeFor(permission), id) {
				return fmt.Errorf("no access to tool execution %s", id)
			}
			return nil
		}

		if err := project.EvaluateProjectScope(db, ctx, mcp.MCPProjectIDFromContext(ctx), mcpAuthorizationConversationID(ctx), toolName, args); err != nil {
			return err
		}

		switch toolName {
		case builtin.ToolWebshellExec, builtin.ToolWebshellFileWrite:
			return resource("webshell:write", "webshell", "connection_id")
		case builtin.ToolWebshellFileList, builtin.ToolWebshellFileRead:
			return resource("webshell:read", "webshell", "connection_id")
		case builtin.ToolManageWebshellList:
			return require("webshell:read")
		case builtin.ToolManageWebshellAdd:
			return require("webshell:write")
		case builtin.ToolManageWebshellUpdate, builtin.ToolManageWebshellTest:
			return resource("webshell:write", "webshell", "connection_id")
		case builtin.ToolManageWebshellDelete:
			return resource("webshell:delete", "webshell", "connection_id")
		case builtin.ToolRecordVulnerability:
			if err := require("vulnerability:write"); err != nil {
				return err
			}
			conversationID := mcpAuthorizationString(args, "conversation_id")
			if conversationID == "" {
				conversationID = mcpAuthorizationConversationID(ctx)
			}
			if conversationID == "" || db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("vulnerability:write"), "conversation", conversationID) {
				return fmt.Errorf("no access to conversation %s", conversationID)
			}
			return nil
		case builtin.ToolListVulnerabilities:
			if err := require("vulnerability:read"); err != nil {
				return err
			}
			conversationID := mcpAuthorizationConversationID(ctx)
			if conversationID == "" || db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("vulnerability:read"), "conversation", conversationID) {
				return fmt.Errorf("no access to conversation %s", conversationID)
			}
			return nil
		case builtin.ToolGetVulnerability, builtin.ToolUpdateVulnerabilityStatus:
			permission := "vulnerability:read"
			if toolName == builtin.ToolUpdateVulnerabilityStatus {
				permission = "vulnerability:write"
			}
			if err := require(permission); err != nil {
				return err
			}
			id := mcpAuthorizationString(args, "id")
			if db == nil || id == "" || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "vulnerability", id) {
				if toolName == builtin.ToolUpdateVulnerabilityStatus {
					return fmt.Errorf("找不到可更新的漏洞。%s", vulnerabilityIDRecovery)
				}
				return fmt.Errorf("no access to vulnerability %s", id)
			}
			convID := mcpAuthorizationConversationID(ctx)
			if r, err := db.GetVulnerabilityRetest(convID); err != nil {
				return err
			} else if r != nil {
				if r.VulnerabilityID != id || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "conversation", convID) {
					return fmt.Errorf("no access to retest vulnerability %s", id)
				}
				filter := mcpEffectiveProjectFilter(ctx, db)
				if (filter == database.ProjectFilterUnbound && r.SourceProjectID != "") || (filter != "" && filter != database.ProjectFilterUnbound && filter != r.SourceProjectID) {
					return fmt.Errorf("retest conversation conflicts with current project scope")
				}
				v, err := db.GetVulnerability(id)
				if err != nil {
					return err
				}
				projectID, err := db.GetConversationProjectID(convID)
				if err != nil || !canAccessVulnerabilityForRetest(db, v, convID, projectID) {
					return fmt.Errorf("retest conversation project no longer matches vulnerability %s", id)
				}
				return nil
			}
			err := authorizeMCPProjectResourceBoundary(ctx, db, "vulnerability", id)
			if toolName == builtin.ToolUpdateVulnerabilityStatus && errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("找不到可更新的漏洞。%s", vulnerabilityIDRecovery)
			}
			return err
		case builtin.ToolQueryAssets:
			return require("asset:read")
		case builtin.ToolGetAsset:
			return resource("asset:read", "asset", "id")
		case builtin.ToolCreateAsset:
			if err := require("asset:write"); err != nil {
				return err
			}
			if projectID := mcpAuthorizationString(args, "project_id"); projectID != "" {
				if bound := mcpEffectiveProjectFilter(ctx, db); bound != "" && bound != projectID {
					return fmt.Errorf("asset destination is outside the current project")
				}
			}
			if projectID := mcpAuthorizationString(args, "project_id"); projectID != "" && (db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("asset:write"), "project", projectID)) {
				return fmt.Errorf("no access to project %s", projectID)
			}
			return nil
		case builtin.ToolUpdateAsset, builtin.ToolCompleteAssetScan:
			if err := resource("asset:write", "asset", "id"); err != nil {
				return err
			}
			if toolName == builtin.ToolCompleteAssetScan {
				conversationID := mcpAuthorizationConversationID(ctx)
				if conversationID == "" || db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("asset:write"), "conversation", conversationID) {
					return fmt.Errorf("no access to conversation %s", conversationID)
				}
				return nil
			}
			if projectID := mcpAuthorizationString(args, "project_id"); projectID != "" {
				if bound := mcpEffectiveProjectFilter(ctx, db); bound != "" && bound != projectID {
					return fmt.Errorf("asset destination is outside the current project")
				}
			}
			if projectID := mcpAuthorizationString(args, "project_id"); projectID != "" && (db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("asset:write"), "project", projectID)) {
				return fmt.Errorf("no access to project %s", projectID)
			}
			return nil
		case builtin.ToolDeleteAsset:
			return resource("asset:delete", "asset", "id")
		case builtin.ToolGetProjectScope:
			return authorizeProjectScopeReadTool(ctx, principal, db, args)
		case builtin.ToolUpsertProjectFact, builtin.ToolDeprecateProjectFact, builtin.ToolRestoreProjectFact:
			return authorizeProjectTool(ctx, principal, db, "project:write")
		case builtin.ToolGetProjectFact, builtin.ToolListProjectFacts, builtin.ToolSearchProjectFacts, builtin.ToolProjectCredentials:
			return authorizeProjectTool(ctx, principal, db, "project:read")
		case builtin.ToolListKnowledgeRiskTypes, builtin.ToolSearchKnowledgeBase, builtin.ToolLookupSecurityTaxonomy:
			return require("knowledge:read")
		case builtin.ToolAnalyzeImage, builtin.ToolWebSearch, builtin.ToolWebFetch, builtin.ToolHTTPRequest, builtin.ToolReadHTTPEvidence, builtin.ToolBindHTTPEvidence:
			return require("agent:execute")
		case builtin.ToolASMListResources, builtin.ToolASMTestConnection,
			builtin.ToolASMGetTaskProfile, builtin.ToolASMListTaskOptions,
			builtin.ToolASMCreateTemplate, builtin.ToolASMCreateTask, builtin.ToolASMListTasks,
			builtin.ToolASMGetTask, builtin.ToolASMListAssets, builtin.ToolASMStopTask,
			builtin.ToolASMManageTask, builtin.ToolASMImportAssets, builtin.ToolASMImportVulnerabilities:
			if err := require("mcp:external:execute"); err != nil {
				return err
			}
			if principal.ScopeFor("mcp:external:execute") != database.RBACScopeAll {
				return fmt.Errorf("ASM invocation requires global scope")
			}
			if toolName == builtin.ToolASMImportAssets {
				if err := require("asset:write"); err != nil {
					return err
				}
				if projectID := mcpAuthorizationString(args, "project_id"); projectID != "" {
					if bound := mcpEffectiveProjectFilter(ctx, db); bound != "" && bound != projectID {
						return fmt.Errorf("asset destination is outside the current project")
					}
					if db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("asset:write"), "project", projectID) {
						return fmt.Errorf("no access to project %s", projectID)
					}
				}
			}
			if toolName == builtin.ToolASMImportVulnerabilities {
				if err := require("vulnerability:write"); err != nil {
					return err
				}
				if projectID := mcpAuthorizationString(args, "project_id"); projectID != "" {
					if bound := mcpEffectiveProjectFilter(ctx, db); bound != "" && bound != projectID {
						return fmt.Errorf("vulnerability destination is outside the current project")
					}
					if db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("vulnerability:write"), "project", projectID) {
						return fmt.Errorf("no access to project %s", projectID)
					}
				}
			}
			return nil
		case builtin.ToolGetToolExecution, builtin.ToolWaitToolExecution:
			return toolExecutionResource("monitor:read")
		case builtin.ToolCancelToolExecution:
			return toolExecutionResource("monitor:write")
		case builtin.ToolBatchTaskList:
			return require("tasks:read")
		case builtin.ToolBatchTaskGet:
			return resource("tasks:read", "batch_task", "queue_id")
		case builtin.ToolBatchTaskCreate:
			if err := require("tasks:write"); err != nil {
				return err
			}
			return authorizeOptionalProjectRef(ctx, principal, db, args, "tasks:write")
		case builtin.ToolBatchTaskDelete, builtin.ToolBatchTaskRemove:
			return resource("tasks:delete", "batch_task", "queue_id")
		case builtin.ToolBatchTaskStart, builtin.ToolBatchTaskRerun, builtin.ToolBatchTaskPause,
			builtin.ToolBatchTaskUpdateMetadata, builtin.ToolBatchTaskUpdateSchedule,
			builtin.ToolBatchTaskScheduleEnabled, builtin.ToolBatchTaskAdd, builtin.ToolBatchTaskUpdate:
			return resource("tasks:write", "batch_task", "queue_id")
		case builtin.ToolDeepAssessmentList:
			return require("assessments:read")
		case builtin.ToolDeepAssessmentReview:
			return resource("assessments:read", "deep_assessment", "assessment_id")
		case builtin.ToolDeepAssessmentCreate:
			if err := require("assessments:write"); err != nil {
				return err
			}
			if autoStart, _ := args["auto_start"].(bool); autoStart {
				if err := require("agent:execute"); err != nil {
					return err
				}
			}
			return authorizeOptionalProjectRef(ctx, principal, db, args, "project:read")
		case builtin.ToolDeepAssessmentSteer:
			if err := resource("assessments:write", "deep_assessment", "assessment_id"); err != nil {
				return err
			}
			act := strings.ToLower(strings.TrimSpace(mcpAuthorizationString(args, "action")))
			if act == "start" || act == "reopen" || act == "continue_stopped" || act == "guidance" || act == "add_intent" {
				if err := require("agent:execute"); err != nil {
					return err
				}
			}
			return nil
		case builtin.ToolC2Listener:
			return authorizeC2Action(ctx, principal, db, args, "c2_listener", "listener_id")
		case builtin.ToolC2Session, builtin.ToolC2Task, builtin.ToolC2File:
			if toolName == builtin.ToolC2File && mcpAuthorizationString(args, "action") == "get_result" {
				return authorizeC2Action(ctx, principal, db, args, "c2_task", "task_id")
			}
			return authorizeC2Action(ctx, principal, db, args, "c2_session", "session_id")
		case builtin.ToolC2TaskManage:
			return authorizeC2Action(ctx, principal, db, args, "c2_task", "task_id")
		case builtin.ToolC2Payload:
			return resource("c2:write", "c2_listener", "listener_id")
		case builtin.ToolC2Event:
			if id := mcpAuthorizationString(args, "session_id"); id != "" {
				return resource("c2:read", "c2_session", "session_id")
			}
			if id := mcpAuthorizationString(args, "task_id"); id != "" {
				return resource("c2:read", "c2_task", "task_id")
			}
			if filter := mcpEffectiveProjectFilter(ctx, db); filter != "" {
				return require("c2:read")
			}
			if principal.ScopeFor("c2:read") != database.RBACScopeAll {
				return fmt.Errorf("unfiltered C2 event list requires global scope")
			}
			return require("c2:read")
		case builtin.ToolC2Profile:
			// Profiles are process-global and do not yet have an owner. Writes are
			// therefore reserved for global scope; reads require c2:read.
			if mcpAuthorizationString(args, "action") == "list" || mcpAuthorizationString(args, "action") == "get" {
				return require("c2:read")
			}
			permission := "c2:write"
			if mcpAuthorizationString(args, "action") == "delete" {
				permission = "c2:delete"
			}
			if principal.ScopeFor(permission) != database.RBACScopeAll {
				return fmt.Errorf("C2 profile mutation requires global scope")
			}
			if mcpAuthorizationString(args, "action") == "delete" {
				return require("c2:delete")
			}
			return require("c2:write")
		default:
			if builtin.IsBuiltinTool(toolName) {
				return fmt.Errorf("no authorization policy registered for builtin tool %s", toolName)
			}
			if principal.HasPermission("agent:local-execute") {
				return nil
			}
			return fmt.Errorf("missing agent:local-execute")
		}
	}
}

func externalMCPToolAuthorizer(dbs ...*database.DB) func(context.Context, string, map[string]interface{}) error {
	var db *database.DB
	if len(dbs) > 0 {
		db = dbs[0]
	}
	return func(ctx context.Context, toolName string, args map[string]interface{}) error {
		principal, ok := authctx.PrincipalFromContext(ctx)
		if !ok {
			return fmt.Errorf("missing authenticated principal")
		}
		if !principal.HasPermission("mcp:external:execute") {
			return fmt.Errorf("missing permission mcp:external:execute")
		}
		if principal.ScopeFor("mcp:external:execute") != database.RBACScopeAll {
			return fmt.Errorf("external MCP invocation requires global scope")
		}
		if strings.TrimSpace(toolName) == "" {
			return fmt.Errorf("missing external tool name")
		}
		if err := project.EvaluateProjectScope(db, ctx, mcp.MCPProjectIDFromContext(ctx), mcpAuthorizationConversationID(ctx), toolName, args); err != nil {
			return err
		}
		return nil
	}
}

func authorizeC2Action(ctx context.Context, principal authctx.Principal, db *database.DB, args map[string]interface{}, resourceType, argument string) error {
	action := mcpAuthorizationString(args, "action")
	permission := "c2:write"
	if action == "list" || action == "get" || action == "get_result" || action == "wait" {
		permission = "c2:read"
	} else if action == "delete" || action == "delete_batch" {
		permission = "c2:delete"
	}
	if !principal.HasPermission(permission) {
		return fmt.Errorf("missing permission %s", permission)
	}
	id := mcpAuthorizationString(args, argument)
	if action == "delete_batch" {
		ids := mcpAuthorizationStrings(args, argument+"s")
		if len(ids) == 0 {
			return fmt.Errorf("missing resource identifiers %ss", argument)
		}
		for _, candidate := range ids {
			if db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), resourceType, candidate) {
				return fmt.Errorf("no access to %s %s", resourceType, candidate)
			}
			if err := authorizeMCPProjectResourceBoundary(ctx, db, resourceType, candidate); err != nil {
				return err
			}
		}
		return nil
	}
	if id == "" {
		if action == "create" {
			projectID := mcpAuthorizationString(args, "project_id")
			if projectID == "" {
				projectID = mcpEffectiveProjectFilter(ctx, db)
				if projectID == database.ProjectFilterUnbound {
					projectID = ""
				}
			}
			if projectID != "" && (db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "project", projectID)) {
				return fmt.Errorf("no access to project %s", projectID)
			}
			return nil
		}
		if action == "list" {
			return nil
		}
		return fmt.Errorf("missing resource identifier %s", argument)
	}
	if db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), resourceType, id) {
		return fmt.Errorf("no access to %s %s", resourceType, id)
	}
	if err := authorizeMCPProjectResourceBoundary(ctx, db, resourceType, id); err != nil {
		return err
	}
	return nil
}

func authorizeMCPProjectResourceBoundary(ctx context.Context, db *database.DB, resourceType, resourceID string) error {
	filter := mcpEffectiveProjectFilter(ctx, db)
	if filter == "" || db == nil {
		return nil
	}
	projectID, ok, err := mcpResourceProjectID(db, resourceType, resourceID)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	if filter == database.ProjectFilterUnbound {
		// Asset/vulnerability managers historically allow an unbound session to
		// operate across its RBAC-visible records; bound sessions remain constrained.
		if resourceType == "asset" || resourceType == "vulnerability" || resourceType == "deep_assessment" {
			return nil
		}
		if projectID != "" {
			return fmt.Errorf("resource %s %s belongs to project %s, current conversation is unbound", resourceType, resourceID, projectID)
		}
		return nil
	}
	if projectID != filter {
		if projectID == "" {
			return fmt.Errorf("resource %s %s is unbound, current conversation project is %s", resourceType, resourceID, filter)
		}
		return fmt.Errorf("resource %s %s belongs to project %s, current conversation project is %s", resourceType, resourceID, projectID, filter)
	}
	return nil
}

func mcpResourceProjectID(db *database.DB, resourceType, resourceID string) (string, bool, error) {
	switch resourceType {
	case "asset", "vulnerability", "deep_assessment":
		table := "assets"
		if resourceType == "vulnerability" {
			table = "vulnerabilities"
		} else if resourceType == "deep_assessment" {
			table = "deep_assessments"
		}
		var projectID string
		err := db.QueryRow(`SELECT COALESCE(project_id,'') FROM `+table+` WHERE id=?`, resourceID).Scan(&projectID)
		return projectID, true, err
	case "webshell":
		conn, err := db.GetWebshellConnection(resourceID)
		if err != nil {
			return "", true, err
		}
		if conn == nil {
			return "", true, fmt.Errorf("webshell not found")
		}
		return strings.TrimSpace(conn.ProjectID), true, nil
	case "c2_listener":
		listener, err := db.GetC2Listener(resourceID)
		if err != nil {
			return "", true, err
		}
		if listener == nil {
			return "", true, fmt.Errorf("listener not found")
		}
		return strings.TrimSpace(listener.ProjectID), true, nil
	case "c2_session":
		session, err := db.GetC2Session(resourceID)
		if err != nil {
			return "", true, err
		}
		if session == nil {
			return "", true, fmt.Errorf("session not found")
		}
		return mcpResourceProjectID(db, "c2_listener", session.ListenerID)
	case "c2_task":
		task, err := db.GetC2Task(resourceID)
		if err != nil {
			return "", true, err
		}
		if task == nil {
			return "", true, fmt.Errorf("task not found")
		}
		return mcpResourceProjectIDFromC2Session(db, task.SessionID)
	default:
		return "", false, nil
	}
}

func mcpResourceProjectIDFromC2Session(db *database.DB, sessionID string) (string, bool, error) {
	session, err := db.GetC2Session(sessionID)
	if err != nil {
		return "", true, err
	}
	if session == nil {
		return "", true, fmt.Errorf("session not found")
	}
	return mcpResourceProjectID(db, "c2_listener", session.ListenerID)
}

func mcpAuthorizationStrings(args map[string]interface{}, key string) []string {
	values := []string{}
	switch raw := args[key].(type) {
	case []string:
		for _, value := range raw {
			if value = strings.TrimSpace(value); value != "" {
				values = append(values, value)
			}
		}
	case []interface{}:
		for _, item := range raw {
			if value, ok := item.(string); ok {
				if value = strings.TrimSpace(value); value != "" {
					values = append(values, value)
				}
			}
		}
	}
	return values
}

func authorizeOptionalProjectRef(ctx context.Context, principal authctx.Principal, db *database.DB, args map[string]interface{}, permission string) error {
	boundID, _ := resolveBoundProjectIDForTool(db, ctx)
	reqProject := mcpAuthorizationString(args, "project_id")
	if boundID != "" {
		if !principal.HasPermission(permission) || db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "project", boundID) {
			return fmt.Errorf("no access to project %s", boundID)
		}
		if reqProject != "" && reqProject != boundID {
			if proj, err := db.GetProject(boundID); err != nil || proj == nil || !strings.EqualFold(strings.TrimSpace(proj.Name), reqProject) {
				return fmt.Errorf("project %s is outside the current conversation project %s", reqProject, boundID)
			}
		}
		return nil
	}
	if reqProject == "" {
		return nil
	}
	if db == nil || !principal.HasPermission(permission) {
		return fmt.Errorf("no access to project %s", reqProject)
	}
	if _, err := db.GetProject(reqProject); err == nil {
		if !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "project", reqProject) {
			return fmt.Errorf("no access to project %s", reqProject)
		}
	}
	return nil
}

func authorizeProjectScopeReadTool(ctx context.Context, principal authctx.Principal, db *database.DB, args map[string]interface{}) error {
	if !principal.HasPermission("project:read") {
		return fmt.Errorf("missing permission project:read")
	}
	if db == nil {
		return fmt.Errorf("project database unavailable")
	}
	scope := principal.ScopeFor("project:read")
	conversationID := mcpAuthorizationConversationID(ctx)
	if conversationID != "" && !db.UserCanAccessResource(principal.UserID, scope, "conversation", conversationID) {
		return fmt.Errorf("no access to conversation %s", conversationID)
	}
	boundProjectID := strings.TrimSpace(mcp.MCPProjectIDFromContext(ctx))
	if boundProjectID == "" && conversationID != "" {
		resolved, err := db.GetConversationProjectID(conversationID)
		if err != nil {
			return fmt.Errorf("no access to project: %w", err)
		}
		boundProjectID = strings.TrimSpace(resolved)
	}
	reqProjectID := mcpAuthorizationString(args, "project_id")
	if boundProjectID != "" {
		if !db.UserCanAccessResource(principal.UserID, scope, "project", boundProjectID) {
			return fmt.Errorf("no access to project %s", boundProjectID)
		}
		if reqProjectID != "" && reqProjectID != boundProjectID {
			if proj, err := db.GetProject(boundProjectID); err != nil || proj == nil || !strings.EqualFold(strings.TrimSpace(proj.Name), reqProjectID) {
				return fmt.Errorf("project %s is outside the current conversation project %s", reqProjectID, boundProjectID)
			}
		}
		return nil
	}
	if reqProjectID != "" {
		if _, err := db.GetProject(reqProjectID); err == nil {
			if !db.UserCanAccessResource(principal.UserID, scope, "project", reqProjectID) {
				return fmt.Errorf("no access to project %s", reqProjectID)
			}
		}
	}
	return nil
}

func authorizeProjectTool(ctx context.Context, principal authctx.Principal, db *database.DB, permission string) error {
	if !principal.HasPermission(permission) {
		return fmt.Errorf("missing permission %s", permission)
	}
	conversationID := mcpAuthorizationConversationID(ctx)
	if conversationID == "" || db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "conversation", conversationID) {
		return fmt.Errorf("no access to conversation %s", conversationID)
	}
	projectID, err := db.GetConversationProjectID(conversationID)
	if err != nil {
		return fmt.Errorf("no access to project: %w", err)
	}
	if strings.TrimSpace(projectID) == "" {
		return fmt.Errorf("当前对话未绑定项目，无法使用项目黑板工具，请先在对话中选择项目或创建带项目的对话")
	}
	if !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "project", projectID) {
		return fmt.Errorf("no access to project %s", projectID)
	}
	return nil
}

func mcpAuthorizationConversationID(ctx context.Context) string {
	if id := strings.TrimSpace(agent.ConversationIDFromContext(ctx)); id != "" {
		return id
	}
	return strings.TrimSpace(mcp.MCPConversationIDFromContext(ctx))
}

func mcpAuthorizationString(args map[string]interface{}, key string) string {
	value, _ := args[key].(string)
	return strings.TrimSpace(value)
}
