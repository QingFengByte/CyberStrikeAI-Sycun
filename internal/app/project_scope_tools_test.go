package app

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/mcp/builtin"

	"go.uber.org/zap"
)

func TestGetProjectScopeAndAssetSync_Issue17(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "scope_tools.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	issue17Scope := `{
  "targets": [
    "location.com",
    "location2.net",
    "location3.org"
  ],
  "exclude": [
    "none"
  ],
  "notes": "TLM/ABC/192.168.1.12",
  "strict_targets": true
}`
	projA, err := db.CreateProject(&database.Project{Name: "Alpha Engagement", ScopeJSON: issue17Scope})
	if err != nil {
		t.Fatal(err)
	}
	projB, err := db.CreateProject(&database.Project{Name: "Beta Private", ScopeJSON: `{"targets":["beta.example.com"]}`})
	if err != nil {
		t.Fatal(err)
	}

	userA, err := db.CreateRBACUser("alice", "Alice", "hash", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	userB, err := db.CreateRBACUser("bob", "Bob", "hash", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.SetResourceOwner("project", projA.ID, userA.ID)
	_ = db.AssignResourceToUser(userA.ID, "project", projA.ID)
	_ = db.SetResourceOwner("project", projB.ID, userB.ID)
	_ = db.AssignResourceToUser(userB.ID, "project", projB.ID)

	boundConv, err := db.CreateConversation("bound", database.ConversationCreateMeta{ProjectID: projA.ID})
	if err != nil {
		t.Fatal(err)
	}
	unboundConv, err := db.CreateConversation("unbound", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	_ = db.SetResourceOwner("conversation", boundConv.ID, userA.ID)
	_ = db.AssignResourceToUser(userA.ID, "conversation", boundConv.ID)
	_ = db.SetResourceOwner("conversation", unboundConv.ID, userA.ID)
	_ = db.AssignResourceToUser(userA.ID, "conversation", unboundConv.ID)

	// Even when Project.Enabled is false for fact tools, get_project_scope and query_assets must still work.
	server := mcp.NewServer(zap.NewNop())
	server.SetToolAuthorizer(mcpToolAuthorizer(db))
	registerAssetTools(server, db, zap.NewNop())
	registerProjectScopeTools(server, db, zap.NewNop())
	registerProjectFactTools(server, db, &config.Config{Project: config.ProjectConfig{Enabled: true}}, zap.NewNop())

	alice := authctx.NewPrincipal(userA.ID, userA.Username, database.RBACScopeOwn, map[string]bool{
		"project:read": true,
		"asset:read":   true,
		"asset:write":  true,
	})
	boundCtx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), boundConv.ID), alice)
	unboundCtx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), unboundConv.ID), alice)

	// 1. list_project_facts on a brand-new project with 0 facts still surfaces the configured scope_json targets.
	factsRes, _, err := server.CallTool(boundCtx, builtin.ToolListProjectFacts, map[string]interface{}{})
	if err != nil || factsRes == nil || factsRes.IsError {
		t.Fatalf("list_project_facts failed: res=%#v err=%v", factsRes, err)
	}
	factsText := toolResultText(factsRes)
	for _, want := range []string{"location.com", "location2.net", "location3.org"} {
		if !strings.Contains(factsText, want) {
			t.Fatalf("list_project_facts missing scoped target %q:\n%s", want, factsText)
		}
	}

	// 2. query_assets on a bound project auto-materializes scope_json targets (excluding notes IP 192.168.1.12).
	assetsRes, _, err := server.CallTool(boundCtx, builtin.ToolQueryAssets, map[string]interface{}{})
	if err != nil || assetsRes == nil || assetsRes.IsError {
		t.Fatalf("query_assets failed: res=%#v err=%v", assetsRes, err)
	}
	assetsText := toolResultText(assetsRes)
	for _, want := range []string{"共 3 条", "target=location.com", "target=location2.net", "target=location3.org"} {
		if !strings.Contains(assetsText, want) {
			t.Fatalf("query_assets did not materialize scoped targets (%q):\n%s", want, assetsText)
		}
	}
	if strings.Contains(assetsText, "target=192.168.1.12") {
		t.Fatalf("query_assets unexpectedly materialized notes IP as an asset:\n%s", assetsText)
	}

	// 3. get_project_scope in bound conversation returns structured targets, filtered exclude, notes, and asset_count=3.
	scopeRes, _, err := server.CallTool(boundCtx, builtin.ToolGetProjectScope, map[string]interface{}{})
	if err != nil || scopeRes == nil || scopeRes.IsError {
		t.Fatalf("get_project_scope (bound) failed: res=%#v err=%v", scopeRes, err)
	}
	var boundView projectScopeToolView
	if err := json.Unmarshal([]byte(toolResultText(scopeRes)), &boundView); err != nil {
		t.Fatalf("unmarshal bound scope view: %v\nraw=%s", err, toolResultText(scopeRes))
	}
	if !boundView.BoundToConversation || boundView.ProjectID != projA.ID || len(boundView.Targets) != 3 || len(boundView.Exclude) != 0 || !boundView.StrictTargets || boundView.AssetCount != 3 {
		t.Fatalf("unexpected bound scope view: %+v", boundView)
	}

	// 4. Bound conversation must not cross-read foreign project B.
	if _, _, err := server.CallTool(boundCtx, builtin.ToolGetProjectScope, map[string]interface{}{"project_id": projB.ID}); err == nil {
		t.Fatal("expected cross-project get_project_scope from bound conversation to be denied")
	}

	// 5. Unbound conversation can list Alice's accessible projects (seeing Alpha, never Bob's Beta) and resolve by project name.
	listRes, _, err := server.CallTool(unboundCtx, builtin.ToolGetProjectScope, map[string]interface{}{})
	if err != nil || listRes == nil || listRes.IsError {
		t.Fatalf("get_project_scope (unbound list) failed: res=%#v err=%v", listRes, err)
	}
	listText := toolResultText(listRes)
	if !strings.Contains(listText, "Alpha Engagement") || !strings.Contains(listText, "location.com") || strings.Contains(listText, "Beta Private") || strings.Contains(listText, "beta.example.com") {
		t.Fatalf("unbound project list violated RBAC or missed scope targets:\n%s", listText)
	}

	byNameRes, _, err := server.CallTool(unboundCtx, builtin.ToolGetProjectScope, map[string]interface{}{"project_id": "Alpha Engagement"})
	if err != nil || byNameRes == nil || byNameRes.IsError {
		t.Fatalf("get_project_scope by project name failed: res=%#v err=%v", byNameRes, err)
	}
	var byNameView projectScopeToolView
	if err := json.Unmarshal([]byte(toolResultText(byNameRes)), &byNameView); err != nil || byNameView.ProjectID != projA.ID || len(byNameView.Targets) != 3 {
		t.Fatalf("unexpected scope view by project name: view=%+v err=%v", byNameView, err)
	}

	// 6. Unbound conversation denied access to Bob's private project ID.
	if _, _, err := server.CallTool(unboundCtx, builtin.ToolGetProjectScope, map[string]interface{}{"project_id": projB.ID}); err == nil {
		t.Fatal("expected unauthorized project_id access in get_project_scope to be denied")
	}
}
