package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/deepassessment"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestProjectScopeOutsideCSAIDataEnvelopeAndWorksWhenBlackboardDisabled(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "scope_ctx.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	p, err := db.CreateProject(&database.Project{
		Name:      "ScopedProj",
		ScopeJSON: `{"targets":["location.com","location2.net","location3.org"],"exclude":["none"],"notes":"TLM/ABC/192.168.1.12"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("scoped-chat", database.ConversationCreateMeta{ProjectID: p.ID})
	if err != nil {
		t.Fatal(err)
	}

	// 1. With Project.Enabled=true, operator scope MUST appear BEFORE [[CSAI_DATA ... field=project_blackboard]].
	hEnabled := &AgentHandler{
		db:     db,
		config: &config.Config{Project: config.ProjectConfig{Enabled: true}},
		logger: zap.NewNop(),
	}
	block := hEnabled.projectBlackboardBlock(conv.ID)
	scopeIdx := strings.Index(block, "## 项目测试范围（operator · project: ScopedProj")
	frameIdx := strings.Index(block, "field=project_blackboard]]")
	if scopeIdx < 0 || frameIdx < 0 || scopeIdx >= frameIdx {
		t.Fatalf("expected operator scope block outside/before CSAI_DATA frame:\n%s", block)
	}
	for _, target := range []string{"location.com", "location2.net", "location3.org"} {
		idx := strings.Index(block, target)
		if idx < 0 || idx >= frameIdx {
			t.Fatalf("expected target %q in operator scope before CSAI_DATA frame:\n%s", target, block)
		}
	}

	// 2. Even when Project.Enabled=false, operator scope MUST still be injected to match EvaluateProjectScope.
	hDisabled := &AgentHandler{
		db:     db,
		config: &config.Config{Project: config.ProjectConfig{Enabled: false}},
		logger: zap.NewNop(),
	}
	disabledBlock := hDisabled.projectBlackboardBlock(conv.ID)
	if !strings.Contains(disabledBlock, "location.com") || strings.Contains(disabledBlock, "field=project_blackboard]]") {
		t.Fatalf("expected operator scope without blackboard frame when Project.Enabled=false, got:\n%s", disabledBlock)
	}
}

func TestProjectUpdateSyncsScopeTargetsAndTaskToolsInheritBoundProject(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "scope_sync.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := db.BootstrapRBAC("fixture-password-hash", security.PermissionCatalog); err != nil {
		t.Fatal(err)
	}
	user, err := db.GetRBACUserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}
	session := security.Session{
		UserID: user.ID,
		Scope:  database.RBACScopeAll,
		Permissions: map[string]bool{
			"project:read":  true,
			"project:write": true,
			"asset:read":    true,
			"asset:write":   true,
		},
	}

	ph := NewProjectHandler(db, zap.NewNop())
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, session)
		c.Next()
	})
	router.POST("/api/projects", ph.CreateProject)
	router.PUT("/api/projects/:id", ph.UpdateProject)

	createBody := `{"name":"ClientScope","scope_json":"{\"targets\":[\"location.com\",\"location2.net\"],\"exclude\":[\"none\"]}"}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/projects", strings.NewReader(createBody))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("CreateProject status=%d body=%s", rec.Code, rec.Body.String())
	}

	projects, err := db.ListProjectsForAccess("", "ClientScope", 10, 0, user.ID, database.RBACScopeAll)
	if err != nil || len(projects) != 1 {
		t.Fatalf("ListProjectsForAccess: %v len=%d", err, len(projects))
	}
	proj := projects[0]
	_, total, err := db.ListAssets(20, 0, database.AssetListFilter{ProjectID: proj.ID}, database.RBACListAccess{Scope: database.RBACScopeAll})
	if err != nil || total != 2 {
		t.Fatalf("expected 2 assets synced on CreateProject, got total=%d err=%v", total, err)
	}

	updateBody := `{"scope_json":"{\"targets\":[\"location.com\",\"location2.net\",\"location3.org\"],\"exclude\":[\"none\"],\"notes\":\"TLM/ABC/192.168.1.12\"}"}`
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPut, "/api/projects/"+proj.ID, strings.NewReader(updateBody))
	req2.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("UpdateProject status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	_, totalAfter, err := db.ListAssets(20, 0, database.AssetListFilter{ProjectID: proj.ID}, database.RBACListAccess{Scope: database.RBACScopeAll})
	if err != nil || totalAfter != 3 {
		t.Fatalf("expected 3 assets synced on UpdateProject, got total=%d err=%v", totalAfter, err)
	}

	// Verify resolveMCPToolProjectID inherits bound conversation project and resolves project name when unbound.
	ah := &AgentHandler{db: db, config: &config.Config{}, logger: zap.NewNop()}
	boundConv, _ := db.CreateConversation("bound", database.ConversationCreateMeta{ProjectID: proj.ID})
	unboundConv, _ := db.CreateConversation("unbound", database.ConversationCreateMeta{})
	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"project:read": true, "tasks:write": true})

	boundCtx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), boundConv.ID), principal)
	gotID, err := ah.resolveMCPToolProjectID(boundCtx, "", "project:read", false)
	if err != nil || gotID != proj.ID {
		t.Fatalf("expected inherited bound project %s, got %q err=%v", proj.ID, gotID, err)
	}
	if _, err := ah.resolveMCPToolProjectID(boundCtx, "other-proj-id", "project:read", false); err == nil {
		t.Fatal("expected error when overriding bound conversation project with foreign project_id")
	}

	unboundCtx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), unboundConv.ID), principal)
	byNameID, err := ah.resolveMCPToolProjectID(unboundCtx, "ClientScope", "project:read", false)
	if err != nil || byNameID != proj.ID {
		t.Fatalf("expected project name 'ClientScope' to resolve to %s, got %q err=%v", proj.ID, byNameID, err)
	}

	// Verify Deep Assessment planner/reviewer context includes operator BuildScopeBlock outside CSAI_DATA.
	store := &deepassessment.Store{DB: db}
	ah.deepAssessments = &deepassessment.Engine{Store: store}
	rt := &deepAssessmentRuntime{h: ah}
	daTask := &deepassessment.Task{
		ID:          "da-issue-17",
		OwnerID:     user.ID,
		ExecutorID:  user.ID,
		ProjectID:   proj.ID,
		Name:        "Scoped Assessment",
		Objective:   "Assess scoped project targets",
		Criteria:    "Verify exposed services",
		Concurrency: 2,
		Status:      "draft",
	}
	if err := store.Create(daTask); err != nil {
		t.Fatalf("create deep assessment: %v", err)
	}
	daCtxText, err := rt.context(daTask)
	if err != nil {
		t.Fatalf("deepAssessmentRuntime.context: %v", err)
	}
	daScopeIdx := strings.Index(daCtxText, "## 项目测试范围（operator · project: ClientScope")
	daSituationIdx := strings.Index(daCtxText, "field=situation]]")
	if daScopeIdx < 0 || daSituationIdx < 0 || daScopeIdx >= daSituationIdx || !strings.Contains(daCtxText, "location3.org") {
		t.Fatalf("expected project scope block in deep assessment operator context before CSAI_DATA:\n%s", daCtxText)
	}
}
