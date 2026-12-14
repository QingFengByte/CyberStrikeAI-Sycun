package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"cyberstrike-ai/internal/agent"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/deepassessment"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/security"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestDeepAssessmentPlannerRejectsDeadlockedEmptyPlanAndAcceptsRebind(t *testing.T) {
	h, task := deepAssessmentFixture(t)
	worker, err := filepath.Abs("../../runtime/pi/dist/worker.js")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(worker); err != nil {
		t.Skip("build Pi runtime to run SDK integration")
	}

	if err := h.deepAssessments.Store.Change(task.ID, "", "seed", "", func(v *deepassessment.Task) error {
		v.Status = "running"
		v.Steps = []deepassessment.Step{
			{ID: "s94", Title: "blocked step", Instruction: "step 94", Status: "blocked", Attempts: 3, Summary: "fact persisted before stall"},
			{ID: "s95", Title: "completed b", Instruction: "step 95", Status: "completed", Attempts: 1, Summary: "done", ConversationID: "c95"},
			{ID: "s97", Title: "completed c", Instruction: "step 97", Status: "completed", Attempts: 1, Summary: "done", ConversationID: "c97"},
			{ID: "s99", Title: "merge chain", Instruction: "step 99", Status: "pending", DependsOn: []string{"s94", "s95", "s97"}},
			{ID: "s100", Title: "final report", Instruction: "step 100", Status: "pending", DependsOn: []string{"s99"}},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	var sawDeadlockRejection atomic.Bool
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body struct {
			Messages []struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"messages"`
		}
		if decErr := json.NewDecoder(req.Body).Decode(&body); decErr != nil {
			t.Error(decErr)
			w.WriteHeader(400)
			return
		}
		n := calls.Add(1)
		if n == 1 {
			// Verify preloaded context already marks s99 ready=false / dependency_deadlocked=true.
			rawReq, _ := json.Marshal(body.Messages)
			if !strings.Contains(string(rawReq), `dependency_deadlocked`) || !strings.Contains(string(rawReq), `stall_diagnostic`) {
				t.Errorf("expected preloaded planner context to surface dependency_deadlocked and stall_diagnostic, got %s", string(rawReq))
			}
			// Simulate the exact rev75 mistake: submitting a 0-step empty delta assuming s99 is runnable.
			deepAssessmentReply(w, "submit_plan", "plan-deadlock", map[string]any{
				"strategy": "Wait for s99",
				"summary":  "Assume s99 runs next",
				"steps":    []map[string]any{},
				"retire":   []string{},
				"question": "",
			}, "")
			return
		}
		for _, m := range body.Messages {
			if m.Role == "tool" && strings.Contains(string(m.Content), "rebind") && strings.Contains(string(m.Content), "s99") {
				sawDeadlockRejection.Store(true)
			}
		}
		deepAssessmentReply(w, "submit_plan", "plan-rebind", map[string]any{
			"strategy": "Rebind s99 to completed steps and retire s94",
			"summary":  "Unblocked s99->s100 chain",
			"steps":    []map[string]any{},
			"rebind":   []map[string]any{{"id": "s99", "depends_on": []string{"s95", "s97"}}},
			"retire":   []string{"s94"},
			"question": "",
		}, "")
	}))
	defer model.Close()

	cfg := h.config
	cfg.AgentRuntime = config.AgentRuntimeConfig{Engine: "pi", WorkerPath: worker, SessionDir: t.TempDir()}
	cfg.OpenAI = config.OpenAIConfig{Provider: "openai", APIKey: "fixture", Model: "fixture", BaseURL: model.URL + "/v1", MaxTotalTokens: 32000, MaxCompletionTokens: 2048}
	cfg.MultiAgent.Skills.Disable = true
	srv := mcp.NewServer(zap.NewNop())
	h.agent = agent.NewAgent(&cfg.OpenAI, &cfg.Agent, srv, nil, zap.NewNop(), 10)

	snapshot, err := h.deepAssessments.Store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := h.deepAssessmentRuntime.Plan(context.Background(), snapshot)
	if err != nil {
		t.Fatalf("Plan failed: %v", err)
	}
	if !sawDeadlockRejection.Load() {
		t.Fatal("expected first empty submit_plan to be rejected with deadlock guidance")
	}
	if len(proposal.Rebind) != 1 || proposal.Rebind[0].ID != "s99" || len(proposal.Retire) != 1 || proposal.Retire[0] != "s94" {
		t.Fatalf("unexpected repaired proposal: %+v", proposal)
	}
	if err := deepassessment.ApplyProposal(snapshot, proposal); err != nil {
		t.Fatalf("ApplyProposal failed: %v", err)
	}
	if !snapshot.Ready(*snapshot.Step("s99")) || snapshot.Step("s94").Status != "retired" {
		t.Fatalf("expected s99 Ready and s94 retired after proposal, steps=%+v", snapshot.Steps)
	}
}

func TestDeepAssessmentIntentUnblockAndResolveDeadlockHTTPControls(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h, task := deepAssessmentFixture(t)
	if err := h.deepAssessments.Store.Change(task.ID, "", "seed", "", func(v *deepassessment.Task) error {
		v.Status = "waiting_progress"
		v.Steps = []deepassessment.Step{
			{ID: "s1", Title: "blocked a", Instruction: "i1", Status: "blocked"},
			{ID: "s2", Title: "blocked b", Instruction: "i2", Status: "blocked"},
			{ID: "s3", Title: "done c", Instruction: "i3", Status: "completed", Summary: "ok", ConversationID: "c3"},
			{ID: "s4", Title: "pending child", Instruction: "i4", Status: "pending", DependsOn: []string{"s1", "s3"}},
			{ID: "s5", Title: "pending leaf", Instruction: "i5", Status: "pending", DependsOn: []string{"s2", "s4"}},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{
			UserID:   task.OwnerID,
			Username: "tester",
			Scope:    database.RBACScopeAll,
			Permissions: map[string]bool{
				"assessments:read":  true,
				"assessments:write": true,
				"agent:execute":     true,
				"chat:read":         true,
				"chat:write":        true,
			},
		})
		c.Next()
	})
	router.GET("/api/deep-assessments/:id", h.GetDeepAssessment)
	router.GET("/api/deep-assessments/:id/intents", h.DeepAssessmentIntents)
	router.POST("/api/deep-assessments/:id/control/:action", h.ControlDeepAssessment)

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	// 1. Intents endpoint exposes ready/unmet_depends_on/dependency_deadlocked/depended_by.
	w := doReq(http.MethodGet, "/api/deep-assessments/"+task.ID+"/intents", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"dependency_deadlocked":true`) {
		t.Fatalf("expected dependency_deadlocked in intents payload (%d): %s", w.Code, w.Body.String())
	}

	// 2. Per-step intent-unblock detaches s1 from s4.depends_on, making s4 Ready.
	cur, _ := h.deepAssessments.Store.Get(task.ID)
	w = doReq(http.MethodPost, "/api/deep-assessments/"+task.ID+"/control/intent-unblock", map[string]any{
		"revision": cur.Revision,
		"step_id":  "s4",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("intent-unblock failed (%d): %s", w.Code, w.Body.String())
	}
	cur, _ = h.deepAssessments.Store.Get(task.ID)
	if !cur.Ready(*cur.Step("s4")) {
		t.Fatalf("expected s4 to be Ready after intent-unblock, deps=%v", cur.Step("s4").DependsOn)
	}

	// 3. Task-level resolve-deadlock (with auto_start=false) retires s1/s2 and detaches s2 from s5.
	autoStart := false
	w = doReq(http.MethodPost, "/api/deep-assessments/"+task.ID+"/control/resolve-deadlock", map[string]any{
		"revision":   cur.Revision,
		"auto_start": autoStart,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("resolve-deadlock failed (%d): %s", w.Code, w.Body.String())
	}
	cur, _ = h.deepAssessments.Store.Get(task.ID)
	if cur.Step("s1").Status != "retired" || cur.Step("s2").Status != "retired" {
		t.Fatalf("expected s1 and s2 retired, got s1=%s s2=%s", cur.Step("s1").Status, cur.Step("s2").Status)
	}
	if len(cur.Step("s5").DependsOn) != 1 || cur.Step("s5").DependsOn[0] != "s4" {
		t.Fatalf("expected s5 to keep only viable pending dep s4, got %v", cur.Step("s5").DependsOn)
	}
}
