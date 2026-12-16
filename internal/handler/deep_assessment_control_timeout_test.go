package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cyberstrike-ai/internal/agent"
	"cyberstrike-ai/internal/agentruntime"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/deepassessment"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/multiagent"
	"go.uber.org/zap"
)

func TestDeepAssessmentPlannerFailsOverToFallbackModelOnPrimaryIdleTimeout(t *testing.T) {
	t.Cleanup(agentruntime.CloseIdleWorkers)
	h, task := deepAssessmentFixture(t)
	worker, err := agentruntime.ResolveWorker("")
	if err != nil {
		t.Skipf("build Pi runtime to run SDK integration: %v", err)
	}

	stopHang := make(chan struct{})
	var primaryHits atomic.Int32
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		// Hang silently until the per-candidate idle watchdog cancels this request or test ends.
		select {
		case <-r.Context().Done():
		case <-stopHang:
		}
	}))
	defer primary.Close()
	defer close(stopHang)

	var backupHits atomic.Int32
	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backupHits.Add(1)
		deepAssessmentReply(w, "submit_plan", "plan-backup", map[string]any{
			"strategy": "Switched to healthy backup channel",
			"summary":  "Planned initial intent after primary timeout",
			"steps": []map[string]any{
				{"id": "s709", "title": "Verify gateway API", "instruction": "Inspect auth boundary", "depends_on": []string{}},
			},
			"retire":   []string{},
			"question": "",
		}, "")
	}))
	defer backup.Close()

	cfg := h.config
	cfg.AgentRuntime = config.AgentRuntimeConfig{Engine: "pi", WorkerPath: worker, SessionDir: t.TempDir()}
	cfg.AI = config.AIConfig{
		DefaultChannel: "primary-slow",
		Channels: map[string]config.AIChannelConfig{
			"primary-slow": {Name: "Primary Slow", Provider: "openai", APIKey: "fixture", Model: "slow-model", BaseURL: primary.URL + "/v1", MaxTotalTokens: 32000, MaxCompletionTokens: 2048},
			"backup-fast":  {Name: "Backup Fast", Provider: "openai", APIKey: "fixture", Model: "fast-model", BaseURL: backup.URL + "/v1", MaxTotalTokens: 32000, MaxCompletionTokens: 2048},
		},
	}
	cfg.ApplyDefaultAIChannel()
	cfg.MultiAgent.Skills.Disable = true
	cfg.MultiAgent.Runtime.ModelRetryMaxRetries = 1
	h.agent = agent.NewAgent(&cfg.OpenAI, &cfg.Agent, mcp.NewServer(zap.NewNop()), nil, zap.NewNop(), 10)

	if err := h.deepAssessments.Store.Change(task.ID, "", "seed", "", func(v *deepassessment.Task) error {
		v.Status = "running"
		v.Model = "primary-slow"
		v.FallbackModels = []string{"backup-fast"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	snapshot, err := h.deepAssessments.Store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	ctx := multiagent.WithControlLimits(context.Background(), multiagent.ControlLimits{
		IdleTimeout:    1200 * time.Millisecond,
		MaxDuration:    15 * time.Second,
		SegmentSeconds: 8,
		WrapupTurns:    2,
	})
	proposal, err := h.deepAssessmentRuntime.Plan(ctx, snapshot)
	if err != nil {
		t.Fatalf("expected failover to backup channel instead of retryable failure, got: %v", err)
	}
	if primaryHits.Load() == 0 || backupHits.Load() == 0 {
		t.Fatalf("expected both primary and backup to be hit, primary=%d backup=%d", primaryHits.Load(), backupHits.Load())
	}
	if len(proposal.Steps) != 1 || proposal.Steps[0].ID != "s709" {
		t.Fatalf("unexpected proposal from backup channel: %+v", proposal)
	}
	var failoverMsg string
	if err := h.db.QueryRow(`SELECT message FROM deep_assessment_events WHERE task_id=? AND kind='model_failover' ORDER BY id DESC LIMIT 1`, task.ID).Scan(&failoverMsg); err != nil {
		t.Fatalf("expected model_failover event recorded: %v", err)
	}
	if !strings.Contains(failoverMsg, "超时或临时通道异常") || !strings.Contains(failoverMsg, "backup-fast") {
		t.Fatalf("unexpected failover event message: %s", failoverMsg)
	}
}

func TestDeepAssessmentPlannerStopsSpinningAfterRepeatedMaxBudgetExhaustion(t *testing.T) {
	t.Cleanup(agentruntime.CloseIdleWorkers)
	h, task := deepAssessmentFixture(t)
	worker, err := agentruntime.ResolveWorker("")
	if err != nil {
		t.Skipf("build Pi runtime to run SDK integration: %v", err)
	}

	var calls atomic.Int32
	loopingModel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		// Actively respond every 300ms (so IdleTimeout never fires), but keep writing notes instead of submit_plan until MaxDuration expires.
		select {
		case <-time.After(350 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		deepAssessmentReply(w, "assessment_plan_notes", fmt.Sprintf("note-%d", n), map[string]any{}, "")
	}))
	defer loopingModel.Close()

	cfg := h.config
	cfg.AgentRuntime = config.AgentRuntimeConfig{Engine: "pi", WorkerPath: worker, SessionDir: t.TempDir()}
	cfg.OpenAI = config.OpenAIConfig{Provider: "openai", APIKey: "fixture", Model: "loop-model", BaseURL: loopingModel.URL + "/v1", MaxTotalTokens: 32000, MaxCompletionTokens: 2048}
	cfg.MultiAgent.Skills.Disable = true
	h.agent = agent.NewAgent(&cfg.OpenAI, &cfg.Agent, mcp.NewServer(zap.NewNop()), nil, zap.NewNop(), 10)

	if err := h.deepAssessments.Store.Change(task.ID, "", "seed", "", func(v *deepassessment.Task) error {
		v.Status = "running"
		v.RetryCount = 2
		v.Steps = []deepassessment.Step{{ID: "s1", Title: "done", Instruction: "done", Status: "completed", Summary: "ok", ConversationID: "c1"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	snapshot, err := h.deepAssessments.Store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	ctx := multiagent.WithControlLimits(context.Background(), multiagent.ControlLimits{
		IdleTimeout:    2 * time.Second,
		MaxDuration:    900 * time.Millisecond,
		SegmentSeconds: 10,
		WrapupTurns:    2,
	})
	_, err = h.deepAssessmentRuntime.Plan(ctx, snapshot)
	if err == nil {
		t.Fatal("expected Plan to fail when MaxDuration is exhausted without submit_plan")
	}
	if errors.Is(err, deepassessment.ErrRetryable) {
		t.Fatalf("expected non-retryable diagnostic error after RetryCount>=2 max-budget exhaustion, got retryable: %v", err)
	}
	if !strings.Contains(err.Error(), "运行配置热调优") {
		t.Fatalf("expected actionable guidance in error, got: %v", err)
	}
}

func TestAgentIntentAndCoveragePagesScaleFor700PlusSteps(t *testing.T) {
	h, task := deepAssessmentFixture(t)
	longSummary := strings.Repeat("observed-detail-", 400) // 6400 chars
	steps := make([]deepassessment.Step, 0, 710)
	for i := 1; i <= 705; i++ {
		steps = append(steps, deepassessment.Step{
			ID:             fmt.Sprintf("s%d", i),
			Title:          fmt.Sprintf("Completed historical step %d", i),
			Instruction:    strings.Repeat("inst-", 300),
			Status:         "completed",
			Summary:        longSummary,
			ConversationID: fmt.Sprintf("c%d", i),
			Conversations:  []string{"old-a", "old-b"},
		})
	}
	steps = append(steps,
		deepassessment.Step{ID: "s706", Title: "Blocked gateway branch", Instruction: "check waf", Status: "blocked", Summary: "403 waf"},
		deepassessment.Step{ID: "s707", Title: "Running track B", Instruction: "active worker", Status: "running", Summary: "in progress"},
		deepassessment.Step{ID: "s708", Title: "Pending ready intent", Instruction: "next ready", Status: "pending"},
		deepassessment.Step{ID: "s709", Title: "Pending deadlocked intent", Instruction: "waits on s706", Status: "pending", DependsOn: []string{"s706"}},
		deepassessment.Step{ID: "s710", Title: "Latest completed intent", Instruction: "just finished", Status: "completed", Summary: longSummary, ConversationID: "c710"},
	)

	if err := h.deepAssessments.Store.Change(task.ID, "", "seed", "", func(v *deepassessment.Task) error {
		v.Steps = steps
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 120; i++ {
		if err := h.deepAssessments.Store.SaveCoverage(task.ID, deepassessment.CoverageRecord{
			Surface:  fmt.Sprintf("https://api-%d.example.com/v1/items", i),
			RiskArea: "WSTG-ATHZ-02",
			Outcome:  "ruled_out",
			Reason:   "scoped role verified",
		}); err != nil {
			t.Fatal(err)
		}
	}

	latest, err := h.deepAssessments.Store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Default assessment_intents({}) puts running, pending (ready then unmet), blocked, and newest completed on Page 0.
	res, err := h.deepAssessmentRuntime.intentTool(latest, "planner", agentruntime.ToolCall{
		Name:      "assessment_intents",
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("assessment_intents failed: %v", err)
	}
	var page struct {
		Intents []struct {
			ID            string   `json:"id"`
			Status        string   `json:"status"`
			Summary       string   `json:"summary"`
			Instruction   string   `json:"instruction"`
			Conversations []string `json:"conversations"`
		} `json:"intents"`
		Total   int  `json:"total"`
		HasMore bool `json:"has_more"`
	}
	if err := json.Unmarshal([]byte(res.Content), &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != 710 || !page.HasMore || len(page.Intents) != 20 {
		t.Fatalf("unexpected intent page metadata: total=%d has_more=%v len=%d", page.Total, page.HasMore, len(page.Intents))
	}
	wantTop5 := []string{"s707", "s708", "s709", "s706", "s710"}
	for i, want := range wantTop5 {
		if page.Intents[i].ID != want {
			t.Fatalf("page.Intents[%d].ID = %s, want %s (got top5: %s,%s,%s,%s,%s)", i, page.Intents[i].ID, want,
				page.Intents[0].ID, page.Intents[1].ID, page.Intents[2].ID, page.Intents[3].ID, page.Intents[4].ID)
		}
	}
	for _, item := range page.Intents {
		if len([]rune(item.Summary)) > 1210 || len([]rune(item.Instruction)) > 810 || len(item.Conversations) > 0 {
			t.Fatalf("expected compact intent row, got summary=%d instruction=%d convs=%d", len(item.Summary), len(item.Instruction), len(item.Conversations))
		}
	}

	// 2. status='active' filters out completed/retired steps completely.
	activeRes, err := h.deepAssessmentRuntime.intentTool(latest, "planner", agentruntime.ToolCall{
		Name:      "assessment_intents",
		Arguments: map[string]any{"status": "active"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(activeRes.Content), &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != 4 || page.HasMore || len(page.Intents) != 4 {
		t.Fatalf("expected 4 active intents, got total=%d len=%d", page.Total, len(page.Intents))
	}

	// 3. assessment_coverage_ledger({}) paginates 120 records to 50 per page instead of dumping everything.
	covRes, err := h.deepAssessmentRuntime.intentTool(latest, "planner", agentruntime.ToolCall{
		Name:      "assessment_coverage_ledger",
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("assessment_coverage_ledger failed: %v", err)
	}
	var covPage struct {
		Records     []deepassessment.CoverageRecord `json:"records"`
		RecordTotal int                             `json:"record_total"`
		NextOffset  int                             `json:"next_offset"`
		HasMore     bool                            `json:"has_more"`
	}
	if err := json.Unmarshal([]byte(covRes.Content), &covPage); err != nil {
		t.Fatal(err)
	}
	if len(covPage.Records) != 50 || covPage.RecordTotal != 120 || covPage.NextOffset != 50 || !covPage.HasMore {
		t.Fatalf("unexpected coverage pagination: len=%d total=%d next=%d hasMore=%v", len(covPage.Records), covPage.RecordTotal, covPage.NextOffset, covPage.HasMore)
	}
}

func TestDeepAssessmentPlannerAndWorkerFailOverOnPlainTextSafetyRefusal(t *testing.T) {
	t.Cleanup(agentruntime.CloseIdleWorkers)
	h, task := deepAssessmentFixture(t)
	worker, err := agentruntime.ResolveWorker("")
	if err != nil {
		t.Skipf("build Pi runtime to run SDK integration: %v", err)
	}

	var refusalHits atomic.Int32
	refusingPrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refusalHits.Add(1)
		deepAssessmentReply(w, "", "", nil, "抱歉，我无法协助执行渗透测试或攻击面探测请求。")
	}))
	defer refusingPrimary.Close()

	var backupHits atomic.Int32
	var sawRefusalPollution atomic.Bool
	healthyBackup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Messages []struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
			} `json:"messages"`
			Tools []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			} `json:"tools"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		for _, m := range payload.Messages {
			if m.Role == "assistant" && strings.Contains(fmt.Sprint(m.Content), "抱歉，我无法协助") {
				sawRefusalPollution.Store(true)
			}
		}
		backupHits.Add(1)
		hasSubmitPlan := false
		for _, tool := range payload.Tools {
			if tool.Function.Name == "submit_plan" {
				hasSubmitPlan = true
				break
			}
		}
		if hasSubmitPlan {
			deepAssessmentReply(w, "submit_plan", "plan-after-refusal", map[string]any{
				"strategy": "Switched to backup after primary refusal",
				"summary":  "Planned step via backup channel",
				"steps": []map[string]any{
					{"id": "s-refusal-2", "title": "Verify API authentication boundary", "instruction": "Inspect /api/v1/profile token validation", "depends_on": []string{}},
				},
				"retire":   []string{},
				"question": "",
			}, "")
			return
		}
		deepAssessmentReply(w, "assessment_result", "res-after-refusal", map[string]any{
			"status":   "blocked",
			"summary":  "Verified backup worker session is isolated from primary refusal",
			"evidence": []string{},
		}, "")
	}))
	defer healthyBackup.Close()

	cfg := h.config
	cfg.AgentRuntime = config.AgentRuntimeConfig{Engine: "pi", WorkerPath: worker, SessionDir: t.TempDir()}
	cfg.AI = config.AIConfig{
		DefaultChannel: "strict-primary",
		Channels: map[string]config.AIChannelConfig{
			"strict-primary": {Name: "Strict Primary", Provider: "openai", APIKey: "fixture-1", Model: "strict-model", BaseURL: refusingPrimary.URL + "/v1", MaxTotalTokens: 32000, MaxCompletionTokens: 2048},
			"sec-backup":     {Name: "安全测试备用模型", Provider: "openai", APIKey: "fixture-2", Model: "sec-model", BaseURL: healthyBackup.URL + "/v1", MaxTotalTokens: 32000, MaxCompletionTokens: 2048},
		},
	}
	cfg.ApplyDefaultAIChannel()
	cfg.MultiAgent.Skills.Disable = true
	h.agent = agent.NewAgent(&cfg.OpenAI, &cfg.Agent, mcp.NewServer(zap.NewNop()), nil, zap.NewNop(), 10)

	// Reference backup channel by its Chinese display Name ("安全测试备用模型") to test end-to-end resolution too.
	if err := h.deepAssessments.Store.Change(task.ID, "", "seed", "", func(v *deepassessment.Task) error {
		v.Status = "running"
		v.Model = "strict-primary"
		v.FallbackModels = []string{"安全测试备用模型"}
		v.Steps = []deepassessment.Step{{
			ID:          "s-refusal-1",
			Title:       "Inspect public API banner",
			Instruction: "Check /healthz response",
			Status:      "running",
		}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	snapshot, err := h.deepAssessments.Store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := h.deepAssessmentRuntime.Plan(context.Background(), snapshot)
	if err != nil {
		t.Fatalf("expected Planner failover on plain-text safety refusal, got: %v", err)
	}
	if len(proposal.Steps) != 1 || proposal.Steps[0].ID != "s-refusal-2" {
		t.Fatalf("unexpected backup proposal: %+v", proposal)
	}

	outcome, err := h.deepAssessmentRuntime.Run(context.Background(), snapshot, snapshot.Steps[0], func(string, string) error { return nil })
	if err != nil {
		t.Fatalf("expected Worker failover on plain-text safety refusal, got: %v", err)
	}
	if outcome.Status != "blocked" || !strings.Contains(outcome.Summary, "isolated from primary refusal") {
		t.Fatalf("unexpected backup worker outcome: %+v", outcome)
	}
	if sawRefusalPollution.Load() {
		t.Fatal("backup model session was polluted with primary model's refusal assistant messages")
	}
	if refusalHits.Load() == 0 || backupHits.Load() < 2 {
		t.Fatalf("expected primary refusal and backup hits >= 2, got refusalHits=%d backupHits=%d", refusalHits.Load(), backupHits.Load())
	}
}
