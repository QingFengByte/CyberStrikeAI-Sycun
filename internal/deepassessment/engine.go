package deepassessment

import (
	"context"
	"cyberstrike-ai/internal/config"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

var ErrRetryable = errors.New("temporary model failure")
var ErrBusy = errors.New("assessment execution slots are busy")

type Engine struct {
	schedulerCancel context.CancelFunc
	Store           *Store
	Runtime         Runtime
	mu              sync.Mutex
	active          map[string]context.CancelFunc
	workers         map[string]map[string]context.CancelFunc
	phases          map[string]LivePhase
	closed          bool
	wg              sync.WaitGroup
}

func NewEngine(s *Store, r Runtime) *Engine {
	return &Engine{Store: s, Runtime: r, active: map[string]context.CancelFunc{}, workers: map[string]map[string]context.CancelFunc{}, phases: map[string]LivePhase{}}
}

func (e *Engine) Start(id, executor string, revision int64) error {
	return e.start(id, executor, revision, false)
}

func (e *Engine) start(id, executor string, revision int64, automatic bool) error {
	return e.startWithReopen(id, executor, revision, automatic, false)
}

// Only an explicit user continuation may reopen a stopped assessment.
func (e *Engine) ContinueStopped(id, executor string, revision int64) error {
	return e.startWithReopen(id, executor, revision, false, true)
}

type ReopenInput struct {
	AppendObjective string
	AppendCriteria  string
	Guidance        string
	NewStep         *Step
	AutoStart       bool
}

type RuntimeConfigUpdate struct {
	Concurrency        *int
	Model              *string
	HasFallbackModels  bool
	FallbackModels     []string
	NoiseProfile       *string
	CapabilityPolicy   *string
	NoYieldMinutes     *int
	NoYieldMinSeverity *string
	ProxyMode          *string
	ProxyPolicy        *config.ProxyConfig
}

func isStoppedStatus(status string) bool {
	return status == "cancelled" || status == "stopped_no_yield"
}

// ReopenTask reopens a completed, cancelled, or no-yield-stopped task in place,
// preserving its exploration graph, cold archives, facts, coverage ledger, and Pi sessions.
func (e *Engine) ReopenTask(id, executor string, revision int64, in ReopenInput) error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return fmt.Errorf("task service is shutting down")
	}
	if _, active := e.active[id]; active {
		e.mu.Unlock()
		return ErrBusy
	}
	e.mu.Unlock()

	hasAddition := strings.TrimSpace(in.AppendObjective) != "" || strings.TrimSpace(in.AppendCriteria) != "" ||
		strings.TrimSpace(in.Guidance) != "" || in.NewStep != nil
	var targetRev int64
	err := e.Store.Change(id, "", "reopened", "原地重开测评，保留既有探索图与证据上下文。", func(t *Task) error {
		if t.Archived {
			return fmt.Errorf("请先恢复归档，再重开测评")
		}
		if t.Revision != revision || Active(t.Status) {
			return ErrConflict
		}
		if t.Status == "completed" && !hasAddition {
			return fmt.Errorf("重开已完成测评请补充新目标、新验收条件、补充方向或新增意图")
		}
		if t.Status != "completed" && t.Status != "cancelled" && t.Status != "stopped_no_yield" && t.Status != "paused" && t.Status != "blocked" && t.Status != "waiting_progress" {
			return ErrConflict
		}
		wasInheritedSingle := t.AcceptanceMode != AcceptanceModePerItem && strings.TrimSpace(t.Criteria) == strings.TrimSpace(t.Objective)
		if extraObj := strings.TrimSpace(in.AppendObjective); extraObj != "" {
			t.Objective = strings.TrimSpace(t.Objective) + "\n" + extraObj
			if wasInheritedSingle && strings.TrimSpace(in.AppendCriteria) == "" {
				t.Criteria = t.Objective
			}
		}
		if extraCrit := strings.TrimSpace(in.AppendCriteria); extraCrit != "" {
			t.Criteria = strings.TrimSpace(t.Criteria) + "\n" + extraCrit
			t.AcceptanceMode = AcceptanceModePerItem
		}
		if note := strings.TrimSpace(in.Guidance); note != "" {
			t.Guidance = append(t.Guidance, note)
		}
		if in.NewStep != nil {
			ns := *in.NewStep
			if strings.TrimSpace(ns.ID) == "" {
				ns.ID = fmt.Sprintf("reopen-%d", len(t.Steps)+1)
			}
			if ns.DependsOn == nil {
				ns.DependsOn = []string{}
			}
			if err := ApplyProposal(t, Proposal{
				Strategy: t.Strategy,
				Summary:  "已追加新探索意图，等待调度执行。",
				Steps:    []Step{ns},
				Question: t.Question,
			}); err != nil {
				return err
			}
		}
		if err := t.Validate(); err != nil {
			return err
		}
		accountTime(t)
		t.RunStartedAt = nil
		t.NoYieldBaselineSeconds = t.ActiveSeconds
		t.Status = "paused"
		t.Summary = "已重开并合并补充目标，准备继续探索。"
		t.RestartPending = false
		t.NextWake = nil
		if executor != "" {
			t.ExecutorID = executor
		}
		targetRev = t.Revision + 1
		return nil
	})
	if err != nil {
		return err
	}
	if in.AutoStart {
		return e.Start(id, executor, targetRev)
	}
	return nil
}

// UpdateRuntimeConfig hot-updates concurrency, model/fallback chain, capability policy,
// no-yield stop-loss, and task-scoped proxy settings without interrupting in-flight segments.
func (e *Engine) UpdateRuntimeConfig(id string, revision int64, upd RuntimeConfigUpdate) error {
	return e.Store.Change(id, "", "runtime_config", "热更新测评运行配置。", func(t *Task) error {
		if t.Archived || (revision > 0 && revision != t.Revision) {
			return ErrConflict
		}
		if upd.Concurrency != nil {
			t.Concurrency = *upd.Concurrency
		}
		if upd.Model != nil {
			t.Model = strings.TrimSpace(*upd.Model)
		}
		if upd.HasFallbackModels {
			cleaned := make([]string, 0, len(upd.FallbackModels))
			seen := map[string]bool{}
			for _, m := range upd.FallbackModels {
				m = strings.TrimSpace(m)
				if m != "" && !seen[m] && m != t.Model {
					seen[m] = true
					cleaned = append(cleaned, m)
				}
			}
			t.FallbackModels = cleaned
		}
		if upd.NoiseProfile != nil {
			t.NoiseProfile = strings.TrimSpace(*upd.NoiseProfile)
		}
		if upd.CapabilityPolicy != nil {
			t.CapabilityPolicy = strings.ToLower(strings.TrimSpace(*upd.CapabilityPolicy))
		}
		if upd.NoYieldMinutes != nil {
			prev := t.NoYieldMinutes
			t.NoYieldMinutes = *upd.NoYieldMinutes
			if prev == 0 && t.NoYieldMinutes > 0 {
				live := t.ActiveSeconds
				if t.RunStartedAt != nil {
					if d := int64(time.Since(*t.RunStartedAt).Seconds()); d > 0 {
						live += d
					}
				}
				t.NoYieldBaselineSeconds = live
			}
		}
		if upd.NoYieldMinSeverity != nil {
			t.NoYieldMinSeverity = strings.ToLower(strings.TrimSpace(*upd.NoYieldMinSeverity))
		}
		if upd.ProxyMode != nil {
			mode := strings.ToLower(strings.TrimSpace(*upd.ProxyMode))
			if mode == "inherit" {
				mode = ""
			}
			t.ProxyMode = mode
			if mode == "" || mode == "direct" {
				t.ProxyPolicy = nil
			} else if upd.ProxyPolicy != nil {
				cp := *upd.ProxyPolicy
				cp.Mode = mode
				t.ProxyPolicy = &cp
			}
		} else if upd.ProxyPolicy != nil && (t.ProxyMode == "fixed" || t.ProxyMode == "pool") {
			cp := *upd.ProxyPolicy
			cp.Mode = t.ProxyMode
			t.ProxyPolicy = &cp
		}
		return t.Validate()
	})
}

func (e *Engine) startWithReopen(id, executor string, revision int64, automatic, reopen bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return fmt.Errorf("task service is shutting down")
	}
	if _, ok := e.active[id]; ok {
		return ErrBusy
	}
	if len(e.active) >= 8 {
		return ErrBusy
	}
	current, err := e.Store.Get(id)
	if err != nil {
		return err
	}
	if current.Revision != revision || current.Archived || Active(current.Status) || current.Status == "completed" || isStoppedStatus(current.Status) && !reopen || reopen && !isStoppedStatus(current.Status) {
		return ErrConflict
	}
	if automatic && current.Status != "recovering" && current.Status != "waiting_retry" && current.Status != "waiting_progress" {
		return ErrConflict
	}
	resolved, err := e.Store.ReconcileKnownCalls(id, "")
	if err != nil {
		return err
	}
	unknown, err := e.Store.UncertainSteps(id)
	if err != nil {
		return err
	}
	kind, message := "started", "开始/继续任务"
	if reopen {
		kind = "reopened"
		message = "用户继续已停止的测评，保留原进度与会话。"
	}
	waitingForAnswer := false
	err = e.Store.Change(id, "", kind, message, func(t *Task) error {
		if t.Archived {
			return fmt.Errorf("请先恢复归档，再开始任务")
		}
		if t.Revision != revision || Active(t.Status) || t.Status == "completed" || isStoppedStatus(t.Status) && !reopen || reopen && !isStoppedStatus(t.Status) {
			return ErrConflict
		}
		if automatic && t.Status != "recovering" && t.Status != "waiting_retry" && t.Status != "waiting_progress" {
			return ErrConflict
		}
		if len(unknown) > 0 {
			return fmt.Errorf("仍有结果不明的工具调用，请先查看待核对步骤和回执")
		}
		repairedStep := false
		for i := range t.Steps {
			step := &t.Steps[i]
			if reopen && step.Status == "reconciled" {
				repairedStep = true
				step.Status = "pending"
				if step.UserPaused {
					step.Status = "paused"
				}
			}
			if step.Status == "uncertain" && resolved[step.ID] && !unknown[step.ID] {
				step.Status = "pending"
				if step.UserPaused {
					step.Status = "paused"
				}
				repairedStep = true
			}
		}
		for _, step := range t.Steps {
			if step.Status == "cleanup_unconfirmed" || step.Status == "uncertain" {
				return fmt.Errorf("请先确认未停止的执行已结束，再明确重试该步骤")
			}
		}
		if t.Question != "" {
			if reopen {
				t.Status = "waiting_input"
				t.ExecutorID = executor
				t.RestartPending = false
				t.NextWake = nil
				waitingForAnswer = true
				return nil
			}
			return fmt.Errorf("answer the pending question before continuing")
		}
		if t.Status != "waiting_retry" && t.Status != "recovering" {
			t.RetryCount = 0
		}
		t.Status = "running"
		if repairedStep {
			t.Summary = "已核对已结束的工具回执，正从原会话继续。"
		}
		t.ExecutorID = executor
		now := time.Now().UTC()
		t.RunStartedAt = &now
		if reopen {
			t.NoYieldBaselineSeconds = t.ActiveSeconds
		}
		t.RestartPending = false
		t.NextWake = nil
		return nil
	})
	if err != nil {
		return err
	}
	if waitingForAnswer {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.active[id] = cancel
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer cancel()
		defer func() { e.mu.Lock(); delete(e.active, id); delete(e.workers, id); delete(e.phases, id); e.mu.Unlock() }()
		e.run(ctx, id)
	}()
	return nil
}

func (e *Engine) Stop(id string, revision int64, cancelTask bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	cancel, running := e.active[id]
	err := e.Store.Change(id, "", "stop_requested", "停止派发新步骤，等待执行资源收尾。", func(t *Task) error {
		if t.Archived || revision > t.Revision || t.Status == "completed" || t.Status == "cancelled" || t.Status == "cancelling" && !cancelTask {
			return ErrConflict
		}
		t.RestartPending = false
		t.NextWake = nil
		if cancelTask {
			t.Status = "cancelled"
			if running {
				t.Status = "cancelling"
			}
		} else {
			t.Status = "paused"
			if running {
				t.Status = "pausing"
			}
		}
		return nil
	})
	if err == nil && cancel != nil {
		cancel()
	}
	return err
}

func (e *Engine) Close() {
	e.mu.Lock()
	e.closed = true
	if e.schedulerCancel != nil {
		e.schedulerCancel()
	}
	for id, cancel := range e.active {
		_ = e.Store.Change(id, "", "shutdown", "服务关闭，保存进度并停止执行。", func(t *Task) error {
			if t.Status == "running" {
				t.Status = "pausing"
				t.RestartPending = t.AutoResume
			}
			return nil
		})
		cancel()
	}
	e.mu.Unlock()
	e.wg.Wait()
}

func (e *Engine) Delete(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.active[id]; ok {
		return ErrConflict
	}
	return e.Store.Delete(id)
}

// Archiving never stops active work or deletes evidence. Restoring only returns
// the record to the list; it does not opt it back into automatic scheduling.
func (e *Engine) SetArchived(id string, revision int64, archived bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, running := e.active[id]; running {
		return ErrBusy
	}
	kind, message := "archived", "已归档，保留所有进度与证据。"
	if !archived {
		kind, message = "restored", "已恢复到列表，等待手动开始。"
	}
	return e.Store.Change(id, "", kind, message, func(t *Task) error {
		if t.Revision != revision || Active(t.Status) || t.Archived == archived {
			return ErrConflict
		}
		if archived {
			for _, step := range t.Steps {
				if step.Status == "running" || step.Status == "pausing" || step.Status == "uncertain" || step.Status == "cleanup_unconfirmed" {
					return fmt.Errorf("请先核对执行结果并确认资源已停止，再归档")
				}
			}
			now := time.Now().UTC()
			t.ArchivedAt = &now
			if t.Status != "draft" && t.Status != "completed" && t.Status != "cancelled" && t.Status != "stopped_no_yield" {
				t.Status = "paused"
				if t.Question != "" {
					t.Status = "waiting_input"
				}
			}
		} else {
			t.ArchivedAt = nil
		}
		t.Archived = archived
		t.RestartPending = false
		t.NextWake = nil
		return nil
	})
}

type result struct {
	changeVersion int64
	kind, id      string
	proposal      Proposal
	outcome       Outcome
	verdict       Verdict
	err           error
	guidance      int
	revision      int64
}

func (e *Engine) run(parent context.Context, id string) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	results := make(chan result, 8)
	var jobs sync.WaitGroup
	defer func() {
		cancel()
		jobs.Wait()
		unknown, unknownErr := e.Store.UncertainSteps(id)
		_ = e.Store.Change(id, "", "settled", "本轮调度结束，进度已保存。", func(t *Task) error {
			accountTime(t)
			for i := range t.Steps {
				if t.Steps[i].Status == "running" {
					t.Steps[i].Status = "pending"
				}
			}
			switch t.Status {
			case "cancelling":
				t.Status = "cancelled"
			case "pausing":
				t.Status = "paused"
				if t.RestartPending {
					t.Status = "recovering"
				}
			case "running":
				t.Status = "paused"
			}
			for i := range t.Steps {
				if unknown[t.Steps[i].ID] {
					t.Steps[i].Status = "uncertain"
				}
			}
			if (unknownErr != nil || len(unknown) > 0) && t.Status != "cancelled" {
				t.Status = "needs_review"
				t.Summary = "工具调用结果尚未确认，进度已保存，请核对回执。"
			}
			return nil
		})
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	workers := map[string]bool{}
	planning, reviewing, decomposing, needPlan := false, false, false, true
	decomposer, hasDecomposer := e.Runtime.(GoalDecomposer)
	assetSyncer, hasAssetSyncer := e.Runtime.(AssetSynchronizer)
	lastChange, changeErr := e.Store.ChangeVersion(id)
	if changeErr != nil {
		return
	}
	noProgress := 0
	var retryAfter time.Time
	waitForProgress := func(message string) {
		_ = e.Store.Change(id, "", "waiting_progress", message, func(t *Task) error {
			if t.Status != "running" {
				return ErrConflict
			}
			t.Status = "waiting_progress"
			t.Summary = Clip(message, 12000)
			t.NextWake = nil
			return nil
		})
	}
	lastGuidance := 0
	stop := func(status, message string) {
		_ = e.Store.Change(id, "", status, message, func(t *Task) error {
			if t.Status == "running" {
				t.Status = status
				t.Summary = Clip(message, 12000)
			}
			return nil
		})
	}
	launch := func(fn func() result) {
		jobs.Add(1)
		go func() {
			defer jobs.Done()
			r := fn()
			select {
			case results <- r:
			case <-ctx.Done():
			}
		}()
	}
	for {
		t, err := e.Store.Get(id)
		if err != nil {
			return
		}
		if len(t.Guidance) > lastGuidance {
			lastGuidance = len(t.Guidance)
			needPlan = true
		}
		if ctx.Err() != nil || t.Status != "running" {
			return
		}
		if t.NoYieldMinutes > 0 && len(workers) == 0 && !planning && !reviewing && !decomposing {
			stoppedNoYield, checkErr := e.Store.CheckAndApplyNoYieldStop(id)
			if checkErr == nil && stoppedNoYield {
				return
			}
		}
		if hasAssetSyncer && !planning && !reviewing && !decomposing {
			if err := assetSyncer.SyncAssets(t); err != nil {
				stop("blocked", err.Error())
				return
			}
		}
		// A durable revision coalesces graph changes between ticks, including
		// changes committed while a planner or worker is still running.
		change, err := e.Store.ChangeVersion(id)
		if err != nil {
			stop("blocked", err.Error())
			return
		}
		if change != lastChange {
			lastChange = change
			needPlan = true
		}
		now := time.Now().UTC()
		inRetryCooldown := !retryAfter.IsZero() && now.Before(retryAfter)
		if !retryAfter.IsZero() && !inRetryCooldown {
			retryAfter = time.Time{}
		}
		if inRetryCooldown && len(workers) == 0 && !planning && !reviewing && !decomposing {
			wake := retryAfter
			_ = e.Store.Change(id, "", "waiting_retry", "活跃步骤已安全收尾，等待重试窗口。", func(current *Task) error {
				if current.Status != "running" || ctx.Err() != nil {
					return ErrConflict
				}
				current.Status = "waiting_retry"
				current.NextWake = &wake
				return nil
			})
			return
		}
		// A worker completion makes dependent work runnable immediately, even
		// while another worker or the planner is still waiting for a model.
		if !inRetryCooldown {
			for _, step := range t.Queue() {
				if len(workers) >= t.Concurrency {
					break
				}
				if workers[step.ID] || !t.Ready(step) {
					continue
				}
				workerCtx, workerCancel := context.WithCancel(ctx)
				e.mu.Lock()
				err = e.Store.Change(id, step.ID, "step_started", step.Title, func(current *Task) error {
					s := current.Step(step.ID)
					if current.Status != "running" || ctx.Err() != nil || s == nil || !current.Ready(*s) {
						return ErrConflict
					}
					s.Status = "running"
					s.Attempts++
					return nil
				})
				if err == nil {
					if e.workers[id] == nil {
						e.workers[id] = map[string]context.CancelFunc{}
					}
					e.workers[id][step.ID] = workerCancel
				}
				e.mu.Unlock()
				if err != nil {
					workerCancel()
					stop("blocked", err.Error())
					return
				}
				workers[step.ID] = true
				launch(func() result {
					defer workerCancel()
					defer func() { e.mu.Lock(); delete(e.workers[id], step.ID); e.mu.Unlock() }()
					out, runErr := e.Runtime.Run(workerCtx, t, step, func(conversation, summary string) error {
						return e.Store.Change(id, step.ID, "checkpoint", summary, func(current *Task) error {
							s := current.Step(step.ID)
							if s == nil || (s.Status != "running" && !(s.Status == "pausing" && s.UserPaused)) {
								return ErrConflict
							}
							if conversation != "" {
								if s.ConversationID != conversation {
									s.Conversations = append(s.Conversations, conversation)
								}
								s.ConversationID = conversation
							}
							if summary != "" {
								s.Summary = Clip(summary, 12000)
							}
							return nil
						})
					})
					// Persist observations even if a pause wins the scheduling race.
					resultMessage := out.Summary
					if runErr != nil {
						resultMessage = runErr.Error()
					}
					userPausedResult := false
					persistErr := e.Store.Change(id, step.ID, "step_result", resultMessage, func(current *Task) error {
						s := current.Step(step.ID)
						if s == nil || (s.Status != "running" && !(s.Status == "pausing" && s.UserPaused)) {
							return ErrConflict
						}
						userPausedResult = s.UserPaused
						if len(out.Evidence) > 0 {
							s.Evidence = out.Evidence
						}
						if out.ConversationID != "" {
							s.ConversationID = out.ConversationID
						}
						if out.Summary != "" {
							s.Summary = Clip(out.Summary, 16000)
						}
						if out.Status == "cleanup_unconfirmed" {
							s.Status = "cleanup_unconfirmed"
							if runErr != nil {
								s.Summary = runErr.Error()
							}
						} else if out.Status == "completed" && out.Summary != "" && runErr == nil && workerCtx.Err() == nil && !s.UserPaused {
							s.Status = "completed"
						} else if s.UserPaused {
							s.Status = "paused"
						} else if ctx.Err() != nil {
							s.Status = "pending"
						} else if errors.Is(runErr, ErrRetryable) {
							s.Status = "pending"
						} else if runErr != nil {
							s.Status = "failed"
							s.Summary = Clip(runErr.Error(), 16000)
						} else if out.Status == "yielded" {
							if out.Progress == s.LastProgress {
								s.StalledSegments++
							} else {
								s.StalledSegments = 0
							}
							s.LastProgress = out.Progress
							s.Status = "pending"
							if s.StalledSegments >= 3 {
								s.Status = "blocked"
								s.Summary += "\n连续分段没有新增证据，等待规划器换路。"
							}
						} else if (out.Status == "completed" || out.Status == "blocked") && out.Summary != "" {
							s.Status = out.Status
						} else {
							s.Status = "failed"
							s.Summary = "执行未提交有效结果。"
						}
						return nil
					})
					if persistErr == nil && !userPausedResult && errors.Is(runErr, ErrRetryable) {
						persistErr = runErr
					}
					if persistErr == nil && out.Status == "completed" {
						if latest, getErr := e.Store.Get(id); getErr == nil {
							_, _ = e.Store.SyncInheritedAcceptance(latest)
						}
					}
					return result{kind: "worker", id: step.ID, err: persistErr}
				})
			}
		}
		if !inRetryCooldown && needPlan && !planning && !reviewing && !decomposing {
			if hasDecomposer && t.DecomposeGoals && !t.GoalsDecomposed && len(t.Steps) == 0 {
				snapshot, err := e.Store.Get(id)
				if err != nil {
					return
				}
				decomposing = true
				e.setPhase(id, "planning", true)
				launch(func() result {
					defer e.setPhase(id, "planning", false)
					q, err := decomposer.Decompose(ctx, snapshot)
					return result{kind: "decompose", proposal: Proposal{Question: q}, err: err}
				})
			} else {
				err = e.Store.Change(id, "", "planning", "根据最新结果更新计划。", func(current *Task) error {
					if current.Status != "running" {
						return ErrConflict
					}
					if current.RetryCount == 0 || current.Rounds == 0 {
						current.Rounds++
					}
					return nil
				})
				if err != nil {
					return
				}
				snapshot, err := e.Store.Get(id)
				if err != nil {
					return
				}
				planning = true
				e.setPhase(id, "planning", true)
				needPlan = false
				launch(func() result {
					defer e.setPhase(id, "planning", false)
					p, err := e.Runtime.Plan(ctx, snapshot)
					return result{kind: "plan", proposal: p, err: err, guidance: len(snapshot.Guidance), revision: snapshot.Revision, changeVersion: change}
				})
			}
		}
		if !inRetryCooldown && len(workers) == 0 && !planning && !reviewing && !decomposing && !needPlan {
			if t.Question != "" {
				stop("waiting_input", t.Question)
				return
			}
			ready := false
			for _, s := range t.Steps {
				ready = ready || t.Ready(s)
			}
			if ready {
				continue
			}
			if len(t.Steps) == 0 {
				waitForProgress("当前没有可执行的新方向，已保留探索图，稍后重新评估；也可补充线索。")
				return
			}
			for _, s := range t.Steps {
				if s.Status != "completed" && s.Status != "retired" {
					msg := t.StallDiagnostic().Summary
					if strings.TrimSpace(msg) == "" {
						msg = "仍有受阻方向或依赖缺口，待补充线索或调整意图状态后继续。"
					}
					waitForProgress(msg)
					return
				}
			}
			reviewing = true
			e.setPhase(id, "reviewing", true)
			launch(func() result {
				defer e.setPhase(id, "reviewing", false)
				v, err := e.Runtime.Review(ctx, t)
				return result{kind: "review", verdict: v, err: err, guidance: len(t.Guidance), changeVersion: change}
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			continue
		case r := <-results:
			if errors.Is(r.err, ErrRetryable) {
				switch r.kind {
				case "worker":
					delete(workers, r.id)
					needPlan = true
				case "decompose":
					decomposing = false
					needPlan = true
				case "plan":
					planning = false
					needPlan = true
				case "review":
					reviewing = false
				}
				idle := len(workers) == 0 && !planning && !reviewing && !decomposing
				var retryWake time.Time
				_ = e.Store.Change(id, "", "retry_scheduled", r.err.Error(), func(t *Task) error {
					if t.Status != "running" || ctx.Err() != nil {
						return ErrConflict
					}
					t.RetryCount++
					wake := time.Now().UTC().Add(time.Duration(min(t.RetryCount, 5)) * 30 * time.Second)
					retryWake = wake
					if idle {
						t.Status = "waiting_retry"
						t.NextWake = &wake
					}
					return nil
				})
				if idle {
					return
				}
				if retryWake.After(retryAfter) {
					retryAfter = retryWake
				}
				continue
			}
			switch r.kind {
			case "worker":
				delete(workers, r.id)
				needPlan = true
				if r.err != nil {
					stop("blocked", "保存执行结果失败: "+r.err.Error())
					return
				}
			case "decompose":
				decomposing = false
				if r.err != nil {
					// Shutdown and explicit cancellation already changed the task
					// status. Marking the task blocked would hide that and keep a
					// resume from retrying decomposition cleanly.
					if ctx.Err() != nil || errors.Is(r.err, context.Canceled) {
						return
					}
					stop("blocked", "目标拆解失败: "+r.err.Error())
					return
				}
				q := strings.TrimSpace(r.proposal.Question)
				kind, msg := "goals_decomposed", "已完成验收子目标与任务操作边界拆解。"
				if q != "" {
					kind, msg = "waiting_input", q
				}
				if err = e.Store.Change(id, "", kind, msg, func(current *Task) error {
					if current.Status != "running" {
						return ErrConflict
					}
					current.RetryCount = 0
					current.GoalsDecomposed = true
					if q != "" {
						current.Question = q
						current.Status = "waiting_input"
						current.Summary = Clip(q, 12000)
					}
					return nil
				}); err != nil {
					return
				}
				if q != "" {
					return
				}
				needPlan = true
			case "plan":
				planning = false
				if r.err != nil {
					stop("blocked", "规划失败: "+r.err.Error())
					return
				}
				err = e.Store.ChangeAtVersion(id, "", "plan_updated", r.proposal.Summary, r.changeVersion, func(current *Task) error {
					if current.Status != "running" || len(current.Guidance) != r.guidance {
						return ErrConflict
					}
					current.RetryCount = 0
					current.PlannedGraphVersion = r.changeVersion
					err := ApplyProposal(current, r.proposal)
					if err != nil && current.Revision != r.revision {
						return ErrConflict
					}
					return err
				})
				if err == ErrConflict {
					needPlan = true
					continue
				}
				if err != nil {
					stop("blocked", "计划无效: "+err.Error())
					return
				}
				// Keep a replan requested by a completion during this model call.
				if len(r.proposal.Steps) > 0 {
					noProgress = 0
				}
			case "review":
				reviewing = false
				if r.err != nil {
					stop("blocked", "验收失败: "+r.err.Error())
					return
				}
				current, err := e.Store.Get(id)
				if err != nil {
					return
				}
				latestChange, err := e.Store.ChangeVersion(id)
				if err != nil {
					stop("blocked", err.Error())
					return
				}
				if len(current.Guidance) != r.guidance || latestChange != r.changeVersion {
					needPlan = true
					continue
				}
				gate, missErr := e.Store.AcceptanceGate(current)
				if missErr != nil {
					stop("blocked", missErr.Error())
					return
				}
				if gate.Blocking && strings.TrimSpace(r.verdict.Missing) == "" {
					r.verdict.Missing = gate.Reason
				}
				if AcceptVerdict(current, r.verdict) && !gate.Blocking {
					err = e.Store.CompleteAtGate(id, r.changeVersion, current.Revision, r.verdict.Summary, gate)
					if err == ErrConflict {
						needPlan = true
						continue
					}
					if err != nil {
						stop("blocked", err.Error())
						return
					}
					return
				}
				noProgress++
				if noProgress >= 2 {
					waitForProgress("验收仍有缺口，已保存证据，稍后继续评估: " + r.verdict.Missing)
					return
				}
				if err = e.Store.Change(id, "", "review_gap", r.verdict.Missing, func(latest *Task) error {
					latest.Summary = "验收缺口: " + Clip(r.verdict.Missing, 12000)
					return nil
				}); err != nil {
					return
				}
				needPlan = true
			}
		}
	}
}

// StartRecovery runs only the service's durable resume queue. It never starts drafts.
func (e *Engine) StartRecovery() {
	e.mu.Lock()
	if e.schedulerCancel != nil || e.closed {
		e.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.schedulerCancel = cancel
	e.wg.Add(1)
	e.mu.Unlock()
	go func() {
		defer e.wg.Done()
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			tasks, err := e.Store.List("", "all", "recovering", "", 100, 0)
			if err != nil {
				continue
			}
			waiting, err := e.Store.List("", "all", "waiting_retry", "", 100, 0)
			if err == nil {
				tasks = append(tasks, waiting...)
				more, err := e.Store.List("", "all", "waiting_progress", "", 100, 0)
				if err == nil {
					tasks = append(tasks, more...)
				}
			}
			for _, row := range tasks {
				if ctx.Err() != nil {
					return
				}
				t, err := e.Store.Get(row.ID)
				if err != nil {
					continue
				}
				changed := false
				if t.Status == "waiting_progress" {
					version, err := e.Store.ChangeVersion(t.ID)
					changed = err == nil && version > t.PlannedGraphVersion
					if !changed {
						continue
					}
				}
				if !changed && t.NextWake != nil && time.Now().Before(*t.NextWake) {
					continue
				}
				if err = e.start(t.ID, t.ExecutorID, t.Revision, true); err != nil && !errors.Is(err, ErrConflict) && !errors.Is(err, ErrBusy) {
					if ctx.Err() != nil {
						return
					}
					_ = e.Store.Change(t.ID, "", "recovery_wait", err.Error(), func(current *Task) error {
						if current.Status == "recovering" || current.Status == "waiting_retry" || current.Status == "waiting_progress" {
							current.Status = "paused"
							current.Summary = err.Error()
						}
						return nil
					})
				}
			}
		}
	}()
}
