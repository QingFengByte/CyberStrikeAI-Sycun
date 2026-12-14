package deepassessment

import (
	"context"
	"strings"
	"testing"
)

func TestApplyProposalRebindAndRetiredDependencyGuards(t *testing.T) {
	base := Task{
		Steps: []Step{
			{ID: "s94", Title: "probe a", Instruction: "probe a", Status: "blocked", Attempts: 3},
			{ID: "s95", Title: "probe b", Instruction: "probe b", Status: "completed", Attempts: 1, Summary: "ok", ConversationID: "c95"},
			{ID: "s97", Title: "probe c", Instruction: "probe c", Status: "completed", Attempts: 1, Summary: "ok", ConversationID: "c97"},
			{ID: "s99", Title: "consolidate", Instruction: "consolidate findings", Status: "pending", DependsOn: []string{"s94", "s95", "s97"}},
			{ID: "s100", Title: "draft", Instruction: "draft summary", Status: "pending", DependsOn: []string{"s99"}},
		},
	}

	// Retiring s94 without rebinding or retiring s99 must be rejected so s99 is not orphaned.
	{
		cp := base
		cp.Steps = append([]Step(nil), base.Steps...)
		err := ApplyProposal(&cp, Proposal{Retire: []string{"s94"}})
		if err == nil || !strings.Contains(err.Error(), "s99") {
			t.Fatalf("expected orphan pending dependency error, got %v", err)
		}
	}

	// Rebinding s99 to completed prerequisites while retiring s94 succeeds and makes s99 Ready.
	{
		cp := base
		cp.Steps = append([]Step(nil), base.Steps...)
		err := ApplyProposal(&cp, Proposal{
			Strategy: "unblock chain",
			Summary:  "s94 fact already persisted; rebind s99",
			Rebind:   []StepRebind{{ID: "s99", DependsOn: []string{"s95", "s97"}}},
			Retire:   []string{"s94"},
		})
		if err != nil {
			t.Fatalf("unexpected rebind error: %v", err)
		}
		if cp.Step("s94").Status != "retired" {
			t.Fatalf("expected s94 retired, got %s", cp.Step("s94").Status)
		}
		if !cp.Ready(*cp.Step("s99")) {
			t.Fatalf("expected s99 to become Ready after rebind, deps=%v", cp.Step("s99").DependsOn)
		}
	}

	// Rebinding onto a retired step or creating a cycle must fail.
	for name, p := range map[string]Proposal{
		"depend-on-retired": {
			Rebind: []StepRebind{{ID: "s99", DependsOn: []string{"s94"}}},
			Retire: []string{"s94"},
		},
		"cycle-via-rebind": {
			Rebind: []StepRebind{{ID: "s99", DependsOn: []string{"s100"}}},
		},
		"rebind-completed": {
			Rebind: []StepRebind{{ID: "s95", DependsOn: []string{}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			cp := base
			cp.Steps = append([]Step(nil), base.Steps...)
			if err := ApplyProposal(&cp, p); err == nil {
				t.Fatalf("expected %s to fail", name)
			}
		})
	}
}

func TestStallDiagnosticAndOneClickResolveDeadlockResumesChain(t *testing.T) {
	s, task := fixture(t)
	if err := s.Change(task.ID, "", "seed", "", func(v *Task) error {
		v.Status = "waiting_progress"
		v.Steps = []Step{
			{ID: "s94", Title: "blocked parent", Instruction: "step 94", Status: "blocked", Attempts: 3, Summary: "fact saved then stalled"},
			{ID: "s95", Title: "done b", Instruction: "step 95", Status: "completed", Attempts: 1, Summary: "ok", ConversationID: "c95"},
			{ID: "s97", Title: "done c", Instruction: "step 97", Status: "completed", Attempts: 1, Summary: "ok", ConversationID: "c97"},
			{ID: "s99", Title: "merge", Instruction: "step 99", Status: "pending", DependsOn: []string{"s94", "s95", "s97"}},
			{ID: "s100", Title: "verify", Instruction: "step 100", Status: "pending", DependsOn: []string{"s99"}},
			{ID: "s101", Title: "closeout", Instruction: "step 101", Status: "pending", DependsOn: []string{"s100"}},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	snap, err := s.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	diag := snap.StallDiagnostic()
	if !diag.CanAutoResolve || len(diag.DeadlockedPending) != 3 || len(diag.BlockedIDs) != 1 || !strings.Contains(diag.Summary, "s99") {
		t.Fatalf("unexpected stall diagnostic: %+v", diag)
	}

	engine := NewEngine(s, fakeRuntime{
		plan: func(context.Context, *Task) (Proposal, error) {
			return Proposal{Strategy: "finish chain", Summary: "let ready chain execute"}, nil
		},
		run: successful,
		review: func(_ context.Context, cur *Task) (Verdict, error) {
			return Verdict{Complete: true, Summary: "serial chain completed after deadlock resolution", Evidence: []string{"s95", "s97", "s99", "s100", "s101"}}, nil
		},
	})
	t.Cleanup(engine.Close)

	rebound, retired, err := engine.ResolveDeadlock(task.ID, task.OwnerID, snap.Revision, true)
	if err != nil {
		t.Fatalf("ResolveDeadlock failed: %v", err)
	}
	if len(rebound) != 1 || rebound[0] != "s99" || len(retired) != 1 || retired[0] != "s94" {
		t.Fatalf("unexpected resolve result: rebound=%v retired=%v", rebound, retired)
	}
	done := await(t, s, task.ID, func(cur *Task) bool { return cur.Status == "completed" })
	if done.Step("s94").Status != "retired" || done.Step("s101").Status != "completed" {
		t.Fatalf("expected s94 retired and s101 completed, got steps=%+v", done.Steps)
	}
}
