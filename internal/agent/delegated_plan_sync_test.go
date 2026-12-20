package agent

import (
	"testing"
)

func TestDelegatedCompletedTaskSettlesParentPlanBeforeFinish(t *testing.T) {
	parent := &Agent{state: NewScanState()}
	parent.state.Plan = NewPlan()
	parent.state.PlanBuilt = true
	parent.state.Plan.add(&Task{
		ID:     "content-discovery",
		Title:  "Discover content",
		Status: TaskActive,
		Origin: "auto",
	})

	child := &Agent{state: NewScanState()}
	child.state.DelegatedAgent = true
	built, err := child.buildPlanTool(map[string]string{
		"tasks": `[{"id":"content-discovery","title":"Discover content","phase":2}]`,
	})
	if err != nil || built.Error != "" {
		t.Fatalf("build_plan = (%+v, %v)", built, err)
	}
	updated, err := child.updatePlanTool(map[string]string{
		"task_id": "content-discovery",
		"status":  "completed",
	})
	if err != nil || updated.Error != "" {
		t.Fatalf("update_plan = (%+v, %v)", updated, err)
	}
	if gate := planFinishGate(child.state, 15); gate.Block {
		t.Fatalf("first delegated finish gate after update_plan was rejected: %s", gate.BlockReason)
	}

	if gate := planFinishGate(parent.state, 15); !gate.Block {
		t.Fatal("parent plan should remain open until delegated completion is collected")
	}
	parent.collectDelegatedPlanCompletions(child)
	parent.applyDelegatedPlanCompletions()
	if got := parent.state.Plan.Get("content-discovery").Status; got != TaskCompleted {
		t.Fatalf("parent task status = %q, want completed", got)
	}
	if gate := planFinishGate(parent.state, 15); gate.Block {
		t.Fatalf("first finish gate after delegated completion was rejected: %s", gate.BlockReason)
	}

}
