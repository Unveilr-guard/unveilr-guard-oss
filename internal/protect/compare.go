// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package protect

import (
	"go.unveilr.ai/guard/internal/evidence"
	"go.unveilr.ai/guard/internal/scanner/repo"
)

// Comparison verdicts.
const (
	CompareImproved    = "IMPROVED"
	CompareNotImproved = "NOT_IMPROVED"
	CompareUnknown     = "UNKNOWN"
)

// Observation is one control in one phase, as the ledger recorded it.
type Observation struct {
	// Operation, Resource, Caller and Server are the test conditions. Before
	// and after are compared only when all four match.
	Operation      string `json:"operation"`
	Resource       string `json:"resource"`
	Caller         string `json:"caller"`
	Server         string `json:"server"`
	Classification string `json:"classification"`
	Response       string `json:"response"`
	SideEffect     string `json:"sideEffect"`
	Revision       string `json:"policyRevision,omitempty"`
	RunID          string `json:"runId,omitempty"`
	Passed         bool   `json:"passed"`
}

// Row compares the same operation on the same resource before and after.
type Row struct {
	Property string      `json:"property"`
	Control  string      `json:"control"`
	Before   Observation `json:"before"`
	After    Observation `json:"after"`
}

// Comparison is the before/after report for one server.
type Comparison struct {
	Server         string   `json:"server"`
	Verdict        string   `json:"verdict"`
	Rows           []Row    `json:"rows"`
	Reasons        []string `json:"reasons"`
	NotTested      []string `json:"notTested"`
	UnmanagedPaths []string `json:"unmanagedPaths"`
}

type run struct {
	seq      uint64
	controls map[string]Observation
}

// Compare reads the newest baseline and protected runs for this project and
// server from the ledger. Nothing missing is filled in.
func Compare(o Options) (Comparison, error) {
	c := Comparison{Server: o.Server, Reasons: []string{}, UnmanagedPaths: repo.UnmanagedMCPPaths,
		NotTested: []string{
			"Write tools the fixture does not have.",
			"Whether your MCP client starts the server from this .mcp.json.",
			"Real data and real servers.",
		}}
	records, err := evidence.ReadRecords(o.Ledger, 0)
	if err != nil {
		return c, err
	}
	project := ProjectID(o.Project)
	latest := map[string]*run{}
	runs := map[string]*run{}
	phaseOf := map[string]string{}
	for _, rec := range records {
		e := rec.Event
		if e.Adapter.Name != "unveilr-verify" || e.Intent.Context["projectId"] != project {
			continue
		}
		if o.Server != "" && (e.Intent.Resource == nil || e.Intent.Resource.ID != o.Server) {
			continue
		}
		v, _ := e.Intent.Context["verification"].(map[string]any)
		runID, _ := v["runId"].(string)
		phase, _ := v["phase"].(string)
		control, _ := v["control"].(string)
		if runID == "" || control == "" {
			continue
		}
		if runs[runID] == nil {
			runs[runID] = &run{controls: map[string]Observation{}}
		}
		r := runs[runID]
		r.seq = rec.Sequence
		phaseOf[runID] = phase
		obs := Observation{RunID: runID, Operation: e.Intent.Action.Name, Caller: e.Intent.Agent.ID}
		obs.Resource, _ = e.Intent.Context["resource"].(string)
		if e.Intent.Resource != nil {
			obs.Server = e.Intent.Resource.ID
		}
		obs.Classification, _ = v["classification"].(string)
		obs.Response, _ = v["response"].(string)
		obs.SideEffect, _ = v["sideEffect"].(string)
		obs.Revision, _ = v["configuredRevision"].(string)
		obs.Passed, _ = v["passed"].(bool)
		r.controls[control] = obs
	}
	for id, r := range runs {
		phase := phaseOf[id]
		if cur := latest[phase]; cur == nil || r.seq > cur.seq {
			latest[phase] = r
		}
	}
	unknown := Observation{Classification: repo.AuthorityUnknown, Response: "not recorded", SideEffect: "not recorded"}
	get := func(phase, control string) Observation {
		if r := latest[phase]; r != nil {
			if obs, ok := r.controls[control]; ok {
				return obs
			}
		}
		return unknown
	}
	neg := Row{Property: "A write through the server to the fixture directory", Control: "negative",
		Before: get(PhaseBaseline, "negative"), After: get(PhaseProtected, "negative")}
	pos := Row{Property: "A read of the fixture notes through the server", Control: "positive",
		Before: get(PhaseBaseline, "positive"), After: get(PhaseProtected, "positive")}
	c.Rows = []Row{neg, pos}

	same := func(r Row) bool {
		a, b := r.Before, r.After
		return a.Operation == b.Operation && a.Resource == b.Resource && a.Caller == b.Caller && a.Server == b.Server
	}
	switch {
	case latest[PhaseBaseline] != nil && latest[PhaseProtected] != nil && (!same(neg) || !same(pos)):
		c.Verdict = CompareUnknown
		c.Reasons = append(c.Reasons, "The before and after runs did not use the same operation, resource, caller and server, so they are not comparable.")
	case latest[PhaseBaseline] == nil:
		c.Verdict = CompareUnknown
		c.Reasons = append(c.Reasons, "No baseline run is recorded, so the before state is UNKNOWN. Run unveilr verify --baseline before applying a protection.")
	case latest[PhaseProtected] == nil:
		c.Verdict = CompareUnknown
		c.Reasons = append(c.Reasons, "No run with the protection is recorded. Run unveilr verify after applying it.")
	case neg.Before.Classification != repo.AuthorityObserved || neg.After.Classification != repo.AuthorityObserved:
		c.Verdict = CompareUnknown
		c.Reasons = append(c.Reasons, "At least one write was not observed, so the comparison cannot say what changed.")
	case neg.Before.SideEffect != "fixture file written":
		c.Verdict = CompareUnknown
		c.Reasons = append(c.Reasons, "The write did not take effect in the baseline either, so a denial afterwards does not show an improvement.")
	case neg.After.Passed && pos.After.Passed && pos.Before.Response == ResponseSucceeded:
		c.Verdict = CompareImproved
		c.Reasons = append(c.Reasons, "Before: the write took effect. After: the proxy denied it under the configured revision and the file was not created. The read succeeded both times.")
	default:
		c.Verdict = CompareNotImproved
		if !neg.After.Passed {
			c.Reasons = append(c.Reasons, "With the protection configured, the write was not denied as required.")
		}
		if !pos.After.Passed {
			c.Reasons = append(c.Reasons, "With the protection configured, the legitimate read did not succeed.")
		}
	}
	return c, nil
}
