// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package harness

import (
	"encoding/json"
	"sort"
	"strings"

	"go.unveilr.ai/guard/internal/scanner/repo"
)

// Status is what is actually in place at one boundary on this machine.
type Status string

const (
	// An Unveilr hook blocks before the action, fails closed, and sits in
	// managed configuration the agent's user cannot change.
	StatusEnforced Status = "ENFORCED"
	// An Unveilr hook blocks before the action, and something listed in the
	// reasons can still let the action through.
	StatusIntercepted Status = "INTERCEPTED"
	// An Unveilr hook is present, and whether it runs depends on state this
	// scan cannot see, such as a trust decision recorded inside the harness.
	StatusValidationRequired Status = "VALIDATION_REQUIRED"
	// The harness offers a way to act here, and no Unveilr hook uses it.
	StatusNotConfigured Status = "NOT_CONFIGURED"
	// The harness offers no way for Unveilr to act here.
	StatusUnsupported Status = "UNSUPPORTED"
	// The documentation read does not say what the harness offers here.
	StatusUnknown Status = "UNKNOWN"
)

// HookRef is one hook as found on disk.
type HookRef struct {
	File       string `json:"file"`
	Scope      string `json:"scope"`
	Event      string `json:"event"`
	Matcher    string `json:"matcher,omitempty"`
	Command    string `json:"command"`
	FailClosed bool   `json:"failClosed"`
	Guard      bool   `json:"guard"`
}

// BoundaryCoverage is one row of the coverage report.
type BoundaryCoverage struct {
	Boundary string    `json:"boundary"`
	Label    string    `json:"label"`
	Offer    Offer     `json:"offer"`
	Status   Status    `json:"status"`
	Reasons  []string  `json:"reasons"`
	Hooks    []HookRef `json:"hooks,omitempty"`
}

// MCPServerCoverage says whether one configured MCP server is wrapped by unveilr mcp proxy.
type MCPServerCoverage struct {
	Name   string `json:"name"`
	File   string `json:"file"`
	Status Status `json:"status"`
	Reason string `json:"reason"`
}

// HarnessCoverage is the coverage of one harness.
type HarnessCoverage struct {
	ID          string              `json:"id"`
	Name        string              `json:"name"`
	Present     bool                `json:"present"`
	Version     string              `json:"version,omitempty"`
	Boundaries  []BoundaryCoverage  `json:"boundaries,omitempty"`
	MCPServers  []MCPServerCoverage `json:"mcpServers,omitempty"`
	Limitations []string            `json:"limitations"`
}

// Limits is printed with every coverage report. Coverage describes these
// harness paths only, never everything an agent can do.
var Limits = []string{
	"Coverage describes the harness paths listed. A process the agent starts some other way, and credentials it already holds, are not covered.",
	"A hook that is present is not proof that it ran. Only its own records, or a blocked action, show that.",
	"Claude Code keeps user and local MCP servers in ~/.claude.json, which this command does not read.",
}

// Coverage evaluates every present harness from the files discovery found.
func Coverage(env Env, installations []Installation) []HarnessCoverage {
	var out []HarnessCoverage
	for _, inst := range installations {
		adapter, ok := ByID(inst.ID)
		if !ok {
			continue
		}
		hc := HarnessCoverage{ID: inst.ID, Name: inst.Name, Present: inst.Present, Version: inst.Version, Limitations: adapter.Limitations}
		if !inst.Present {
			out = append(out, hc)
			continue
		}
		hooks, disabled, managedOnly := collectHooks(env, inst)
		for _, b := range Boundaries {
			hc.Boundaries = append(hc.Boundaries, boundaryCoverage(adapter, inst, b, hooks, disabled, managedOnly))
		}
		hc.MCPServers = mcpCoverage(env, inst)
		out = append(out, hc)
	}
	return out
}

// collectHooks reads every hook the discovered files declare. disabled is
// Codex's [features] hooks = false. managedOnly is Claude Code's
// allowManagedHooksOnly in managed settings, which stops every other hook.
func collectHooks(env Env, inst Installation) (hooks []HookRef, disabled, managedOnly bool) {
	for _, f := range inst.ConfigFiles {
		raw, err := env.ReadFile(f.Path)
		if err != nil {
			continue
		}
		text := string(raw)
		if f.Kind == repo.KindCodexConfig && repo.CodexHooksDisabled(text) {
			disabled = true
		}
		if f.Kind == repo.KindClaudeSettings && f.Scope == repo.ScopeManaged {
			var doc map[string]any
			if json.Unmarshal(raw, &doc) == nil {
				if on, _ := doc["allowManagedHooksOnly"].(bool); on {
					managedOnly = true
				}
			}
		}
		for _, h := range repo.Hooks(f.Kind, text) {
			hooks = append(hooks, HookRef{
				File: f.Display, Scope: f.Scope, Event: h.Event, Matcher: h.Matcher,
				Command: h.Command, FailClosed: h.FailClosed, Guard: repo.GuardCommand(h.Command),
			})
		}
	}
	return hooks, disabled, managedOnly
}

func covers(cap Capability, h HookRef) bool {
	eventOK := false
	for _, e := range cap.Events {
		if e == h.Event {
			eventOK = true
		}
	}
	if !eventOK {
		return false
	}
	switch h.Matcher {
	case "", "*", ".*":
		return true
	}
	// A hook narrowed to some tools covers a boundary only when it names that boundary's tools.
	for _, m := range cap.Matchers {
		if strings.Contains(h.Matcher, m) {
			return true
		}
	}
	return false
}

func boundaryCoverage(a Adapter, inst Installation, boundary string, hooks []HookRef, disabled, managedOnly bool) BoundaryCoverage {
	cap := a.Capability(boundary)
	row := BoundaryCoverage{Boundary: boundary, Label: BoundaryLabel[boundary], Offer: cap.Offer, Reasons: []string{}}
	note := func(s string) {
		if s != "" {
			row.Reasons = append(row.Reasons, s)
		}
	}
	switch cap.Offer {
	case OfferNone:
		row.Status = StatusUnsupported
		note(firstNonEmpty(cap.Note, a.Name+" documents no way for a third party to act here."))
		return row
	case OfferHarnessSetting:
		row.Status = StatusUnsupported
		note("Unveilr has no enforcement point here. " + cap.Note)
		return row
	case OfferUnknown:
		row.Status = StatusUnknown
		note(firstNonEmpty(cap.Note, "The documentation read does not say what "+a.Name+" offers here."))
		return row
	}

	var guard, other []HookRef
	for _, h := range hooks {
		if !covers(cap, h) {
			continue
		}
		if h.Guard {
			guard = append(guard, h)
		} else {
			other = append(other, h)
		}
	}
	row.Hooks = append(append(row.Hooks, guard...), other...)
	if disabled {
		row.Status = StatusNotConfigured
		note("Codex hooks are turned off ([features] hooks = false).")
		return row
	}
	if managedOnly {
		var managed []HookRef
		for _, h := range guard {
			if h.Scope == repo.ScopeManaged {
				managed = append(managed, h)
			}
		}
		if len(managed) < len(guard) {
			note("allowManagedHooksOnly is set, so hooks outside managed settings do not run.")
		}
		guard = managed
	}
	if len(guard) == 0 {
		row.Status = StatusNotConfigured
		if len(other) > 0 {
			note(itoa(len(other)) + " other hook(s) run here, and none calls Unveilr.")
		} else {
			note("No Unveilr hook is configured for this boundary.")
		}
		return row
	}

	// The strongest Unveilr hook decides the row: managed and fail-closed first.
	sort.SliceStable(guard, func(i, j int) bool { return rank(guard[i]) > rank(guard[j]) })
	best := guard[0]
	closed := cap.Offer == OfferBlockingFailClosed && best.FailClosed
	unsure := false
	switch {
	case cap.Offer == OfferBlockingFailOpen:
		note(a.Name + " documents no fail-closed setting, so a hook that crashes or times out lets the action run.")
	case !best.FailClosed:
		note("The hook is not set to fail closed, so if it crashes or times out the action runs.")
	}
	if closed && a.FailClosedSince != "" {
		atLeast, known := versionAtLeast(inst.Version, a.FailClosedSince)
		switch {
		case !known:
			unsure = true
			note("The installed version is unknown, and failing closed needs " + a.Name + " " + a.FailClosedSince + " or later.")
		case !atLeast:
			closed = false
			note(a.Name + " " + inst.Version + " predates the fail-closed setting (" + a.FailClosedSince + "), so the hook fails open.")
		}
	}
	if best.Scope != repo.ScopeManaged {
		note("It is configured in " + best.Scope + " settings (" + best.File + "), which the user the agent runs as can change.")
	}
	if best.Scope != repo.ScopeManaged && a.ID == "codex" {
		unsure = true
		note("Codex runs a non-managed hook only after the user trusts its exact definition. That decision is not visible here.")
	}
	if best.Scope == repo.ScopeProject && a.ID == "claude-code" {
		unsure = true
		note("Claude Code applies project hooks only in a workspace the user has trusted. That decision is not visible here.")
	}
	switch {
	case closed && best.Scope == repo.ScopeManaged && !unsure:
		row.Status = StatusEnforced
	case unsure:
		row.Status = StatusValidationRequired
	default:
		row.Status = StatusIntercepted
	}
	return row
}

func rank(h HookRef) int {
	r := 0
	if h.Scope == repo.ScopeManaged {
		r += 2
	}
	if h.FailClosed {
		r++
	}
	return r
}

func mcpCoverage(env Env, inst Installation) []MCPServerCoverage {
	var out []MCPServerCoverage
	for _, f := range inst.ConfigFiles {
		if f.Kind != "mcp" && f.Kind != repo.KindCodexConfig {
			continue
		}
		raw, err := env.ReadFile(f.Path)
		if err != nil {
			continue
		}
		servers := repo.MCPServerCommands(f.Kind, string(raw))
		names := make([]string, 0, len(servers))
		for name := range servers {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			cmd := strings.ToLower(servers[name])
			row := MCPServerCoverage{Name: name, File: f.Display}
			if strings.Contains(cmd, "unveilr") && strings.Contains(cmd, "proxy") {
				row.Status = StatusIntercepted
				row.Reason = "Started through unveilr mcp proxy, so its calls pass local policy first. The configuration file can be edited by the user the agent runs as."
			} else {
				row.Status = StatusNotConfigured
				row.Reason = "Started directly, so its calls reach the server without Unveilr."
			}
			out = append(out, row)
		}
	}
	return out
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
