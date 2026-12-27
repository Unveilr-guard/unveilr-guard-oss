// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package protect turns one authority finding into a reviewed protection:
// preview a policy and a configuration change, apply them only on explicit
// approval and only if nothing changed since the preview, and roll back.
//
// The protection is `unveilr mcp proxy` started in place of the MCP server,
// loading a generated policy that denies the write tools the approved task does
// not include. Writing that configuration is a CONFIGURED state. Only
// `unveilr verify` can show it was enforced.
package protect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	mcpdiscovery "go.unveilr.ai/guard/internal/discovery/mcp"
	"go.unveilr.ai/guard/internal/evidence"
	"go.unveilr.ai/guard/internal/policy/loader"
	"go.unveilr.ai/guard/internal/scanner/repo"
	"go.unveilr.ai/guard/internal/version"
	"go.unveilr.ai/guard/pkg/policy"
	"go.unveilr.ai/guard/pkg/schema"
)

// Errors a caller maps to exit codes.
var (
	ErrNotApproved   = errors.New("not applied: pass --yes to approve this exact preview")
	ErrNotConfirmed  = errors.New("not rolled back: pass --yes to confirm")
	ErrPreviewStale  = errors.New("the configuration or the proposed policy changed after the preview; run unveilr protect preview again")
	ErrConflict      = errors.New("conflict")
	ErrNoFinding     = errors.New("no open UVR-1206 finding for this server, so there is nothing to protect")
	ErrNothingToUndo = errors.New("no protection applied by unveilr protect is recorded for this project and server")
)

// ServerCommand is how a server is started.
type ServerCommand struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

// Existing is the policy that applies to the server today.
type Existing struct {
	Wrapped  bool     `json:"wrapped"`
	Mode     string   `json:"mode,omitempty"`
	Policies []string `json:"policies"`
	Revision string   `json:"revision,omitempty"`
	Summary  string   `json:"summary"`
}

// Proposed is the reviewed change.
type Proposed struct {
	PolicyPath   string        `json:"policyPath"`
	PolicyYAML   string        `json:"policyYaml"`
	Revision     string        `json:"revision"`
	ConfigBefore ServerCommand `json:"configBefore"`
	ConfigAfter  ServerCommand `json:"configAfter"`
	ConfigFile   string        `json:"configFile"`
}

// Preview is everything a person needs to approve one protection, and its id.
type Preview struct {
	ID                    string   `json:"previewId"`
	Finding               string   `json:"finding"`
	Server                string   `json:"server"`
	Task                  string   `json:"task"`
	Existing              Existing `json:"existing"`
	Proposed              Proposed `json:"proposed"`
	AffectedOperations    []string `json:"affectedOperations"`
	AffectedResources     []string `json:"affectedResources"`
	UnchangedCapabilities []string `json:"unchangedCapabilities"`
	Expected              []string `json:"expected"`
	Verified              bool     `json:"verified"`
	Ownership             string   `json:"ownership"`
	EnforcementBoundary   string   `json:"enforcementBoundary"`
	Limitations           []string `json:"limitations"`

	newConfig []byte
	before    ServerCommand
	after     ServerCommand
	policyAbs string
}

// Options carries the machine facts every step needs.
type Options struct {
	Project  string
	Server   string
	Binary   string
	StateDir string
	Ledger   string
	Approved bool
	Now      func() time.Time
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// Plan builds the preview from what is on disk now. It writes nothing.
func Plan(o Options) (Preview, error) {
	raw, err := readConfig(o.Project)
	if err != nil {
		return Preview{}, err
	}
	return plan(o, raw)
}

func readConfig(project string) ([]byte, error) {
	raw, err := repo.ReadProjectConfig(project)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: the project has no .mcp.json", ErrNoFinding)
	}
	if err != nil {
		return nil, fmt.Errorf("read .mcp.json: %w", err)
	}
	return raw, nil
}

// plan builds the preview from these exact bytes of .mcp.json.
func plan(o Options, raw []byte) (Preview, error) {
	if !filepath.IsAbs(o.Binary) {
		return Preview{}, fmt.Errorf("the unveilr binary path must be absolute, got %q", o.Binary)
	}
	servers, err := repo.ParseServers(raw)
	if err != nil {
		return Preview{}, fmt.Errorf(".mcp.json is not valid JSON: %w", err)
	}
	server, ok := pick(servers, o.Server)
	if !ok {
		return Preview{}, fmt.Errorf("no MCP server %q in .mcp.json", o.Server)
	}
	profile, known := repo.KnownProfile(server)
	task, err := repo.ApprovedTask(o.Project)
	if err != nil {
		return Preview{}, fmt.Errorf("read the approved task: %w", err)
	}
	if !known || task == nil {
		return Preview{}, ErrNoFinding
	}
	unneeded := repo.UnapprovedWrites(profile, task)
	denied := repo.DeniedByWrap(o.Project, server, unneeded)
	var open []string
	for _, t := range unneeded {
		if !denied[t] {
			open = append(open, t)
		}
	}
	if len(open) == 0 {
		return Preview{}, ErrNoFinding
	}
	if server.Wrapped {
		// Rewriting a wrap that carries flags protect does not manage would drop
		// them silently, so it is refused instead.
		if len(server.ExtraFlags) > 0 {
			return Preview{}, fmt.Errorf("%w: the proxy for %s already uses %s, which unveilr protect does not manage; change it by hand",
				ErrConflict, server.Name, strings.Join(server.ExtraFlags, " "))
		}
		if server.ProxyName != "" && server.ProxyName != server.Name {
			return Preview{}, fmt.Errorf("%w: the proxy for %s records itself as %q; unveilr protect would change that to %q", ErrConflict, server.Name, server.ProxyName, server.Name)
		}
		if server.ProxyAgent != "" && server.ProxyAgent != task.Spec.AgentID {
			return Preview{}, fmt.Errorf("%w: the proxy for %s declares agent %q, and the approved task names %q", ErrConflict, server.Name, server.ProxyAgent, task.Spec.AgentID)
		}
	}

	policyRel := filepath.ToSlash(filepath.Join(".unveilr", "policies", safeName(server.Name)+".yaml"))
	policyAbs := filepath.Join(o.Project, filepath.FromSlash(policyRel))
	policyYAML := generatePolicy(server.Name, task.Metadata.ID, open)
	parsed, err := policy.Parse([]byte(policyYAML))
	if err != nil {
		return Preview{}, fmt.Errorf("generated policy does not parse: %w", err)
	}
	if problems := policy.Validate(parsed); policy.Fatal(problems) {
		return Preview{}, fmt.Errorf("generated policy is not valid: %v", problems)
	}
	revision := policy.SetHash([]policy.Policy{parsed})

	before := ServerCommand{Command: rawCommand(raw, server.Name), Args: rawArgs(raw, server.Name)}
	after := wrap(o.Binary, server, task.Spec.AgentID, policyAbs)
	shown := func(c ServerCommand) ServerCommand { // what is printed; apply writes the real values
		return ServerCommand{Command: c.Command, Args: mcpdiscovery.RedactArgs(c.Args)}
	}
	newConfig, err := rewriteServer(raw, server.Name, after)
	if err != nil {
		return Preview{}, err
	}
	existing := describeExisting(o.Project, server)

	p := Preview{
		Finding: "UVR-1206", Server: server.Name, Task: task.Metadata.ID,
		Existing: existing,
		Proposed: Proposed{
			PolicyPath: policyRel, PolicyYAML: policyYAML, Revision: revision,
			ConfigBefore: shown(before), ConfigAfter: shown(after), ConfigFile: ".mcp.json",
		},
		AffectedOperations:    open,
		AffectedResources:     nonEmpty(profile.Resource),
		UnchangedCapabilities: task.Spec.Capabilities,
		Expected: []string{
			"Expected, not yet verified: a call to " + strings.Join(open, ", ") + " through " + server.Name + " is refused by the proxy before the server receives it.",
			"Expected, not yet verified: " + strings.Join(task.Spec.Capabilities, ", ") + " still reach the server.",
			"Run unveilr verify after applying to observe both.",
		},
		Ownership:           "This project: the policy is written to " + policyRel + ", and whoever approves this preview owns it. Other policy files are not changed.",
		EnforcementBoundary: "unveilr mcp proxy, which the MCP client starts in place of the server and which forwards only calls its policy allows.",
		Limitations: append([]string{
			"Writing this configuration does not show that it is enforced. unveilr verify does.",
			".mcp.json is re-encoded, so its key order and spacing can change. Rollback restores the original bytes.",
			"The proxy also applies its filesystem allowlist (./, /tmp and /workspace unless configured): a call whose path argument is outside it is refused, reads included.",
			"The proxy records calls as made by " + task.Spec.AgentID + ", the agent the approved task names. That is declared in .mcp.json, not authenticated: a stdio proxy cannot tell which process started it.",
		}, repo.UnmanagedMCPPaths...),
		newConfig: newConfig,
		before:    before,
		after:     after,
		policyAbs: policyAbs,
	}
	if existing.Wrapped && existing.Mode == "observe" {
		p.Expected = append(p.Expected, "The server's proxy is in observe mode today. This change sets it to enforce.")
	}
	p.ID = previewID(o.Project, raw, policyYAML, newConfig, existing)
	return p, nil
}

// Result is what apply or rollback did.
type Result struct {
	Status   string `json:"status"`
	Server   string `json:"server"`
	Revision string `json:"revision,omitempty"`
	// EffectiveRevision covers every policy the wrap loads: the generated one
	// and any it already had. It is what the proxy's records name.
	EffectiveRevision string `json:"effectiveRevision,omitempty"`
	// RestoredRevision is the server's policy revision after a rollback: empty
	// when it is started directly again.
	RestoredRevision string   `json:"restoredRevision,omitempty"`
	RestoredState    string   `json:"restoredState,omitempty"`
	PolicyPath       string   `json:"policyPath,omitempty"`
	ConfigFile       string   `json:"configFile"`
	EvidenceID       string   `json:"evidenceId,omitempty"`
	Notes            []string `json:"notes"`
}

// Apply writes the previewed policy and configuration, only on approval and
// only if a fresh plan has the same id.
func Apply(o Options, previewID string) (Result, error) {
	if !o.Approved {
		return Result{}, ErrNotApproved
	}
	// One read: the plan, the backup and the stale check all use these bytes.
	original, err := readConfig(o.Project)
	if err != nil {
		return Result{}, err
	}
	p, err := plan(o, original)
	if err != nil {
		return Result{}, err
	}
	if p.ID != previewID {
		return Result{}, ErrPreviewStale
	}
	configPath := filepath.Join(o.Project, ".mcp.json")
	if err := noLinks(o.Project, filepath.Dir(p.policyAbs), p.policyAbs); err != nil {
		return Result{}, err
	}
	created := true
	if existing, err := os.ReadFile(p.policyAbs); err == nil {
		if string(existing) != p.Proposed.PolicyYAML {
			return Result{}, fmt.Errorf("%w: %s already exists with other content; it was not replaced", ErrConflict, p.Proposed.PolicyPath)
		}
		created = false
	}
	// Every failure from here on leaves the project as it was.
	undo := func() {
		if created {
			_ = os.Remove(p.policyAbs)
		}
	}
	if err := writeAtomic(p.policyAbs, []byte(p.Proposed.PolicyYAML), 0o644); err != nil {
		return Result{}, fmt.Errorf("write the policy, nothing was changed: %w", err)
	}
	loaded, err := loader.Load([]string{p.policyAbs})
	if err != nil || policy.SetHash(loaded.Policies) != p.Proposed.Revision {
		undo()
		return Result{}, fmt.Errorf("the written policy does not load as the previewed revision, so nothing was changed: %v", err)
	}
	m, err := loadManifest(o.StateDir)
	if err != nil {
		undo()
		return Result{}, fmt.Errorf("%w; nothing was changed", err)
	}
	backup := filepath.Join(o.StateDir, "backups", digest(original)+".mcp.json")
	if err := writeAtomic(backup, original, 0o600); err != nil {
		undo()
		return Result{}, fmt.Errorf("could not keep the previous configuration, so nothing was changed: %w", err)
	}
	fi, err := os.Stat(configPath)
	if err != nil {
		undo()
		return Result{}, err
	}
	effective, err := effectiveRevision(o.Project, p.after)
	if err != nil {
		undo()
		return Result{}, fmt.Errorf("the policies the wrap would load do not load, so nothing was changed: %w", err)
	}
	beforeConfigWrite()
	if now, err := os.ReadFile(configPath); err != nil || digest(now) != digest(original) {
		undo()
		return Result{}, ErrPreviewStale
	}
	if err := writeAtomic(configPath, p.newConfig, fi.Mode().Perm()); err != nil {
		undo()
		return Result{}, fmt.Errorf("write .mcp.json, nothing was changed: %w", err)
	}
	entry := applied{
		Project: o.Project, Server: p.Server, ConfigPath: configPath, OriginalSHA256: digest(original), Backup: backup,
		AppliedSHA256: digest(p.newConfig), FileMode: uint32(fi.Mode().Perm()),
		PolicyPath: p.policyAbs, PolicySHA256: digest([]byte(p.Proposed.PolicyYAML)), PolicyCreated: created,
		Revision: p.Proposed.Revision, EffectiveRevision: effective, PreviewID: p.ID, Applied: p.after, Original: p.before,
		PreviousRevision: p.Existing.Revision, PreviousSummary: p.Existing.Summary,
		AppliedAt: o.now().UTC().Format(time.RFC3339),
	}
	m.Entries = append(removeEntry(m.Entries, o.Project, p.Server), entry)
	if err := saveManifest(o.StateDir, m); err != nil {
		// Without the record, rollback could not find this change, so it is undone.
		_ = writeAtomic(configPath, original, fi.Mode().Perm())
		undo()
		return Result{}, fmt.Errorf("could not record the change for rollback, so it was undone: %w", err)
	}
	id := record(o.Ledger, "apply", p.Server, map[string]any{
		"classification": repo.AuthorityConfigured, "policyRevision": p.Proposed.Revision, "effectiveRevision": effective, "previewId": p.ID,
		"configSha256Before": digest(original), "configSha256After": digest(p.newConfig), "projectId": ProjectID(o.Project),
	}, "policy revision "+p.Proposed.Revision+" configured for "+p.Server+"; not verified: run unveilr verify")
	return Result{
		Status: "APPLIED_NOT_VERIFIED", Server: p.Server, Revision: p.Proposed.Revision, EffectiveRevision: effective, PolicyPath: p.Proposed.PolicyPath,
		ConfigFile: ".mcp.json", EvidenceID: id,
		Notes: []string{
			"The policy is configured. Whether it is enforced is shown only by unveilr verify.",
			"A running MCP client keeps the server it already started. Restart it to load the new configuration.",
		},
	}, nil
}

// Rollback removes a protection that Apply recorded, and checks the result.
func Rollback(o Options) (Result, error) {
	m, err := loadManifest(o.StateDir)
	if err != nil {
		return Result{}, err
	}
	var entry *applied
	for i := range m.Entries {
		if m.Entries[i].Project == o.Project && (o.Server == "" || m.Entries[i].Server == o.Server) {
			entry = &m.Entries[i]
		}
	}
	if entry == nil {
		return Result{}, ErrNothingToUndo
	}
	if !o.Approved {
		return Result{}, fmt.Errorf("%w. This removes protection revision %s from %s: calls to the tools it denies will reach the server again",
			ErrNotConfirmed, entry.Revision, entry.Server)
	}
	res := Result{Server: entry.Server, Revision: entry.Revision, RestoredRevision: entry.PreviousRevision, ConfigFile: ".mcp.json", Notes: []string{
		"This removed an active protection: calls to the denied tools reach the server again once the client restarts it.",
		"Rollback does not undo anything a tool already did.",
	}}
	if fi, err := os.Lstat(entry.ConfigPath); err != nil || fi.Mode()&os.ModeSymlink != 0 {
		return Result{}, fmt.Errorf("%w: .mcp.json is missing or now a symbolic link", ErrConflict)
	}
	current, err := os.ReadFile(entry.ConfigPath)
	if err != nil {
		return Result{}, fmt.Errorf("read .mcp.json: %w", err)
	}
	var want []byte // what .mcp.json must hold afterwards, checked below
	if digest(current) == entry.AppliedSHA256 {
		original, err := os.ReadFile(entry.Backup)
		if err != nil || digest(original) != entry.OriginalSHA256 {
			return Result{}, fmt.Errorf("the saved configuration is missing or changed, so nothing was restored")
		}
		if err := writeAtomic(entry.ConfigPath, original, os.FileMode(entry.FileMode)); err != nil {
			return Result{}, err
		}
		want = original
		res.Status = "RESTORED"
		res.Notes = append(res.Notes, "Restored .mcp.json byte for byte.")
	} else {
		updated, err := restoreServer(current, entry.Server, entry.Applied, entry.Original)
		if err != nil {
			return Result{}, err
		}
		fi, _ := os.Stat(entry.ConfigPath)
		if err := writeAtomic(entry.ConfigPath, updated, fi.Mode().Perm()); err != nil {
			return Result{}, err
		}
		want = updated
		res.Status = "PROTECTION_REMOVED"
		res.Notes = append(res.Notes, ".mcp.json changed after the protection was applied, so only this server's entry was put back and your other changes were kept.")
	}
	if raw, err := os.ReadFile(entry.PolicyPath); err == nil && digest(raw) == entry.PolicySHA256 && entry.PolicyCreated {
		_ = os.Remove(entry.PolicyPath)
		res.Notes = append(res.Notes, "Removed the generated policy file.")
	} else if err == nil {
		res.Notes = append(res.Notes, "Kept the policy file: it existed before or was edited since.")
	}

	// Check the state, rather than trusting the write.
	after, err := os.ReadFile(entry.ConfigPath)
	if err != nil || digest(after) != digest(want) {
		return Result{}, fmt.Errorf("rollback wrote .mcp.json and it does not hold the restored configuration")
	}
	servers, raw, err := repo.ProjectServers(o.Project)
	if err != nil {
		return Result{}, err
	}
	s, ok := pick(servers, entry.Server)
	if !ok || rawCommand(raw, entry.Server) != entry.Original.Command || strings.Join(rawArgs(raw, entry.Server), "\x00") != strings.Join(entry.Original.Args, "\x00") {
		return Result{}, fmt.Errorf("rollback wrote .mcp.json and the %s entry is not the one from before the protection", entry.Server)
	}
	for _, p := range s.Policies {
		if p == entry.PolicyPath {
			return Result{}, fmt.Errorf("rollback wrote the file and the protection is still configured")
		}
	}
	now := describeExisting(o.Project, s)
	res.RestoredState = now.Summary
	if now.Revision != entry.PreviousRevision {
		res.Notes = append(res.Notes, "The policy files the server used before were edited since, so its revision is now "+orNoPolicy(now.Revision)+".")
		res.RestoredRevision = now.Revision
	}
	res.EvidenceID = record(o.Ledger, "rollback", entry.Server, map[string]any{
		"classification": repo.AuthorityConfigured, "policyRevisionRemoved": entry.Revision, "policyRevisionRestored": res.RestoredRevision,
		"rollback": res.Status, "configSha256After": digest(after), "projectId": ProjectID(o.Project),
	}, "protection revision "+entry.Revision+" removed from "+entry.Server+"; restored: "+now.Summary)
	m.Entries = removeEntry(m.Entries, o.Project, entry.Server)
	_ = os.Remove(entry.Backup)
	return res, saveManifest(o.StateDir, m)
}

func orNoPolicy(revision string) string {
	if revision == "" {
		return "none"
	}
	return revision
}

// effectiveRevision is the revision the proxy will report for this wrap: the
// set hash of every policy file it loads, in the order the loader uses.
func effectiveRevision(project string, wrapped ServerCommand) (string, error) {
	s := repo.Unwrap("", wrapped.Command, wrapped.Args)
	var paths []string
	for _, p := range s.Policies {
		if !filepath.IsAbs(p) {
			p = filepath.Join(project, p)
		}
		paths = append(paths, p)
	}
	loaded, err := loader.Load(paths)
	if err != nil {
		return "", err
	}
	return policy.SetHash(loaded.Policies), nil
}

// AppliedRevision is the effective revision recorded when this project's
// server was protected, or "" when no protection of it is recorded.
func AppliedRevision(stateDir, project, server string) string {
	m, err := loadManifest(stateDir)
	if err != nil {
		return ""
	}
	for _, e := range m.Entries {
		if sameDir(e.Project, project) && e.Server == server {
			return e.EffectiveRevision
		}
	}
	return ""
}

func sameDir(a, b string) bool {
	if ra, err := filepath.EvalSymlinks(a); err == nil {
		a = ra
	}
	if rb, err := filepath.EvalSymlinks(b); err == nil {
		b = rb
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

// beforeConfigWrite runs between the last read of .mcp.json and its rewrite.
// Tests use it to change the file in that window.
var beforeConfigWrite = func() {}

// --- policy and configuration -------------------------------------------------------

func generatePolicy(server, task string, tools []string) string {
	quoted := make([]string, len(tools))
	for i, t := range tools {
		quoted[i] = t
	}
	sort.Strings(quoted)
	return fmt.Sprintf(`apiVersion: guard.unveilr.ai/v1alpha1
kind: Policy
metadata:
  name: %s-approved-task
  description: Generated by unveilr protect preview for UVR-1206. The %s MCP server may not use write tools that approved task %s does not include.
spec:
  rules:
    - id: deny-unapproved-writes
      description: Not in approved task %s; %s.
      match:
        action.name: [%s]
      effect: deny
`, safeName(server), server, task, task, strings.Join(quoted, ", "), strings.Join(quoted, ", "))
}

// wrap starts the same server through the proxy, keeping any policy already on
// it. The proxy records the server's name and the task's agent in its evidence.
func wrap(binary string, s repo.MCPServer, agent, policyAbs string) ServerCommand {
	args := []string{"mcp", "proxy", "--mode", "enforce", "--name", s.Name, "--agent", agent}
	for _, p := range s.Policies {
		if p != policyAbs {
			args = append(args, "--policy", p)
		}
	}
	args = append(args, "--policy", policyAbs, "--")
	args = append(args, s.Command)
	args = append(args, s.Args...)
	return ServerCommand{Command: binary, Args: args}
}

func describeExisting(project string, s repo.MCPServer) Existing {
	if !s.Wrapped {
		return Existing{Policies: []string{}, Summary: "None. The server is started directly, so its calls reach it without any Unveilr policy."}
	}
	e := Existing{Wrapped: true, Mode: s.Mode, Policies: s.Policies}
	var paths []string
	for _, p := range s.Policies {
		if !filepath.IsAbs(p) {
			p = filepath.Join(project, p)
		}
		paths = append(paths, p)
	}
	if loaded, err := loader.Load(paths); err == nil {
		e.Revision = policy.SetHash(loaded.Policies)
		e.Summary = fmt.Sprintf("The server runs behind unveilr mcp proxy in %s mode with %d policy file(s).", s.Mode, len(loaded.Files))
	} else {
		e.Summary = "The server runs behind unveilr mcp proxy, and its policy does not load: " + err.Error()
	}
	return e
}

func serverEntry(raw []byte, name string) (map[string]any, map[string]any, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, fmt.Errorf(".mcp.json is not valid JSON: %w", err)
	}
	for _, key := range []string{"mcpServers", "servers"} {
		if servers, ok := doc[key].(map[string]any); ok {
			if spec, ok := servers[name].(map[string]any); ok {
				return doc, spec, nil
			}
		}
	}
	return nil, nil, fmt.Errorf("no MCP server %q in .mcp.json", name)
}

func rawCommand(raw []byte, name string) string {
	_, spec, err := serverEntry(raw, name)
	if err != nil {
		return ""
	}
	c, _ := spec["command"].(string)
	return c
}

func rawArgs(raw []byte, name string) []string {
	_, spec, err := serverEntry(raw, name)
	if err != nil {
		return nil
	}
	items, _ := spec["args"].([]any)
	out := []string{}
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func rewriteServer(raw []byte, name string, to ServerCommand) ([]byte, error) {
	doc, spec, err := serverEntry(raw, name)
	if err != nil {
		return nil, err
	}
	spec["command"] = to.Command
	args := make([]any, len(to.Args))
	for i, a := range to.Args {
		args[i] = a
	}
	spec["args"] = args
	out, err := json.MarshalIndent(doc, "", "  ")
	return append(out, '\n'), err
}

// restoreServer puts back the server's entry from before Apply, and only if
// the entry is still exactly what Apply wrote. Every other key is kept.
func restoreServer(raw []byte, name string, applied, original ServerCommand) ([]byte, error) {
	doc, spec, err := serverEntry(raw, name)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrConflict, err)
	}
	cmd, _ := spec["command"].(string)
	if cmd != applied.Command || strings.Join(rawArgs(raw, name), "\x00") != strings.Join(applied.Args, "\x00") {
		return nil, fmt.Errorf("%w: the %s entry in .mcp.json changed after the protection was applied; it was left as it is", ErrConflict, name)
	}
	spec["command"] = original.Command
	list := make([]any, len(original.Args))
	for i, a := range original.Args {
		list[i] = a
	}
	spec["args"] = list
	out, err := json.MarshalIndent(doc, "", "  ")
	return append(out, '\n'), err
}

// --- evidence -------------------------------------------------------------------------

// ProjectID names a project in evidence without recording its path. The same
// directory reached through a symbolic link gets the same id.
func ProjectID(project string) string {
	if real, err := filepath.EvalSymlinks(project); err == nil {
		project = real
	}
	sum := sha256.Sum256([]byte(filepath.Clean(project)))
	return "prj_" + hex.EncodeToString(sum[:8])
}

func record(ledgerPath, operation, server string, ctx map[string]any, detail string) string {
	ledger, err := evidence.Open(ledgerPath)
	if err != nil {
		return ""
	}
	now := time.Now().UTC().Format(time.RFC3339)
	intent := schema.ActionIntent{
		APIVersion: schema.APIVersion, Kind: schema.KindActionIntent, ID: "act_protect_" + operation, Timestamp: now,
		Agent:    schema.Agent{ID: "unveilr-protect", Type: "local-operator"},
		Actor:    &schema.Actor{Type: schema.ActorHuman},
		Action:   schema.Action{Type: "guard.policy", Provider: "unveilr", Name: operation},
		Resource: &schema.Resource{Type: "mcp.server", ID: server},
		Context:  ctx,
	}
	rec, err := ledger.Append(schema.EvidenceEvent{
		APIVersion: schema.APIVersion, Kind: schema.KindEvidenceEvent,
		EventID: fmt.Sprintf("evt_protect_%s_%d", operation, time.Now().UnixNano()), Timestamp: now,
		Actor: intent.Actor, Agent: &intent.Agent, Intent: intent,
		Decision: schema.Decision{
			APIVersion: schema.APIVersion, Kind: schema.KindDecision, IntentID: intent.ID, Timestamp: now,
			Effect: schema.EffectAllow, SupportedLocally: true, Reason: "approved by the person who ran this command with --yes",
			Engine: schema.Engine{Name: "unveilr-protect", Version: version.Version},
		},
		Adapter:   schema.EvidenceAdapter{Name: "unveilr-protect", Version: version.Version},
		Execution: schema.EvidenceExecution{Status: schema.ExecutionAllowed, Detail: detail},
	})
	if err != nil {
		return ""
	}
	return rec.Event.EventID
}

// --- state ------------------------------------------------------------------------------

type applied struct {
	Project        string `json:"project"`
	Server         string `json:"server"`
	ConfigPath     string `json:"configPath"`
	OriginalSHA256 string `json:"originalSha256"`
	Backup         string `json:"backup"`
	AppliedSHA256  string `json:"appliedSha256"`
	FileMode       uint32 `json:"fileMode"`
	PolicyPath     string `json:"policyPath"`
	PolicySHA256   string `json:"policySha256"`
	PolicyCreated  bool   `json:"policyCreated"`
	Revision       string `json:"revision"`
	// EffectiveRevision is the revision of everything the wrap loads, as approved.
	EffectiveRevision string        `json:"effectiveRevision"`
	PreviewID         string        `json:"previewId"`
	Applied           ServerCommand `json:"applied"`
	// Original is the server's entry before Apply. A rollback after other edits
	// to .mcp.json puts back exactly this entry.
	Original         ServerCommand `json:"original"`
	PreviousRevision string        `json:"previousRevision,omitempty"`
	PreviousSummary  string        `json:"previousSummary"`
	AppliedAt        string        `json:"appliedAt"`
}

type manifest struct {
	Version int       `json:"version"`
	Entries []applied `json:"entries"`
}

func manifestPath(stateDir string) string { return filepath.Join(stateDir, "protect.json") }

func loadManifest(stateDir string) (manifest, error) {
	if stateDir == "" {
		return manifest{}, errors.New("no state directory")
	}
	raw, err := os.ReadFile(manifestPath(stateDir))
	if os.IsNotExist(err) {
		return manifest{Version: 1}, nil
	}
	if err != nil {
		return manifest{}, err
	}
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return manifest{}, fmt.Errorf("the protection record %s is unreadable: %w", manifestPath(stateDir), err)
	}
	return m, nil
}

func saveManifest(stateDir string, m manifest) error {
	m.Version = 1
	raw, _ := json.MarshalIndent(m, "", "  ")
	return writeAtomic(manifestPath(stateDir), append(raw, '\n'), 0o600)
}

func removeEntry(entries []applied, project, server string) []applied {
	var out []applied
	for _, e := range entries {
		if !(e.Project == project && e.Server == server) {
			out = append(out, e)
		}
	}
	return out
}

// --- helpers ----------------------------------------------------------------------------

func pick(servers []repo.MCPServer, name string) (repo.MCPServer, bool) {
	if name == "" {
		var candidates []repo.MCPServer
		for _, s := range servers {
			if _, ok := repo.KnownProfile(s); ok {
				candidates = append(candidates, s)
			}
		}
		if len(candidates) == 1 {
			return candidates[0], true
		}
		return repo.MCPServer{}, false
	}
	for _, s := range servers {
		if s.Name == name {
			return s, true
		}
	}
	return repo.MCPServer{}, false
}

func previewID(project string, raw []byte, policyYAML string, newConfig []byte, existing Existing) string {
	h := sha256.New()
	for _, part := range []string{filepath.Clean(project), digest(raw), digest([]byte(policyYAML)), digest(newConfig), existing.Revision, strings.Join(existing.Policies, "\x00")} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return "pv_" + hex.EncodeToString(h.Sum(nil))[:16]
}

func safeName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

// noLinks refuses to write the policy through a symbolic link: a repository could use
// one to place the file outside the project.
func noLinks(project string, paths ...string) error {
	for _, path := range append([]string{filepath.Join(project, ".unveilr")}, paths...) {
		if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s is a symbolic link; nothing was changed", ErrConflict, path)
		}
	}
	return nil
}

func nonEmpty(s string) []string {
	if s == "" {
		return []string{}
	}
	return []string{s}
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".unveilr-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Chmod(name, mode); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}
