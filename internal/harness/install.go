// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package harness

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Installing the Claude Code hook writes one PreToolUse entry into one settings
// file and nothing else. Every install records the file's original bytes, so an
// uninstall that finds the file as it was left restores it byte for byte. When
// someone has edited the file since, uninstall removes only the Unveilr entry
// and says so. Managed settings belong to an administrator: they are printed,
// never written.

// Install scopes for Claude Code.
const (
	InstallScopeUser    = "user"
	InstallScopeProject = "project"
	InstallScopeManaged = "managed"
)

// Fail-closed choices. auto adds onFailure: block only for a Claude Code
// version documented to support it, because older versions may treat an
// unknown key as an invalid settings file.
const (
	FailClosedAuto   = "auto"
	FailClosedAlways = "always"
	FailClosedNever  = "never"
)

// InstallOptions describes one install.
type InstallOptions struct {
	Scope      string
	Project    string
	Binary     string
	Policies   []string
	Mode       string
	FailClosed string
	Version    string
	StateDir   string
	DryRun     bool
	Now        func() time.Time
}

// InstallResult is what happened.
type InstallResult struct {
	Path       string   `json:"path"`
	Scope      string   `json:"scope"`
	Action     string   `json:"action"` // installed, updated, unchanged, printed, dry-run
	Command    string   `json:"command"`
	FailClosed bool     `json:"failClosed"`
	Snippet    string   `json:"snippet,omitempty"`
	Warnings   []string `json:"warnings"`
}

// RemoveResult is what uninstall did to one file.
type RemoveResult struct {
	Path   string `json:"path"`
	Scope  string `json:"scope"`
	Action string `json:"action"` // restored, removed-hook-only, already-removed, file-gone
	Note   string `json:"note"`
}

// InstallStatus is the state of one recorded install.
type InstallStatus struct {
	Path        string `json:"path"`
	Scope       string `json:"scope"`
	Mode        string `json:"mode"`
	FailClosed  bool   `json:"failClosed"`
	HookPresent bool   `json:"hookPresent"`
	FileChanged bool   `json:"fileChanged"`
	InstalledAt string `json:"installedAt"`
	Note        string `json:"note"`
}

type manifestEntry struct {
	Harness         string `json:"harness"`
	Scope           string `json:"scope"`
	Path            string `json:"path"`
	Existed         bool   `json:"existed"`
	FileMode        uint32 `json:"fileMode"`
	CreatedDir      string `json:"createdDir,omitempty"`
	OriginalSHA256  string `json:"originalSha256,omitempty"`
	Backup          string `json:"backup,omitempty"`
	InstalledSHA256 string `json:"installedSha256"`
	Command         string `json:"command"`
	Mode            string `json:"mode"`
	FailClosed      bool   `json:"failClosed"`
	InstalledAt     string `json:"installedAt"`
}

type manifest struct {
	Version  int             `json:"version"`
	Installs []manifestEntry `json:"installs"`
}

// ClaudeSettingsPath is where an install of the given scope writes.
func ClaudeSettingsPath(env Env, scope, project string) (string, error) {
	switch scope {
	case InstallScopeUser:
		dir := env.Getenv("CLAUDE_CONFIG_DIR")
		if dir == "" {
			dir = filepath.Join(env.Home, ".claude")
		}
		return filepath.Join(dir, "settings.json"), nil
	case InstallScopeProject:
		if project == "" {
			return "", errors.New("a project scope needs --project")
		}
		return filepath.Join(project, ".claude", "settings.json"), nil
	case InstallScopeManaged:
		a, _ := ByID("claude-code")
		for _, cf := range a.ConfigFiles {
			if cf.Scope == "managed" && cf.OS == env.GOOS {
				return cf.Path, nil
			}
		}
		return "", fmt.Errorf("no documented managed settings path for %s", env.GOOS)
	}
	return "", fmt.Errorf("unknown scope %q (user, project or managed)", scope)
}

// HookCommand is the shell command Claude Code runs. Every argument is quoted.
func HookCommand(binary, mode string, policies []string) string {
	parts := []string{shellQuote(binary), "hook", "claude-code", "--mode", shellQuote(mode)}
	for _, p := range policies {
		parts = append(parts, "--policy", shellQuote(p))
	}
	return strings.Join(parts, " ")
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// InstallClaudeCode adds, or replaces, the Unveilr PreToolUse hook.
func InstallClaudeCode(env Env, opts InstallOptions) (InstallResult, error) {
	if opts.Mode != "enforce" && opts.Mode != "observe" {
		return InstallResult{}, fmt.Errorf("mode must be enforce or observe, not %q", opts.Mode)
	}
	if !filepath.IsAbs(opts.Binary) {
		return InstallResult{}, fmt.Errorf("the unveilr binary path must be absolute, got %q", opts.Binary)
	}
	for _, p := range opts.Policies {
		if !filepath.IsAbs(p) {
			return InstallResult{}, fmt.Errorf("policy paths must be absolute, got %q", p)
		}
	}
	path, err := ClaudeSettingsPath(env, opts.Scope, opts.Project)
	if err != nil {
		return InstallResult{}, err
	}
	command := HookCommand(opts.Binary, opts.Mode, opts.Policies)
	res := InstallResult{Path: path, Scope: opts.Scope, Command: command, Warnings: []string{}}
	res.FailClosed = decideFailClosed(opts, &res)
	if opts.Mode == "observe" {
		res.Warnings = append(res.Warnings, "Observe mode records what the hook would block and lets every call run. It is not a control.")
	}
	group := hookGroup(command, res.FailClosed)

	if opts.Scope == InstallScopeManaged {
		snippet, _ := json.MarshalIndent(map[string]any{"hooks": map[string]any{"PreToolUse": []any{group}}}, "", "  ")
		res.Action = "printed"
		res.Snippet = string(snippet)
		res.Warnings = append(res.Warnings,
			"Managed settings belong to an administrator, so nothing was written. Merge this into "+path+" with your device management, and consider allowManagedHooksOnly.")
		return res, nil
	}

	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return res, fmt.Errorf("%s is a symbolic link; refusing to write through it", path)
	}
	original, existed, err := readIfExists(path)
	if err != nil {
		return res, err
	}
	doc, err := parseSettings(original)
	if err != nil {
		return res, fmt.Errorf("%s is not valid JSON, so it was left untouched: %w", path, err)
	}
	m, err := loadManifest(opts.StateDir)
	if err != nil {
		return res, err
	}
	idx := m.find("claude-code", opts.Scope, path)
	var previous string
	if idx >= 0 {
		previous = m.Installs[idx].Command
	}
	removeHook(doc, func(cmd string) bool { return cmd == previous || cmd == command })
	addHook(doc, group)
	updated, err := marshalSettings(doc)
	if err != nil {
		return res, err
	}
	switch {
	case existed && string(updated) == string(original):
		res.Action = "unchanged"
		return res, nil
	case opts.DryRun:
		res.Action = "dry-run"
		res.Snippet = string(updated)
		return res, nil
	case idx >= 0:
		res.Action = "updated"
	default:
		res.Action = "installed"
	}

	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	if idx < 0 {
		entry := manifestEntry{Harness: "claude-code", Scope: opts.Scope, Path: path, Existed: existed, FileMode: 0o644}
		if existed {
			fi, _ := os.Stat(path)
			entry.FileMode = uint32(fi.Mode().Perm())
			entry.OriginalSHA256 = digest(original)
			entry.Backup = filepath.Join(opts.StateDir, "backups", entry.OriginalSHA256+".json")
			if err := writeFileAtomic(entry.Backup, original, 0o600); err != nil {
				return res, fmt.Errorf("could not save a backup, so nothing was changed: %w", err)
			}
		} else if _, err := os.Stat(filepath.Dir(path)); os.IsNotExist(err) {
			entry.CreatedDir = filepath.Dir(path)
		}
		m.Installs = append(m.Installs, entry)
		idx = len(m.Installs) - 1
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return res, err
	}
	if err := writeFileAtomic(path, updated, os.FileMode(m.Installs[idx].FileMode)); err != nil {
		return res, err
	}
	m.Installs[idx].InstalledSHA256 = digest(updated)
	m.Installs[idx].Command = command
	m.Installs[idx].Mode = opts.Mode
	m.Installs[idx].FailClosed = res.FailClosed
	m.Installs[idx].InstalledAt = now().UTC().Format(time.RFC3339)
	return res, saveManifest(opts.StateDir, m)
}

func decideFailClosed(opts InstallOptions, res *InstallResult) bool {
	atLeast, known := versionAtLeast(opts.Version, "2.1.295")
	switch opts.FailClosed {
	case FailClosedNever:
		res.Warnings = append(res.Warnings, "The hook fails open: if it crashes or times out, Claude Code runs the tool.")
		return false
	case FailClosedAlways:
		if !known || !atLeast {
			res.Warnings = append(res.Warnings, "onFailure: block was added, and Claude Code "+orUnknown(opts.Version)+" may not support it (2.1.295 or later).")
		}
		return true
	default:
		if known && atLeast {
			return true
		}
		res.Warnings = append(res.Warnings, "Claude Code "+orUnknown(opts.Version)+" predates onFailure (2.1.295), so the hook fails open: if it crashes or times out, the tool runs. Upgrade and reinstall, or pass --fail-closed always.")
		return false
	}
}

func orUnknown(v string) string {
	if v == "" {
		return "(version unknown)"
	}
	return v
}

func hookGroup(command string, failClosed bool) map[string]any {
	handler := map[string]any{"type": "command", "command": command, "timeout": 10}
	if failClosed {
		handler["onFailure"] = "block"
	}
	return map[string]any{"matcher": "*", "hooks": []any{handler}}
}

// UninstallClaudeCode undoes recorded installs. An empty scope means every scope.
func UninstallClaudeCode(env Env, stateDir, scope, project string) ([]RemoveResult, error) {
	m, err := loadManifest(stateDir)
	if err != nil {
		return nil, err
	}
	var results []RemoveResult
	var keep []manifestEntry
	for _, e := range m.Installs {
		if e.Harness != "claude-code" || (scope != "" && e.Scope != scope) || (e.Scope == InstallScopeProject && project != "" && !strings.HasPrefix(e.Path, project+string(filepath.Separator))) {
			keep = append(keep, e)
			continue
		}
		r, err := removeOne(e)
		if err != nil {
			return results, err
		}
		results = append(results, r)
		if e.Backup != "" {
			_ = os.Remove(e.Backup)
		}
	}
	m.Installs = keep
	return results, saveManifest(stateDir, m)
}

func removeOne(e manifestEntry) (RemoveResult, error) {
	r := RemoveResult{Path: e.Path, Scope: e.Scope}
	if fi, err := os.Lstat(e.Path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return r, fmt.Errorf("%s is now a symbolic link; refusing to write through it", e.Path)
	}
	current, exists, err := readIfExists(e.Path)
	if err != nil {
		return r, err
	}
	if !exists {
		r.Action, r.Note = "file-gone", "The file no longer exists, so there was nothing to remove."
		return r, nil
	}
	if digest(current) == e.InstalledSHA256 {
		if !e.Existed {
			if err := os.Remove(e.Path); err != nil {
				return r, err
			}
			if e.CreatedDir != "" {
				_ = os.Remove(e.CreatedDir) // only succeeds when empty
			}
			r.Action, r.Note = "restored", "The file did not exist before the install, so it was removed."
			return r, nil
		}
		original, err := os.ReadFile(e.Backup)
		if err != nil {
			return r, fmt.Errorf("the backup %s is missing, so the file was left as it is: %w", e.Backup, err)
		}
		if digest(original) != e.OriginalSHA256 {
			return r, fmt.Errorf("the backup %s does not match what was recorded, so the file was left as it is", e.Backup)
		}
		if err := writeFileAtomic(e.Path, original, os.FileMode(e.FileMode)); err != nil {
			return r, err
		}
		r.Action, r.Note = "restored", "Restored the original file byte for byte."
		return r, nil
	}
	doc, err := parseSettings(current)
	if err != nil {
		return r, fmt.Errorf("%s changed since the install and is not valid JSON, so it was left untouched", e.Path)
	}
	if !removeHook(doc, func(cmd string) bool { return cmd == e.Command }) {
		r.Action, r.Note = "already-removed", "The Unveilr hook was no longer in the file."
		return r, nil
	}
	updated, err := marshalSettings(doc)
	if err != nil {
		return r, err
	}
	fi, _ := os.Stat(e.Path)
	if err := writeFileAtomic(e.Path, updated, fi.Mode().Perm()); err != nil {
		return r, err
	}
	r.Action = "removed-hook-only"
	r.Note = "The file changed after the install, so only the Unveilr hook was removed. Formatting and key order may differ."
	return r, nil
}

// InstallStatuses reports each recorded install as it is now.
func InstallStatuses(stateDir string) ([]InstallStatus, error) {
	m, err := loadManifest(stateDir)
	if err != nil {
		return nil, err
	}
	out := []InstallStatus{}
	for _, e := range m.Installs {
		s := InstallStatus{Path: e.Path, Scope: e.Scope, Mode: e.Mode, FailClosed: e.FailClosed, InstalledAt: e.InstalledAt}
		current, exists, err := readIfExists(e.Path)
		switch {
		case err != nil:
			s.Note = err.Error()
		case !exists:
			s.Note = "The settings file no longer exists."
		default:
			s.FileChanged = digest(current) != e.InstalledSHA256
			if doc, err := parseSettings(current); err == nil {
				s.HookPresent = hasHook(doc, e.Command)
			}
			switch {
			case !s.HookPresent:
				s.Note = "The Unveilr hook has been removed from this file."
			case s.FileChanged:
				s.Note = "The hook is present, and the file has changed since the install."
			}
		}
		out = append(out, s)
	}
	return out, nil
}

// --- settings JSON ---------------------------------------------------------------

func parseSettings(raw []byte) (map[string]any, error) {
	if strings.TrimSpace(string(raw)) == "" {
		return map[string]any{}, nil
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, errors.New("the top level is not an object")
	}
	return doc, nil
}

func marshalSettings(doc map[string]any) ([]byte, error) {
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func preToolUse(doc map[string]any) []any {
	hooks, _ := doc["hooks"].(map[string]any)
	groups, _ := hooks["PreToolUse"].([]any)
	return groups
}

func addHook(doc map[string]any, group map[string]any) {
	hooks, ok := doc["hooks"].(map[string]any)
	if !ok {
		hooks = map[string]any{}
		doc["hooks"] = hooks
	}
	groups, _ := hooks["PreToolUse"].([]any)
	hooks["PreToolUse"] = append(groups, group)
}

// removeHook drops every handler whose command matches, and any group left
// empty by that. It reports whether anything was removed.
func removeHook(doc map[string]any, match func(string) bool) bool {
	hooks, _ := doc["hooks"].(map[string]any)
	groups, _ := hooks["PreToolUse"].([]any)
	if len(groups) == 0 {
		return false
	}
	removed := false
	var keptGroups []any
	for _, g := range groups {
		group, _ := g.(map[string]any)
		handlers, _ := group["hooks"].([]any)
		var kept []any
		for _, h := range handlers {
			spec, _ := h.(map[string]any)
			if cmd, _ := spec["command"].(string); cmd != "" && match(cmd) {
				removed = true
				continue
			}
			kept = append(kept, h)
		}
		if group != nil && len(kept) == 0 && len(handlers) > 0 {
			continue
		}
		if group != nil {
			group["hooks"] = kept
		}
		keptGroups = append(keptGroups, g)
	}
	if !removed {
		return false
	}
	if len(keptGroups) == 0 {
		delete(hooks, "PreToolUse")
		if len(hooks) == 0 {
			delete(doc, "hooks")
		}
	} else {
		hooks["PreToolUse"] = keptGroups
	}
	return true
}

func hasHook(doc map[string]any, command string) bool {
	for _, g := range preToolUse(doc) {
		group, _ := g.(map[string]any)
		handlers, _ := group["hooks"].([]any)
		for _, h := range handlers {
			spec, _ := h.(map[string]any)
			if cmd, _ := spec["command"].(string); cmd == command {
				return true
			}
		}
	}
	return false
}

// --- files and manifest ------------------------------------------------------------

func readIfExists(path string) ([]byte, bool, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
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

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func manifestPath(stateDir string) string { return filepath.Join(stateDir, "installs.json") }

func loadManifest(stateDir string) (manifest, error) {
	if stateDir == "" {
		return manifest{}, errors.New("no state directory for the install record")
	}
	raw, exists, err := readIfExists(manifestPath(stateDir))
	if err != nil {
		return manifest{}, err
	}
	m := manifest{Version: 1}
	if exists {
		if err := json.Unmarshal(raw, &m); err != nil {
			return manifest{}, fmt.Errorf("the install record %s is unreadable: %w", manifestPath(stateDir), err)
		}
	}
	return m, nil
}

func saveManifest(stateDir string, m manifest) error {
	m.Version = 1
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(manifestPath(stateDir), append(raw, '\n'), 0o600)
}

func (m manifest) find(harness, scope, path string) int {
	for i, e := range m.Installs {
		if e.Harness == harness && e.Scope == scope && e.Path == path {
			return i
		}
	}
	return -1
}
