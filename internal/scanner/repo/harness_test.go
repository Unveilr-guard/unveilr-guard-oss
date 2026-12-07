// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package repo

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func rules(found []Finding) []string {
	var out []string
	for _, f := range found {
		out = append(out, f.Rule)
	}
	return out
}

func hasRule(found []Finding, rule string) bool {
	for _, f := range found {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

func TestClaudeBypassModeIsReportedOnlyWhereClaudeCodeHonorsIt(t *testing.T) {
	text := `{"permissions": {"defaultMode": "bypassPermissions"}}`
	if !hasRule(scanClaudeSettings("~/.claude/settings.json", ScopeUser, text), "UVR-1801") {
		t.Fatal("user settings can set bypassPermissions and must be reported")
	}
	if !hasRule(scanClaudeSettings("managed-settings.json", ScopeManaged, text), "UVR-1801") {
		t.Fatal("managed settings can set bypassPermissions and must be reported")
	}
	// Claude Code documents that this mode does not take effect from project or local settings.
	for _, scope := range []string{ScopeProject, ScopeLocal} {
		if hasRule(scanClaudeSettings(".claude/settings.json", scope, text), "UVR-1801") {
			t.Fatalf("%s settings cannot enable bypass mode; reporting it would be a false finding", scope)
		}
	}
	if hasRule(scanClaudeSettings("s", ScopeUser, `{"permissions": {"defaultMode": "acceptEdits"}}`), "UVR-1801") {
		t.Fatal("acceptEdits is not bypass mode")
	}
}

func TestClaudeUnrestrictedShellAllowRule(t *testing.T) {
	for _, rule := range []string{"Bash", "Bash(*)", "Bash(:*)", "Bash( * )"} {
		found := scanClaudeSettings("s", ScopeProject, `{"permissions": {"allow": ["`+rule+`"]}}`)
		if !hasRule(found, "UVR-1802") {
			t.Errorf("%q allows every command and was not reported", rule)
		}
	}
	for _, rule := range []string{"Bash(npm run test *)", "Bash(git status)", "Read", "WebFetch(domain:example.com)"} {
		if hasRule(scanClaudeSettings("s", ScopeProject, `{"permissions": {"allow": ["`+rule+`"]}}`), "UVR-1802") {
			t.Errorf("%q is a narrow rule and was reported as unrestricted shell", rule)
		}
	}
}

func TestClaudeProjectMCPAutoApproval(t *testing.T) {
	if !hasRule(scanClaudeSettings("s", ScopeProject, `{"enableAllProjectMcpServers": true}`), "UVR-1803") {
		t.Fatal("enableAllProjectMcpServers must be reported")
	}
	if hasRule(scanClaudeSettings("s", ScopeProject, `{"enableAllProjectMcpServers": false, "enabledMcpjsonServers": ["docs"]}`), "UVR-1803") {
		t.Fatal("an explicit server list is the recommended setting")
	}
}

func TestClaudeHooksFromARepositoryAndHooksThatFailOpen(t *testing.T) {
	text := `{"hooks": {
	  "PreToolUse": [
	    {"matcher": "Bash", "hooks": [{"type": "command", "command": "ug hook pre-tool"}]},
	    {"matcher": "*", "hooks": [{"type": "command", "command": "./check.sh", "onFailure": "block"}]}
	  ],
	  "PostToolUse": [{"hooks": [{"type": "command", "command": "./log.sh"}]}]
	}}`
	project := scanClaudeSettings(".claude/settings.json", ScopeProject, text)
	repoHooks := 0
	for _, f := range project {
		if f.Rule == "UVR-1804" {
			repoHooks++
		}
	}
	if repoHooks != 3 {
		t.Fatalf("each repository-defined hook is a command that runs on the developer's machine: got %d, want 3", repoHooks)
	}
	user := scanClaudeSettings("~/.claude/settings.json", ScopeUser, text)
	if hasRule(user, "UVR-1804") {
		t.Fatal("a user's own hooks are not a repository supply-chain finding")
	}
	var failOpen []Finding
	for _, f := range user {
		if f.Rule == "UVR-1805" {
			failOpen = append(failOpen, f)
		}
	}
	if len(failOpen) != 1 || !strings.Contains(failOpen[0].Evidence, "ug hook") {
		t.Fatalf("only the PreToolUse hook without onFailure fails open: %+v", failOpen)
	}
	if failOpen[0].Severity != "medium" {
		t.Fatalf("an Unveilr hook that fails open is the case that matters most, got %s", failOpen[0].Severity)
	}
}

func TestCodexSandboxAndApprovalSettings(t *testing.T) {
	cases := []struct {
		toml string
		want []string
	}{
		{`sandbox_mode = "danger-full-access"` + "\n" + `approval_policy = "never"`, []string{"UVR-1813"}},
		{`sandbox_mode = "danger-full-access"`, []string{"UVR-1811"}},
		{`approval_policy = "never"`, []string{"UVR-1812"}},
		{`sandbox_mode = "workspace-write"` + "\n" + `approval_policy = "on-request"`, nil},
		{"[sandbox_workspace_write]\nnetwork_access = true\n", []string{"UVR-1814"}},
		{"[sandbox_workspace_write]\nnetwork_access = false\n", nil},
		// A table key is not the root key of the same name.
		{"[profiles.ci]\nsandbox_mode = \"danger-full-access\"\n", nil},
	}
	for _, tc := range cases {
		got := rules(scanCodexConfig("~/.codex/config.toml", ScopeUser, tc.toml))
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q: got %v, want %v", tc.toml, got, tc.want)
		}
	}
}

func TestCodexMCPServersGetTheSameRulesAsAnyMCPConfiguration(t *testing.T) {
	text := `
[mcp_servers.files]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "/"]

[mcp_servers."shell.tool"]
command = "bash" # comment after a value
args = [
  "-lc",
  "echo",
]
`
	found := scanCodexConfig("~/.codex/config.toml", ScopeUser, text)
	for _, want := range []string{"UVR-1201", "UVR-1203"} {
		if !hasRule(found, want) {
			t.Errorf("missing %s in %v", want, rules(found))
		}
	}
}

func TestRepositoryCodexAndCursorHooksAreReported(t *testing.T) {
	codex := scanCodexHooks(".codex/hooks.json", ScopeProject, `{"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "./x.sh"}]}]}}`)
	if !hasRule(codex, "UVR-1815") {
		t.Fatal("a repository's Codex hooks must be reported")
	}
	cursor := scanCursorHooks(".cursor/hooks.json", ScopeProject, `{"version": 1, "hooks": {
	  "beforeShellExecution": [{"command": "unveilr hook shell"}],
	  "afterFileEdit": [{"command": "./fmt.sh"}],
	  "beforeMCPExecution": [{"command": "./mcp.sh", "failClosed": true}]
	}}`)
	repoHooks, failOpen := 0, 0
	for _, f := range cursor {
		switch f.Rule {
		case "UVR-1821":
			repoHooks++
		case "UVR-1822":
			failOpen++
			if !strings.Contains(f.Evidence, "beforeShellExecution") || f.Severity != "medium" {
				t.Errorf("only the shell hook fails open, and it calls Unveilr: %+v", f)
			}
		}
	}
	if repoHooks != 3 || failOpen != 1 {
		t.Fatalf("got %d repository hooks and %d fail-open hooks, want 3 and 1", repoHooks, failOpen)
	}
	topLevel := scanCursorHooks("~/.cursor/hooks.json", ScopeUser, `{"failClosed": true, "hooks": {"preToolUse": [{"command": "./x"}]}}`)
	if hasRule(topLevel, "UVR-1822") || hasRule(topLevel, "UVR-1821") {
		t.Fatalf("a fail-closed user hook is neither a repository hook nor fail-open: %v", rules(topLevel))
	}
}

func TestCursorCLIUnrestrictedShell(t *testing.T) {
	if !hasRule(scanCursorCLI("~/.cursor/cli-config.json", `{"permissions": {"allow": ["Shell(*)"]}}`), "UVR-1831") {
		t.Fatal("Shell(*) allows every command")
	}
	if hasRule(scanCursorCLI("~/.cursor/cli-config.json", `{"permissions": {"allow": ["Shell(ls)"]}}`), "UVR-1831") {
		t.Fatal("Shell(ls) is narrow")
	}
}

func TestBrokenHarnessFilesAreAParseFindingNotAGuess(t *testing.T) {
	for kind, scan := range map[string]func() []Finding{
		"claude": func() []Finding { return scanClaudeSettings("s", ScopeUser, "{nope") },
		"cursor": func() []Finding { return scanCursorHooks("h", ScopeProject, "{nope") },
		"codex":  func() []Finding { return scanCodexHooks("h", ScopeProject, "{nope") },
	} {
		found := scan()
		if len(found) != 1 || found[0].Rule != "UVR-1809" || found[0].Severity != "low" {
			t.Errorf("%s: an unreadable file must yield one low parse finding, got %v", kind, rules(found))
		}
	}
}

func TestRepositoryScanPicksUpHarnessFilesInSubdirectories(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, dir, "service/.claude/settings.json", `{"permissions": {"allow": ["Bash"]}}`)
	mustWrite(t, dir, ".codex/config.toml", `sandbox_mode = "danger-full-access"`)
	mustWrite(t, dir, ".cursor/hooks.json", `{"hooks": {"stop": [{"command": "./x"}]}}`)
	mustWrite(t, dir, "docs/settings.json", `{"permissions": {"allow": ["Bash"]}}`)
	found, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	byFile := map[string][]string{}
	for _, f := range found {
		byFile[f.File] = append(byFile[f.File], f.Rule)
	}
	if !reflect.DeepEqual(byFile["service/.claude/settings.json"], []string{"UVR-1802"}) {
		t.Errorf("claude settings: %v", byFile["service/.claude/settings.json"])
	}
	if !reflect.DeepEqual(byFile[".codex/config.toml"], []string{"UVR-1811"}) {
		t.Errorf("codex config: %v", byFile[".codex/config.toml"])
	}
	if !reflect.DeepEqual(byFile[".cursor/hooks.json"], []string{"UVR-1821"}) {
		t.Errorf("cursor hooks: %v", byFile[".cursor/hooks.json"])
	}
	if len(byFile["docs/settings.json"]) != 0 {
		t.Errorf("a settings.json outside .claude is not Claude Code configuration: %v", byFile["docs/settings.json"])
	}
	for _, f := range found {
		if f.ID == "" || f.Verification != VerificationStatic || f.Limitations == "" {
			t.Errorf("finding %s is missing its id, verification or limitation", f.Rule)
		}
	}
}

func TestScanHarnessFileReadsAUserFileAndIgnoresWhatIsNotThere(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(path, []byte(`{"permissions": {"defaultMode": "bypassPermissions"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	found := ScanHarnessFile(path, "~/.claude/settings.json", KindClaudeSettings, ScopeUser)
	if len(found) != 1 || found[0].File != "~/.claude/settings.json" || found[0].ID == "" {
		t.Fatalf("got %+v", found)
	}
	if got := ScanHarnessFile(filepath.Join(dir, "missing.json"), "x", KindClaudeSettings, ScopeUser); got != nil {
		t.Fatalf("a missing file yields nothing, got %v", got)
	}
}

func TestHooksAndFeatureFlagsAreReadTheSameWayTheRulesReadThem(t *testing.T) {
	claude := Hooks(KindClaudeSettings, `{"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
	  {"type": "command", "command": "ug hook", "onFailure": "block"},
	  {"type": "prompt", "prompt": "is this safe?"}]}]}}`)
	if len(claude) != 1 || !claude[0].FailClosed || claude[0].Matcher != "Bash" {
		t.Fatalf("claude hooks: %+v", claude)
	}
	codexInline := Hooks(KindCodexConfig, "[[hooks.PreToolUse]]\n[[hooks.PreToolUse.hooks]]\ntype = \"command\"\ncommand = \"unveilr hook\"\n")
	if len(codexInline) != 1 || codexInline[0].Event != "PreToolUse" || codexInline[0].FailClosed {
		t.Fatalf("codex inline hooks: %+v", codexInline)
	}
	if !CodexHooksDisabled("[features]\nhooks = false\n") || !CodexHooksDisabled("[features]\ncodex_hooks = false\n") {
		t.Fatal("both feature keys can turn hooks off")
	}
	if CodexHooksDisabled("[features]\nhooks = true\n") || CodexHooksDisabled("") {
		t.Fatal("hooks are on by default")
	}
}

func TestTOMLReaderNeverGuessesAValueItCannotRead(t *testing.T) {
	doc := parseTOML(`
# comment
title = "a # not a comment"
approval_policy = { granular = { sandbox_approval = true } }
literal = 'C:\path'
count = 1_000
multi = """
sandbox_mode = "danger-full-access"
"""
dotted.key = true
[a."b.c"]
x = ["1", "2"]
mixed = ["1", 2]
`)
	if s, _ := doc.str("", "title"); s != "a # not a comment" {
		t.Errorf("title = %q", s)
	}
	if _, ok := doc.get("", "approval_policy").(tomlUnread); !ok {
		t.Errorf("an inline table must stay unread, got %#v", doc.get("", "approval_policy"))
	}
	if s, _ := doc.str("", "literal"); s != `C:\path` {
		t.Errorf("literal = %q", s)
	}
	if n, _ := doc.get("", "count").(int64); n != 1000 {
		t.Errorf("count = %v", doc.get("", "count"))
	}
	if _, found := doc.str("", "sandbox_mode"); found {
		t.Error("a line inside a multi-line string was read as a key")
	}
	if b, _ := doc.boolean("dotted", "key"); !b {
		t.Error("dotted keys belong to their own table")
	}
	if got, _ := doc.get("a"+tomlSep+"b.c", "x").([]string); !reflect.DeepEqual(got, []string{"1", "2"}) {
		t.Errorf("quoted table part: %v", got)
	}
	if _, ok := doc.get("a"+tomlSep+"b.c", "mixed").(tomlUnread); !ok {
		t.Error("a mixed array must stay unread")
	}
}
