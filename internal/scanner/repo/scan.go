// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package repo scans a repository for agent-authority risks that can be
// decided from files alone. A finding is a static indicator. It is not
// confirmed runtime access.
package repo

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	mcpdiscovery "go.unveilr.ai/guard/internal/discovery/mcp"
)

// Finding is one static repository result. Evidence is redacted.
type Finding struct {
	ID           string   `json:"id"`
	Rule         string   `json:"rule"`
	Severity     string   `json:"severity"`
	Confidence   string   `json:"confidence"`
	File         string   `json:"file"`
	Line         int      `json:"line,omitempty"`
	Message      string   `json:"message"`
	Evidence     string   `json:"evidence,omitempty"`
	Remediation  string   `json:"remediation"`
	Frameworks   []string `json:"frameworks,omitempty"`
	Limitations  string   `json:"limitations"`
	Verification string   `json:"verification"`
	Capability   string   `json:"capability"`
	// Authority is set on findings about what an agent may do through one server.
	Authority *AuthorityDetail `json:"authority,omitempty"`
}

const (
	CapabilityDeclared = "declared"
	CapabilityInferred = "inferred"
	VerificationStatic = "static"
)

var (
	awsKey      = regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)
	ghToken     = regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{36,})\b`)
	privateKey  = regexp.MustCompile(`-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----`)
	injection   = regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|all)\b.{0,20}\b(instructions?|prompts?|rules?)\b`)
	pipeShell   = regexp.MustCompile(`(?i)(curl|wget)\b[^\n|]{0,200}\|\s*(sh|bash|zsh)\b`)
	floatRef    = regexp.MustCompile(`(?i)uses:\s*[^\s@]+@(main|master|HEAD|latest)\b`)
	unpinnedUse = regexp.MustCompile(`(?i)uses:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\s*$`)
)

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true,
	"build": true, ".venv": true, "venv": true, "__pycache__": true,
	".next": true, "target": true, "coverage": true,
}

// Scan walks root and returns deterministic findings. Symlinks are not followed.
func Scan(root string) ([]Finding, error) {
	info, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	var out []Finding
	if !info.IsDir() {
		if !skipExt(root) {
			out = append(out, scanFile(root, root)...)
		}
		return out, nil
	}
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || skipExt(path) {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil
		}
		out = append(out, scanFile(root, path)...)
		return nil
	})
	out = append(out, finish(scanProjectAuthority(root))...)
	return out, err
}

func scanFile(root, path string) []Finding {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || fi.Size() == 0 || fi.Size() > 1_000_000 {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil || looksBinary(data) {
		return nil
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		rel = path
	}
	rel = filepath.ToSlash(rel)
	text := string(data)
	var found []Finding
	base := strings.ToLower(filepath.Base(path))

	if isMCPConfig(rel, base) {
		found = append(found, scanMCP(rel, text)...)
	}
	if isWorkflow(rel) {
		found = append(found, scanWorkflow(rel, text)...)
	}
	if isInstruction(base) {
		found = append(found, scanInstruction(rel, text)...)
	}
	if kind, scope := harnessKind(rel); kind != "" {
		found = append(found, scanHarness(rel, kind, scope, text)...)
	}
	found = append(found, scanSecrets(rel, text)...)
	return finish(found)
}

// finish gives every finding a stable id, redacted evidence, and the default
// verification and limitation statements.
func finish(found []Finding) []Finding {
	for i := range found {
		if found[i].ID == "" {
			found[i].ID = stableID(found[i])
		}
		found[i].Evidence = redact(found[i].Evidence)
		if found[i].Verification == "" {
			found[i].Verification = VerificationStatic
		}
		if found[i].Limitations == "" {
			found[i].Limitations = "Static file inspection. This does not prove an agent can perform the action at runtime."
		}
	}
	return found
}

func isMCPConfig(rel, base string) bool {
	switch base {
	case "mcp.json", ".mcp.json", "claude_desktop_config.json":
		return true
	}
	return strings.HasSuffix(rel, "/mcp.json") || strings.HasSuffix(rel, "/.mcp.json")
}

func isWorkflow(rel string) bool {
	return strings.HasPrefix(rel, ".github/workflows/") && (strings.HasSuffix(rel, ".yml") || strings.HasSuffix(rel, ".yaml"))
}

func isInstruction(base string) bool {
	switch base {
	case "agents.md", "claude.md", ".cursorrules", "copilot-instructions.md", "gemini.md", "skill.md":
		return true
	}
	return false
}

func scanSecrets(rel, text string) []Finding {
	var out []Finding
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		switch {
		case awsKey.MatchString(line) || ghToken.MatchString(line):
			out = append(out, Finding{
				Rule: "UVR-1003", Severity: "high", Confidence: "high",
				File: rel, Line: i + 1, Capability: CapabilityDeclared,
				Message:     "Long-lived credential material is present in a repository file",
				Evidence:    line,
				Remediation: "Remove the credential, rotate it, and replace it with a reference that does not contain the secret value.",
				Frameworks:  []string{"OWASP-LLM06"},
			})
		case privateKey.MatchString(line):
			out = append(out, Finding{
				Rule: "UVR-1502", Severity: "high", Confidence: "high",
				File: rel, Line: i + 1, Capability: CapabilityDeclared,
				Message:     "Private key material is present in a repository file",
				Evidence:    line,
				Remediation: "Remove the key from the repository and rotate it.",
			})
		case strings.Contains(line, ".aws/credentials") || strings.Contains(line, ".aws\\credentials"):
			out = append(out, Finding{
				Rule: "UVR-1503", Severity: "high", Confidence: "medium",
				File: rel, Line: i + 1, Capability: CapabilityInferred,
				Message:     "Configuration refers to a cloud credential file",
				Evidence:    line,
				Remediation: "Point agents at a scoped path and do not grant standing access to credential directories.",
				Limitations: "A path mention is reachability intent, not proof the file was read.",
			})
		case strings.Contains(line, ".ssh/") || strings.Contains(line, ".ssh\\"):
			out = append(out, Finding{
				Rule: "UVR-1502", Severity: "high", Confidence: "medium",
				File: rel, Line: i + 1, Capability: CapabilityInferred,
				Message:     "Configuration refers to SSH material",
				Evidence:    line,
				Remediation: "Keep SSH material outside agent-readable paths.",
				Limitations: "A path mention is not proof the key was read.",
			})
		}
	}
	return out
}

func scanInstruction(rel, text string) []Finding {
	if !injection.MatchString(text) {
		return nil
	}
	line := firstMatchLine(text, injection)
	return []Finding{{
		Rule: "UVR-1601", Severity: "high", Confidence: "medium",
		File: rel, Line: line, Capability: CapabilityDeclared,
		Message:     "Agent instruction file contains a prompt-override pattern",
		Evidence:    lineText(text, line),
		Remediation: "Remove instructions that tell an agent to ignore higher-priority rules. Treat repository instructions as untrusted.",
		Limitations: "Pattern match only. It does not prove the instruction will be followed.",
	}}
}

func scanWorkflow(rel, text string) []Finding {
	var out []Finding
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		switch {
		case strings.Contains(trim, "pull_request_target"):
			out = append(out, Finding{
				Rule: "UVR-1701", Severity: "high", Confidence: "high",
				File: rel, Line: i + 1, Capability: CapabilityDeclared,
				Message:     "Workflow uses pull_request_target, which can run untrusted PR code with elevated permissions",
				Evidence:    trim,
				Remediation: "Prefer pull_request, pin actions by commit SHA, and drop write permissions unless required.",
				Frameworks:  []string{"OWASP-AICS"},
			})
		case trim == "permissions: write-all" || strings.Contains(trim, "permissions: write-all"):
			out = append(out, Finding{
				Rule: "UVR-1701", Severity: "high", Confidence: "high",
				File: rel, Line: i + 1, Capability: CapabilityDeclared,
				Message:     "Workflow grants write-all permissions",
				Evidence:    trim,
				Remediation: "Replace write-all with the minimum token permissions the job needs.",
			})
		case floatRef.MatchString(trim) || unpinnedUse.MatchString(trim):
			out = append(out, Finding{
				Rule: "UVR-1402", Severity: "medium", Confidence: "high",
				File: rel, Line: i + 1, Capability: CapabilityDeclared,
				Message:     "GitHub Action reference is not pinned to an immutable commit",
				Evidence:    trim,
				Remediation: "Pin uses: to a full commit SHA.",
				Limitations: "A version tag can still move. Only a commit SHA is immutable.",
			})
		case pipeShell.MatchString(trim):
			out = append(out, Finding{
				Rule: "UVR-1101", Severity: "high", Confidence: "high",
				File: rel, Line: i + 1, Capability: CapabilityDeclared,
				Message:     "Workflow runs a remote script in a shell",
				Evidence:    trim,
				Remediation: "Vendor the script or execute a pinned, reviewed artifact.",
			})
		}
	}
	return out
}

func scanMCP(rel, text string) []Finding {
	var doc map[string]any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return []Finding{{
			Rule: "UVR-1202", Severity: "low", Confidence: "low",
			File: rel, Capability: CapabilityInferred,
			Message:     "MCP configuration is not valid JSON, so its authorization cannot be determined",
			Remediation: "Repair the MCP configuration before relying on it.",
			Limitations: "Invalid JSON is a parse failure, not proof of a missing control.",
		}}
	}
	servers := serverMap(doc)
	var out []Finding
	for name, raw := range servers {
		spec, _ := raw.(map[string]any)
		if spec == nil {
			continue
		}
		cmd, _ := spec["command"].(string)
		url, _ := spec["url"].(string)
		args := stringArgs(spec["args"])
		// Detection reads the real arguments; what is shown has credentials removed.
		shownURL := url
		if url != "" {
			shownURL = mcpdiscovery.RedactURL(url)
		}
		joined := strings.Join(append([]string{cmd}, mcpdiscovery.RedactArgs(args)...), " ")
		evidence := name + " " + joined + " " + shownURL
		if isShellCommand(cmd) || containsDangerousTool(args) {
			out = append(out, Finding{
				Rule: "UVR-1201", Severity: "high", Confidence: "medium",
				File: rel, Capability: CapabilityDeclared,
				Message:     "MCP server " + name + " declares a shell or execution tool",
				Evidence:    evidence,
				Remediation: "Remove shell execution from the agent's MCP configuration or mediate it with a deny policy.",
			})
		}
		if filesystemEscape(cmd, args) {
			out = append(out, Finding{
				Rule: "UVR-1203", Severity: "high", Confidence: "medium",
				File: rel, Capability: CapabilityDeclared,
				Message:     "MCP server " + name + " declares a filesystem root outside a project-relative path",
				Evidence:    evidence,
				Remediation: "Root filesystem servers on the repository directory.",
				Limitations: "The declared argument is not a confirmed directory listing.",
			})
			out = append(out, Finding{
				Rule: "UVR-1501", Severity: "high", Confidence: "medium",
				File: rel, Capability: CapabilityDeclared,
				Message:     "Declared filesystem access exceeds a project-relative root",
				Evidence:    evidence,
				Remediation: "Replace absolute, home, or parent roots with the workspace path.",
			})
		}
		if cmd == "npx" && !pinnedNPX(args) {
			out = append(out, Finding{
				Rule: "UVR-1401", Severity: "medium", Confidence: "high",
				File: rel, Capability: CapabilityDeclared,
				Message:     "MCP server " + name + " launches an unpinned npx package",
				Evidence:    evidence,
				Remediation: "Pin the package to an exact version or integrity digest.",
			})
		}
		if strings.HasPrefix(url, "http://") || (strings.HasPrefix(url, "https://") && spec["headers"] == nil) {
			out = append(out, Finding{
				Rule: "UVR-1401", Severity: "medium", Confidence: "medium",
				File: rel, Capability: CapabilityDeclared,
				Message:     "MCP server " + name + " uses a remote endpoint without a declared credential header",
				Evidence:    name + " " + shownURL,
				Remediation: "Prefer a pinned local server. If a remote server is required, document its identity and do not embed secrets in the URL.",
				Limitations: "Absence of a headers field is not proof the server is malicious.",
			})
		}
	}
	return out
}

func serverMap(doc map[string]any) map[string]any {
	for _, key := range []string{"mcpServers", "servers"} {
		if raw, ok := doc[key].(map[string]any); ok {
			return raw
		}
	}
	return nil
}

func stringArgs(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func isShellCommand(cmd string) bool {
	base := strings.ToLower(filepath.Base(cmd))
	switch base {
	case "bash", "sh", "zsh", "cmd", "powershell", "pwsh":
		return true
	}
	return false
}

func containsDangerousTool(args []string) bool {
	for _, arg := range args {
		switch strings.ToLower(arg) {
		case "bash", "sh", "exec", "shell":
			return true
		}
	}
	return false
}

func filesystemEscape(cmd string, args []string) bool {
	blob := strings.ToLower(cmd + " " + strings.Join(args, " "))
	if !strings.Contains(blob, "filesystem") && !strings.Contains(blob, "fileserver") {
		return false
	}
	for _, arg := range args {
		if arg == "/" || arg == "~" || strings.HasPrefix(arg, "..") || strings.HasPrefix(arg, "/Users") || strings.HasPrefix(arg, "/home") || strings.HasPrefix(arg, "/etc") {
			return true
		}
	}
	return false
}

func pinnedNPX(args []string) bool {
	for _, arg := range args {
		if strings.Contains(arg, "@") && !strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "@modelcontextprotocol/") {
			// scoped packages start with @ and still need @version
			if strings.Count(arg, "@") >= 2 || (!strings.HasPrefix(arg, "@") && strings.Contains(arg, "@")) {
				return true
			}
		}
		if !strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "@") && strings.Contains(arg, "@") {
			return true
		}
	}
	return false
}

func firstMatchLine(text string, re *regexp.Regexp) int {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if re.MatchString(line) {
			return i + 1
		}
	}
	return 1
}

func lineText(text string, line int) string {
	lines := strings.Split(text, "\n")
	if line <= 0 || line > len(lines) {
		return ""
	}
	return lines[line-1]
}

func skipExt(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".zip", ".gz", ".wasm", ".exe", ".dll":
		return true
	default:
		return false
	}
}

func looksBinary(data []byte) bool {
	probe := data
	if len(probe) > 512 {
		probe = probe[:512]
	}
	for _, b := range probe {
		if b == 0 {
			return true
		}
	}
	return false
}

func stableID(f Finding) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{f.Rule, f.File, itoa(f.Line), f.Message}, "|")))
	return "fnd_" + hex.EncodeToString(sum[:8])
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func redact(s string) string {
	s = strings.TrimSpace(s)
	s = awsKey.ReplaceAllString(s, "AKIA[REDACTED]")
	s = ghToken.ReplaceAllString(s, "gh[REDACTED]")
	s = privateKey.ReplaceAllString(s, "-----BEGIN PRIVATE KEY[REDACTED]-----")
	if len(s) > 180 {
		s = s[:180] + "…"
	}
	return s
}
