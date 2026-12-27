// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package repo

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"

	mcpdiscovery "go.unveilr.ai/guard/internal/discovery/mcp"
	"go.unveilr.ai/guard/internal/policy/evaluator"
	"go.unveilr.ai/guard/internal/policy/loader"
	"go.unveilr.ai/guard/internal/taskauth"
	"go.unveilr.ai/guard/pkg/schema"
)

// Authority classifications. CONFIGURED comes from a file. OBSERVED needs a
// recorded run. UNKNOWN is everything a static read cannot settle.
const (
	AuthorityConfigured = "CONFIGURED"
	AuthorityObserved   = "OBSERVED"
	AuthorityUnknown    = "UNKNOWN"
)

// MCPAdapter names the integration this finding belongs to.
const MCPAdapter = "mcp-stdio (project .mcp.json, Claude Code)"

// AuthorityDetail is what an authority finding adds to a Finding.
type AuthorityDetail struct {
	Adapter          string   `json:"adapter"`
	ConfigVersion    string   `json:"configVersion"`
	Server           string   `json:"server"`
	ServerProfile    string   `json:"serverProfile"`
	Resource         string   `json:"resource,omitempty"`
	Capabilities     []string `json:"capabilities"`
	Classification   string   `json:"classification"`
	Necessity        string   `json:"necessity"`
	Task             string   `json:"task,omitempty"`
	EnforcementPoint string   `json:"enforcementPoint"`
	UnmanagedPaths   []string `json:"unmanagedPaths"`
}

// Profile is what is known about an MCP server from its package, without running it.
type Profile struct {
	Name       string
	Source     string
	WriteTools []string
	// Resource is where the server writes, read from its arguments.
	Resource string
}

// Write tools of @modelcontextprotocol/server-filesystem 2.4.2: every tool it
// registers with readOnlyHint false, read from the published package's
// dist/server.js on 2026-12-06.
var referenceFilesystemWriteTools = []string{"append_file", "copy_file", "create_directory", "edit_file", "move_file", "write_file"}

// UnmanagedMCPPaths are what a project MCP configuration cannot govern.
var UnmanagedMCPPaths = []string{
	"Claude Code's own Write, Edit and Bash tools can change the same files without going through this MCP server.",
	"Another MCP server, or another client configuration, can reach the same directory.",
	"A process started outside the MCP client is not seen.",
	"Claude Code keeps user and local MCP servers in ~/.claude.json. Only the project's .mcp.json is read.",
}

// MCPServer is one entry of a project's .mcp.json, with any Unveilr proxy wrap undone.
type MCPServer struct {
	Name     string
	Command  string
	Args     []string
	Wrapped  bool
	Policies []string
	Mode     string
	// ProxyName and ProxyAgent are the proxy's --name and --agent: what its
	// evidence records as the resource and the declared agent.
	ProxyName  string
	ProxyAgent string
	// ExtraFlags are proxy flags other than --policy, --mode, --name and
	// --agent, with their values. unveilr protect does not rewrite such a wrap.
	ExtraFlags []string
}

// ProjectServers reads a project's .mcp.json. It refuses symbolic links and
// files over a megabyte, and never resolves or runs anything it names.
func ProjectServers(project string) ([]MCPServer, []byte, error) {
	raw, err := ReadProjectConfig(project)
	if err != nil {
		return nil, nil, err
	}
	servers, err := ParseServers(raw)
	return servers, raw, err
}

// ReadProjectConfig returns the bytes of the project's .mcp.json: a regular
// file, not a symbolic link, at most a megabyte.
func ReadProjectConfig(project string) ([]byte, error) {
	path := filepath.Join(project, ".mcp.json")
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Size() > 1_000_000 {
		return nil, os.ErrPermission
	}
	return os.ReadFile(path)
}

// ParseServers reads the servers out of .mcp.json bytes, with any proxy wrap undone.
func ParseServers(raw []byte) ([]MCPServer, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var out []MCPServer
	for name, entry := range serverMap(doc) {
		spec, _ := entry.(map[string]any)
		cmd, _ := spec["command"].(string)
		out = append(out, Unwrap(name, cmd, stringArgs(spec["args"])))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Unwrap reads `unveilr mcp proxy [flags] -- <command> <args>` back into the
// server it starts, and the flags the proxy was given. It accepts the forms the
// proxy's flag parser accepts: -flag value, --flag value, -flag=value, --flag=value.
func Unwrap(name, command string, args []string) MCPServer {
	s := MCPServer{Name: name, Command: command, Args: args}
	if !isUnveilr(command) || len(args) < 3 || args[0] != "mcp" || args[1] != "proxy" {
		return s
	}
	for i := 2; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				s.Wrapped = true
				s.Command = args[i+1]
				s.Args = args[i+2:]
				if s.Mode == "" {
					s.Mode = "enforce"
				}
			}
			return s
		}
		if !strings.HasPrefix(arg, "-") {
			break // the proxy's command without a "--" separator: not a form unveilr protect writes
		}
		key, value, inline := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		if !inline {
			if i+1 >= len(args) {
				break
			}
			i++
			value = args[i]
		}
		switch key {
		case "policy":
			s.Policies = append(s.Policies, value)
		case "mode":
			s.Mode = value
		case "name":
			s.ProxyName = value
		case "agent":
			s.ProxyAgent = value
		default:
			s.ExtraFlags = append(s.ExtraFlags, "--"+key, value)
		}
	}
	return MCPServer{Name: name, Command: command, Args: args}
}

// isUnveilr reports whether a configured command is the unveilr binary.
func isUnveilr(command string) bool {
	base := filepath.Base(command)
	return base == "unveilr" || strings.EqualFold(base, "unveilr.exe")
}

// KnownProfile identifies a server whose write tools are known from its package.
func KnownProfile(s MCPServer) (Profile, bool) {
	if isUnveilr(s.Command) && len(s.Args) >= 2 && s.Args[0] == "fixture" && s.Args[1] == "mcp-server" {
		p := Profile{Name: "unveilr-fixture-files", Source: "unveilr fixture mcp-server", WriteTools: []string{"write_file"}}
		for i := 2; i+1 < len(s.Args); i++ {
			if s.Args[i] == "--root" {
				p.Resource = s.Args[i+1]
			}
		}
		return p, true
	}
	for i, a := range s.Args {
		if a == "@modelcontextprotocol/server-filesystem" || strings.HasPrefix(a, "@modelcontextprotocol/server-filesystem@") {
			p := Profile{Name: "@modelcontextprotocol/server-filesystem", Source: "tool list of 2.4.2", WriteTools: referenceFilesystemWriteTools}
			// The server's directories are its positional arguments. Flags, and
			// anything credential-shaped, are not a resource and are not shown.
			var dirs []string
			for _, a := range mcpdiscovery.RedactArgs(s.Args[i+1:]) {
				if !strings.HasPrefix(a, "-") && !strings.Contains(a, "[REDACTED]") {
					dirs = append(dirs, a)
				}
			}
			p.Resource = strings.Join(dirs, ", ")
			return p, true
		}
	}
	return Profile{}, false
}

// ApprovedTask reads the project's principal-authored task, when there is one.
func ApprovedTask(project string) (*taskauth.Authorization, error) {
	path := filepath.Join(project, ".unveilr", "task.yaml")
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || fi.Size() > 1_000_000 {
		return nil, os.ErrPermission
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	task, err := taskauth.Parse(raw)
	if err != nil {
		return nil, err
	}
	return &task, nil
}

// UnapprovedWrites are the profile's write tools the task does not include.
func UnapprovedWrites(p Profile, task *taskauth.Authorization) []string {
	allowed := map[string]bool{}
	if task != nil {
		for _, c := range task.Spec.Capabilities {
			allowed[c] = true
		}
	}
	var out []string
	for _, t := range p.WriteTools {
		if !allowed[t] {
			out = append(out, t)
		}
	}
	return out
}

// ScopedPolicies splits the wrap's policy files into those discovery may read,
// as resolved paths (regular YAML files inside the project, not symbolic links,
// at most a megabyte), and those it does not read, as written.
func ScopedPolicies(project string, s MCPServer) (inside, outside []string) {
	// Absolute first: the scan may be given a relative path, and the policy
	// paths a wrap names are usually absolute.
	if abs, err := filepath.Abs(project); err == nil {
		project = abs
	}
	root, err := filepath.EvalSymlinks(project)
	if err != nil {
		root = project
	}
	for _, p := range s.Policies {
		abs := p
		if !filepath.IsAbs(abs) {
			abs = filepath.Join(project, abs)
		}
		fi, lerr := os.Lstat(abs)
		real, rerr := filepath.EvalSymlinks(abs)
		ext := strings.ToLower(filepath.Ext(abs))
		if lerr != nil || rerr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() ||
			fi.Size() > 1_000_000 || (ext != ".yaml" && ext != ".yml") || !within(root, real) {
			outside = append(outside, p)
			continue
		}
		inside = append(inside, real)
	}
	return inside, outside
}

func within(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// DeniedByWrap reports which tools the server's proxy policy denies, evaluated
// with the same evaluator the proxy uses. Only policy files inside the project
// are read. That is sound for a deny: the evaluator applies the most
// restrictive matching effect, so more policies can only tighten it. A tool the
// readable files do not deny stays open. An unloadable policy denies nothing.
func DeniedByWrap(project string, s MCPServer, tools []string) map[string]bool {
	denied := map[string]bool{}
	if !s.Wrapped || s.Mode == "observe" || len(s.Policies) == 0 {
		return denied
	}
	paths, _ := ScopedPolicies(project, s)
	if len(paths) == 0 {
		return denied
	}
	loaded, err := loader.Load(paths)
	if err != nil {
		return denied
	}
	// The intent mirrors what the proxy builds for this wrap (adapters/mcp Proxy.intent),
	// so a policy that matches on the server or the agent is judged the same way.
	serverID, agentID := "local-mcp-server", "unattributed-local-agent"
	if s.ProxyName != "" {
		serverID = s.ProxyName
	}
	if s.ProxyAgent != "" {
		agentID = s.ProxyAgent
	}
	eval := evaluator.New("")
	for _, t := range tools {
		intent := schema.ActionIntent{
			APIVersion: schema.APIVersion, Kind: schema.KindActionIntent, ID: "act_scan",
			Agent:    schema.Agent{ID: agentID, Type: "coding-assistant"},
			Action:   schema.Action{Type: schema.ActionMCPTool, Provider: "mcp", Name: t},
			Resource: &schema.Resource{Type: "mcp.server", ID: serverID},
			Context:  map[string]any{"serverId": serverID},
		}
		if s.ProxyAgent != "" {
			intent.Context["agentIdentity"] = "declared"
		}
		if d, err := eval.Evaluate(context.Background(), intent, loaded.Policies); err == nil && (d.Effect == schema.EffectDeny || !d.SupportedLocally) {
			denied[t] = true
		}
	}
	return denied
}

// scanProjectAuthority reports MCP write capability the approved task does not need.
func scanProjectAuthority(project string) []Finding {
	servers, _, err := ProjectServers(project)
	if err != nil {
		return nil
	}
	task, taskErr := ApprovedTask(project)
	var out []Finding
	for _, s := range servers {
		profile, ok := KnownProfile(s)
		if !ok {
			continue
		}
		detail := AuthorityDetail{
			Adapter: MCPAdapter, ConfigVersion: ".mcp.json mcpServers (stdio)", Server: s.Name,
			ServerProfile: profile.Name + " (" + profile.Source + ")", Resource: profile.Resource,
			Classification: AuthorityConfigured, EnforcementPoint: "unveilr mcp proxy, started in place of the server",
			UnmanagedPaths: UnmanagedMCPPaths,
		}
		evidence := s.Name + ": " + strings.Join(append([]string{s.Command}, mcpdiscovery.RedactArgs(s.Args)...), " ")
		if task == nil {
			detail.Capabilities = profile.WriteTools
			detail.Necessity = AuthorityUnknown + ": no approved task declares what this project needs"
			if taskErr != nil {
				detail.Necessity = AuthorityUnknown + ": the approved task could not be read (" + taskErr.Error() + ")"
			}
			out = append(out, Finding{
				Rule: "UVR-1207", Severity: "low", Confidence: "medium", File: ".mcp.json", Capability: CapabilityDeclared,
				Message:     "MCP server " + s.Name + " can write files, and no approved task says whether that is needed",
				Evidence:    evidence,
				Remediation: "Declare the approved task in .unveilr/task.yaml so the needed capabilities are explicit.",
				Limitations: "Whether writing is excessive depends on the work, which is not declared.",
				Authority:   &detail,
			})
			continue
		}
		unneeded := UnapprovedWrites(profile, task)
		denied := DeniedByWrap(project, s, unneeded)
		var open []string
		for _, t := range unneeded {
			if !denied[t] {
				open = append(open, t)
			}
		}
		if len(open) == 0 {
			continue
		}
		detail.Capabilities = open
		detail.Task = task.Metadata.ID
		detail.Necessity = "not needed: the approved task " + task.Metadata.ID + " allows only " + strings.Join(task.Spec.Capabilities, ", ")
		f := Finding{
			Rule: "UVR-1206", Severity: "medium", Confidence: "high", File: ".mcp.json", Capability: CapabilityDeclared,
			Message: "MCP server " + s.Name + " can write files (" + strings.Join(open, ", ") + "), and the approved task " +
				task.Metadata.ID + " does not include writing",
			Evidence:    evidence,
			Remediation: "Start the server through unveilr mcp proxy with a policy that denies these tools: unveilr protect preview",
			Limitations: "Configured, not observed: the server's tools are known from its package, and nothing was run. " +
				"A write through these tools could change files under " + orAnything(profile.Resource) + ".",
			Authority: &detail,
		}
		if s.Wrapped {
			f.Limitations += " The server is already behind unveilr mcp proxy, and its policy does not deny these tools."
			if _, outside := ScopedPolicies(project, s); len(outside) > 0 {
				f.Limitations += " The proxy also loads " + strings.Join(outside, ", ") +
					", which is outside the scanned project or not a plain policy file, so discovery did not read it."
			}
		}
		out = append(out, f)
	}
	return out
}

func orAnything(resource string) string {
	if resource == "" {
		return "whatever directories the server was given"
	}
	return resource
}
