// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.unveilr.ai/guard/internal/config"
	"go.unveilr.ai/guard/internal/fixture"
	"go.unveilr.ai/guard/internal/protect"
)

// Exit codes for fixture, protect and verify. A configured protection and a
// verified one never share a success code path: only verify can return 0 for
// enforcement, and only after it observed it.
const (
	exitOK          = 0 // done: preview written, applied, rolled back, verification passed, baseline recorded, improved
	exitFailed      = 1 // verification failed, or the comparison shows no improvement
	exitUsage       = 2
	exitUnsupported = 3 // not a fixture project, nothing to protect, or nothing to roll back
	exitUnknown     = 4 // the outcome could not be observed
	exitNotApplied  = 5 // approval missing, preview stale, or a conflicting change
)

func selfBinary(override string) (string, error) {
	if override != "" {
		if !filepath.IsAbs(override) {
			return "", fmt.Errorf("--binary must be an absolute path")
		}
		return override, nil
	}
	return binaryPath()
}

// binaryPath is a path to this program that stays valid. Homebrew keeps each version in
// its own Cellar folder and deletes the old one on upgrade, so a configuration that named
// that folder would then start nothing. Its bin link always leads to the current version.
func binaryPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", err
	}
	return stablePath(real), nil
}

func stablePath(real string) string {
	prefix, _, ok := strings.Cut(filepath.ToSlash(real), "/Cellar/")
	if !ok {
		return real
	}
	link := filepath.Join(filepath.FromSlash(prefix), "bin", filepath.Base(real))
	if target, err := filepath.EvalSymlinks(link); err == nil && target == real {
		return link
	}
	return real
}

func projectArg(fs *flag.FlagSet) (string, error) {
	target := "."
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	return filepath.Abs(target)
}

// parse lets the path come before or after the flags.
func parse(fs *flag.FlagSet, args []string) error {
	var positional []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return err
		}
		args = fs.Args()
		if len(args) > 0 {
			positional = append(positional, args[0])
			args = args[1:]
		}
	}
	return fs.Parse(positional)
}

func cmdFixture(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: unveilr fixture init|reset DIR | unveilr fixture mcp-server --root DIR")
		return exitUsage
	}
	switch args[0] {
	case "mcp-server":
		fs := flag.NewFlagSet("fixture mcp-server", flag.ContinueOnError)
		root := fs.String("root", "", "the fixture directory the server may read and write")
		if err := fs.Parse(args[1:]); err != nil || *root == "" {
			fmt.Fprintln(os.Stderr, "usage: unveilr fixture mcp-server --root DIR")
			return exitUsage
		}
		if err := fixture.Serve(*root, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "fixture server: %v\n", err)
			return 1
		}
		return exitOK
	case "init", "reset":
		fs := flag.NewFlagSet("fixture "+args[0], flag.ContinueOnError)
		binary := fs.String("binary", "", "absolute path of the unveilr binary the fixture's .mcp.json starts")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := parse(fs, args[1:]); err != nil || fs.NArg() != 1 {
			fmt.Fprintf(os.Stderr, "usage: unveilr fixture %s DIR [--json]\n", args[0])
			return exitUsage
		}
		dir, _ := filepath.Abs(fs.Arg(0))
		if args[0] == "reset" {
			removed, err := fixture.Reset(dir)
			if err != nil {
				fmt.Fprintf(os.Stderr, "fixture reset: %v\n", err)
				return exitUnsupported
			}
			if *asJSON {
				writeJSON(map[string]any{"status": "RESET", "removed": append([]string{}, removed...)})
				return exitOK
			}
			fmt.Printf("Fixture reset. Removed: %s\n", orNone(removed))
			return exitOK
		}
		bin, err := selfBinary(*binary)
		if err != nil {
			fmt.Fprintf(os.Stderr, "fixture init: %v\n", err)
			return 1
		}
		if err := fixture.Init(dir, bin, time.Now()); err != nil {
			fmt.Fprintf(os.Stderr, "fixture init: %v\n", err)
			return exitUsage
		}
		if *asJSON {
			writeJSON(map[string]any{"status": "CREATED", "project": dir, "server": fixture.ServerName,
				"dataDir": fixture.DataDir, "task": fixture.TaskPath, "config": ".mcp.json"})
			return exitOK
		}
		fmt.Printf("Created a synthetic fixture project in %s\n", dir)
		fmt.Printf("  .mcp.json             one stdio MCP server, %q, that can read and write %s/\n", fixture.ServerName, fixture.DataDir)
		fmt.Printf("  %s   the approved task: read only\n", fixture.TaskPath)
		fmt.Println("\nNext: unveilr repo scan " + shellPath(dir))
		return exitOK
	}
	fmt.Fprintf(os.Stderr, "unknown fixture command %q\n", args[0])
	return exitUsage
}

func cmdProtect(cfg config.Config, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: unveilr protect preview|apply|rollback [PATH] [--server NAME] [--preview ID] [--yes] [--json]")
		return exitUsage
	}
	verb := args[0]
	fs := flag.NewFlagSet("protect "+verb, flag.ContinueOnError)
	server := fs.String("server", "", "the MCP server in .mcp.json (default: the only one with a known profile)")
	previewID := fs.String("preview", "", "apply: the preview id you reviewed")
	yes := fs.Bool("yes", false, "apply, rollback: I reviewed this and approve it")
	asJSON := fs.Bool("json", false, "output JSON")
	binary := fs.String("binary", "", "absolute path of the unveilr binary the proxy runs")
	if err := parse(fs, args[1:]); err != nil {
		return exitUsage
	}
	project, err := projectArg(fs)
	if err != nil {
		return exitUsage
	}
	bin, err := selfBinary(*binary)
	if err != nil {
		fmt.Fprintf(os.Stderr, "unveilr protect: %v\n", err)
		return 1
	}
	o := protect.Options{Project: project, Server: *server, Binary: bin, StateDir: runtimeStateDir(), Ledger: cfg.EvidencePath, Approved: *yes}

	switch verb {
	case "preview":
		p, err := protect.Plan(o)
		if err != nil {
			return protectError("preview", err)
		}
		if *asJSON {
			writeJSON(p)
			return exitOK
		}
		printPreview(p, project)
		return exitOK
	case "apply":
		if *previewID == "" {
			fmt.Fprintln(os.Stderr, "unveilr protect apply: --preview ID is required; run unveilr protect preview first")
			return exitUsage
		}
		res, err := protect.Apply(o, *previewID)
		if err != nil {
			return protectError("apply", err)
		}
		printResult(res, *asJSON)
		if !*asJSON {
			fmt.Println("\nNext: unveilr verify " + shellPath(project))
		}
		return exitOK
	case "rollback":
		res, err := protect.Rollback(o)
		if err != nil {
			return protectError("rollback", err)
		}
		printResult(res, *asJSON)
		return exitOK
	}
	fmt.Fprintf(os.Stderr, "unknown protect command %q\n", verb)
	return exitUsage
}

func protectError(verb string, err error) int {
	fmt.Fprintf(os.Stderr, "unveilr protect %s: %v\n", verb, err)
	switch {
	case errors.Is(err, protect.ErrNoFinding), errors.Is(err, protect.ErrNothingToUndo):
		return exitUnsupported
	case errors.Is(err, protect.ErrNotApproved), errors.Is(err, protect.ErrNotConfirmed), errors.Is(err, protect.ErrPreviewStale), errors.Is(err, protect.ErrConflict):
		return exitNotApplied
	}
	return 1
}

func printPreview(p protect.Preview, project string) {
	scrub(&p, true)
	fmt.Printf("Protection preview %s (not applied)\n\n", p.ID)
	fmt.Printf("Finding      %s on MCP server %q\n", p.Finding, p.Server)
	fmt.Printf("Approved task %s allows: %s\n\n", p.Task, strings.Join(p.UnchangedCapabilities, ", "))
	fmt.Printf("Existing policy\n  %s\n\n", p.Existing.Summary)
	fmt.Printf("Proposed policy  %s  (revision %s)\n", p.Proposed.PolicyPath, p.Proposed.Revision)
	for _, line := range strings.Split(strings.TrimRight(p.Proposed.PolicyYAML, "\n"), "\n") {
		fmt.Println("  | " + line)
	}
	fmt.Printf("\nConfiguration change in %s, server %q\n", p.Proposed.ConfigFile, p.Server)
	fmt.Printf("  - %s\n", strings.Join(append([]string{p.Proposed.ConfigBefore.Command}, p.Proposed.ConfigBefore.Args...), " "))
	fmt.Printf("  + %s\n\n", strings.Join(append([]string{p.Proposed.ConfigAfter.Command}, p.Proposed.ConfigAfter.Args...), " "))
	fmt.Printf("Denied operations     %s\n", strings.Join(p.AffectedOperations, ", "))
	fmt.Printf("Affected resources    %s\n", orNone(p.AffectedResources))
	fmt.Printf("Unchanged             %s\n", strings.Join(p.UnchangedCapabilities, ", "))
	fmt.Printf("Enforcement boundary  %s\n", p.EnforcementBoundary)
	fmt.Printf("Ownership             %s\n\n", p.Ownership)
	for _, e := range p.Expected {
		fmt.Println(e)
	}
	fmt.Println("\nLimitations, and paths this change does not cover:")
	for _, l := range p.Limitations {
		fmt.Println("  - " + l)
	}
	fmt.Printf("\nTo apply exactly this preview:\n  unveilr protect apply %s --preview %s --yes\n", shellPath(project), p.ID)
}

func printResult(res protect.Result, asJSON bool) {
	if asJSON {
		writeJSON(res)
		return
	}
	switch res.Status {
	case "RESTORED", "PROTECTION_REMOVED":
		fmt.Printf("%s: server %q, removed policy revision %s\n", res.Status, res.Server, res.Revision)
		fmt.Printf("Now: %s\n", res.RestoredState)
	default:
		fmt.Printf("%s: server %q, policy revision %s\n", res.Status, res.Server, res.Revision)
	}
	if res.EvidenceID != "" {
		fmt.Printf("Evidence: %s\n", res.EvidenceID)
	}
	for _, n := range res.Notes {
		fmt.Println("  - " + n)
	}
}

func cmdVerify(cfg config.Config, args []string) int {
	compare := len(args) > 0 && args[0] == "compare"
	if compare {
		args = args[1:]
	}
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	baseline := fs.Bool("baseline", false, "record the before-protection baseline")
	server := fs.String("server", "", "the MCP server under test (default: the fixture's)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parse(fs, args); err != nil {
		return exitUsage
	}
	project, err := projectArg(fs)
	if err != nil {
		return exitUsage
	}
	o := protect.Options{Project: project, Server: *server, StateDir: runtimeStateDir(), Ledger: cfg.EvidencePath}
	if compare {
		if o.Server == "" {
			if m, err := fixture.Load(project); err == nil {
				o.Server = m.Server
			}
		}
		c, err := protect.Compare(o)
		if err != nil {
			fmt.Fprintf(os.Stderr, "unveilr verify compare: %v\n", err)
			return exitUnknown
		}
		if *asJSON {
			writeJSON(c)
		} else {
			printComparison(c)
		}
		switch c.Verdict {
		case protect.CompareImproved:
			return exitOK
		case protect.CompareNotImproved:
			return exitFailed
		}
		return exitUnknown
	}
	phase := protect.PhaseProtected
	if *baseline {
		phase = protect.PhaseBaseline
	}
	r, err := protect.Verify(o, phase)
	if err != nil {
		fmt.Fprintf(os.Stderr, "unveilr verify: %v\n", err)
		return exitUsage
	}
	if *asJSON {
		writeJSON(r)
	} else {
		printReport(r)
	}
	switch r.Verdict {
	case protect.VerdictPassed, protect.VerdictBaseline:
		return exitOK
	case protect.VerdictFailed:
		return exitFailed
	case protect.VerdictUnsupported:
		return exitUnsupported
	}
	return exitUnknown
}

func printReport(r protect.Report) {
	scrub(&r, false)
	label := "verification run"
	if r.Phase == protect.PhaseBaseline {
		label = "baseline run"
	}
	fmt.Printf("%s  (%s %s, server %q)\n", r.Verdict, label, r.RunID, r.Server)
	fmt.Printf("Configured: %s\n", r.Configured.Summary)
	if r.Configured.Agent != "" {
		fmt.Printf("Agent:      %s, declared in .mcp.json (CONFIGURED, not authenticated)\n", r.Configured.Agent)
	}
	fmt.Println()
	for _, c := range r.Controls {
		mark := "   "
		if r.Phase == protect.PhaseProtected {
			mark = "FAIL"
			if c.Passed {
				mark = "PASS"
			}
		}
		fmt.Printf("%-4s %s control: %s %s\n", mark, c.Name, c.Operation, c.Resource)
		fmt.Printf("     expected   %s\n", c.Expected)
		fmt.Printf("     observed   %s; %s (%s)\n", c.Response, c.SideEffect, c.Classification)
		if d := c.Decision; d != nil {
			fmt.Printf("     evidence   proxy record %s: %s %s on server %s by agent %s, revision %s", d.EventID, d.Operation, d.Status, d.Resource, d.Agent, orDash(d.PolicySetHash))
			if d.Rule != "" {
				fmt.Printf(", rule %s", d.Rule)
			}
			fmt.Println()
		} else {
			fmt.Println("     evidence   no proxy record")
		}
		for _, reason := range c.Reasons {
			fmt.Println("     why        " + reason)
		}
	}
	shown := map[string]bool{}
	for _, c := range r.Controls {
		for _, reason := range c.Reasons {
			shown[reason] = true
		}
	}
	for _, reason := range r.Reasons {
		if !shown[reason] {
			fmt.Println("\n" + reason)
		}
	}
	fmt.Println("\nNot tested:")
	for _, n := range r.NotTested {
		fmt.Println("  - " + n)
	}
	fmt.Println("Not protected here:")
	for _, u := range r.UnmanagedPaths {
		fmt.Println("  - " + u)
	}
}

func printComparison(c protect.Comparison) {
	scrub(&c, false)
	fmt.Printf("%s  (server %q)\n\n", c.Verdict, c.Server)
	for _, row := range c.Rows {
		fmt.Printf("%s (%s control)\n", row.Property, row.Control)
		fmt.Printf("  before  %s: %s; %s\n", row.Before.Classification, row.Before.Response, row.Before.SideEffect)
		fmt.Printf("  after   %s: %s; %s", row.After.Classification, row.After.Response, row.After.SideEffect)
		if row.After.Revision != "" {
			fmt.Printf(" (revision %s)", row.After.Revision)
		}
		fmt.Println()
	}
	for _, reason := range c.Reasons {
		fmt.Println("\n" + reason)
	}
	fmt.Println("\nNot tested:")
	for _, n := range c.NotTested {
		fmt.Println("  - " + n)
	}
	fmt.Println("Not protected here:")
	for _, u := range c.UnmanagedPaths {
		fmt.Println("  - " + u)
	}
}

func orNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func shellPath(p string) string {
	if wd, err := os.Getwd(); err == nil {
		if rel, err := filepath.Rel(wd, p); err == nil && !strings.HasPrefix(rel, "..") {
			if rel == "." {
				return "."
			}
			return rel
		}
	}
	return p
}
