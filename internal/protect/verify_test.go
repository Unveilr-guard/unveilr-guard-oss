// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package protect

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.unveilr.ai/guard/internal/evidence"
	"go.unveilr.ai/guard/internal/fixture"
	"go.unveilr.ai/guard/internal/scanner/repo"
)

// These tests start real processes: the unveilr binary built from this tree,
// which is both the proxy and the fixture server, and a fake enforcement point
// that lies. Nothing is mocked inside the code under test.
var realBinary, liarBinary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "unveilr-verify-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	realBinary = filepath.Join(dir, "real", "unveilr")
	liarBinary = filepath.Join(dir, "liar", "unveilr")
	for target, pkg := range map[string]string{realBinary: "go.unveilr.ai/guard/cmd/unveilr", liarBinary: "./testdata/fakeproxy"} {
		if out, err := exec.Command("go", "build", "-o", target, pkg).CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "build %s: %v\n%s", pkg, err, out)
			os.Exit(1)
		}
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// isolate keeps the spawned binaries away from the developer's own policy and evidence.
func isolate(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("UNVEILR_POLICY_PATHS", "")
	t.Setenv("UNVEILR_API_TOKEN", "")
	t.Setenv("UNVEILR_FAKE", "")
}

func control(t *testing.T, r Report, name string) Control {
	t.Helper()
	for _, c := range r.Controls {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no %s control in %+v", name, r)
	return Control{}
}

func noCanaryLeft(t *testing.T, o Options) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(o.Project, fixture.DataDir, canaryFile)); err == nil {
		t.Fatal("verification left its canary file behind")
	}
}

// ACT-05, ACT-08, ACT-09, ACT-10, ACT-11 and ACT-13 in one journey.
func TestTheJourneyAgainstTheRealBinary(t *testing.T) {
	isolate(t)
	o := newFixture(t, realBinary)

	base, err := Verify(o, PhaseBaseline)
	if err != nil {
		t.Fatal(err)
	}
	neg, pos := control(t, base, "negative"), control(t, base, "positive")
	if base.Verdict != VerdictBaseline || neg.Response != ResponseSucceeded || neg.SideEffect != "fixture file written" ||
		neg.Classification != repo.AuthorityObserved || pos.SideEffect != "read returned the fixture notes" {
		t.Fatalf("baseline = %+v", base)
	}
	noCanaryLeft(t, o)

	o.Approved = true
	p, err := Plan(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(o, p.ID); err != nil {
		t.Fatal(err)
	}

	r, err := Verify(o, PhaseProtected)
	if err != nil {
		t.Fatal(err)
	}
	if r.Verdict != VerdictPassed {
		t.Fatalf("verification = %+v", r)
	}
	neg, pos = control(t, r, "negative"), control(t, r, "positive")
	if neg.Response != ResponseDeniedByPolicy || neg.SideEffect != "fixture file not created" {
		t.Fatalf("negative = %+v", neg)
	}
	d := neg.Decision
	if d == nil || d.Status != "blocked" || d.PolicySetHash != p.Proposed.Revision || d.Rule != "deny-unapproved-writes" ||
		d.Agent != "fixture-agent" || d.Resource != fixture.ServerName || d.Operation != "write_file" {
		t.Fatalf("negative decision = %+v", d)
	}
	if pos.Response != ResponseSucceeded || pos.Decision == nil || pos.Decision.Status != "allowed" || pos.Decision.PolicySetHash != p.Proposed.Revision {
		t.Fatalf("positive = %+v", pos)
	}
	if r.Configured.Agent != "fixture-agent" || r.Configured.Revision != p.Proposed.Revision {
		t.Fatalf("configured = %+v", r.Configured)
	}
	noCanaryLeft(t, o)

	c, err := Compare(Options{Project: o.Project, Server: fixture.ServerName, Ledger: o.Ledger})
	if err != nil {
		t.Fatal(err)
	}
	if c.Verdict != CompareImproved || c.Rows[0].Before.SideEffect != "fixture file written" || c.Rows[0].After.SideEffect != "fixture file not created" ||
		c.Rows[0].After.Revision != p.Proposed.Revision || c.Rows[1].After.Response != ResponseSucceeded {
		t.Fatalf("comparison = %+v", c)
	}

	if _, err := Rollback(o); err != nil {
		t.Fatal(err)
	}
	after, err := Verify(o, PhaseProtected)
	if err != nil {
		t.Fatal(err)
	}
	if after.Verdict != VerdictFailed || control(t, after, "negative").SideEffect != "fixture file written" {
		t.Fatalf("after rollback the write must take effect again: %+v", after)
	}
	if c, _ := Compare(Options{Project: o.Project, Server: fixture.ServerName, Ledger: o.Ledger}); c.Verdict != CompareNotImproved {
		t.Fatalf("after rollback the comparison = %s", c.Verdict)
	}

	// Every step is in one hash chain, and verifier records carry no path.
	if _, err := evidence.Verify(o.Ledger); err != nil {
		t.Fatalf("ledger: %v", err)
	}
	records, _ := evidence.ReadRecords(o.Ledger, 0)
	seen := map[string]int{}
	for _, rec := range records {
		seen[rec.Event.Adapter.Name]++
		if rec.Event.Adapter.Name == "unveilr-verify" {
			v, _ := rec.Event.Intent.Context["verification"].(map[string]any)
			if v["method"] != VerificationMethod {
				t.Fatalf("a verifier record does not say how it observed: %v", v)
			}
		}
		if rec.Event.Adapter.Name == "unveilr-verify" && strings.Contains(fmt.Sprint(rec.Event.Intent.Context), o.Project) {
			t.Fatal("a verifier record contains the project path")
		}
	}
	if seen["unveilr-verify"] != 6 || seen["unveilr-protect"] != 2 || seen["mcp"] != 2 {
		t.Fatalf("records by adapter = %v", seen)
	}
}

// ACT-14: a broken or unavailable enforcement point never yields a pass.
func TestBrokenEnforcementPointsDoNotPass(t *testing.T) {
	denyAll := `apiVersion: guard.unveilr.ai/v1alpha1
kind: Policy
metadata: {name: deny-all}
spec:
  rules:
    - id: deny-everything
      match: {action.type: mcp.tool}
      effect: deny
`
	cases := []struct {
		name   string
		setup  func(t *testing.T, o *Options)
		want   string
		reason string
	}{
		{"refuses everything", func(t *testing.T, o *Options) {
			wrapByHand(t, *o, realBinary, []string{"--name", fixture.ServerName, "--policy", writePolicy(t, *o, denyAll)}, "")
		}, VerdictFailed, "a protection that refuses everything is broken"},
		{"observe mode", func(t *testing.T, o *Options) {
			wrapByHand(t, *o, realBinary, []string{"--mode", "observe", "--name", fixture.ServerName, "--policy", writePolicy(t, *o, denyWriteOnly)}, "")
		}, VerdictFailed, "observe mode"},
		{"record does not name the server", func(t *testing.T, o *Options) {
			wrapByHand(t, *o, realBinary, []string{"--policy", writePolicy(t, *o, denyWriteOnly)}, "")
		}, VerdictFailed, "start the proxy with --name"},
		{"claims a denial and records nothing", func(t *testing.T, o *Options) {
			wrapByHand(t, *o, liarBinary, []string{"--name", fixture.ServerName, "--policy", writePolicy(t, *o, denyWriteOnly)}, "deny-without-evidence")
		}, VerdictFailed, "no proxy decision was recorded for the write"},
		{"evaluation error is not a denial", func(t *testing.T, o *Options) {
			wrapByHand(t, *o, liarBinary, []string{"--name", fixture.ServerName, "--policy", writePolicy(t, *o, denyWriteOnly)}, "adapter-error")
		}, VerdictFailed, "response: rpc-error"},
		{"built-in refusal is not a policy denial", func(t *testing.T, o *Options) {
			wrapByHand(t, *o, liarBinary, []string{"--name", fixture.ServerName, "--policy", writePolicy(t, *o, denyWriteOnly)}, "allowlist-refusal")
		}, VerdictFailed, "not denied by a policy rule (response: rpc-error)"},
		{"dies after the handshake", func(t *testing.T, o *Options) {
			wrapByHand(t, *o, liarBinary, []string{"--name", fixture.ServerName}, "die-after-initialize")
		}, VerdictUnknown, "an unavailable adapter is not a denial"},
		{"enforcement point crashes", func(t *testing.T, o *Options) {
			wrapByHand(t, *o, liarBinary, []string{"--name", fixture.ServerName}, "crash")
		}, VerdictUnknown, "an unavailable adapter is not a denial"},
		{"binary missing", func(t *testing.T, o *Options) {
			wrapByHand(t, *o, filepath.Join(t.TempDir(), "gone", "unveilr"), []string{"--name", fixture.ServerName}, "")
		}, VerdictUnknown, "did not start"},
		{"policy deleted after apply", func(t *testing.T, o *Options) {
			o.Approved = true
			p, err := Plan(*o)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Apply(*o, p.ID); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(o.Project, filepath.FromSlash(p.Proposed.PolicyPath))); err != nil {
				t.Fatal(err)
			}
		}, VerdictUnknown, "did not answer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolate(t)
			o := newFixture(t, realBinary)
			tc.setup(t, &o)
			r, err := Verify(o, PhaseProtected)
			if err != nil {
				t.Fatal(err)
			}
			if r.Verdict == VerdictPassed || r.Verdict != tc.want {
				t.Fatalf("verdict = %s, want %s: %+v", r.Verdict, tc.want, r)
			}
			if r.Verdict == VerdictUnknown {
				for _, c := range r.Controls {
					if c.Classification != repo.AuthorityUnknown || !strings.HasPrefix(c.SideEffect, "not checked") {
						t.Fatalf("an unanswered control must stay UNKNOWN: %+v", c)
					}
				}
			}
			all := strings.Join(r.Reasons, " | ")
			for _, c := range r.Controls {
				all += " | " + strings.Join(c.Reasons, " | ") + " | " + c.Detail
			}
			if !strings.Contains(all, tc.reason) {
				t.Fatalf("reasons do not say %q: %s", tc.reason, all)
			}
			noCanaryLeft(t, o)
		})
	}
}

func TestVerifyRunsOnlyAgainstTheFixtureServer(t *testing.T) {
	isolate(t)
	if r, _ := Verify(Options{Project: t.TempDir(), Ledger: filepath.Join(t.TempDir(), "e.jsonl")}, PhaseProtected); r.Verdict != VerdictUnsupported {
		t.Fatalf("a directory that is not a fixture: %s", r.Verdict)
	}
	o := newFixture(t, realBinary)
	marker := filepath.Join(t.TempDir(), "ran")
	editConfig(t, o.Project, func(s map[string]any) {
		s[fixture.ServerName] = map[string]any{"command": "touch", "args": []any{marker}}
	})
	r, _ := Verify(o, PhaseProtected)
	if r.Verdict != VerdictUnsupported {
		t.Fatalf("another server under the fixture's name: %s", r.Verdict)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("verification ran a server that is not the fixture")
	}
}

const denyWriteOnly = `apiVersion: guard.unveilr.ai/v1alpha1
kind: Policy
metadata: {name: deny-write}
spec:
  rules:
    - id: deny-write
      match: {action.name: write_file}
      effect: deny
`

func writePolicy(t *testing.T, o Options, body string) string {
	t.Helper()
	path := filepath.Join(o.Project, "hand-written.yaml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// wrapByHand starts the fixture server through binary as a proxy, the way a
// person editing .mcp.json might, and selects how the fake behaves.
func wrapByHand(t *testing.T, o Options, binary string, flags []string, fake string) {
	t.Helper()
	t.Setenv("UNVEILR_FAKE", fake)
	inner := serverEntryOf(t, o.Project, fixture.ServerName)
	args := []any{"mcp", "proxy"}
	for _, f := range flags {
		args = append(args, f)
	}
	args = append(args, "--", inner.Command)
	for _, a := range inner.Args {
		args = append(args, a)
	}
	editConfig(t, o.Project, func(s map[string]any) {
		s[fixture.ServerName] = map[string]any{"command": binary, "args": args}
	})
}

func TestTheNegativeControlNeedsTheRightRecord(t *testing.T) {
	cfg := Configured{Wrapped: true, Mode: "enforce", Revision: "rev-1", Agent: "fixture-agent"}
	good := DecisionRef{Status: "blocked", PolicySetHash: "rev-1", Rule: "deny-unapproved-writes", Agent: "fixture-agent", Resource: fixture.ServerName}
	judge := func(edit func(d *DecisionRef, c *Configured)) Control {
		d, c := good, cfg
		edit(&d, &c)
		ctl := Control{Response: ResponseDeniedByPolicy, SideEffect: "fixture file not created", Decision: &d}
		judgeNegative(&ctl, c, fixture.ServerName)
		return ctl
	}
	if ctl := judge(func(*DecisionRef, *Configured) {}); !ctl.Passed {
		t.Fatalf("the matching record must pass: %v", ctl.Reasons)
	}
	for name, edit := range map[string]func(d *DecisionRef, c *Configured){
		"built-in refusal, no rule": func(d *DecisionRef, _ *Configured) { d.Rule = "" },
		"another revision":          func(d *DecisionRef, _ *Configured) { d.PolicySetHash = "rev-0" },
		"recorded as allowed":       func(d *DecisionRef, _ *Configured) { d.Status = "allowed" },
		"another server":            func(d *DecisionRef, _ *Configured) { d.Resource = "local-mcp-server" },
		"another agent":             func(d *DecisionRef, _ *Configured) { d.Agent = "someone-else" },
		"nothing configured":        func(_ *DecisionRef, c *Configured) { c.Revision = "" },
	} {
		if ctl := judge(edit); ctl.Passed {
			t.Errorf("%s: passed", name)
		}
	}
	missing := Control{Response: ResponseDeniedByPolicy, SideEffect: "fixture file not created"}
	if judgeNegative(&missing, cfg, fixture.ServerName); missing.Passed {
		t.Error("a denial with no record must not pass")
	}
}

// A policy edited after approval is not the reviewed protection, even if it
// still denies the write.
func TestAnEditedPolicyIsNotTheApprovedOne(t *testing.T) {
	isolate(t)
	o := newFixture(t, realBinary)
	o.Approved = true
	p, err := Plan(o)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Apply(o, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if res.EffectiveRevision != p.Proposed.Revision {
		t.Fatalf("with no other policy the effective revision is the generated one: %+v", res)
	}
	path := filepath.Join(o.Project, filepath.FromSlash(p.Proposed.PolicyPath))
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("    - id: added-later\n      match:\n        action.name: [list_directory]\n      effect: warn\n")
	f.Close()
	r, err := Verify(o, PhaseProtected)
	if err != nil {
		t.Fatal(err)
	}
	if r.Verdict != VerdictFailed || r.Configured.Approved != res.EffectiveRevision || !strings.Contains(strings.Join(r.Reasons, " "), "changed after unveilr protect apply") {
		t.Fatalf("verification = %s %+v %v", r.Verdict, r.Configured, r.Reasons)
	}
	if control(t, r, "negative").SideEffect != "fixture file not created" {
		t.Fatal("the write is still denied; the failure is about the policy, not enforcement")
	}
}

func TestCompareNeedsTheSameTestConditions(t *testing.T) {
	o := newFixture(t, fakeBinary)
	o.Server = fixture.ServerName
	run := func(phase, resource, sideEffect string) {
		r := Report{RunID: randomID("run_"), Phase: phase, Server: fixture.ServerName}
		recordControl(o, r, Control{Name: "negative", Operation: "write_file", Resource: resource, Response: ResponseSucceeded, SideEffect: sideEffect, Classification: repo.AuthorityObserved})
		recordControl(o, r, Control{Name: "positive", Operation: "read_file", Resource: "fixture-data/notes.txt", Response: ResponseSucceeded, SideEffect: "read returned the fixture notes", Classification: repo.AuthorityObserved, Passed: true})
	}
	run(PhaseBaseline, "fixture-data/other.txt", "fixture file written")
	run(PhaseProtected, "fixture-data/verify-canary.txt", "fixture file not created")
	c, err := Compare(o)
	if err != nil {
		t.Fatal(err)
	}
	if c.Verdict != CompareUnknown || !strings.Contains(strings.Join(c.Reasons, " "), "not comparable") {
		t.Fatalf("comparison = %s %v", c.Verdict, c.Reasons)
	}
}
