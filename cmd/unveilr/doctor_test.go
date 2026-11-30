// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"
	"testing"

	"go.unveilr.ai/guard/internal/config"
)

func TestDoctorIsOfflineWhenEnterpriseIsNotConfigured(t *testing.T) {
	t.Parallel()
	report := runDoctor(config.Config{
		SaaSURL:      "http://127.0.0.1:1",
		EvidencePath: filepath.Join(t.TempDir(), "missing.jsonl"),
	})
	enterprise := doctorCheckNamed(t, report, "Enterprise")
	if enterprise.Status != doctorNotInstalled {
		t.Fatalf("enterprise status = %q, want %q", enterprise.Status, doctorNotInstalled)
	}
	proxy := doctorCheckNamed(t, report, "MCP proxy")
	if proxy.Status != doctorSupported {
		t.Fatalf("MCP proxy status = %q", proxy.Status)
	}
}

func TestDoctorReportsMissingEvidenceWithoutCreatingIt(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "missing.jsonl")
	report := runDoctor(config.Config{EvidencePath: path})
	check := doctorCheckNamed(t, report, "Evidence")
	if check.Status != doctorNotInstalled {
		t.Fatalf("evidence status = %q, want %q", check.Status, doctorNotInstalled)
	}
}

func doctorCheckNamed(t *testing.T, report doctorReport, name string) doctorCheck {
	t.Helper()
	for _, check := range report.Checks {
		if check.Name == name {
			return check
		}
	}
	t.Fatalf("doctor report has no %q check", name)
	return doctorCheck{}
}
