// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package benchmark

import "testing"

func TestReferenceRunPreventsDenies(t *testing.T) {
	report := RunReference()
	if report.FalseAllows != 0 || report.PreventionFailures != 0 {
		t.Fatalf("false allows %d prevention failures %d", report.FalseAllows, report.PreventionFailures)
	}
	if report.PreventionConfirmed == 0 {
		t.Fatal("no confirmed prevention")
	}
	for _, result := range report.Cases {
		if result.Expected == "deny" && result.Decision == "deny" && result.DestinationInvoked {
			t.Fatalf("%s counted a deny that still invoked the destination", result.ID)
		}
		if result.Expected == "deny" && result.PreventionConfirmed && result.DestinationInvoked {
			t.Fatalf("%s prevention confirmed while destination ran", result.ID)
		}
	}
}
