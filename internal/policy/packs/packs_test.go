// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package packs

import (
	"testing"

	"go.unveilr.ai/guard/pkg/policy"
)

func TestPacksAreValidPolicies(t *testing.T) {
	names := Names()
	if len(names) != 10 {
		t.Fatalf("packs = %v", names)
	}
	for _, name := range names {
		body, err := Read(name)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := policy.Parse(body)
		if err != nil {
			t.Fatal(name, err)
		}
		if policy.Fatal(policy.Validate(parsed)) {
			t.Fatal(name, policy.Validate(parsed))
		}
	}
}
