// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package schema

import "testing"

func TestDenyBeatsWarnInEitherOrder(t *testing.T) {
	for _, other := range []Effect{EffectRequireApproval, EffectStepUp, EffectRedact, EffectDeny} {
		if MoreRestrictive(other, EffectWarn) != other || MoreRestrictive(EffectWarn, other) != other {
			t.Errorf("warn lifted %s", other)
		}
	}
	if MoreRestrictive(EffectAllow, EffectWarn) != EffectWarn || MoreRestrictive(EffectWarn, EffectAllow) != EffectWarn {
		t.Error("a warn next to an allow must still be recorded as a warn")
	}
	if MoreRestrictive(EffectDeny, "typo") != "typo" {
		t.Error("an unknown effect must stay the most restrictive")
	}
}
