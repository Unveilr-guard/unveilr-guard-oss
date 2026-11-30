// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package schema

// EvidenceEvent records one authoritative adapter decision. Sensitive action
// arguments must be removed or redacted before this value is persisted.
type EvidenceEvent struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	EventID    string `json:"eventId"`
	Timestamp  string `json:"timestamp"`

	Actor *Actor `json:"actor,omitempty"`
	Agent *Agent `json:"agent,omitempty"`

	Intent    ActionIntent       `json:"intent"`
	Decision  Decision           `json:"decision"`
	Policy    *EvidencePolicy    `json:"policy,omitempty"`
	Adapter   EvidenceAdapter    `json:"adapter"`
	Execution EvidenceExecution  `json:"execution"`
	Redaction *EvidenceRedaction `json:"redaction,omitempty"`
}

type EvidencePolicy struct {
	Name          string `json:"name,omitempty"`
	RuleID        string `json:"ruleId,omitempty"`
	PolicySetHash string `json:"policySetHash,omitempty"`
}

type EvidenceAdapter struct {
	Name          string `json:"name"`
	Version       string `json:"version,omitempty"`
	Authoritative bool   `json:"authoritative"`
}

type EvidenceExecution struct {
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type EvidenceRedaction struct {
	Applied bool     `json:"applied,omitempty"`
	Fields  []string `json:"fields,omitempty"`
}

const (
	ExecutionAllowed      = "allowed"
	ExecutionBlocked      = "blocked"
	ExecutionWarned       = "warned"
	ExecutionUnsupported  = "unsupported"
	ExecutionAdapterError = "adapter-error"
)
