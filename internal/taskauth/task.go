// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package taskauth evaluates a locally declared task authorization.
// It can only tighten a policy decision. Agent prose is not a task.
package taskauth

import (
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"go.unveilr.ai/guard/pkg/schema"
)

const (
	CodeExpired          = "TASK_EXPIRED"
	CodeAgentMismatch    = "TASK_AGENT_MISMATCH"
	CodeSessionMismatch  = "TASK_SESSION_MISMATCH"
	CodeCapabilityDenied = "TASK_CAPABILITY_DENIED"
	CodeResourceDenied   = "TASK_RESOURCE_DENIED"
	CodeProhibited       = "TASK_PROHIBITED"
	CodeMissing          = "TASK_CONTEXT_MISSING"
	CodeSequenceDenied   = "SESSION_SEQUENCE_DENIED"
)

// Authorization is a principal-authored local task contract.
type Authorization struct {
	APIVersion string `yaml:"apiVersion" json:"apiVersion"`
	Kind       string `yaml:"kind" json:"kind"`
	Metadata   struct {
		ID   string `yaml:"id" json:"id"`
		Name string `yaml:"name,omitempty" json:"name,omitempty"`
	} `yaml:"metadata" json:"metadata"`
	Spec Spec `yaml:"spec" json:"spec"`
}

// Spec is the authorized envelope. Empty capabilities fail closed.
type Spec struct {
	AgentID       string   `yaml:"agentId" json:"agentId"`
	SessionID     string   `yaml:"sessionId" json:"sessionId"`
	ExpiresAt     string   `yaml:"expiresAt" json:"expiresAt"`
	Objectives    []string `yaml:"objectives,omitempty" json:"objectives,omitempty"`
	Capabilities  []string `yaml:"capabilities" json:"capabilities"`
	Resources     []string `yaml:"resources,omitempty" json:"resources,omitempty"`
	Prohibited    []string `yaml:"prohibited,omitempty" json:"prohibited,omitempty"`
	PolicyVersion string   `yaml:"policyVersion,omitempty" json:"policyVersion,omitempty"`
	ApprovalRef   string   `yaml:"approvalRef,omitempty" json:"approvalRef,omitempty"`
}

// SequenceRule denies a tool after earlier mediated tools were observed.
type SequenceRule struct {
	ID       string   `yaml:"id"`
	WhenSeen []string `yaml:"whenSeen"`
	Deny     []string `yaml:"deny"`
}

// SessionPolicy is an explicit multi-action policy.
type SessionPolicy struct {
	APIVersion string         `yaml:"apiVersion"`
	Kind       string         `yaml:"kind"`
	Rules      []SequenceRule `yaml:"rules"`
}

// Parse reads one task document.
func Parse(data []byte) (Authorization, error) {
	var a Authorization
	if err := yaml.Unmarshal(data, &a); err != nil {
		return Authorization{}, err
	}
	if a.APIVersion != schema.APIVersion || a.Kind != "TaskAuthorization" {
		return Authorization{}, fmt.Errorf("task authorization must be %s TaskAuthorization", schema.APIVersion)
	}
	if strings.TrimSpace(a.Metadata.ID) == "" || strings.TrimSpace(a.Spec.AgentID) == "" || strings.TrimSpace(a.Spec.SessionID) == "" || a.Spec.ExpiresAt == "" {
		return Authorization{}, fmt.Errorf("task id, agentId, sessionId, and expiresAt are required")
	}
	if _, err := time.Parse(time.RFC3339, a.Spec.ExpiresAt); err != nil {
		return Authorization{}, fmt.Errorf("expiresAt must be RFC3339: %w", err)
	}
	if len(a.Spec.Capabilities) == 0 {
		return Authorization{}, fmt.Errorf("capabilities must be explicit; an empty allow list is rejected")
	}
	return a, nil
}

// ParseSession reads a session policy. An empty document is valid.
func ParseSession(data []byte) (SessionPolicy, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return SessionPolicy{}, nil
	}
	var p SessionPolicy
	if err := yaml.Unmarshal(data, &p); err != nil {
		return SessionPolicy{}, err
	}
	if p.Kind != "" && p.Kind != "SessionPolicy" {
		return SessionPolicy{}, fmt.Errorf("kind must be SessionPolicy")
	}
	return p, nil
}

// Tighten returns a deny decision when the task or session forbids an otherwise
// allowed intent. A nil task leaves the policy decision unchanged.
func Tighten(base schema.Decision, intent schema.ActionIntent, task *Authorization, history []string, sequences []SequenceRule, now time.Time) schema.Decision {
	if task == nil {
		return base
	}
	if base.Effect == schema.EffectDeny || !base.SupportedLocally {
		return base
	}
	if code, reason := evaluate(*task, intent, history, sequences, now); code != "" {
		base.Effect = schema.EffectDeny
		base.SupportedLocally = true
		base.Reason = reason
		base.ReasonCodes = append([]string{code}, base.ReasonCodes...)
		base.MatchedPolicy = task.Metadata.ID
		base.MatchedRule = code
	}
	return base
}

// RequireMissing denies when a caller demanded a task and none was supplied.
func RequireMissing(base schema.Decision, intent schema.ActionIntent) schema.Decision {
	base.Effect = schema.EffectDeny
	base.SupportedLocally = true
	base.Reason = "a task authorization is required and none was provided"
	base.ReasonCodes = []string{CodeMissing}
	base.IntentID = intent.ID
	return base
}

func evaluate(task Authorization, intent schema.ActionIntent, history []string, sequences []SequenceRule, now time.Time) (string, string) {
	exp, err := time.Parse(time.RFC3339, task.Spec.ExpiresAt)
	if err != nil || !now.Before(exp) {
		return CodeExpired, "task authorization is expired"
	}
	if intent.Agent.ID != "" && intent.Agent.ID != task.Spec.AgentID {
		return CodeAgentMismatch, "agent identity does not match the task authorization"
	}
	session, _ := contextString(intent, "sessionId")
	if session != "" && session != task.Spec.SessionID {
		return CodeSessionMismatch, "session does not match the task authorization"
	}
	if session == "" {
		return CodeMissing, "session id is required when a task authorization is bound"
	}
	name := intent.Action.Name
	if contains(task.Spec.Prohibited, name) {
		return CodeProhibited, "action is prohibited by the task authorization"
	}
	if !contains(task.Spec.Capabilities, name) && !contains(task.Spec.Capabilities, intent.Action.Type) {
		return CodeCapabilityDenied, "action is outside the task capability set"
	}
	if len(task.Spec.Resources) > 0 {
		resource := ""
		if intent.Resource != nil {
			resource = intent.Resource.ID
		}
		if path, ok := contextString(intent, "path"); ok {
			resource = path
		}
		if resource == "" || !resourceAllowed(task.Spec.Resources, resource) {
			return CodeResourceDenied, "resource is outside the task resource set"
		}
	}
	for _, rule := range sequences {
		if !contains(rule.Deny, name) {
			continue
		}
		for _, prior := range rule.WhenSeen {
			if contains(history, prior) {
				return CodeSequenceDenied, "session policy " + rule.ID + " denies this action after " + prior
			}
		}
	}
	return "", ""
}

func contextString(intent schema.ActionIntent, key string) (string, bool) {
	if intent.Context == nil {
		return "", false
	}
	v, ok := intent.Context[key].(string)
	return v, ok && v != ""
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func resourceAllowed(prefixes []string, resource string) bool {
	for _, prefix := range prefixes {
		if resource == prefix || strings.HasPrefix(resource, prefix) {
			return true
		}
	}
	return false
}
