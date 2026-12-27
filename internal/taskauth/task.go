// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package taskauth evaluates a locally declared task authorization.
// It can only tighten a policy decision. Agent prose is not a task.
package taskauth

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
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
	if err := decodeStrict(data, &a); err != nil {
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
	var p SessionPolicy
	if err := decodeStrict(data, &p); errors.Is(err, io.EOF) {
		return SessionPolicy{}, nil
	} else if err != nil {
		return SessionPolicy{}, err
	}
	if p.Kind != "" && p.Kind != "SessionPolicy" {
		return SessionPolicy{}, fmt.Errorf("kind must be SessionPolicy")
	}
	for _, rule := range p.Rules {
		if len(rule.WhenSeen) == 0 || len(rule.Deny) == 0 {
			return SessionPolicy{}, fmt.Errorf("session rule %q needs whenSeen and deny; without both it never denies", rule.ID)
		}
	}
	return p, nil
}

// decodeStrict rejects unknown keys and extra documents. A misspelled limit would
// otherwise be dropped, and the task would allow what its author meant to refuse.
func decodeStrict(data []byte, into any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(into); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != nil && !errors.Is(err, io.EOF) {
		return err
	} else if extra != nil {
		return errors.New("only one document per file is read")
	}
	return nil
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
	if intent.Agent.ID == "" {
		return CodeMissing, "agent id is required when a task authorization is bound"
	}
	if intent.Agent.ID != task.Spec.AgentID {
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
		if !resourcesAllowed(task.Spec.Resources, intent) {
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

// resourcesAllowed holds every path the action names to the task's scopes. An action
// without a path passes only if a scope is exactly its resource id, because that id is
// a name, such as an MCP server's, and not a place in a folder.
func resourcesAllowed(scopes []string, intent schema.ActionIntent) bool {
	paths, _ := intent.Context["paths"].([]string)
	if p, ok := intent.Context["path"].(string); ok {
		paths = append([]string{p}, paths...)
	}
	if len(paths) == 0 {
		return intent.Resource != nil && intent.Resource.ID != "" && contains(scopes, intent.Resource.ID)
	}
	for _, p := range paths {
		if !resourceAllowed(scopes, p) {
			return false
		}
	}
	return true
}

// resourceAllowed reports whether resource is one of the scopes or lies under one.
// The comparison is on text: it does not resolve symbolic links.
func resourceAllowed(scopes []string, resource string) bool {
	res, ok := cleanResource(resource)
	if !ok {
		return false
	}
	for _, scope := range scopes {
		// "notes/**" is a common way to write everything under notes.
		base, ok := cleanResource(strings.TrimSuffix(scope, "/**"))
		if !ok {
			continue
		}
		switch {
		case res == base:
			return true
		case base == ".":
			if !leavesCurrentFolder(res) {
				return true
			}
		case strings.HasPrefix(res, strings.TrimSuffix(base, "/")+"/"):
			return true
		}
	}
	return false
}

// leavesCurrentFolder is true for absolute paths and for the forms servers expand to one.
func leavesCurrentFolder(p string) bool {
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") ||
		strings.HasPrefix(strings.ToLower(p), "file:") || (len(p) > 1 && p[1] == ':')
}

// cleanResource normalizes a path for comparison. It refuses an empty value and any
// ".." segment. Cleaning ".." away is not safe: "repo/link/../x" reads as "repo/x",
// but the kernel follows link first and can end up outside repo.
func cleanResource(value string) (string, bool) {
	if value == "" {
		return "", false
	}
	for _, segment := range strings.FieldsFunc(value, func(r rune) bool { return r == '/' || r == '\\' }) {
		if segment == ".." {
			return "", false
		}
	}
	return path.Clean(filepath.ToSlash(value)), true
}
