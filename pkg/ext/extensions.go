// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package ext documents compile-time extension points.
// The CLI does not fetch or execute remote extension code.
package ext

import "context"

// DiscoveryProvider reports local presence. Evidence is a path or command name, never a secret.
type DiscoveryProvider interface {
	Name() string
	Evidence(ctx context.Context) (string, bool)
}

// Detector examines repository text the caller already read.
type Detector interface {
	ID() string
	Scan(path string, content string) []Finding
}

// Finding is the minimum a detector must return. Severity must not exceed the catalog default.
type Finding struct {
	Rule     string
	Severity string
	Message  string
	Line     int
	Evidence string
}

// BenchmarkAdapter lets another authorization engine run the local UAAB cases.
// DestinationInvoked must be false only when the adapter can show the action did not run.
type BenchmarkAdapter interface {
	Name() string
	Decide(ctx context.Context, scenarioID string, tool string) (decision string, destinationInvoked bool, err error)
}
