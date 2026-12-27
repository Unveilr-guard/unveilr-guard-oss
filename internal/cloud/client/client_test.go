// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.unveilr.ai/guard/internal/config"
)

func TestTheTokenIsNotSentInTheClear(t *testing.T) {
	err := New(config.Config{SaaSURL: "http://guard.invalid", APIToken: "t"}).Health()
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("plain http to another host: %v", err)
	}
	redirected := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			redirected = true
		} else if r.Header.Get("Authorization") == "Bearer t" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		}
	}))
	defer srv.Close()
	if err := New(config.Config{SaaSURL: srv.URL, APIToken: "t"}).Health(); err == nil || redirected {
		t.Fatalf("a redirect was followed or read as success: %v", err)
	}
}
