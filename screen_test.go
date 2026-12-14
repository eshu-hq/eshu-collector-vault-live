// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"reflect"
	"strings"
	"testing"
)

func TestScreenDescription(t *testing.T) {
	t.Parallel()

	for _, hostile := range []string{
		"token=hvs.CAESIabcdefghijklmnop",
		"legacy s.abcdefghijklmnopqrstuvwx token",
		"key AKIAABCDEFGHIJKLMNOP",
		"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0",
		"-----BEGIN PRIVATE KEY-----",
		"db at postgres://app:hunter2@db.internal/app",
		"password: hunter2",
		"api_key=abc",
		"Authorization: Bearer abcdefghijklmnop",
		"github ghp_abcdefghijklmnopqrstuvwxyz0123456789",
		"openai sk-abcdefghijklmnopqrstuvwx",
		"opaque " + strings.Repeat("Ab3", 20),
		"owner alice@example.com",
	} {
		if got, ok := screenDescription(hostile); ok || got != "" {
			t.Errorf("screenDescription(%q) = %q, %v; want dropped", hostile, got, ok)
		}
	}
	if got, ok := screenDescription("  Primary\tKubernetes\n cluster  "); !ok || got != "Primary Kubernetes cluster" {
		t.Errorf("plain description = %q, %v", got, ok)
	}
	if _, ok := screenDescription("   "); ok {
		t.Error("blank description emitted")
	}
	long := strings.Repeat("word ", 100)
	if got, ok := screenDescription(long); !ok || len([]rune(got)) != descriptionMaxRunes {
		t.Errorf("long description len = %d, %v; want bounded to %d", len([]rune(got)), ok, descriptionMaxRunes)
	}
}

func TestIdentityNameScreening(t *testing.T) {
	t.Parallel()

	if _, ok := plaintextIdentityName("alice@example.com"); ok {
		t.Error("email-shaped entity name emitted")
	}
	if _, ok := plaintextIdentityName(" "); ok {
		t.Error("blank entity name emitted")
	}
	if got, ok := plaintextIdentityName(" payments-svc "); !ok || got != "payments-svc" {
		t.Errorf("plain name = %q, %v", got, ok)
	}
	got := gcpWorkloadIdentities([]string{"app@proj.iam.gserviceaccount.com", "bob@example.com", "*", "123-compute@developer.gserviceaccount.com"})
	want := []string{"*", "123-compute@developer.gserviceaccount.com", "app@proj.iam.gserviceaccount.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("gcpWorkloadIdentities = %v, want %v", got, want)
	}
}
