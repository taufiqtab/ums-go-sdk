package ums

import "testing"

func TestClaims_HasPermission(t *testing.T) {
	c := &Claims{
		Modules: []ModuleClaim{
			{Module: "dashboard", Roles: []string{"admin"}, Permissions: []string{"read", "write"}},
			{Module: "reports", Roles: []string{"viewer"}, Permissions: []string{"read"}},
		},
	}

	tests := []struct {
		module, perm string
		want         bool
	}{
		{"dashboard", "read", true},
		{"dashboard", "write", true},
		{"dashboard", "delete", false},
		{"reports", "read", true},
		{"reports", "write", false},
		{"settings", "read", false},
	}

	for _, tt := range tests {
		if got := c.HasPermission(tt.module, tt.perm); got != tt.want {
			t.Errorf("HasPermission(%q, %q) = %v, want %v", tt.module, tt.perm, got, tt.want)
		}
	}
}

func TestClaims_HasRole(t *testing.T) {
	c := &Claims{
		Modules: []ModuleClaim{
			{Module: "dashboard", Roles: []string{"admin"}, Permissions: []string{"read"}},
		},
	}

	if !c.HasRole("dashboard", "admin") {
		t.Error("expected HasRole(dashboard, admin) = true")
	}
	if c.HasRole("dashboard", "viewer") {
		t.Error("expected HasRole(dashboard, viewer) = false")
	}
}

func TestClaims_HasModule(t *testing.T) {
	c := &Claims{
		Modules: []ModuleClaim{
			{Module: "dashboard", Roles: []string{"admin"}, Permissions: []string{"read"}},
		},
	}

	if !c.HasModule("dashboard") {
		t.Error("expected HasModule(dashboard) = true")
	}
	if c.HasModule("settings") {
		t.Error("expected HasModule(settings) = false")
	}
}
