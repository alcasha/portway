package main

import (
	"testing"
)

func TestParseAgentTarget(t *testing.T) {
	tests := []struct {
		in      string
		agentID string
		target  string
		ok      bool
	}{
		{"agent://office-1/127.0.0.1:5432", "office-1", "127.0.0.1:5432", true},
		{"agent://prod-db/db.internal:3306", "prod-db", "db.internal:3306", true},
		{"127.0.0.1:5432", "", "", false},
		{"agent://", "", "", false},
		{"agent://office-1/", "", "", false},
		{"agent:///127.0.0.1:5432", "", "", false},
	}

	for _, tc := range tests {
		id, target, ok := ParseAgentTarget(tc.in)
		if ok != tc.ok || id != tc.agentID || target != tc.target {
			t.Errorf("ParseAgentTarget(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.in, id, target, ok, tc.agentID, tc.target, tc.ok)
		}
	}
}
