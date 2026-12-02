package policy_test

import (
	"testing"
	"time"

	"github.com/twinbox-dev/twinbox/internal/policy"
	"github.com/twinbox-dev/twinbox/internal/storage"
)

func TestProductionPolicyDefaultsFailClosed(t *testing.T) {
	if _, err := policy.NewEngineWithOptions(nil, policy.EngineOptions{Profile: policy.ProfileProduction}); err == nil {
		t.Fatalf("expected error for missing policy in production profile")
	}
	if _, err := policy.ParseYAMLWithProfile([]byte(""), policy.ProfileProduction); err == nil {
		t.Fatalf("expected error for empty policy in production profile")
	}
	if _, err := policy.ParseYAMLWithProfile([]byte("rules: [:::broken"), policy.ProfileProduction); err == nil {
		t.Fatalf("expected error for malformed YAML in production profile")
	}
	if _, err := policy.ParseYAMLWithProfile([]byte("version: \"1\"\ndefault_action: bogus\nrules: []\n"), policy.ProfileProduction); err == nil {
		t.Fatalf("expected error for unknown default_action in production profile")
	}
	if _, err := policy.ParseYAMLWithProfile([]byte("version: \"1\"\ndefault_action: deny\nrules:\n  - id: r1\n    tool_or_route: \"*\"\n    action: unknown_act\n"), policy.ProfileProduction); err == nil {
		t.Fatalf("expected error for unknown rule action in production profile")
	}

	doc, err := policy.ParseYAMLWithProfile([]byte("version: \"1\"\nname: prod\nrules:\n  - id: allow-read\n    tool_or_route: github_list_issues\n    action: allow\n"), policy.ProfileProduction)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	eng, err := policy.NewEngineWithOptions(doc, policy.EngineOptions{Profile: policy.ProfileProduction})
	if err != nil {
		t.Fatalf("unexpected engine error: %v", err)
	}
	if res := eng.Evaluate(policy.EvalInput{ToolOrRoute: "github_list_issues"}); res.Decision != "allow" {
		t.Fatalf("expected allow for explicit rule, got %+v", res)
	}
	if res := eng.Evaluate(policy.EvalInput{ToolOrRoute: "stripe_create_refund"}); res.Decision != "deny" {
		t.Fatalf("expected deny for unapproved tool in production, got %+v", res)
	}
}

func TestDurableBudgetRestartScopedRetriesAndRollback(t *testing.T) {
	dir := t.TempDir()
	yamlDoc := []byte(`
version: "1"
name: durable
default_action: allow
rules:
  - id: cap-100
    tool_or_route: stripe_create_refund
    budget:
      field: args.amount
      max_total: 10000
      window_seconds: 3600
      scope: workflow
      release_on_upstream_error: true
    action: deny
`)
	doc, err := policy.ParseYAML(yamlDoc)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	stA, err := storage.Open(dir, "default")
	if err != nil {
		t.Fatalf("open A: %v", err)
	}
	stB, err := storage.Open(dir, "default")
	if err != nil {
		t.Fatalf("open B: %v", err)
	}

	engA, _ := policy.NewEngineWithOptions(doc, policy.EngineOptions{BudgetStore: stA})
	engB, _ := policy.NewEngineWithOptions(doc, policy.EngineOptions{BudgetStore: stB})

	r1 := engA.Evaluate(policy.EvalInput{ToolOrRoute: "stripe_create_refund", Args: map[string]any{"amount": 4000}, AgentID: "agent-a", WorkflowID: "wf-1", RequestID: "req-1"})
	if r1.Decision != "allow" {
		t.Fatalf("req-1 expected allow, got %+v", r1)
	}
	// Exact retry (same principal + op + amount + key) is deduplicated
	if res := engB.Evaluate(policy.EvalInput{ToolOrRoute: "stripe_create_refund", Args: map[string]any{"amount": 4000}, AgentID: "agent-a", WorkflowID: "wf-1", RequestID: "req-1"}); res.Decision != "allow" {
		t.Fatalf("idempotent retry expected allow, got %+v", res)
	}
	// TB-04: Different principal reusing req-1 gets its own scoped key ($40 + $40 = $80)
	r2 := engB.Evaluate(policy.EvalInput{ToolOrRoute: "stripe_create_refund", Args: map[string]any{"amount": 4000}, AgentID: "agent-b", WorkflowID: "wf-1", RequestID: "req-1"})
	if r2.Decision != "allow" || r2.BudgetRequestKey == "" {
		t.Fatalf("r2 expected allow with scoped key, got %+v", r2)
	}
	_ = stA.Close()
	_ = stB.Close()

	stC, err := storage.Open(dir, "default")
	if err != nil {
		t.Fatalf("open C: %v", err)
	}
	defer stC.Close()
	engC, _ := policy.NewEngineWithOptions(doc, policy.EngineOptions{BudgetStore: stC})

	blocked := engC.Evaluate(policy.EvalInput{ToolOrRoute: "stripe_create_refund", Args: map[string]any{"amount": 4000}, AgentID: "agent-a", WorkflowID: "wf-1", RequestID: "req-3"})
	if blocked.Decision != "deny" {
		t.Fatalf("expected deny across restart ($120 > $100), got %+v", blocked)
	}
	if n, err := engC.RollbackBudgetRequest(r2.BudgetRequestKey); err != nil || n != 1 {
		t.Fatalf("rollback r2 failed: n=%d err=%v", n, err)
	}
	if res := engC.Evaluate(policy.EvalInput{ToolOrRoute: "stripe_create_refund", Args: map[string]any{"amount": 4000}, AgentID: "agent-a", WorkflowID: "wf-1", RequestID: "req-3"}); res.Decision != "allow" {
		t.Fatalf("req-3 after rollback expected allow, got %+v", res)
	}
}

func TestSignedAgentIdentityLifecycleAndRevocation(t *testing.T) {
	secret := "super-strong-test-identity-secret-32b"
	now := time.Now().Unix()

	// Missing exp rejected when RequireExpiry is true (TB-05)
	noExp, _ := policy.SignAgentIdentityToken(policy.AgentIdentityClaims{
		AgentID:   "fin-1",
		AgentRole: "finance-executor",
		Iss:       "tbx-iss",
		Aud:       "tbx-aud",
	}, secret)
	if r := policy.VerifyAgentIdentityTokenWithOptions(noExp, secret, policy.VerifyIdentityOptions{RequireExpiry: true}); r.Valid {
		t.Fatalf("expected missing exp to fail when RequireExpiry=true")
	}

	// Overlong TTL rejected
	longTTL, _ := policy.SignAgentIdentityToken(policy.AgentIdentityClaims{
		AgentID:   "fin-1",
		AgentRole: "finance-executor",
		Iat:       now,
		Exp:       now + 7200,
	}, secret)
	if r := policy.VerifyAgentIdentityTokenWithOptions(longTTL, secret, policy.VerifyIdentityOptions{RequireExpiry: true, MaxTTLSeconds: 600}); r.Valid {
		t.Fatalf("expected overlong TTL to fail")
	}

	// Valid short-lived scoped token passes, then fails when revoked
	tok, err := policy.SignAgentIdentityToken(policy.AgentIdentityClaims{
		AgentID:           "fin-1",
		AgentRole:         "finance-executor",
		DelegatorRole:     "orchestrator",
		AllowedDelegators: []string{"orchestrator"},
		WorkflowID:        "wf-9",
		Iss:               "tbx-iss",
		Aud:               "tbx-aud",
		Jti:               "jti_go_1",
		Iat:               now,
		Exp:               now + 300,
	}, secret)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	res := policy.VerifyAgentIdentityTokenWithOptions(tok, secret, policy.VerifyIdentityOptions{
		RequireExpiry:    true,
		MaxTTLSeconds:    600,
		ExpectedIssuer:   "tbx-iss",
		ExpectedAudience: "tbx-aud",
		IsRevoked:        func(j string) bool { return false },
	})
	if !res.Valid || res.Claims == nil {
		t.Fatalf("expected valid token, got %+v", res)
	}
	revoked := policy.VerifyAgentIdentityTokenWithOptions(tok, secret, policy.VerifyIdentityOptions{
		RequireExpiry:    true,
		MaxTTLSeconds:    600,
		ExpectedIssuer:   "tbx-iss",
		ExpectedAudience: "tbx-aud",
		IsRevoked:        func(j string) bool { return j == "jti_go_1" },
	})
	if revoked.Valid {
		t.Fatalf("expected revoked token to fail")
	}
}
