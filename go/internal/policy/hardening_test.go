package policy_test

import (
	"testing"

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

	// Omitted default_action defaults to deny in production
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

func TestDurableBudgetRestartAndConcurrency(t *testing.T) {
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

	if res := engA.Evaluate(policy.EvalInput{ToolOrRoute: "stripe_create_refund", Args: map[string]any{"amount": 4000}, WorkflowID: "wf-1", RequestID: "req-1"}); res.Decision != "allow" {
		t.Fatalf("req-1 expected allow, got %+v", res)
	}
	// Idempotent retry on instance B must NOT double charge
	if res := engB.Evaluate(policy.EvalInput{ToolOrRoute: "stripe_create_refund", Args: map[string]any{"amount": 4000}, WorkflowID: "wf-1", RequestID: "req-1"}); res.Decision != "allow" {
		t.Fatalf("idempotent retry expected allow, got %+v", res)
	}
	if res := engB.Evaluate(policy.EvalInput{ToolOrRoute: "stripe_create_refund", Args: map[string]any{"amount": 4000}, WorkflowID: "wf-1", RequestID: "req-2"}); res.Decision != "allow" {
		t.Fatalf("req-2 expected allow, got %+v", res)
	}
	_ = stA.Close()
	_ = stB.Close()

	// Restart fresh store C
	stC, err := storage.Open(dir, "default")
	if err != nil {
		t.Fatalf("open C: %v", err)
	}
	defer stC.Close()
	engC, _ := policy.NewEngineWithOptions(doc, policy.EngineOptions{BudgetStore: stC})

	blocked := engC.Evaluate(policy.EvalInput{ToolOrRoute: "stripe_create_refund", Args: map[string]any{"amount": 4000}, WorkflowID: "wf-1", RequestID: "req-3"})
	if blocked.Decision != "deny" {
		t.Fatalf("expected deny across restart ($120 > $100), got %+v", blocked)
	}
	if n, err := engC.RollbackBudgetRequest("req-2"); err != nil || n != 1 {
		t.Fatalf("rollback req-2 failed: n=%d err=%v", n, err)
	}
	if res := engC.Evaluate(policy.EvalInput{ToolOrRoute: "stripe_create_refund", Args: map[string]any{"amount": 4000}, WorkflowID: "wf-1", RequestID: "req-3"}); res.Decision != "allow" {
		t.Fatalf("req-3 after rollback expected allow, got %+v", res)
	}
}

func TestSignedAgentIdentityVerification(t *testing.T) {
	secret := "super-strong-test-identity-secret-32b"
	tok, err := policy.SignAgentIdentityToken(policy.AgentIdentityClaims{
		AgentID:           "fin-1",
		AgentRole:         "finance-executor",
		DelegatorRole:     "orchestrator",
		AllowedDelegators: []string{"orchestrator"},
		WorkflowID:        "wf-9",
	}, secret)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	res := policy.VerifyAgentIdentityToken(tok, secret)
	if !res.Valid || res.Claims == nil || res.Claims.AgentRole != "finance-executor" {
		t.Fatalf("expected valid token, got %+v", res)
	}
	if bad := policy.VerifyAgentIdentityToken(tok+"tamper", secret); bad.Valid {
		t.Fatalf("expected tampered token to fail")
	}
	badDelegTok, _ := policy.SignAgentIdentityToken(policy.AgentIdentityClaims{
		AgentID:           "fin-1",
		AgentRole:         "finance-executor",
		DelegatorRole:     "untrusted-triage",
		AllowedDelegators: []string{"orchestrator"},
	}, secret)
	if bad := policy.VerifyAgentIdentityToken(badDelegTok, secret); bad.Valid {
		t.Fatalf("expected unauthorized delegator to fail")
	}
}
