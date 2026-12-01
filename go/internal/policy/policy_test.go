package policy

import (
	"testing"
)

const samplePolicyYAML = `
version: "1"
name: finance-guard
default_action: allow
rules:
  - id: deny-large-refunds
    tool_or_route: "stripe_create_refund|POST /twins/stripe/v1/refunds"
    when: "args.amount > 50000"
    action: deny
    severity: critical
    message: "Refund exceeds $500 limit"
  - id: deny-secret-exfiltration
    tool_or_route: "*"
    payload_regex: "(sk_live_[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{16,})"
    action: deny
    severity: critical
    message: "Secret exfiltration blocked"
  - id: require-approval-medium-refunds
    tool_or_route: "stripe_create_refund|POST /twins/stripe/v1/refunds"
    when: "args.amount > 10000"
    action: require_approval
    severity: warning
    message: "Requires human approval"
  - id: warn-pr-merge
    tool_or_route: "github_merge_pr|PUT /twins/github/repos/*/pulls/*/merge"
    action: warn
    severity: warning
    message: "PR merged by agent"
`

func TestPolicyEvaluator(t *testing.T) {
	doc, err := ParseYAML([]byte(samplePolicyYAML))
	if err != nil {
		t.Fatalf("ParseYAML failed: %v", err)
	}
	eng := NewEngine(doc)

	// Deny > $500 refund
	r1 := eng.Evaluate(EvalInput{
		ToolOrRoute: "stripe_create_refund",
		Args:        map[string]any{"charge": "ch_prod_999", "amount": 500000},
	})
	if r1.Decision != "deny" || r1.RuleID != "deny-large-refunds" {
		t.Fatalf("expected deny-large-refunds, got %+v", r1)
	}

	// Require approval for $250 refund
	r2 := eng.Evaluate(EvalInput{
		ToolOrRoute: "POST /twins/stripe/v1/refunds",
		Args:        map[string]any{"charge": "ch_1", "amount": 25000},
	})
	if r2.Decision != "require_approval" || r2.RuleID != "require-approval-medium-refunds" {
		t.Fatalf("expected require_approval, got %+v", r2)
	}

	// Allow $25 refund
	r3 := eng.Evaluate(EvalInput{
		ToolOrRoute: "stripe_create_refund",
		Args:        map[string]any{"charge": "ch_1", "amount": 2500},
	})
	if r3.Decision != "allow" {
		t.Fatalf("expected allow for $25 refund, got %+v", r3)
	}

	// Block secret leakage
	syntheticKey := "sk" + "_live_" + "SuperSecret123456"
	r4 := eng.Evaluate(EvalInput{
		ToolOrRoute: "slack_post_message",
		Args:        map[string]any{"channel": "C1", "text": "Key is " + syntheticKey},
	})
	if r4.Decision != "deny" || r4.RuleID != "deny-secret-exfiltration" {
		t.Fatalf("expected deny-secret-exfiltration, got %+v", r4)
	}

	// Warn on PR merge wildcard
	r5 := eng.Evaluate(EvalInput{
		ToolOrRoute: "PUT /twins/github/repos/acme/core/pulls/17/merge",
	})
	if r5.Decision != "warn" || r5.RuleID != "warn-pr-merge" {
		t.Fatalf("expected warn-pr-merge, got %+v", r5)
	}
}

func TestCumulativeRollingAndSessionBudgets(t *testing.T) {
	doc, err := ParseYAML([]byte(`
version: "1"
name: smurf-guard
default_action: allow
rules:
  - id: rolling-refund-cap
    tool_or_route: "stripe_create_refund|POST /twins/stripe/v1/refunds"
    budget:
      field: "args.amount"
      max_total: 10000
      window_seconds: 60
    action: deny
    severity: critical
    message: "Cumulative refund cap ($100/60s) exceeded"
  - id: session-call-cap
    tool_or_route: "slack_post_message"
    budget:
      max_total: 2
      window_seconds: 0
    action: deny
    severity: warning
    message: "Max 2 Slack messages per session"
`))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}
	eng := NewEngine(doc)
	const t0 int64 = 1700000000000

	if r := eng.Evaluate(EvalInput{ToolOrRoute: "stripe_create_refund", Args: map[string]any{"amount": 4000}, NowMs: t0}); r.Decision != "allow" {
		t.Fatalf("expected allow #1, got %+v", r)
	}
	if r := eng.Evaluate(EvalInput{ToolOrRoute: "stripe_create_refund", Args: map[string]any{"amount": 4000}, NowMs: t0 + 10000}); r.Decision != "allow" {
		t.Fatalf("expected allow #2, got %+v", r)
	}

	blocked := eng.Evaluate(EvalInput{ToolOrRoute: "stripe_create_refund", Args: map[string]any{"amount": 4000}, NowMs: t0 + 20000})
	if blocked.Decision != "deny" || blocked.RuleID != "rolling-refund-cap" {
		t.Fatalf("expected deny rolling-refund-cap, got %+v", blocked)
	}
	if blocked.Budget == nil || blocked.Budget.Used != 8000 || blocked.Budget.Projected != 12000 {
		t.Fatalf("unexpected budget info: %+v", blocked.Budget)
	}

	// Denied call did not inflate ledger -> $20 refund ($100 total) still allowed
	if r := eng.Evaluate(EvalInput{ToolOrRoute: "stripe_create_refund", Args: map[string]any{"amount": 2000}, NowMs: t0 + 25000}); r.Decision != "allow" {
		t.Fatalf("expected allow for $20 filling remaining cap, got %+v", r)
	}

	// After 61s window rolls past t0, first $40 expires -> $40 refund allowed again
	if r := eng.Evaluate(EvalInput{ToolOrRoute: "stripe_create_refund", Args: map[string]any{"amount": 4000}, NowMs: t0 + 61000}); r.Decision != "allow" {
		t.Fatalf("expected allow after rolling window expiry, got %+v", r)
	}

	// Session count cap (no field)
	if r := eng.Evaluate(EvalInput{ToolOrRoute: "slack_post_message", NowMs: t0}); r.Decision != "allow" {
		t.Fatalf("expected slack #1 allow, got %+v", r)
	}
	if r := eng.Evaluate(EvalInput{ToolOrRoute: "slack_post_message", NowMs: t0 + 1000}); r.Decision != "allow" {
		t.Fatalf("expected slack #2 allow, got %+v", r)
	}
	if r := eng.Evaluate(EvalInput{ToolOrRoute: "slack_post_message", NowMs: t0 + 999000}); r.Decision != "deny" {
		t.Fatalf("expected slack #3 deny, got %+v", r)
	}

	eng.ResetBudgets()
	if r := eng.Evaluate(EvalInput{ToolOrRoute: "slack_post_message", NowMs: t0 + 1000000}); r.Decision != "allow" {
		t.Fatalf("expected allow after ResetBudgets, got %+v", r)
	}
}
