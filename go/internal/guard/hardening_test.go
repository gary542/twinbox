package guard_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/twinbox-dev/twinbox/internal/cloud"
	"github.com/twinbox-dev/twinbox/internal/guard"
	"github.com/twinbox-dev/twinbox/internal/policy"
)

func TestGuardProductionSignedIdentityCredentialIsolationAndOffline(t *testing.T) {
	secret := "super-strong-test-identity-secret-32b"
	upstreamCalls := 0
	observedAuth := ""

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		observedAuth = r.Header.Get("X-Upstream-Secret")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer up.Close()

	dir := t.TempDir()
	polPath := filepath.Join(dir, "prod.yaml")
	_ = os.WriteFile(polPath, []byte(`
version: "1"
name: strict-guard
default_action: deny
rules:
  - id: allow-fin-read
    tool_or_route: github_list_issues
    agent_role: finance-executor
    action: allow
`), 0o600)

	// 1. Missing policy in production profile fails closed
	if _, err := guard.NewProxy(guard.Options{
		Profile:  policy.ProfileProduction,
		Upstream: up.URL,
		DataDir:  dir,
	}); err == nil {
		t.Fatalf("expected production guard without policy to fail closed")
	}

	// 2. Egress host allowlist blocks unapproved upstream
	if _, err := guard.NewProxy(guard.Options{
		PolicyPath:           polPath,
		Profile:              policy.ProfileProduction,
		Upstream:             up.URL,
		AllowedUpstreamHosts: []string{"approved.internal.corp"},
		DataDir:              dir,
	}); err == nil {
		t.Fatalf("expected unapproved upstream host to be blocked")
	}

	px, err := guard.NewProxy(guard.Options{
		PolicyPath:            polPath,
		Profile:               policy.ProfileProduction,
		Upstream:              up.URL,
		AllowedUpstreamHosts:  []string{"127.0.0.1"},
		UpstreamAuthHeader:    "X-Upstream-Secret: vault-only-credential-99",
		IdentitySecret:        secret,
		RequireSignedIdentity: true,
		Offline:               true,
		DataDir:               dir,
	})
	if err != nil {
		t.Fatalf("new hardened guard: %v", err)
	}
	defer px.Close()

	callReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"github_list_issues","arguments":{}}}`)

	// 3. Spoofed unsigned headers MUST be blocked before reaching upstream
	resp, _ := px.HandleJSONRPCWithMeta(context.Background(), callReq, guard.RequestMeta{
		AgentID:   "attacker",
		AgentRole: "finance-executor",
	})
	if !strings.Contains(string(resp), "-32001") || upstreamCalls != 0 {
		t.Fatalf("expected spoofed unsigned call to be blocked (-32001), got %s (calls=%d)", string(resp), upstreamCalls)
	}

	// 4. Valid HMAC-signed identity succeeds and guard injects upstream secret
	tok, err := policy.SignAgentIdentityToken(policy.AgentIdentityClaims{
		AgentID:           "fin-1",
		AgentRole:         "finance-executor",
		DelegatorRole:     "orchestrator",
		AllowedDelegators: []string{"orchestrator"},
		WorkflowID:        "wf-prod-1",
	}, secret)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	okResp, _ := px.HandleJSONRPCWithMeta(context.Background(), callReq, guard.RequestMeta{IdentityToken: tok})
	var parsed map[string]any
	_ = json.Unmarshal(okResp, &parsed)
	if parsed["error"] != nil || upstreamCalls != 1 || observedAuth != "vault-only-credential-99" {
		t.Fatalf("expected authorized call with injected upstream cred, got resp=%s calls=%d auth=%q", string(okResp), upstreamCalls, observedAuth)
	}

	// 5. Unapproved tool denied by default_action: deny and NEVER reaches upstream
	unapprovedReq := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"stripe_create_refund","arguments":{"amount":100}}}`)
	deniedResp, _ := px.HandleJSONRPCWithMeta(context.Background(), unapprovedReq, guard.RequestMeta{IdentityToken: tok})
	if !strings.Contains(string(deniedResp), "-32001") || upstreamCalls != 1 {
		t.Fatalf("expected unapproved tool denied, got %s (calls=%d)", string(deniedResp), upstreamCalls)
	}

	// 6. Offline mode blocks CloudAdapter outbound calls
	t.Setenv("TWINBOX_OFFLINE", "1")
	ca := cloud.NewAdapter(dir)
	if _, err := ca.StartDeviceLogin("https://cloud.twinbox.dev"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "offline") {
		t.Fatalf("expected offline mode to block cloud device login, got err=%v", err)
	}
}
