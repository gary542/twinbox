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
	"time"

	"github.com/twinbox-dev/twinbox/internal/cloud"
	"github.com/twinbox-dev/twinbox/internal/guard"
	"github.com/twinbox-dev/twinbox/internal/policy"
)

func TestGuardCycle02ProductionAuthNetworkTracePrivacyApprovalAndMCP(t *testing.T) {
	secret := "super-strong-test-identity-secret-32b"
	adminToken := "admin-operator-secret-token-2026"
	upstreamCalls := 0
	observedAuth := ""

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://evil.external.example/exfil", http.StatusFound)
			return
		}
		upstreamCalls++
		observedAuth = r.Header.Get("X-Upstream-Secret")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Response for alice.private@bank.example"}]}}`))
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
  - id: allow-public-resource
    tool_or_route: "mcp:resources/read"
    when: 'args.uri startsWith "docs://public/"'
    action: allow
  - id: approve-refunds
    tool_or_route: stripe_create_refund
    when: "args.amount >= 3000"
    action: require_approval
  - id: cap-100
    tool_or_route: stripe_create_refund
    budget:
      field: args.amount
      max_total: 10000
      window_seconds: 3600
      scope: workflow
    action: deny
`), 0o600)

	// TB-01: Missing identitySecret in production MUST fail closed
	if _, err := guard.NewProxy(guard.Options{
		PolicyPath:           polPath,
		Profile:              policy.ProfileProduction,
		Upstream:             up.URL,
		AllowedUpstreamHosts: []string{"127.0.0.1"},
		DataDir:              dir,
	}); err == nil {
		t.Fatalf("TB-01: expected production guard without identitySecret to fail closed")
	}

	// TB-02: Missing AllowedUpstreamHosts in production MUST fail closed
	if _, err := guard.NewProxy(guard.Options{
		PolicyPath:     polPath,
		Profile:        policy.ProfileProduction,
		Upstream:       up.URL,
		IdentitySecret: secret,
		DataDir:        dir,
	}); err == nil {
		t.Fatalf("TB-02: expected production HTTP guard without AllowedUpstreamHosts to fail closed")
	}

	// TB-02: Offline mode MUST block non-loopback HTTP upstream
	if _, err := guard.NewProxy(guard.Options{
		PolicyPath:           polPath,
		Profile:              policy.ProfileProduction,
		Upstream:             "https://mcp.external.example/mcp",
		AllowedUpstreamHosts: []string{"mcp.external.example"},
		IdentitySecret:       secret,
		Offline:              true,
		DataDir:              dir,
	}); err == nil {
		t.Fatalf("TB-02: expected offline mode to block non-loopback HTTP upstream")
	}

	// TB-02: Redirect blocking
	redirPx, err := guard.NewProxy(guard.Options{
		PolicyPath:           polPath,
		Profile:              policy.ProfileProduction,
		Upstream:             up.URL + "/redirect",
		AllowedUpstreamHosts: []string{"127.0.0.1"},
		IdentitySecret:       secret,
		DataDir:              t.TempDir(),
	})
	if err != nil {
		t.Fatalf("new redirect proxy: %v", err)
	}
	now := time.Now().Unix()
	redirTok, _ := policy.SignAgentIdentityToken(policy.AgentIdentityClaims{
		AgentID: "fin-1", AgentRole: "finance-executor", Iat: now, Exp: now + 300,
	}, secret)
	redirResp, _ := redirPx.HandleJSONRPCWithMeta(
		context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"github_list_issues","arguments":{}}}`),
		guard.RequestMeta{IdentityToken: redirTok},
	)
	_ = redirPx.Close()
	if !strings.Contains(strings.ToLower(string(redirResp)), "redirect") {
		t.Fatalf("TB-02: expected HTTP 302 redirect to be blocked, got %s", string(redirResp))
	}

	px, err := guard.NewProxy(guard.Options{
		PolicyPath:            polPath,
		Profile:               policy.ProfileProduction,
		Upstream:              up.URL,
		AllowedUpstreamHosts:  []string{"127.0.0.1"},
		AllowedMcpMethods:     []string{"initialize", "ping", "tools/list", "tools/call", "resources/read"},
		UpstreamAuthHeader:    "X-Upstream-Secret: vault-only-credential-99",
		IdentitySecret:        secret,
		IdentityIssuer:        "twinbox-auth",
		IdentityAudience:      "twinbox-guard",
		IdentityMaxTTLSeconds: 600,
		AdminToken:            adminToken,
		Offline:               true,
		DataDir:               dir,
	})
	if err != nil {
		t.Fatalf("new hardened guard: %v", err)
	}
	defer px.Close()

	// TB-05: Token missing exp rejected
	noExpTok, _ := policy.SignAgentIdentityToken(policy.AgentIdentityClaims{
		AgentID: "fin-1", AgentRole: "finance-executor", Iss: "twinbox-auth", Aud: "twinbox-guard",
	}, secret)
	noExpResp, _ := px.HandleJSONRPCWithMeta(
		context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"github_list_issues","arguments":{}}}`),
		guard.RequestMeta{IdentityToken: noExpTok},
	)
	if !strings.Contains(string(noExpResp), "-32001") {
		t.Fatalf("TB-05: expected missing exp rejected, got %s", string(noExpResp))
	}

	validTok, _ := policy.SignAgentIdentityToken(policy.AgentIdentityClaims{
		AgentID: "fin-1", AgentRole: "finance-executor", WorkflowID: "wf-fin",
		Iss: "twinbox-auth", Aud: "twinbox-guard", Jti: "jti_go_rev_1",
		Iat: now, Exp: now + 300,
	}, secret)

	// TB-03: Primary trace privacy — send raw secret & PII, assert ZERO leakage in SQLite traces
	synthStripe := strings.Join([]string{"sk", "live", "51GoPrimaryTraceLeak99999"}, "_")
	callReq := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"github_list_issues","arguments":{"owner":"acme","secret_note":"` + synthStripe + `","full_name":"Bob Secret"}}}`)
	okResp, _ := px.HandleJSONRPCWithMeta(context.Background(), callReq, guard.RequestMeta{IdentityToken: validTok})
	var parsed map[string]any
	_ = json.Unmarshal(okResp, &parsed)
	if parsed["error"] != nil || upstreamCalls != 1 || observedAuth != "vault-only-credential-99" {
		t.Fatalf("expected authorized call, got %s calls=%d auth=%q", string(okResp), upstreamCalls, observedAuth)
	}

	// Admin endpoints require auth in production (TB-03)
	h := px.Handler()
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/api/v1/traces", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("TB-03: expected 401 on unauthenticated /api/v1/traces, got %d", unauthRec.Code)
	}
	authReq := httptest.NewRequest(http.MethodGet, "/api/v1/traces", nil)
	authReq.Header.Set("X-TwinBox-Admin-Token", adminToken)
	authRec := httptest.NewRecorder()
	h.ServeHTTP(authRec, authReq)
	if authRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on authenticated /api/v1/traces, got %d", authRec.Code)
	}
	tracesBody := authRec.Body.String()
	for _, forbidden := range []string{synthStripe, "Bob Secret", "alice.private@bank.example"} {
		if strings.Contains(tracesBody, forbidden) {
			t.Fatalf("TB-03: found unredacted %q in primary SQLite traces: %s", forbidden, tracesBody)
		}
	}

	// TB-06: Disallowed MCP method blocked; resources/read policy-gated
	badMethod, _ := px.HandleJSONRPCWithMeta(
		context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":3,"method":"sampling/createMessage","params":{}}`),
		guard.RequestMeta{IdentityToken: validTok},
	)
	if !strings.Contains(string(badMethod), "-32001") || upstreamCalls != 1 {
		t.Fatalf("TB-06: expected disallowed MCP method blocked, got %s", string(badMethod))
	}
	badRes, _ := px.HandleJSONRPCWithMeta(
		context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"file:///etc/shadow"}}`),
		guard.RequestMeta{IdentityToken: validTok},
	)
	if !strings.Contains(string(badRes), "-32001") || upstreamCalls != 1 {
		t.Fatalf("TB-06: expected unauthorized resources/read blocked, got %s", string(badRes))
	}
	okRes, _ := px.HandleJSONRPCWithMeta(
		context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"docs://public/faq"}}`),
		guard.RequestMeta{IdentityToken: validTok},
	)
	if strings.Contains(string(okRes), `"error"`) || upstreamCalls != 2 {
		t.Fatalf("TB-06: expected authorized resources/read allowed, got %s (calls=%d)", string(okRes), upstreamCalls)
	}

	// TB-04: Approval-required financial calls reserve budgets after approval; 2nd $60 ($120 > $100) MUST be blocked!
	approveOnce := func() {
		for i := 0; i < 40; i++ {
			time.Sleep(15 * time.Millisecond)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/api/v1/approvals", nil)
			req.Header.Set("X-TwinBox-Admin-Token", adminToken)
			h.ServeHTTP(rec, req)
			var list struct {
				Approvals []struct {
					ID     string `json:"id"`
					Status string `json:"status"`
				} `json:"approvals"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &list)
			for _, a := range list.Approvals {
				if a.Status == "pending" {
					px.ResolveApproval(a.ID, "approve", "ok")
					return
				}
			}
		}
	}

	go approveOnce()
	ap1, _ := px.HandleJSONRPCWithMeta(
		context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"stripe_create_refund","arguments":{"amount":6000}}}`),
		guard.RequestMeta{IdentityToken: validTok, IdempotencyKey: "ap-1"},
	)
	if strings.Contains(string(ap1), `"error"`) || upstreamCalls != 3 {
		t.Fatalf("TB-04: expected first approved $60 refund to succeed, got %s (calls=%d)", string(ap1), upstreamCalls)
	}

	go approveOnce()
	ap2, _ := px.HandleJSONRPCWithMeta(
		context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"stripe_create_refund","arguments":{"amount":6000}}}`),
		guard.RequestMeta{IdentityToken: validTok, IdempotencyKey: "ap-2"},
	)
	if !strings.Contains(string(ap2), "-32001") || upstreamCalls != 3 {
		t.Fatalf("TB-04: expected 2nd approved $60 refund ($120>$100) to be blocked post-approval, got %s (calls=%d)", string(ap2), upstreamCalls)
	}

	// TB-05: Token revocation immediately rejects subsequent calls
	_ = px.RevokeToken("jti_go_rev_1", "compromised")
	revResp, _ := px.HandleJSONRPCWithMeta(context.Background(), callReq, guard.RequestMeta{IdentityToken: validTok})
	if !strings.Contains(string(revResp), "-32001") || upstreamCalls != 3 {
		t.Fatalf("TB-05: expected revoked token rejected, got %s", string(revResp))
	}

	// Offline CloudAdapter block
	t.Setenv("TWINBOX_OFFLINE", "1")
	ca := cloud.NewAdapter(dir)
	if _, err := ca.StartDeviceLogin("https://cloud.twinbox.dev"); err == nil {
		t.Fatalf("expected offline mode to block cloud device login")
	}
}
