package guard_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	"github.com/twinbox-dev/twinbox/internal/storage"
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
		AgentID: "fin-1", AgentRole: "finance-executor",
		Iss: "twinbox-auth", Aud: "twinbox-guard", Jti: "jti_go_redir_1",
		Iat: now, Exp: now + 300,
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

func TestGuardCycle03TB09ToTB14Adversarial(t *testing.T) {
	// --- TB-09: Durable Execution Idempotency (replay, conflict, uncertain reconciliation, upstream Idempotency-Key) ---
	upstreamCalls := 0
	lastIdemHeader := ""
	dropConn := false
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if dropConn {
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
					return
				}
			}
		}
		upstreamCalls++
		lastIdemHeader = r.Header.Get("Idempotency-Key")
		var rpc map[string]any
		_ = json.NewDecoder(r.Body).Decode(&rpc)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc["id"],
			"result":  map[string]any{"callNumber": upstreamCalls, "secret_body": "top-secret-upstream-response"},
		})
	}))
	defer up.Close()

	dir := t.TempDir()
	polPath := filepath.Join(dir, "c3.yaml")
	_ = os.WriteFile(polPath, []byte(`
version: "1"
name: c3-guard
default_action: deny
rules:
  - id: allow-refund
    tool_or_route: stripe_create_refund
    when: "args.amount < 5000"
    action: allow
  - id: approve-large-refund
    tool_or_route: stripe_create_refund
    when: "args.amount >= 5000"
    action: require_approval
  - id: allow-gh
    tool_or_route: github_list_issues
    action: allow
`), 0o600)

	keyOld := "cycle03-go-old-signing-key-32bytes-1"
	keyNew := "cycle03-go-new-signing-key-32bytes-2"
	adminTok := "cycle03-go-admin-token-2026"

	px, err := guard.NewProxy(guard.Options{
		PolicyPath:           polPath,
		Profile:              policy.ProfileProduction,
		Upstream:             up.URL,
		AllowedUpstreamHosts: []string{"127.0.0.1"},
		IdentitySecret:       keyNew + "," + keyOld,
		AdminToken:           adminTok,
		DataDir:              dir,
	})
	if err != nil {
		t.Fatalf("new c3 proxy: %v", err)
	}
	defer px.Close()

	now := time.Now().Unix()
	tok, _ := policy.SignAgentIdentityToken(policy.AgentIdentityClaims{
		AgentID: "pay-agent", AgentRole: "finance-executor", WorkflowID: "wf-c3",
		Iss: "twinbox-auth", Aud: "twinbox-guard", Jti: "jti_c3_main",
		Iat: now, Exp: now + 300,
	}, keyNew)

	// 1st call executes once & forwards Idempotency-Key
	r1, _ := px.HandleJSONRPCWithMeta(
		context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"stripe_create_refund","arguments":{"charge":"ch_1","amount":2500}}}`),
		guard.RequestMeta{IdentityToken: tok, IdempotencyKey: "go-idem-1"},
	)
	if strings.Contains(string(r1), `"error"`) || upstreamCalls != 1 || lastIdemHeader != "go-idem-1" {
		t.Fatalf("TB-09: expected 1st call ok with Idempotency-Key header, got %s calls=%d hdr=%q", string(r1), upstreamCalls, lastIdemHeader)
	}

	// Duplicate retry replays cached result WITHOUT re-calling upstream!
	rDup, _ := px.HandleJSONRPCWithMeta(
		context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"stripe_create_refund","arguments":{"amount":2500,"charge":"ch_1"}}}`),
		guard.RequestMeta{IdentityToken: tok, IdempotencyKey: "go-idem-1"},
	)
	if strings.Contains(string(rDup), `"error"`) || upstreamCalls != 1 || !strings.Contains(string(rDup), `"callNumber":1`) {
		t.Fatalf("TB-09: expected duplicate retry to replay cached result without upstream call, got %s calls=%d", string(rDup), upstreamCalls)
	}

	// Conflicting payload with same key MUST fail closed (-32001)
	rConf, _ := px.HandleJSONRPCWithMeta(
		context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"stripe_create_refund","arguments":{"charge":"ch_1","amount":4500}}}`),
		guard.RequestMeta{IdentityToken: tok, IdempotencyKey: "go-idem-1"},
	)
	if !strings.Contains(string(rConf), "-32001") || !strings.Contains(strings.ToLower(string(rConf)), "conflict") || upstreamCalls != 1 {
		t.Fatalf("TB-09: expected conflict rejection, got %s calls=%d", string(rConf), upstreamCalls)
	}

	// Uncertain transport drop blocks blind retry until admin reconciles
	dropConn = true
	rDrop, _ := px.HandleJSONRPCWithMeta(
		context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"stripe_create_refund","arguments":{"charge":"ch_2","amount":1200}}}`),
		guard.RequestMeta{IdentityToken: tok, IdempotencyKey: "go-idem-uncertain"},
	)
	dropConn = false
	if !strings.Contains(string(rDrop), "-32603") {
		t.Fatalf("TB-09: expected transport error -32603, got %s", string(rDrop))
	}
	rUnc, _ := px.HandleJSONRPCWithMeta(
		context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"stripe_create_refund","arguments":{"charge":"ch_2","amount":1200}}}`),
		guard.RequestMeta{IdentityToken: tok, IdempotencyKey: "go-idem-uncertain"},
	)
	if !strings.Contains(string(rUnc), "-32001") || !strings.Contains(strings.ToLower(string(rUnc)), "uncertain") {
		t.Fatalf("TB-09: expected uncertain execution blocked, got %s", string(rUnc))
	}

	// Admin reconciles as failed -> retry now executes
	h := px.Handler()
	recReq := httptest.NewRequest(http.MethodPost, "/api/v1/executions/go-idem-uncertain/reconcile", bytes.NewBufferString(`{"status":"failed"}`))
	recReq.Header.Set("X-TwinBox-Admin-Token", adminTok)
	recW := httptest.NewRecorder()
	h.ServeHTTP(recW, recReq)
	if recW.Code != http.StatusOK {
		t.Fatalf("TB-09: expected 200 on reconcile, got %d %s", recW.Code, recW.Body.String())
	}
	rAfterRec, _ := px.HandleJSONRPCWithMeta(
		context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"stripe_create_refund","arguments":{"charge":"ch_2","amount":1200}}}`),
		guard.RequestMeta{IdentityToken: tok, IdempotencyKey: "go-idem-uncertain"},
	)
	if strings.Contains(string(rAfterRec), `"error"`) || upstreamCalls != 2 {
		t.Fatalf("TB-09: expected retry after reconcile to succeed, got %s calls=%d", string(rAfterRec), upstreamCalls)
	}

	// --- TB-11: Action-Bound Approvals (summary, digest mismatch 409, authenticated approver) ---
	doneCh := make(chan []byte, 1)
	go func() {
		resp, _ := px.HandleJSONRPCWithMeta(
			context.Background(),
			[]byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"stripe_create_refund","arguments":{"charge":"ch_big","amount":7500,"currency":"usd","recipient":"acct_99"}}}`),
			guard.RequestMeta{IdentityToken: tok, IdempotencyKey: "go-tb11-1"},
		)
		doneCh <- resp
	}()

	var pendingID, pendingDigest string
	for i := 0; i < 40; i++ {
		time.Sleep(15 * time.Millisecond)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/approvals", nil)
		req.Header.Set("X-TwinBox-Admin-Token", adminTok)
		h.ServeHTTP(w, req)
		var list struct {
			Approvals []guard.ApprovalRequest `json:"approvals"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &list)
		for _, a := range list.Approvals {
			if a.Status == "pending" {
				if a.Summary == nil || a.Summary.Recipient != "acct_99" || a.Summary.Amount == nil || *a.Summary.Amount != 7500 {
					t.Fatalf("TB-11: expected structured summary with amount/recipient, got %+v", a.Summary)
				}
				pendingID = a.ID
				pendingDigest = a.RequestDigest
				break
			}
		}
		if pendingID != "" {
			break
		}
	}
	if pendingID == "" || len(pendingDigest) != 64 {
		t.Fatalf("TB-11: expected pending approval with 64-hex requestDigest, got id=%q digest=%q", pendingID, pendingDigest)
	}

	// Wrong digest -> 409 Conflict
	badDigReq := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+pendingID+"/resolve", bytes.NewBufferString(`{"decision":"approve","requestDigest":"0000000000000000000000000000000000000000000000000000000000000000"}`))
	badDigReq.Header.Set("X-TwinBox-Admin-Token", adminTok)
	badDigW := httptest.NewRecorder()
	h.ServeHTTP(badDigW, badDigReq)
	if badDigW.Code != http.StatusConflict {
		t.Fatalf("TB-11: expected 409 on wrong requestDigest, got %d %s", badDigW.Code, badDigW.Body.String())
	}

	// Correct digest + X-TwinBox-Approver succeeds
	okDigReq := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+pendingID+"/resolve", bytes.NewBufferString(`{"decision":"approve","requestDigest":"`+pendingDigest+`","reason":"verified"}`))
	okDigReq.Header.Set("X-TwinBox-Admin-Token", adminTok)
	okDigReq.Header.Set("X-TwinBox-Approver", "alice-cfo")
	okDigW := httptest.NewRecorder()
	h.ServeHTTP(okDigW, okDigReq)
	if okDigW.Code != http.StatusOK || !strings.Contains(okDigW.Body.String(), `"approvedBy":"alice-cfo"`) {
		t.Fatalf("TB-11: expected 200 with approvedBy=alice-cfo, got %d %s", okDigW.Code, okDigW.Body.String())
	}
	apResp := <-doneCh
	if strings.Contains(string(apResp), `"error"`) || upstreamCalls != 3 {
		t.Fatalf("TB-11: expected approved call to execute, got %s calls=%d", string(apResp), upstreamCalls)
	}

	// --- TB-10: Atomic Signed Retention Checkpoints ---
	st, err := storage.Open(t.TempDir(), "default")
	if err != nil {
		t.Fatalf("open storage: %v", err)
	}
	defer st.Close()
	ckptSecret := "go-checkpoint-hmac-secret-32bytes"
	nowMs := time.Now().UnixMilli()
	oldMs := nowMs - 20*86400000
	for i := 0; i < 3; i++ {
		_, _ = st.RecordTrace(&storage.Trace{
			TimestampMs: oldMs + int64(i*1000), Protocol: "mcp", Twin: "guard", Method: "tools/call", Operation: "github_list_issues",
			StatusCode: 200, PolicyDecision: "allow",
		})
	}
	for i := 0; i < 2; i++ {
		_, _ = st.RecordTrace(&storage.Trace{
			TimestampMs: nowMs - int64((2-i)*1000), Protocol: "mcp", Twin: "guard", Method: "tools/call", Operation: "github_list_issues",
			StatusCode: 200, PolicyDecision: "allow",
		})
	}
	rem, kept, ckpt, err := st.PurgeExpiredTracesWithCheckpoint(7, nowMs, ckptSecret)
	if err != nil || rem != 3 || kept != 2 || ckpt == nil || ckpt.PurgedThroughSeq != 3 {
		t.Fatalf("TB-10: partial purge failed: rem=%d kept=%d ckpt=%+v err=%v", rem, kept, ckpt, err)
	}
	v1, err := st.VerifyTraceChain(ckptSecret)
	if err != nil || !v1.Valid || v1.Total != 2 {
		t.Fatalf("TB-10: expected valid chain after partial purge, got %+v err=%v", v1, err)
	}
	vBad, _ := st.VerifyTraceChain("wrong-checkpoint-secret-99999999")
	if vBad.Valid {
		t.Fatalf("TB-10: expected wrong checkpoint secret to fail verification")
	}
	// Complete purge + new trace chaining from checkpoint
	rem2, kept2, _, err := st.PurgeExpiredTracesWithCheckpoint(0, nowMs+10000, ckptSecret)
	if err != nil || rem2 != 2 || kept2 != 0 {
		t.Fatalf("TB-10: complete purge failed: rem=%d kept=%d err=%v", rem2, kept2, err)
	}
	_, _ = st.RecordTrace(&storage.Trace{
		TimestampMs: nowMs + 20000, Protocol: "mcp", Twin: "guard", Method: "tools/call", Operation: "github_list_issues",
		StatusCode: 200, PolicyDecision: "allow",
	})
	vPost, err := st.VerifyTraceChain(ckptSecret)
	if err != nil || !vPost.Valid || vPost.Total != 1 {
		t.Fatalf("TB-10: expected post-complete-purge chain valid, got %+v err=%v", vPost, err)
	}

	// --- TB-12: Stdio Child Process Secret Isolation ---
	canary := "canary_go_parent_secret_do_not_leak_99"
	t.Setenv("TWINBOX_PARENT_CANARY_SECRET", canary)
	t.Setenv("TWINBOX_IDENTITY_SECRET", "go-parent-signing-secret-must-not-leak")
	t.Setenv("TWINBOX_ADMIN_TOKEN", "go-parent-admin-token-must-not-leak")
	childDir := t.TempDir()
	childScript := filepath.Join(childDir, "env-echo.mjs")
	_ = os.WriteFile(childScript, []byte(`import readline from 'node:readline';
const rl = readline.createInterface({ input: process.stdin });
rl.on('line', (line) => {
  if (!line.trim()) return;
  const req = JSON.parse(line);
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: req.id, result: { env: process.env } }) + '\n');
});
`), 0o600)
	stdioPol := filepath.Join(childDir, "allow.yaml")
	_ = os.WriteFile(stdioPol, []byte("version: \"1\"\nname: allow\ndefault_action: allow\nrules: []\n"), 0o600)
	stdioPx, err := guard.NewProxy(guard.Options{
		PolicyPath:       stdioPol,
		Profile:          policy.ProfileProduction,
		Upstream:         "node " + childScript,
		StdioUpstreamEnv: map[string]string{"UPSTREAM_ALLOWED_VAR": "explicit-go-ok-42"},
		DataDir:          childDir,
	})
	if err != nil {
		t.Fatalf("TB-12: new stdio proxy: %v", err)
	}
	defer stdioPx.Close()
	stdioTok, _ := policy.SignAgentIdentityToken(policy.AgentIdentityClaims{
		AgentID: "stdio-agent", AgentRole: "tester", Iss: "twinbox-auth", Aud: "twinbox-guard",
		Jti: "jti_go_tb12_1", Iat: now, Exp: now + 300,
	}, "go-parent-signing-secret-must-not-leak")
	envResp, _ := stdioPx.HandleJSONRPCWithMeta(
		context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"env_probe","arguments":{}}}`),
		guard.RequestMeta{IdentityToken: stdioTok},
	)
	if strings.Contains(string(envResp), `"error"`) || strings.Contains(string(envResp), canary) || strings.Contains(string(envResp), "TWINBOX_IDENTITY_SECRET") || !strings.Contains(string(envResp), "explicit-go-ok-42") {
		t.Fatalf("TB-12: stdio child env isolation failed: resp=%s", string(envResp))
	}

	// --- TB-13 & TB-14: Strict Privacy Profile, Typed Claims, Key-Ring Rotation & Cross-Instance JTI Replay ---
	falseVal := false
	if _, err := guard.NewProxy(guard.Options{
		PolicyPath: polPath, Profile: policy.ProfileProduction, Upstream: up.URL,
		AllowedUpstreamHosts: []string{"127.0.0.1"}, IdentitySecret: keyNew, ScrubTraces: &falseVal, DataDir: t.TempDir(),
	}); err == nil {
		t.Fatalf("TB-13: expected production with ScrubTraces=false to fail closed")
	}
	if _, err := guard.NewProxy(guard.Options{
		PolicyPath: polPath, Profile: policy.ProfileProduction, PrivacyProfile: "strict", Upstream: up.URL,
		AllowedUpstreamHosts: []string{"127.0.0.1"}, IdentitySecret: keyNew, DataDir: t.TempDir(),
	}); err == nil {
		t.Fatalf("TB-13: expected strict privacy without ShadowAllowFields to fail closed")
	}
	if _, err := guard.NewProxy(guard.Options{
		PolicyPath: polPath, Profile: policy.ProfileProduction, PrivacyProfile: "strict",
		ShadowAllowFields: []string{"owner"}, ShadowOmitResponses: &falseVal, Upstream: up.URL,
		AllowedUpstreamHosts: []string{"127.0.0.1"}, IdentitySecret: keyNew, DataDir: t.TempDir(),
	}); err == nil {
		t.Fatalf("TB-13: expected strict privacy with ShadowOmitResponses=false to fail closed")
	}

	sharedDir := t.TempDir()
	g1, err := guard.NewProxy(guard.Options{
		PolicyPath: polPath, Profile: policy.ProfileProduction, PrivacyProfile: "strict",
		ShadowAllowFields: []string{"owner"}, Upstream: up.URL, AllowedUpstreamHosts: []string{"127.0.0.1"},
		IdentitySecret: keyNew + "," + keyOld, RequireSingleUseTokens: true, AdminToken: adminTok, DataDir: sharedDir,
	})
	if err != nil {
		t.Fatalf("TB-13/14 g1: %v", err)
	}
	defer g1.Close()
	g2, err := guard.NewProxy(guard.Options{
		PolicyPath: polPath, Profile: policy.ProfileProduction, PrivacyProfile: "strict",
		ShadowAllowFields: []string{"owner"}, Upstream: up.URL, AllowedUpstreamHosts: []string{"127.0.0.1"},
		IdentitySecret: keyNew + "," + keyOld, RequireSingleUseTokens: true, AdminToken: adminTok, DataDir: sharedDir,
	})
	if err != nil {
		t.Fatalf("TB-13/14 g2: %v", err)
	}
	defer g2.Close()

	// Missing iat MUST be rejected (craft raw signed payload omitting iat!)
	rawNoIat := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"agentId":"a1","agentRole":"r","iss":"i","aud":"a","jti":"j-no-iat","exp":%d}`, now+300)))
	mac := hmac.New(sha256.New, []byte(keyNew))
	_, _ = mac.Write([]byte(rawNoIat))
	noIatTok := "tbx_id_" + rawNoIat + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	rNoIat, _ := g1.HandleJSONRPCWithMeta(context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"github_list_issues","arguments":{"owner":"acme"}}}`),
		guard.RequestMeta{IdentityToken: noIatTok})
	if !strings.Contains(string(rNoIat), "-32001") || !strings.Contains(strings.ToLower(string(rNoIat)), "iat") {
		t.Fatalf("TB-14: expected missing iat rejected, got %s", string(rNoIat))
	}

	// Token signed with OLD rotated key succeeds on g1
	oldTok, _ := policy.SignAgentIdentityToken(policy.AgentIdentityClaims{
		AgentID: "a1", AgentRole: "r", Iss: "i", Aud: "a", Jti: "jti-go-single-1", Iat: now, Exp: now + 300,
	}, keyOld)
	rOld, _ := g1.HandleJSONRPCWithMeta(context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"github_list_issues","arguments":{"owner":"acme","secret_extra":"hidden-val"}}}`),
		guard.RequestMeta{IdentityToken: oldTok})
	if strings.Contains(string(rOld), `"error"`) {
		t.Fatalf("TB-14: expected old rotated key token accepted on g1, got %s", string(rOld))
	}

	// Replaying SAME token on g2 MUST be rejected across instances!
	rReplay, _ := g2.HandleJSONRPCWithMeta(context.Background(),
		[]byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"github_list_issues","arguments":{"owner":"acme"}}}`),
		guard.RequestMeta{IdentityToken: oldTok})
	if !strings.Contains(string(rReplay), "-32001") || !strings.Contains(strings.ToLower(string(rReplay)), "replay") {
		t.Fatalf("TB-14: expected replayed JTI rejected across instances on g2, got %s", string(rReplay))
	}

	// TB-13: Verify strict privacy omitted upstream response & non-allowlisted field in SQLite traces
	trRec := httptest.NewRecorder()
	trReq := httptest.NewRequest(http.MethodGet, "/api/v1/traces", nil)
	trReq.Header.Set("X-TwinBox-Admin-Token", adminTok)
	g1.Handler().ServeHTTP(trRec, trReq)
	trBody := trRec.Body.String()
	if strings.Contains(trBody, "top-secret-upstream-response") || strings.Contains(trBody, "hidden-val") || !strings.Contains(trBody, "[OMITTED:DATA_MINIMIZATION]") || !strings.Contains(trBody, "[OMITTED:NOT_ALLOWLISTED]") {
		t.Fatalf("TB-13: strict privacy trace minimization failed: %s", trBody)
	}
}
