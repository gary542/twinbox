package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func doJSON(t *testing.T, method, url string, body any) (int, map[string]any) {
	t.Helper()
	var r *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	} else {
		r = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, url, r)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, url, err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestServerEndToEndContract(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir(), SandboxID: "default"})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Health endpoint
	code, health := doJSON(t, "GET", ts.URL+"/api/v1/health", nil)
	if code != 200 || health["runtime"] != "go" || health["edition"] != "go-binary" {
		t.Fatalf("unexpected health: code=%d body=%+v", code, health)
	}

	// 2. Stripe charge + validated refund via REST & MCP
	code, ch := doJSON(t, "POST", ts.URL+"/twins/stripe/v1/charges", map[string]any{
		"amount": 5000, "currency": "usd", "description": "Order 1",
	})
	if code != 201 {
		t.Fatalf("create charge failed: %d %+v", code, ch)
	}
	chargeID := ch["id"].(string)

	// Refund too much -> 400
	code, _ = doJSON(t, "POST", ts.URL+"/twins/stripe/v1/refunds", map[string]any{
		"charge": chargeID, "amount": 9000,
	})
	if code != 400 {
		t.Fatalf("expected 400 for over-refund, got %d", code)
	}

	// Valid partial refund via MCP
	code, mcpResp := doJSON(t, "POST", ts.URL+"/mcp", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "stripe_create_refund",
			"arguments": map[string]any{"charge": chargeID, "amount": 2000},
		},
	})
	if code != 200 || mcpResp["error"] != nil {
		t.Fatalf("mcp refund failed: %+v", mcpResp)
	}

	// 3. Snapshot -> Mutate -> Diff -> Reset
	code, _ = doJSON(t, "POST", ts.URL+"/api/v1/sandboxes/default/snapshot", map[string]any{"label": "s1"})
	if code != 200 {
		t.Fatalf("snapshot failed: %d", code)
	}
	code, _ = doJSON(t, "POST", ts.URL+"/twins/github/repos/acme/app/issues", map[string]any{"title": "New bug"})
	if code != 201 {
		t.Fatalf("create issue failed: %d", code)
	}
	code, diff := doJSON(t, "GET", ts.URL+"/api/v1/sandboxes/default/diff?from=s1", nil)
	if code != 200 {
		t.Fatalf("diff failed: %d %+v", code, diff)
	}
	ghAdded := diff["tables"].(map[string]any)["github_issues"].(map[string]any)["added"].([]any)
	if len(ghAdded) != 1 {
		t.Fatalf("expected 1 added github issue in diff, got %d", len(ghAdded))
	}

	code, _ = doJSON(t, "POST", ts.URL+"/api/v1/sandboxes/default/reset", map[string]any{"label": "s1"})
	if code != 200 {
		t.Fatalf("reset failed: %d", code)
	}
	code, state := doJSON(t, "GET", ts.URL+"/api/v1/sandboxes/default/state", nil)
	if len(state["tables"].(map[string]any)["github_issues"].([]any)) != 0 {
		t.Fatalf("expected 0 github issues after reset")
	}

	// 4. Cloud share requires login before demo login, succeeds after
	code, share1 := doJSON(t, "POST", ts.URL+"/api/v1/cloud/share", map[string]any{"runId": "run_1"})
	if code != 200 || share1["requiresLogin"] != true {
		t.Fatalf("expected requiresLogin=true, got %+v", share1)
	}
	code, login := doJSON(t, "POST", ts.URL+"/api/v1/cloud/login", map[string]any{"demo": true})
	if code != 200 || login["authenticated"] != true {
		t.Fatalf("expected demo login to succeed, got %+v", login)
	}
	code, share2 := doJSON(t, "POST", ts.URL+"/api/v1/cloud/share", map[string]any{"runId": "run_1"})
	if code != 200 || share2["requiresLogin"] != false || !strings.HasPrefix(share2["shareUrl"].(string), "https://") {
		t.Fatalf("expected valid shareUrl, got %+v", share2)
	}

	// 5. SSE stream emits live trace event
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	sseReq, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api/v1/events", nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("SSE connect failed: %v", err)
	}
	defer sseResp.Body.Close()

	go func() {
		time.Sleep(50 * time.Millisecond)
		_, _ = http.Get(ts.URL + "/twins/slack/api/conversations.list")
	}()

	scanner := bufio.NewScanner(sseResp.Body)
	sawTrace := false
	for scanner.Scan() {
		if strings.HasPrefix(scanner.Text(), "event: trace") {
			sawTrace = true
			break
		}
	}
	if !sawTrace {
		t.Fatalf("did not receive live SSE trace event")
	}
}
