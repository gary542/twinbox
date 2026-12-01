package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/twinbox-dev/twinbox/internal/policy"
	"github.com/twinbox-dev/twinbox/internal/server"
	"github.com/twinbox-dev/twinbox/internal/storage"
)

func TestMCPGuardProxyHTTPAndStdio(t *testing.T) {
	// Start upstream TwinBox server
	upstreamSrv, err := server.New(server.Options{DataDir: t.TempDir(), SandboxID: "default"})
	if err != nil {
		t.Fatalf("new upstream: %v", err)
	}
	defer upstreamSrv.Close()
	_, _ = upstreamSrv.Store.Seed(&storage.SeedData{
		Stripe: &storage.StripeSeed{
			Charges: []storage.StripeChargeSeed{
				{ID: "ch_guard_1", Amount: 100000, Currency: "usd"},
			},
		},
	})
	ts := httptest.NewServer(upstreamSrv.Handler())
	defer ts.Close()

	doc, _ := policy.ParseYAML([]byte(`
version: "1"
name: guard-test
rules:
  - id: block-large-refund
    tool_or_route: "stripe_create_refund"
    when: "args.amount > 50000"
    action: deny
    severity: critical
    message: "Blocked by guard proxy"
`))

	proxy, err := NewProxy(Options{
		PolicyEngine: policy.NewEngine(doc),
		Upstream:     ts.URL + "/mcp",
		DataDir:      t.TempDir(),
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	defer proxy.Close()

	guardTS := httptest.NewServer(proxy.Handler())
	defer guardTS.Close()

	// 1. Safe call passes through upstream
	safeReq := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"stripe_list_charges","arguments":{}}}`
	resp, err := http.Post(guardTS.URL+"/mcp", "application/json", strings.NewReader(safeReq))
	if err != nil {
		t.Fatalf("safe call: %v", err)
	}
	defer resp.Body.Close()
	var safeBody map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&safeBody)
	if safeBody["error"] != nil {
		t.Fatalf("expected safe call to succeed, got error: %+v", safeBody["error"])
	}

	// 2. Denied call returns JSON-RPC -32001
	denyReq := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"stripe_create_refund","arguments":{"charge":"ch_guard_1","amount":90000}}}`
	resp2, err := http.Post(guardTS.URL+"/mcp", "application/json", strings.NewReader(denyReq))
	if err != nil {
		t.Fatalf("deny call: %v", err)
	}
	defer resp2.Body.Close()
	var denyBody map[string]any
	_ = json.NewDecoder(resp2.Body).Decode(&denyBody)
	errObj, ok := denyBody["error"].(map[string]any)
	if !ok || int(errObj["code"].(float64)) != -32001 {
		t.Fatalf("expected JSON-RPC -32001, got %+v", denyBody)
	}

	// 3. Stdio proxy mode
	var outBuf bytes.Buffer
	if err := proxy.ServeStdio(context.Background(), strings.NewReader(denyReq+"\n"), &outBuf); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	if !strings.Contains(outBuf.String(), "-32001") {
		t.Fatalf("expected -32001 in stdio output, got %s", outBuf.String())
	}

	// 4. Verify traces were logged
	traces, err := proxy.store.ListTraces(20, "")
	if err != nil || len(traces) < 3 {
		t.Fatalf("expected >=3 guard traces, got %d (err=%v)", len(traces), err)
	}
}
