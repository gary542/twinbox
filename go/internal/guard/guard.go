package guard

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/twinbox-dev/twinbox/internal/policy"
	"github.com/twinbox-dev/twinbox/internal/shadow"
	"github.com/twinbox-dev/twinbox/internal/storage"
)

type Options struct {
	PolicyPath            string
	PolicyEngine          *policy.Engine
	Profile               string // "dev" | "production"
	Upstream              string // HTTP URL (http://...) or shell command for stdio upstream
	Port                  int
	Stdio                 bool
	DataDir               string
	SandboxID             string
	StudioURL             string
	ApprovalTimeout       time.Duration
	RecordShadowPath      string
	ShadowAllowFields     []string
	ShadowOmitResponses   bool
	ShadowRetentionDays   int
	IdentitySecret        string
	RequireSignedIdentity bool
	AllowedUpstreamHosts  []string
	UpstreamAuthHeader    string
	Offline               bool
}

// RequestMeta carries per-request authentication, idempotency, and swarm headers.
type RequestMeta struct {
	IdentityToken   string
	IdempotencyKey  string
	AgentID         string
	AgentRole       string
	DelegatorID     string
	DelegatorRole   string
	DelegationDepth int
	WorkflowID      string
}

type ApprovalRequest struct {
	ID         string         `json:"id"`
	Tool       string         `json:"tool"`
	Arguments  map[string]any `json:"arguments"`
	RuleID     string         `json:"ruleId"`
	Message    string         `json:"message"`
	Status     string         `json:"status"` // pending|approved|denied
	CreatedAt  string         `json:"createdAt"`
	ResolvedAt string         `json:"resolvedAt,omitempty"`
	Reason     string         `json:"reason,omitempty"`
}

type Proxy struct {
	opts                  Options
	profile               string
	offline               bool
	identitySecret        string
	requireSignedIdentity bool
	upstreamAuthName      string
	upstreamAuthValue     string
	policyEng             *policy.Engine
	store                 *storage.Store
	shadowRec             *shadow.Recorder
	client                *http.Client

	mu        sync.Mutex
	approvals map[string]*ApprovalRequest
	waiters   map[string]chan string

	// Optional stdio upstream child process
	upMu     sync.Mutex
	upCmd    *exec.Cmd
	upStdin  io.WriteCloser
	upStdout *bufio.Reader
}

func validateUpstreamHost(upstream string, allowlist []string) error {
	if len(allowlist) == 0 {
		return nil
	}
	up := strings.TrimSpace(upstream)
	if !strings.HasPrefix(up, "http://") && !strings.HasPrefix(up, "https://") {
		return nil
	}
	parsed, err := url.Parse(up)
	if err != nil {
		return fmt.Errorf("invalid upstream URL %q: %w", upstream, err)
	}
	host := strings.ToLower(parsed.Hostname())
	for _, h := range allowlist {
		if strings.ToLower(strings.TrimSpace(h)) == host {
			return nil
		}
	}
	return fmt.Errorf("upstream host %q is not in allowedUpstreamHosts [%s] (egress blocked)", host, strings.Join(allowlist, ", "))
}

func parseAuthHeader(raw string) (string, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ""
	}
	idx := strings.IndexByte(trimmed, ':')
	if idx <= 0 {
		return "", ""
	}
	return strings.TrimSpace(trimmed[:idx]), strings.TrimSpace(trimmed[idx+1:])
}

func NewProxy(opts Options) (*Proxy, error) {
	if opts.Port == 0 {
		opts.Port = 4320
	}
	if opts.ApprovalTimeout == 0 {
		opts.ApprovalTimeout = 15 * time.Second
	}
	if opts.DataDir == "" {
		opts.DataDir = ".twinbox"
	}
	if opts.SandboxID == "" {
		opts.SandboxID = "default"
	}

	prof := policy.ResolveProfile(opts.Profile)
	offline := opts.Offline || os.Getenv("TWINBOX_OFFLINE") == "1" || strings.EqualFold(os.Getenv("TWINBOX_OFFLINE"), "true")
	idSecret := strings.TrimSpace(opts.IdentitySecret)
	if idSecret == "" {
		idSecret = strings.TrimSpace(os.Getenv("TWINBOX_IDENTITY_SECRET"))
	}
	requireSigned := opts.RequireSignedIdentity || idSecret != ""
	upAuthRaw := opts.UpstreamAuthHeader
	if upAuthRaw == "" {
		upAuthRaw = os.Getenv("TWINBOX_UPSTREAM_AUTH_HEADER")
	}
	upAuthName, upAuthVal := parseAuthHeader(upAuthRaw)

	if err := validateUpstreamHost(opts.Upstream, opts.AllowedUpstreamHosts); err != nil {
		return nil, err
	}

	st, err := storage.Open(opts.DataDir, opts.SandboxID)
	if err != nil {
		return nil, fmt.Errorf("open guard store: %w", err)
	}

	eng := opts.PolicyEngine
	if eng == nil {
		if opts.PolicyPath != "" {
			doc, err := policy.LoadFileWithProfile(opts.PolicyPath, prof)
			if err != nil {
				_ = st.Close()
				return nil, fmt.Errorf("load guard policy: %w", err)
			}
			eng, err = policy.NewEngineWithOptions(doc, policy.EngineOptions{
				Profile:     prof,
				BudgetStore: st,
			})
			if err != nil {
				_ = st.Close()
				return nil, fmt.Errorf("init guard policy: %w", err)
			}
		} else {
			if prof == policy.ProfileProduction {
				_ = st.Close()
				return nil, fmt.Errorf("twinbox guard in production profile requires an explicit --policy file (fail-closed)")
			}
			eng, _ = policy.NewEngineWithOptions(nil, policy.EngineOptions{
				Profile:     prof,
				BudgetStore: st,
			})
		}
	} else {
		eng.SetBudgetStore(st)
	}

	var shadowRec *shadow.Recorder
	if strings.TrimSpace(opts.RecordShadowPath) != "" {
		shadowRec, err = shadow.NewRecorderWithOptions(opts.RecordShadowPath, shadow.RecorderOptions{
			AllowFields:   opts.ShadowAllowFields,
			OmitResponses: opts.ShadowOmitResponses,
			RetentionDays: opts.ShadowRetentionDays,
		})
		if err != nil {
			_ = st.Close()
			return nil, fmt.Errorf("init shadow recorder: %w", err)
		}
	}

	return &Proxy{
		opts:                  opts,
		profile:               prof,
		offline:               offline,
		identitySecret:        idSecret,
		requireSignedIdentity: requireSigned,
		upstreamAuthName:      upAuthName,
		upstreamAuthValue:     upAuthVal,
		policyEng:             eng,
		store:                 st,
		shadowRec:             shadowRec,
		client:                &http.Client{Timeout: 30 * time.Second},
		approvals:             make(map[string]*ApprovalRequest),
		waiters:               make(map[string]chan string),
	}, nil
}

func (p *Proxy) Close() error {
	p.upMu.Lock()
	if p.upStdin != nil {
		_ = p.upStdin.Close()
	}
	if p.upCmd != nil && p.upCmd.Process != nil {
		_ = p.upCmd.Process.Kill()
	}
	p.upMu.Unlock()
	if p.store != nil {
		return p.store.Close()
	}
	return nil
}

func (p *Proxy) HandleJSONRPC(ctx context.Context, rawReq []byte) ([]byte, int) {
	return p.HandleJSONRPCWithMeta(ctx, rawReq, RequestMeta{})
}

func (p *Proxy) HandleJSONRPCWithMeta(ctx context.Context, rawReq []byte, meta RequestMeta) ([]byte, int) {
	start := time.Now()
	var req map[string]any
	if err := json.Unmarshal(rawReq, &req); err != nil {
		return rpcErrorBytes(nil, -32700, "Parse error", nil), http.StatusOK
	}

	id := req["id"]
	method, _ := req["method"].(string)
	params, _ := req["params"].(map[string]any)
	if params == nil {
		params = map[string]any{}
	}

	// Authenticate agent identity BEFORE forwarding or policy evaluation when signed identity is active
	swarm := meta
	if p.requireSignedIdentity {
		idRes := policy.VerifyAgentIdentityToken(meta.IdentityToken, p.identitySecret)
		if !idRes.Valid || idRes.Claims == nil {
			errMsg := "Guardrail identity authentication failed: " + idRes.Reason
			respBytes := rpcErrorBytes(id, -32001, errMsg, map[string]any{
				"ruleId":   "identity_auth_failed",
				"severity": "critical",
				"decision": "deny",
			})
			op := method
			if method == "tools/call" {
				if tn, ok := params["name"].(string); ok && tn != "" {
					op = tn
				}
			}
			_, _ = p.store.RecordTrace(&storage.Trace{
				Protocol:       "mcp",
				Twin:           "guard",
				Method:         method,
				Operation:      op,
				RequestJSON:    string(rawReq),
				ResponseJSON:   string(respBytes),
				StatusCode:     401,
				LatencyMs:      time.Since(start).Milliseconds(),
				PolicyDecision: "deny",
				PolicyRuleID:   "identity_auth_failed",
				PolicyMessage:  errMsg,
			})
			return respBytes, http.StatusOK
		}
		// Overwrite any spoofable plaintext headers with verified signed claims
		swarm = RequestMeta{
			IdempotencyKey:  meta.IdempotencyKey,
			AgentID:         idRes.Claims.AgentID,
			AgentRole:       idRes.Claims.AgentRole,
			DelegatorID:     idRes.Claims.DelegatorID,
			DelegatorRole:   idRes.Claims.DelegatorRole,
			DelegationDepth: idRes.Claims.DelegationDepth,
			WorkflowID:      idRes.Claims.WorkflowID,
		}
	}

	if method == "tools/call" {
		toolName, _ := params["name"].(string)
		args, _ := params["arguments"].(map[string]any)
		if args == nil {
			args = map[string]any{}
		}
		argsJSON, _ := json.Marshal(args)
		reqID := strings.TrimSpace(swarm.IdempotencyKey)
		if reqID == "" {
			reqID = "grd_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
		}

		evalRes := p.policyEng.Evaluate(policy.EvalInput{
			ToolOrRoute:     toolName,
			Tool:            toolName,
			Args:            args,
			Payload:         string(argsJSON),
			RequestID:       reqID,
			AgentID:         swarm.AgentID,
			AgentRole:       swarm.AgentRole,
			DelegatorID:     swarm.DelegatorID,
			DelegatorRole:   swarm.DelegatorRole,
			DelegationDepth: swarm.DelegationDepth,
			WorkflowID:      swarm.WorkflowID,
		})

		if evalRes.Decision == "deny" {
			errMsg := evalRes.Message
			if errMsg == "" {
				errMsg = fmt.Sprintf("Policy denied tool call %q (rule %s)", toolName, evalRes.RuleID)
			}
			errData := map[string]any{
				"ruleId":   evalRes.RuleID,
				"severity": evalRes.Severity,
				"decision": evalRes.Decision,
			}
			if evalRes.Budget != nil {
				errData["budget"] = evalRes.Budget
			}
			respBytes := rpcErrorBytes(id, -32001, errMsg, errData)
			_, _ = p.store.RecordTrace(&storage.Trace{
				Protocol:       "mcp",
				Twin:           "guard",
				Method:         "tools/call",
				Operation:      toolName,
				RequestJSON:    string(rawReq),
				ResponseJSON:   string(respBytes),
				StatusCode:     403,
				LatencyMs:      time.Since(start).Milliseconds(),
				PolicyDecision: "deny",
				PolicyRuleID:   evalRes.RuleID,
				PolicyMessage:  errMsg,
				AgentID:        swarm.AgentID,
				AgentRole:      swarm.AgentRole,
				DelegatorID:    swarm.DelegatorID,
				DelegatorRole:  swarm.DelegatorRole,
				WorkflowID:     swarm.WorkflowID,
			})
			if p.shadowRec != nil {
				var respObj any
				_ = json.Unmarshal(respBytes, &respObj)
				_ = p.shadowRec.Record(toolName, args, respObj, 403, "deny", evalRes.RuleID)
			}
			return respBytes, http.StatusOK
		}

		if evalRes.Decision == "require_approval" {
			approved, reason := p.awaitApproval(ctx, toolName, args, evalRes)
			if !approved {
				errMsg := evalRes.Message
				if reason != "" {
					errMsg = reason
				}
				if errMsg == "" {
					errMsg = fmt.Sprintf("Approval denied or timed out for tool %q", toolName)
				}
				respBytes := rpcErrorBytes(id, -32002, errMsg, map[string]any{
					"ruleId":   evalRes.RuleID,
					"severity": evalRes.Severity,
					"decision": "require_approval",
				})
				_, _ = p.store.RecordTrace(&storage.Trace{
					Protocol:       "mcp",
					Twin:           "guard",
					Method:         "tools/call",
					Operation:      toolName,
					RequestJSON:    string(rawReq),
					ResponseJSON:   string(respBytes),
					StatusCode:     403,
					LatencyMs:      time.Since(start).Milliseconds(),
					PolicyDecision: "require_approval",
					PolicyRuleID:   evalRes.RuleID,
					PolicyMessage:  errMsg,
					AgentID:        swarm.AgentID,
					AgentRole:      swarm.AgentRole,
					DelegatorID:    swarm.DelegatorID,
					DelegatorRole:  swarm.DelegatorRole,
					WorkflowID:     swarm.WorkflowID,
				})
				return respBytes, http.StatusOK
			}
		}

		// Forward allowed call upstream
		respBytes, status, err := p.forwardUpstream(ctx, rawReq)
		failed := err != nil || status >= 500
		if err != nil {
			respBytes = rpcErrorBytes(id, -32603, "Upstream MCP error: "+err.Error(), nil)
			status = http.StatusBadGateway
		} else {
			var parsedResp map[string]any
			if json.Unmarshal(respBytes, &parsedResp) == nil && parsedResp["error"] != nil {
				failed = true
			}
		}
		if failed && p.policyEng.ShouldReleaseBudgetOnUpstreamError(toolName) {
			_, _ = p.policyEng.RollbackBudgetRequest(reqID)
		}

		_, _ = p.store.RecordTrace(&storage.Trace{
			Protocol:       "mcp",
			Twin:           "guard",
			Method:         "tools/call",
			Operation:      toolName,
			RequestJSON:    string(rawReq),
			ResponseJSON:   string(respBytes),
			StatusCode:     status,
			LatencyMs:      time.Since(start).Milliseconds(),
			PolicyDecision: evalRes.Decision,
			PolicyRuleID:   evalRes.RuleID,
			PolicyMessage:  evalRes.Message,
			AgentID:        swarm.AgentID,
			AgentRole:      swarm.AgentRole,
			DelegatorID:    swarm.DelegatorID,
			DelegatorRole:  swarm.DelegatorRole,
			WorkflowID:     swarm.WorkflowID,
		})
		if p.shadowRec != nil {
			var respObj any
			_ = json.Unmarshal(respBytes, &respObj)
			_ = p.shadowRec.Record(toolName, args, respObj, status, evalRes.Decision, evalRes.RuleID)
		}
		return respBytes, http.StatusOK
	}

	// Non-tools/call MCP JSON-RPC methods pass straight through upstream
	respBytes, _, err := p.forwardUpstream(ctx, rawReq)
	if err != nil {
		return rpcErrorBytes(id, -32603, "Upstream MCP error: "+err.Error(), nil), http.StatusOK
	}
	return respBytes, http.StatusOK
}

func (p *Proxy) awaitApproval(ctx context.Context, tool string, args map[string]any, evalRes policy.EvalResult) (bool, string) {
	id := "apr_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:10]
	req := &ApprovalRequest{
		ID:        id,
		Tool:      tool,
		Arguments: args,
		RuleID:    evalRes.RuleID,
		Message:   evalRes.Message,
		Status:    "pending",
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	ch := make(chan string, 1)
	p.mu.Lock()
	p.approvals[id] = req
	p.waiters[id] = ch
	p.mu.Unlock()

	timer := time.NewTimer(p.opts.ApprovalTimeout)
	defer timer.Stop()

	select {
	case decision := <-ch:
		return decision == "approve", ""
	case <-timer.C:
		p.mu.Lock()
		req.Status = "denied"
		req.Reason = "approval_timeout"
		req.ResolvedAt = time.Now().UTC().Format(time.RFC3339)
		delete(p.waiters, id)
		p.mu.Unlock()
		return false, "Approval request timed out"
	case <-ctx.Done():
		return false, "Request canceled"
	}
}

func (p *Proxy) ResolveApproval(id, decision, reason string) (*ApprovalRequest, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	req, ok := p.approvals[id]
	if !ok {
		return nil, false
	}
	if decision == "approve" {
		req.Status = "approved"
	} else {
		req.Status = "denied"
	}
	req.Reason = reason
	req.ResolvedAt = time.Now().UTC().Format(time.RFC3339)
	if ch, exists := p.waiters[id]; exists {
		ch <- decision
		delete(p.waiters, id)
	}
	return req, true
}

func (p *Proxy) forwardUpstream(ctx context.Context, rawReq []byte) ([]byte, int, error) {
	up := strings.TrimSpace(p.opts.Upstream)
	if strings.HasPrefix(up, "http://") || strings.HasPrefix(up, "https://") {
		if err := validateUpstreamHost(up, p.opts.AllowedUpstreamHosts); err != nil {
			return nil, 403, err
		}
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, up, bytes.NewReader(rawReq))
		if err != nil {
			return nil, 502, err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		if p.upstreamAuthName != "" {
			httpReq.Header.Set(p.upstreamAuthName, p.upstreamAuthValue)
		}
		resp, err := p.client.Do(httpReq)
		if err != nil {
			return nil, 502, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return b, resp.StatusCode, err
	}

	// Stdio upstream command
	p.upMu.Lock()
	defer p.upMu.Unlock()
	if p.upCmd == nil {
		cmd := exec.Command("sh", "-c", up)
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return nil, 502, err
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return nil, 502, err
		}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			return nil, 502, err
		}
		p.upCmd = cmd
		p.upStdin = stdin
		p.upStdout = bufio.NewReader(stdout)
	}
	line := append(bytes.TrimSpace(rawReq), '\n')
	if _, err := p.upStdin.Write(line); err != nil {
		return nil, 502, err
	}
	respLine, err := p.upStdout.ReadBytes('\n')
	if err != nil {
		return nil, 502, err
	}
	return bytes.TrimSpace(respLine), http.StatusOK, nil
}

// Handler returns the HTTP handler for Streamable HTTP MCP Guardrail proxy mode.
func (p *Proxy) Handler() http.Handler {
	mux := http.NewServeMux()
	healthFn := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":                     true,
			"mode":                   "guard",
			"runtime":                "go",
			"profile":                p.profile,
			"offline":                p.offline,
			"signedIdentityRequired": p.requireSignedIdentity,
			"upstream":               p.opts.Upstream,
		})
	}
	mux.HandleFunc("/health", healthFn)
	mux.HandleFunc("/api/v1/health", healthFn)
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		depth, _ := strconv.Atoi(r.Header.Get("X-TwinBox-Delegation-Depth"))
		idTok := r.Header.Get("X-TwinBox-Identity-Token")
		if idTok == "" {
			idTok = r.Header.Get("Authorization")
		}
		meta := RequestMeta{
			IdentityToken:   idTok,
			IdempotencyKey:  r.Header.Get("X-TwinBox-Idempotency-Key"),
			AgentID:         r.Header.Get("X-TwinBox-Agent-Id"),
			AgentRole:       r.Header.Get("X-TwinBox-Agent-Role"),
			DelegatorID:     r.Header.Get("X-TwinBox-Delegator-Id"),
			DelegatorRole:   r.Header.Get("X-TwinBox-Delegator-Role"),
			DelegationDepth: depth,
			WorkflowID:      r.Header.Get("X-TwinBox-Workflow-Id"),
		}
		respBytes, status := p.HandleJSONRPCWithMeta(r.Context(), raw, meta)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(respBytes)
	})
	mux.HandleFunc("/approvals", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		list := make([]*ApprovalRequest, 0, len(p.approvals))
		for _, a := range p.approvals {
			list = append(list, a)
		}
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"approvals": list})
	})
	mux.HandleFunc("/approvals/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		trimmed := strings.TrimPrefix(r.URL.Path, "/approvals/")
		id := strings.TrimSuffix(trimmed, "/resolve")
		var body struct {
			Decision string `json:"decision"`
			Reason   string `json:"reason"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		req, ok := p.ResolveApproval(id, body.Decision, body.Reason)
		if !ok {
			http.Error(w, "approval not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "approval": req})
	})
	return mux
}

// ServeHTTP starts the HTTP guard server and listens until ctx is canceled.
func (p *Proxy) ServeHTTP(ctx context.Context) error {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p.opts.Port))
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: p.Handler()}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	fmt.Fprintf(os.Stderr, "[twinbox guard] Listening on http://127.0.0.1:%d/mcp (profile=%s, signedIdentity=%v, offline=%v) -> upstream %s\n",
		p.opts.Port, p.profile, p.requireSignedIdentity, p.offline, p.opts.Upstream)
	err = srv.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

// ServeStdio runs the guard proxy over stdin/stdout newline-delimited JSON-RPC.
func (p *Proxy) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		respBytes, _ := p.HandleJSONRPC(ctx, line)
		if _, err := out.Write(append(respBytes, '\n')); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func rpcErrorBytes(id any, code int, message string, data any) []byte {
	errObj := map[string]any{
		"code":    code,
		"message": message,
	}
	if data != nil {
		errObj["data"] = data
	}
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   errObj,
	})
	return b
}
