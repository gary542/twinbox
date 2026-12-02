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
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/twinbox-dev/twinbox/internal/policy"
	"github.com/twinbox-dev/twinbox/internal/shadow"
	"github.com/twinbox-dev/twinbox/internal/storage"
)

type Options struct {
	PolicyPath       string
	PolicyEngine     *policy.Engine
	Upstream         string // HTTP URL (http://...) or shell command for stdio upstream
	Port             int
	Stdio            bool
	DataDir          string
	SandboxID        string
	StudioURL        string
	ApprovalTimeout  time.Duration
	RecordShadowPath string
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
	opts      Options
	policyEng *policy.Engine
	store     *storage.Store
	shadowRec *shadow.Recorder
	client    *http.Client

	mu        sync.Mutex
	approvals map[string]*ApprovalRequest
	waiters   map[string]chan string

	// Optional stdio upstream child process
	upMu     sync.Mutex
	upCmd    *exec.Cmd
	upStdin  io.WriteCloser
	upStdout *bufio.Reader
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

	eng := opts.PolicyEngine
	if eng == nil {
		if opts.PolicyPath != "" {
			doc, err := policy.LoadFile(opts.PolicyPath)
			if err != nil {
				return nil, fmt.Errorf("load guard policy: %w", err)
			}
			eng = policy.NewEngine(doc)
		} else {
			eng = policy.NewEngine(nil)
		}
	}

	st, err := storage.Open(opts.DataDir, opts.SandboxID)
	if err != nil {
		return nil, fmt.Errorf("open guard store: %w", err)
	}

	var shadowRec *shadow.Recorder
	if strings.TrimSpace(opts.RecordShadowPath) != "" {
		shadowRec, err = shadow.NewRecorder(opts.RecordShadowPath)
		if err != nil {
			_ = st.Close()
			return nil, fmt.Errorf("init shadow recorder: %w", err)
		}
	}

	return &Proxy{
		opts:      opts,
		policyEng: eng,
		store:     st,
		shadowRec: shadowRec,
		client:    &http.Client{Timeout: 30 * time.Second},
		approvals: make(map[string]*ApprovalRequest),
		waiters:   make(map[string]chan string),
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

	if method == "tools/call" {
		toolName, _ := params["name"].(string)
		args, _ := params["arguments"].(map[string]any)
		if args == nil {
			args = map[string]any{}
		}
		argsJSON, _ := json.Marshal(args)
		evalRes := p.policyEng.Evaluate(policy.EvalInput{
			ToolOrRoute: toolName,
			Tool:        toolName,
			Args:        args,
			Payload:     string(argsJSON),
		})

		if evalRes.Decision == "deny" {
			errMsg := evalRes.Message
			if errMsg == "" {
				errMsg = fmt.Sprintf("Policy denied tool call %q (rule %s)", toolName, evalRes.RuleID)
			}
			respBytes := rpcErrorBytes(id, -32001, errMsg, map[string]any{
				"ruleId":   evalRes.RuleID,
				"severity": evalRes.Severity,
				"decision": evalRes.Decision,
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
				PolicyDecision: "deny",
				PolicyRuleID:   evalRes.RuleID,
				PolicyMessage:  errMsg,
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
				})
				return respBytes, http.StatusOK
			}
		}

		// Forward allowed call upstream
		respBytes, status, err := p.forwardUpstream(ctx, rawReq)
		if err != nil {
			respBytes = rpcErrorBytes(id, -32603, "Upstream MCP error: "+err.Error(), nil)
			status = http.StatusBadGateway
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
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, up, bytes.NewReader(rawReq))
		if err != nil {
			return nil, 502, err
		}
		httpReq.Header.Set("Content-Type", "application/json")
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
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":       true,
			"mode":     "guard",
			"runtime":  "go",
			"upstream": p.opts.Upstream,
		})
	})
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
		respBytes, status := p.HandleJSONRPC(r.Context(), raw)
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
	fmt.Fprintf(os.Stderr, "[twinbox guard] Listening on http://127.0.0.1:%d/mcp -> upstream %s\n", p.opts.Port, p.opts.Upstream)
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
