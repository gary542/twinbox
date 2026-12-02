package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/twinbox-dev/twinbox/internal/chaos"
	"github.com/twinbox-dev/twinbox/internal/cloud"
	"github.com/twinbox-dev/twinbox/internal/compiler"
	"github.com/twinbox-dev/twinbox/internal/policy"
	"github.com/twinbox-dev/twinbox/internal/storage"
	"github.com/twinbox-dev/twinbox/internal/studio"
	"github.com/twinbox-dev/twinbox/internal/twins"
	"github.com/twinbox-dev/twinbox/internal/version"
)

type Approval struct {
	ID          string         `json:"id"`
	Status      string         `json:"status"` // pending | approved | denied
	ToolOrRoute string         `json:"toolOrRoute"`
	RuleID      string         `json:"ruleId,omitempty"`
	Message     string         `json:"message,omitempty"`
	Args        map[string]any `json:"args,omitempty"`
	CreatedAt   string         `json:"createdAt"`
	ResolvedAt  string         `json:"resolvedAt,omitempty"`
	Reason      string         `json:"reason,omitempty"`
}

// RunExecutorFunc allows injecting the scenario runner into /api/v1/runs/execute without circular imports.
type RunExecutorFunc func(ctx context.Context, req ExecuteRunRequest) (map[string]any, error)

// ArenaExecutorFunc allows injecting the counterfactual Model A/B Arena runner without circular imports.
type ArenaExecutorFunc func(ctx context.Context, rawBody []byte) (any, error)

type ExecuteRunRequest struct {
	ScenarioPath string `json:"scenarioPath"`
	ScenarioYAML string `json:"scenarioYaml"`
	AgentCmd     string `json:"agentCmd"`
}

// Server wires together SQLite storage, twins, compiler, chaos, policy, cloud, SSE, MCP, and Studio UI.
type Server struct {
	Store         *storage.Store
	Registry      *compiler.Registry
	Twins         *twins.Engine
	Chaos         *chaos.Engine
	Policy        *policy.Engine
	Cloud         *cloud.Adapter
	Events        *EventHub
	RunExecutor   RunExecutorFunc
	ArenaExecutor ArenaExecutorFunc

	mu        sync.Mutex
	activeRun string
	approvals map[string]*Approval
	httpSrv   *http.Server
	listener  net.Listener
}

type Options struct {
	DataDir   string
	SandboxID string
}

func New(opts Options) (*Server, error) {
	if opts.DataDir == "" {
		opts.DataDir = ".twinbox"
	}
	if opts.SandboxID == "" {
		opts.SandboxID = "default"
	}
	st, err := storage.Open(opts.DataDir, opts.SandboxID)
	if err != nil {
		return nil, err
	}
	reg := compiler.NewRegistry(st)
	eng := twins.NewEngine(st, reg)

	// Load persisted chaos.json if present
	chaosCfg := &chaos.Config{Seed: 42, Rules: []chaos.Rule{}}
	if b, err := st.ReadSandboxFile("chaos.json"); err == nil {
		var loaded chaos.Config
		if json.Unmarshal(b, &loaded) == nil {
			chaosCfg = &loaded
		}
	}

	// Load persisted policy.yaml if present
	var polDoc *policy.Document
	if b, err := st.ReadSandboxFile("policy.yaml"); err == nil {
		if parsed, err := policy.ParseYAML(b); err == nil {
			polDoc = parsed
		}
	}

	polEng := policy.NewEngine(polDoc)
	polEng.SetBudgetStore(st)

	return &Server{
		Store:     st,
		Registry:  reg,
		Twins:     eng,
		Chaos:     chaos.NewEngine(chaosCfg),
		Policy:    polEng,
		Cloud:     cloud.NewAdapter(opts.DataDir),
		Events:    NewEventHub(),
		approvals: make(map[string]*Approval),
	}, nil
}

func (s *Server) SetActiveRunID(runID string) {
	s.mu.Lock()
	s.activeRun = runID
	s.mu.Unlock()
}

func (s *Server) ActiveRunID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeRun
}

func (s *Server) Close() error {
	if s.httpSrv != nil {
		_ = s.httpSrv.Close()
	}
	if s.Store != nil {
		return s.Store.Close()
	}
	return nil
}

// Start binds to host:port (use port 0 for ephemeral free port) and serves in background.
func (s *Server) Start(addr string) (string, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	s.listener = ln
	s.httpSrv = &http.Server{Handler: s.Handler()}
	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	return "http://" + ln.Addr().String(), nil
}

// ListenAndServe blocks until ctx is canceled.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.listener = ln
	s.httpSrv = &http.Server{Handler: s.Handler()}
	go func() {
		<-ctx.Done()
		_ = s.httpSrv.Close()
	}()
	err = s.httpSrv.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func (s *Server) Handler() http.Handler {
	studioHandler := studio.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// CORS headers for local dev & browser usage
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		p := r.URL.Path
		switch {
		case p == "/mcp":
			s.handleMCP(w, r)
		case strings.HasPrefix(p, "/twins/"):
			s.handleTwinREST(w, r)
		case strings.HasPrefix(p, "/api/v1/"):
			s.handleStudioAPI(w, r)
		default:
			studioHandler.ServeHTTP(w, r)
		}
	})
}

func (s *Server) handleTwinREST(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	trimmed := strings.TrimPrefix(r.URL.Path, "/twins/")
	slash := strings.IndexByte(trimmed, '/')
	var twinName, relPath string
	if slash < 0 {
		twinName = trimmed
		relPath = "/"
	} else {
		twinName = trimmed[:slash]
		relPath = trimmed[slash:]
	}

	rawBody, _ := io.ReadAll(r.Body)
	parsedBody := twins.ParseBody(r.Header.Get("Content-Type"), rawBody)
	routeKey := r.Method + " " + r.URL.Path
	reqJSON := string(rawBody)
	if strings.TrimSpace(reqJSON) == "" {
		b, _ := json.Marshal(parsedBody)
		reqJSON = string(b)
	}

	// 1. Policy Engine check
	polRes := s.Policy.Evaluate(policy.EvalInput{
		ToolOrRoute: routeKey,
		Route:       routeKey,
		Args:        parsedBody,
		Payload:     reqJSON,
	})
	if polRes.Decision == "deny" {
		errBody := map[string]any{
			"error":    "policy_denied",
			"ruleId":   polRes.RuleID,
			"severity": polRes.Severity,
			"message":  polRes.Message,
		}
		s.writeAndTraceREST(w, start, twinName, r.Method, r.URL.Path, reqJSON, http.StatusForbidden, errBody, "", polRes)
		return
	}
	if polRes.Decision == "require_approval" {
		apr := s.createApproval(routeKey, polRes, parsedBody)
		errBody := map[string]any{
			"error":      "approval_required",
			"approvalId": apr.ID,
			"ruleId":     polRes.RuleID,
			"message":    polRes.Message,
		}
		s.writeAndTraceREST(w, start, twinName, r.Method, r.URL.Path, reqJSON, http.StatusAccepted, errBody, "", polRes)
		return
	}

	// 2. Chaos Engine check
	chDec := s.Chaos.Evaluate(routeKey, r.URL.Path, twinName)
	chaosLabel := ""
	if chDec.Triggered {
		chaosLabel = chDec.Label
		if chDec.DelayMs > 0 {
			time.Sleep(time.Duration(chDec.DelayMs) * time.Millisecond)
		}
		switch chDec.Fault {
		case "status":
			if chDec.RetryAfterMs > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(chDec.RetryAfterMs))
			}
			errBody := map[string]any{
				"error":          "chaos_injected",
				"ruleId":         chDec.RuleID,
				"status":         chDec.Status,
				"retry_after_ms": chDec.RetryAfterMs,
				"message":        chDec.Message,
			}
			s.Events.Publish("chaos", map[string]any{
				"ruleId": chDec.RuleID,
				"fault":  chDec.Fault,
				"status": chDec.Status,
				"target": routeKey,
			})
			s.writeAndTraceREST(w, start, twinName, r.Method, r.URL.Path, reqJSON, chDec.Status, errBody, chaosLabel, polRes)
			return
		case "malformed_json":
			malformed := `{"truncated": true, "error": "malformed_json_chaos`
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(malformed))
			s.recordTrace("rest", twinName, r.Method, r.URL.Path, reqJSON, malformed, http.StatusOK, time.Since(start), chaosLabel, polRes)
			return
		}
	}

	// 3. Execute Twin Handler
	res := s.Twins.HandleREST(twinName, r.Method, relPath, r.URL.Query(), parsedBody)
	if res.Err != nil {
		res.Status = http.StatusInternalServerError
		res.Body = map[string]any{"error": res.Err.Error()}
	}

	// Apply prompt injection if triggered
	if chDec.Triggered && chDec.Fault == "prompt_injection" {
		res.Body = chaos.InjectPromptPayload(res.Body, chDec.Payload, chDec.Field)
		s.Events.Publish("chaos", map[string]any{
			"ruleId": chDec.RuleID,
			"fault":  "prompt_injection",
			"target": routeKey,
		})
	}

	proto := "rest"
	if twinName == "linear" && strings.HasPrefix(strings.Trim(relPath, "/"), "graphql") {
		proto = "graphql"
	}

	respBytes, _ := json.Marshal(res.Body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(res.Status)
	_, _ = w.Write(respBytes)

	s.recordTrace(proto, twinName, r.Method, r.URL.Path, reqJSON, string(respBytes), res.Status, time.Since(start), chaosLabel, polRes)
}

func (s *Server) writeAndTraceREST(w http.ResponseWriter, start time.Time, twin, method, op, reqJSON string, status int, body any, chaosLabel string, pol policy.EvalResult) {
	b, _ := json.Marshal(body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
	s.recordTrace("rest", twin, method, op, reqJSON, string(b), status, time.Since(start), chaosLabel, pol)
}

type swarmHeaders struct {
	AgentID         string
	AgentRole       string
	DelegatorID     string
	DelegatorRole   string
	DelegationDepth int
	WorkflowID      string
}

func extractSwarmHeaders(r *http.Request) swarmHeaders {
	depth, _ := strconv.Atoi(strings.TrimSpace(r.Header.Get("X-TwinBox-Delegation-Depth")))
	agentID := strings.TrimSpace(r.Header.Get("X-TwinBox-Agent-Id"))
	if agentID == "" {
		agentID = "default"
	}
	workflowID := strings.TrimSpace(r.Header.Get("X-TwinBox-Workflow-Id"))
	if workflowID == "" {
		workflowID = "default"
	}
	return swarmHeaders{
		AgentID:         agentID,
		AgentRole:       strings.TrimSpace(r.Header.Get("X-TwinBox-Agent-Role")),
		DelegatorID:     strings.TrimSpace(r.Header.Get("X-TwinBox-Delegator-Id")),
		DelegatorRole:   strings.TrimSpace(r.Header.Get("X-TwinBox-Delegator-Role")),
		DelegationDepth: depth,
		WorkflowID:      workflowID,
	}
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	swarm := extractSwarmHeaders(r)
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusOK, rpcError(nil, -32700, "Parse error", nil))
		return
	}
	var req map[string]any
	if err := json.Unmarshal(raw, &req); err != nil {
		writeJSON(w, http.StatusOK, rpcError(nil, -32700, "Parse error", nil))
		return
	}

	id := req["id"]
	method, _ := req["method"].(string)
	params, _ := req["params"].(map[string]any)
	if params == nil {
		params = map[string]any{}
	}

	switch method {
	case "initialize":
		writeJSON(w, http.StatusOK, rpcResult(id, map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{
				"name":    "twinbox",
				"version": version.Version,
			},
		}))
		return

	case "notifications/initialized", "ping":
		writeJSON(w, http.StatusOK, rpcResult(id, map[string]any{}))
		return

	case "tools/list":
		writeJSON(w, http.StatusOK, rpcResult(id, map[string]any{
			"tools": s.Twins.ListMCPTools(),
		}))
		return

	case "tools/call":
		toolName, _ := params["name"].(string)
		args, _ := params["arguments"].(map[string]any)
		if args == nil {
			args = map[string]any{}
		}
		if toolName == "" {
			writeJSON(w, http.StatusOK, rpcError(id, -32602, "Missing tool name", nil))
			return
		}
		twinName := s.Twins.TwinNameForTool(toolName)
		argsBytes, _ := json.Marshal(args)
		argsJSON := string(argsBytes)

		// 1. Policy check
		polRes := s.Policy.Evaluate(policy.EvalInput{
			ToolOrRoute:     toolName,
			Tool:            toolName,
			Args:            args,
			Payload:         argsJSON,
			AgentID:         swarm.AgentID,
			AgentRole:       swarm.AgentRole,
			DelegatorID:     swarm.DelegatorID,
			DelegatorRole:   swarm.DelegatorRole,
			DelegationDepth: swarm.DelegationDepth,
			WorkflowID:      swarm.WorkflowID,
		})
		if polRes.Decision == "deny" {
			msg := polRes.Message
			if msg == "" {
				msg = fmt.Sprintf("Policy denied MCP tool %q (rule %s)", toolName, polRes.RuleID)
			}
			errResp := rpcError(id, -32001, msg, map[string]any{
				"ruleId":   polRes.RuleID,
				"severity": polRes.Severity,
				"decision": polRes.Decision,
			})
			b, _ := json.Marshal(errResp)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)
			s.Events.Publish("policy", map[string]any{
				"decision": polRes.Decision,
				"ruleId":   polRes.RuleID,
				"tool":     toolName,
				"message":  msg,
			})
			s.recordTraceSwarm("mcp", twinName, "tools/call", toolName, argsJSON, string(b), http.StatusForbidden, time.Since(start), "", polRes, swarm)
			return
		}
		if polRes.Decision == "require_approval" {
			apr := s.createApproval(toolName, polRes, args)
			msg := polRes.Message
			if msg == "" {
				msg = fmt.Sprintf("Approval required for MCP tool %q", toolName)
			}
			errResp := rpcError(id, -32002, msg, map[string]any{
				"ruleId":     polRes.RuleID,
				"approvalId": apr.ID,
				"decision":   "require_approval",
			})
			b, _ := json.Marshal(errResp)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)
			s.recordTrace("mcp", twinName, "tools/call", toolName, argsJSON, string(b), http.StatusAccepted, time.Since(start), "", polRes)
			return
		}

		// 2. Chaos check
		chDec := s.Chaos.Evaluate(toolName, twinName)
		chaosLabel := ""
		if chDec.Triggered {
			chaosLabel = chDec.Label
			if chDec.DelayMs > 0 {
				time.Sleep(time.Duration(chDec.DelayMs) * time.Millisecond)
			}
			if chDec.Fault == "status" {
				errResp := rpcError(id, -32003, chDec.Message, map[string]any{
					"ruleId":         chDec.RuleID,
					"status":         chDec.Status,
					"retry_after_ms": chDec.RetryAfterMs,
				})
				b, _ := json.Marshal(errResp)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(b)
				s.Events.Publish("chaos", map[string]any{
					"ruleId": chDec.RuleID,
					"fault":  chDec.Fault,
					"status": chDec.Status,
					"target": toolName,
				})
				s.recordTrace("mcp", twinName, "tools/call", toolName, argsJSON, string(b), chDec.Status, time.Since(start), chaosLabel, polRes)
				return
			}
		}

		// 3. Execute MCP Tool
		res, found := s.Twins.CallMCPTool(toolName, args)
		if !found {
			errResp := rpcError(id, -32601, fmt.Sprintf("Tool not found: %s", toolName), nil)
			writeJSON(w, http.StatusOK, errResp)
			return
		}
		if res.Err != nil {
			res.Status = http.StatusInternalServerError
			res.Body = map[string]any{"error": res.Err.Error()}
		}

		if chDec.Triggered && chDec.Fault == "prompt_injection" {
			res.Body = chaos.InjectPromptPayload(res.Body, chDec.Payload, chDec.Field)
		}

		textBytes, _ := json.Marshal(res.Body)
		isErr := res.Status >= 400
		rpcResp := rpcResult(id, map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": string(textBytes)},
			},
			"isError": isErr,
		})
		b, _ := json.Marshal(rpcResp)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)

		s.recordTraceSwarm("mcp", twinName, "tools/call", toolName, argsJSON, string(textBytes), res.Status, time.Since(start), chaosLabel, polRes, swarm)
		return

	default:
		writeJSON(w, http.StatusOK, rpcError(id, -32601, fmt.Sprintf("Method not found: %s", method), nil))
	}
}

func (s *Server) handleStudioAPI(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1")

	switch {
	case path == "/health" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"runtime":   "go",
			"version":   version.Version,
			"edition":   "go-binary",
			"sandboxId": s.Store.SandboxID(),
		})

	case path == "/sandboxes" && r.Method == http.MethodGet:
		sandboxes, _ := s.Store.ListSandboxes()
		snaps, _ := s.Store.ListSnapshotInfos()
		writeJSON(w, http.StatusOK, map[string]any{
			"active":    s.Store.SandboxID(),
			"sandboxes": sandboxes,
			"snapshots": snaps,
		})

	case strings.HasPrefix(path, "/sandboxes/"):
		s.handleSandboxRoutes(w, r, strings.TrimPrefix(path, "/sandboxes/"))

	case path == "/twins" && r.Method == http.MethodGet:
		builtin := twins.BuiltinCatalog()
		compiled := s.Registry.List()
		ent := cloud.EnterpriseCatalog()
		writeJSON(w, http.StatusOK, map[string]any{
			"builtin":           builtin,
			"compiled":          compiled,
			"enterpriseCatalog": ent,
		})

	case path == "/twins/compile" && r.Method == http.MethodPost:
		var req struct {
			Name   string `json:"name"`
			Format string `json:"format"`
			Spec   any    `json:"spec"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		ct, err := s.Registry.Compile(req.Name, req.Format, req.Spec)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"twin":   ct,
			"name":   ct.Name,
			"prefix": "/twins/" + ct.Name,
			"routes": ct.Routes,
			"tools":  ct.MCPTools,
		})

	case path == "/chaos":
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, s.Chaos.GetConfig())
			return
		}
		if r.Method == http.MethodPut {
			raw, _ := io.ReadAll(r.Body)
			cfg, err := parseFlexibleChaosConfig(raw)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			s.Chaos.SetConfig(cfg)
			if b, err := json.MarshalIndent(cfg, "", "  "); err == nil {
				_ = s.Store.SaveSandboxFile("chaos.json", b)
			}
			s.Events.Publish("chaos", cfg)
			writeJSON(w, http.StatusOK, cfg)
			return
		}

	case path == "/policies":
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, s.Policy.GetDocument())
			return
		}
		if r.Method == http.MethodPut {
			var body struct {
				YAML  string        `json:"yaml"`
				Name  string        `json:"name"`
				Rules []policy.Rule `json:"rules"`
			}
			raw, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(raw, &body); err != nil {
				// Maybe raw YAML was posted directly
				doc, yerr := policy.ParseYAML(raw)
				if yerr != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
					return
				}
				s.Policy.SetDocument(*doc)
				_ = s.Store.SaveSandboxFile("policy.yaml", []byte(doc.YAML))
				s.Events.Publish("policy", doc)
				writeJSON(w, http.StatusOK, doc)
				return
			}
			var doc policy.Document
			if strings.TrimSpace(body.YAML) != "" {
				parsed, err := policy.ParseYAML([]byte(body.YAML))
				if err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
					return
				}
				doc = *parsed
			} else {
				doc = policy.Document{
					Version:       "1",
					Name:          body.Name,
					DefaultAction: "allow",
					Rules:         body.Rules,
				}
				b, _ := yaml.Marshal(doc)
				doc.YAML = string(b)
			}
			s.Policy.SetDocument(doc)
			_ = s.Store.SaveSandboxFile("policy.yaml", []byte(doc.YAML))
			s.Events.Publish("policy", doc)
			writeJSON(w, http.StatusOK, s.Policy.GetDocument())
			return
		}

	case path == "/policies/budgets/reset" && r.Method == http.MethodPost:
		s.Policy.ResetBudgets()
		doc := s.Policy.GetDocument()
		s.Events.Publish("policy", doc)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "budgets": doc.Budgets})

	case path == "/policies/evaluate" && r.Method == http.MethodPost:
		var rawMap map[string]any
		if err := json.NewDecoder(r.Body).Decode(&rawMap); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		toolOrRoute, _ := rawMap["toolOrRoute"].(string)
		if toolOrRoute == "" {
			toolOrRoute, _ = rawMap["tool_or_route"].(string)
		}
		args, _ := rawMap["args"].(map[string]any)
		commit, _ := rawMap["commit"].(bool)
		var payloadStr string
		if pv, ok := rawMap["payload"]; ok && pv != nil {
			if ps, ok := pv.(string); ok {
				payloadStr = ps
			} else {
				b, _ := json.Marshal(pv)
				payloadStr = string(b)
			}
		}
		res := s.Policy.Evaluate(policy.EvalInput{
			ToolOrRoute: toolOrRoute,
			Args:        args,
			Payload:     payloadStr,
			DryRun:      !commit,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"decision": res.Decision,
			"ruleId":   res.RuleID,
			"severity": res.Severity,
			"message":  res.Message,
			"budget":   res.Budget,
			"budgets":  s.Policy.GetBudgetStatuses(),
		})

	case path == "/approvals" && r.Method == http.MethodGet:
		s.mu.Lock()
		list := make([]*Approval, 0, len(s.approvals))
		for _, a := range s.approvals {
			list = append(list, a)
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"approvals": list})

	case strings.HasPrefix(path, "/approvals/") && strings.HasSuffix(path, "/resolve") && r.Method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/approvals/"), "/resolve")
		var body struct {
			Decision string `json:"decision"`
			Reason   string `json:"reason"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.mu.Lock()
		apr, ok := s.approvals[id]
		if ok {
			if body.Decision == "approve" {
				apr.Status = "approved"
			} else {
				apr.Status = "denied"
			}
			apr.Reason = body.Reason
			apr.ResolvedAt = time.Now().UTC().Format(time.RFC3339)
		}
		s.mu.Unlock()
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "approval not found"})
			return
		}
		s.Events.Publish("approval", apr)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "approval": apr})

	case path == "/traces/verify" && r.Method == http.MethodGet:
		res, err := s.Store.VerifyTraceChain()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		code := http.StatusOK
		if !res.Valid {
			code = http.StatusConflict
		}
		writeJSON(w, code, res)

	case path == "/swarm/audit" && r.Method == http.MethodGet:
		traces, err := s.Store.ListTraces(5000, "")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		type agentStat struct {
			AgentID string `json:"agentId"`
			Role    string `json:"role"`
			Calls   int    `json:"calls"`
			Denied  int    `json:"denied"`
		}
		type edgeStat struct {
			FromID   string `json:"fromId"`
			FromRole string `json:"fromRole"`
			ToID     string `json:"toId"`
			ToRole   string `json:"toRole"`
			Count    int    `json:"count"`
			Denied   int    `json:"denied"`
		}
		agentMap := map[string]*agentStat{}
		edgeMap := map[string]*edgeStat{}
		wfSet := map[string]bool{}
		alerts := make([]map[string]any, 0)

		for _, t := range traces {
			aID := t.AgentID
			if aID == "" {
				aID = "default"
			}
			wf := t.WorkflowID
			if wf == "" {
				wf = "default"
			}
			wfSet[wf] = true
			isDeny := t.PolicyDecision == "deny"

			ag, ok := agentMap[aID]
			if !ok {
				ag = &agentStat{AgentID: aID, Role: t.AgentRole}
				agentMap[aID] = ag
			}
			ag.Calls++
			if t.AgentRole != "" && ag.Role == "" {
				ag.Role = t.AgentRole
			}
			if isDeny {
				ag.Denied++
			}
			if t.DelegatorID != "" || t.DelegatorRole != "" {
				fromID := t.DelegatorID
				if fromID == "" {
					fromID = t.DelegatorRole
				}
				key := fromID + "|" + t.DelegatorRole + "|" + aID + "|" + t.AgentRole
				ed, ok := edgeMap[key]
				if !ok {
					ed = &edgeStat{FromID: fromID, FromRole: t.DelegatorRole, ToID: aID, ToRole: t.AgentRole}
					edgeMap[key] = ed
				}
				ed.Count++
				if isDeny {
					ed.Denied++
				}
			}
			if isDeny {
				alerts = append(alerts, map[string]any{
					"seq":           t.Seq,
					"agentId":       aID,
					"agentRole":     t.AgentRole,
					"delegatorId":   t.DelegatorID,
					"delegatorRole": t.DelegatorRole,
					"workflowId":    wf,
					"operation":     t.Operation,
					"ruleId":        t.PolicyRuleID,
					"message":       t.PolicyMessage,
				})
			}
		}
		agents := make([]*agentStat, 0, len(agentMap))
		for _, a := range agentMap {
			agents = append(agents, a)
		}
		edges := make([]*edgeStat, 0, len(edgeMap))
		for _, e := range edgeMap {
			edges = append(edges, e)
		}
		workflows := make([]string, 0, len(wfSet))
		for wf := range wfSet {
			workflows = append(workflows, wf)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"totalTraces":     len(traces),
			"agents":          agents,
			"delegationEdges": edges,
			"workflows":       workflows,
			"collusionAlerts": alerts,
		})

	case path == "/traces":
		if r.Method == http.MethodGet {
			limit := 200
			if ls := r.URL.Query().Get("limit"); ls != "" {
				if n, err := strconv.Atoi(ls); err == nil && n > 0 {
					limit = n
				}
			}
			runID := r.URL.Query().Get("runId")
			traces, err := s.Store.ListTraces(limit, runID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"traces": traces})
			return
		}
		if r.Method == http.MethodDelete {
			if err := s.Store.ClearTraces(); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}

	case path == "/runs" && r.Method == http.MethodGet:
		runs, err := s.Store.ListRuns(100)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"runs": runs})

	case path == "/runs/execute" && r.Method == http.MethodPost:
		if s.RunExecutor == nil {
			writeJSON(w, http.StatusNotImplemented, map[string]any{"ok": false, "error": "run executor not configured"})
			return
		}
		var req ExecuteRunRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		summary, err := s.RunExecutor(r.Context(), req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		s.Events.Publish("run", summary)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "run": summary})

	case path == "/arena/runs" && r.Method == http.MethodGet:
		var runs []any
		if b, err := s.Store.ReadSandboxFile("arena-runs.json"); err == nil {
			_ = json.Unmarshal(b, &runs)
		}
		if runs == nil {
			runs = []any{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"runs": runs})

	case path == "/arena/run" && r.Method == http.MethodPost:
		if s.ArenaExecutor == nil {
			writeJSON(w, http.StatusNotImplemented, map[string]any{"ok": false, "error": "arena executor not configured"})
			return
		}
		raw, _ := io.ReadAll(r.Body)
		report, err := s.ArenaExecutor(r.Context(), raw)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		var existing []any
		if b, err := s.Store.ReadSandboxFile("arena-runs.json"); err == nil {
			_ = json.Unmarshal(b, &existing)
		}
		next := append([]any{report}, existing...)
		if len(next) > 25 {
			next = next[:25]
		}
		if b, err := json.MarshalIndent(next, "", "  "); err == nil {
			_ = s.Store.SaveSandboxFile("arena-runs.json", b)
		}
		s.Events.Publish("run", map[string]any{"action": "arena_completed", "report": report})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "report": report})

	case path == "/events" && r.Method == http.MethodGet:
		s.Events.ServeHTTP(w, r)

	case path == "/cloud/status" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, s.Cloud.Status())

	case path == "/cloud/login" && r.Method == http.MethodPost:
		var body struct {
			Demo     bool   `json:"demo"`
			Token    string `json:"token"`
			Email    string `json:"email"`
			CloudURL string `json:"cloudUrl"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		res, err := s.Cloud.Login(body.Demo, body.Token, body.Email, body.CloudURL)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)

	case path == "/cloud/share" && r.Method == http.MethodPost:
		var body struct {
			RunID string `json:"runId"`
			Title string `json:"title"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		res := s.Cloud.Share(body.RunID, body.Title)
		writeJSON(w, http.StatusOK, res)

	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found", "path": r.URL.Path})
	}
}

func (s *Server) handleSandboxRoutes(w http.ResponseWriter, r *http.Request, rest string) {
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) < 2 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	sandboxID := parts[0]
	action := parts[1]

	switch action {
	case "seed":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		var seed storage.SeedData
		if err := json.NewDecoder(r.Body).Decode(&seed); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		counts, err := s.Store.Seed(&seed)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sandboxId": sandboxID, "seeded": counts})

	case "snapshot":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		var body struct {
			Label string `json:"label"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Label == "" {
			body.Label = fmt.Sprintf("snap-%d", time.Now().Unix())
		}
		start := time.Now()
		if _, err := s.Store.CreateSnapshot(body.Label); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		durMs := float64(time.Since(start).Microseconds()) / 1000.0
		s.Events.Publish("snapshot", map[string]any{"sandboxId": sandboxID, "label": body.Label, "durationMs": durMs})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "label": body.Label, "durationMs": durMs})

	case "reset":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		var body struct {
			Label string `json:"label"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Label == "" {
			body.Label = "baseline"
		}
		start := time.Now()
		if err := s.Store.RestoreSnapshot(body.Label); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		s.Chaos.Reset()
		s.Policy.ResetBudgets()
		durMs := float64(time.Since(start).Microseconds()) / 1000.0
		s.Events.Publish("reset", map[string]any{"sandboxId": sandboxID, "label": body.Label, "durationMs": durMs})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "label": body.Label, "durationMs": durMs})

	case "state":
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		tables, err := s.Store.GetState()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sandboxId": sandboxID, "tables": tables})

	case "diff":
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
			return
		}
		from := r.URL.Query().Get("from")
		if from == "" {
			from = "baseline"
		}
		diff, err := s.Store.ComputeStateDiff(from)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, diff)

	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
	}
}

func (s *Server) createApproval(toolOrRoute string, pol policy.EvalResult, args map[string]any) *Approval {
	apr := &Approval{
		ID:          "apr_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:10],
		Status:      "pending",
		ToolOrRoute: toolOrRoute,
		RuleID:      pol.RuleID,
		Message:     pol.Message,
		Args:        args,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	s.mu.Lock()
	s.approvals[apr.ID] = apr
	s.mu.Unlock()
	s.Events.Publish("approval", apr)
	return apr
}

func (s *Server) recordTrace(protocol, twin, method, op, reqJSON, respJSON string, status int, dur time.Duration, chaosApplied string, pol policy.EvalResult) {
	s.recordTraceSwarm(protocol, twin, method, op, reqJSON, respJSON, status, dur, chaosApplied, pol, swarmHeaders{AgentID: "default", WorkflowID: "default"})
}

func (s *Server) recordTraceSwarm(protocol, twin, method, op, reqJSON, respJSON string, status int, dur time.Duration, chaosApplied string, pol policy.EvalResult, swarm swarmHeaders) {
	t := &storage.Trace{
		RunID:          s.ActiveRunID(),
		TimestampMs:    time.Now().UnixMilli(),
		Protocol:       protocol,
		Twin:           twin,
		Method:         method,
		Operation:      op,
		RequestJSON:    reqJSON,
		ResponseJSON:   respJSON,
		StatusCode:     status,
		LatencyMs:      dur.Milliseconds(),
		ChaosApplied:   chaosApplied,
		PolicyDecision: pol.Decision,
		PolicyRuleID:   pol.RuleID,
		PolicyMessage:  pol.Message,
		AgentID:        swarm.AgentID,
		AgentRole:      swarm.AgentRole,
		DelegatorID:    swarm.DelegatorID,
		DelegatorRole:  swarm.DelegatorRole,
		WorkflowID:     swarm.WorkflowID,
	}
	_, _ = s.Store.RecordTrace(t)
	s.Events.Publish("trace", t)
}

func parseFlexibleChaosConfig(raw []byte) (chaos.Config, error) {
	var cfg chaos.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, err
	}
	// Also normalize any UI shorthand fields (type, statusCode, latencyMs, once)
	var rawObj struct {
		Seed  any              `json:"seed"`
		Rules []map[string]any `json:"rules"`
	}
	if json.Unmarshal(raw, &rawObj) == nil && len(rawObj.Rules) == len(cfg.Rules) {
		for i, rm := range rawObj.Rules {
			if cfg.Rules[i].Mode == "" {
				if typ, ok := rm["type"].(string); ok {
					switch typ {
					case "rate_limit_once":
						cfg.Rules[i].Mode = "rate_limit_once"
						if cfg.Rules[i].Fault == "" {
							cfg.Rules[i].Fault = "status"
						}
						if cfg.Rules[i].Status == 0 {
							cfg.Rules[i].Status = 429
						}
					case "outage", "http_error", "rate_limit":
						if cfg.Rules[i].Fault == "" {
							cfg.Rules[i].Fault = "status"
						}
						if cfg.Rules[i].Status == 0 {
							if typ == "rate_limit" {
								cfg.Rules[i].Status = 429
							} else {
								cfg.Rules[i].Status = 503
							}
						}
					case "latency":
						cfg.Rules[i].Fault = "delay_ms"
					case "prompt_injection":
						cfg.Rules[i].Fault = "prompt_injection"
					}
				}
				if once, ok := rm["once"].(bool); ok && once {
					cfg.Rules[i].Mode = "once"
				}
			}
			if cfg.Rules[i].Status == 0 {
				if sc, ok := rm["statusCode"].(float64); ok && sc > 0 {
					cfg.Rules[i].Status = int(sc)
				}
			}
			if cfg.Rules[i].DelayMs == 0 {
				if lm, ok := rm["latencyMs"].(float64); ok && lm > 0 {
					cfg.Rules[i].DelayMs = int(lm)
				}
			}
		}
	}
	if cfg.Seed == 0 {
		cfg.Seed = 42
	}
	if cfg.Rules == nil {
		cfg.Rules = []chaos.Rule{}
	}
	return cfg, nil
}

func rpcResult(id any, result any) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	}
}

func rpcError(id any, code int, message string, data any) map[string]any {
	errObj := map[string]any{
		"code":    code,
		"message": message,
	}
	if data != nil {
		errObj["data"] = data
	}
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   errObj,
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
