package guard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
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

var defaultProdMcpMethods = []string{
	"initialize",
	"notifications/initialized",
	"ping",
	"tools/list",
	"tools/call",
}

var policyGatedMcpMethods = map[string]bool{
	"resources/read":           true,
	"resources/list":           true,
	"resources/templates/list": true,
	"prompts/get":              true,
	"prompts/list":             true,
}

var errRedirectBlocked = errors.New("upstream HTTP redirect blocked by egress containment policy")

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
	ScrubTraces           *bool
	TraceRetentionDays    int
	IdentitySecret        string
	RequireSignedIdentity bool
	IdentityMaxTTLSeconds int64
	IdentityIssuer        string
	IdentityAudience      string
	AdminToken            string
	AllowedUpstreamHosts  []string
	AllowedMcpMethods     []string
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
	identityMaxTTL        int64
	identityIssuer        string
	identityAudience      string
	adminToken            string
	allowedMcpMethods     map[string]bool
	upstreamAuthName      string
	upstreamAuthValue     string
	policyEng             *policy.Engine
	store                 *storage.Store
	shadowRec             *shadow.Recorder
	traceScrubber         *shadow.Scrubber
	omitTraceResponses    bool
	traceRetentionDays    int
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

func isLoopbackHost(hostname string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(hostname)), "[]")
	return h == "127.0.0.1" || h == "::1" || h == "localhost"
}

func validateUpstreamHost(upstream string, allowlist []string, profile string, offline bool) error {
	up := strings.TrimSpace(upstream)
	if !strings.HasPrefix(up, "http://") && !strings.HasPrefix(up, "https://") {
		return nil
	}
	parsed, err := url.Parse(up)
	if err != nil {
		return fmt.Errorf("invalid upstream URL %q: %w", upstream, err)
	}
	host := strings.ToLower(parsed.Hostname())

	// TB-02: Air-gapped offline mode permits ONLY loopback HTTP upstreams (or stdio)
	if offline && !isLoopbackHost(host) {
		return fmt.Errorf("air-gapped offline mode blocks non-loopback HTTP upstream host %q (only loopback or stdio permitted)", host)
	}

	// TB-02: Production profile requires an explicit upstream host allowlist for HTTP upstreams
	cleaned := make([]string, 0, len(allowlist))
	for _, h := range allowlist {
		if t := strings.ToLower(strings.TrimSpace(h)); t != "" {
			cleaned = append(cleaned, t)
		}
	}
	if profile == policy.ProfileProduction && len(cleaned) == 0 {
		return fmt.Errorf("twinbox guard in production profile requires --allowed-upstream-hosts for HTTP upstreams (fail-closed)")
	}
	if len(cleaned) > 0 {
		for _, h := range cleaned {
			if h == host {
				return nil
			}
		}
		return fmt.Errorf("upstream host %q is not in allowedUpstreamHosts [%s] (egress blocked)", host, strings.Join(cleaned, ", "))
	}
	return nil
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
	adminTok := strings.TrimSpace(opts.AdminToken)
	if adminTok == "" {
		adminTok = strings.TrimSpace(os.Getenv("TWINBOX_ADMIN_TOKEN"))
	}
	issuer := strings.TrimSpace(opts.IdentityIssuer)
	if issuer == "" {
		issuer = strings.TrimSpace(os.Getenv("TWINBOX_IDENTITY_ISSUER"))
	}
	audience := strings.TrimSpace(opts.IdentityAudience)
	if audience == "" {
		audience = strings.TrimSpace(os.Getenv("TWINBOX_IDENTITY_AUDIENCE"))
	}
	maxTTL := opts.IdentityMaxTTLSeconds
	if maxTTL <= 0 {
		maxTTL = 3600
	}

	// TB-01: Signed identity authentication is MANDATORY in production profile
	requireSigned := opts.RequireSignedIdentity || idSecret != ""
	if prof == policy.ProfileProduction {
		requireSigned = true
	}
	if requireSigned && len(idSecret) < 16 {
		return nil, fmt.Errorf("twinbox guard requires a valid --identity-secret / TWINBOX_IDENTITY_SECRET (>= 16 chars) when production profile or signed identity is enabled (TB-01 fail-closed)")
	}

	upAuthRaw := opts.UpstreamAuthHeader
	if upAuthRaw == "" {
		upAuthRaw = os.Getenv("TWINBOX_UPSTREAM_AUTH_HEADER")
	}
	upAuthName, upAuthVal := parseAuthHeader(upAuthRaw)

	// TB-02: Validate upstream host allowlist & air-gapped loopback restriction upfront
	if err := validateUpstreamHost(opts.Upstream, opts.AllowedUpstreamHosts, prof, offline); err != nil {
		return nil, err
	}

	// TB-06: Explicit MCP method allowlist
	methods := defaultProdMcpMethods
	if len(opts.AllowedMcpMethods) > 0 {
		methods = opts.AllowedMcpMethods
	}
	allowedMethods := make(map[string]bool, len(methods))
	for _, m := range methods {
		if t := strings.TrimSpace(m); t != "" {
			allowedMethods[t] = true
		}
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

	// TB-03: Primary trace scrubber enabled automatically in production (or opt-in)
	scrubPrimary := prof == policy.ProfileProduction
	if opts.ScrubTraces != nil {
		scrubPrimary = *opts.ScrubTraces
	}
	var traceScrubber *shadow.Scrubber
	if scrubPrimary {
		traceScrubber = shadow.NewScrubber(opts.ShadowAllowFields)
	}
	traceRet := opts.TraceRetentionDays
	if traceRet <= 0 {
		traceRet = opts.ShadowRetentionDays
	}
	if traceRet <= 0 {
		traceRet = 7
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
		_, _ = shadowRec.PurgeExpired(time.Now().UTC())
	}

	// TB-02: Disable automatic HTTP 3xx redirects on upstream HTTP client
	httpClient := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errRedirectBlocked
		},
	}

	return &Proxy{
		opts:                  opts,
		profile:               prof,
		offline:               offline,
		identitySecret:        idSecret,
		requireSignedIdentity: requireSigned,
		identityMaxTTL:        maxTTL,
		identityIssuer:        issuer,
		identityAudience:      audience,
		adminToken:            adminTok,
		allowedMcpMethods:     allowedMethods,
		upstreamAuthName:      upAuthName,
		upstreamAuthValue:     upAuthVal,
		policyEng:             eng,
		store:                 st,
		shadowRec:             shadowRec,
		traceScrubber:         traceScrubber,
		omitTraceResponses:    opts.ShadowOmitResponses,
		traceRetentionDays:    traceRet,
		client:                httpClient,
		approvals:             make(map[string]*ApprovalRequest),
		waiters:               make(map[string]chan string),
	}, nil
}

func (p *Proxy) RevokeToken(jti, reason string) error {
	return p.store.RevokeToken(jti, reason)
}

func (p *Proxy) PurgeExpired(now time.Time) (map[string]any, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tRem, tKept, err := p.store.PurgeExpiredTraces(float64(p.traceRetentionDays), now.UnixMilli())
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"traces": map[string]any{"removed": tRem, "kept": tKept},
	}
	if p.shadowRec != nil {
		if sRes, err := p.shadowRec.PurgeExpired(now); err == nil {
			out["shadow"] = sRes
		}
	}
	return out, nil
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

func (p *Proxy) minimizeForPrimaryTrace(args map[string]any, resp any) (map[string]any, any) {
	if p.traceScrubber == nil {
		return args, resp
	}
	sArgsAny, _, _ := p.traceScrubber.ScrubValue(args, p.traceScrubber.HasAllowlist())
	sArgs, _ := sArgsAny.(map[string]any)
	if sArgs == nil {
		sArgs = map[string]any{}
	}
	var sResp any
	if p.omitTraceResponses {
		sResp = "[OMITTED:DATA_MINIMIZATION]"
	} else {
		sResp, _, _ = p.traceScrubber.ScrubValue(resp, false)
	}
	return sArgs, sResp
}

func (p *Proxy) isAdminAuthorized(r *http.Request) bool {
	if p.profile != policy.ProfileProduction && p.adminToken == "" {
		return true
	}
	hdr := strings.TrimSpace(r.Header.Get("X-TwinBox-Admin-Token"))
	if hdr == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
			hdr = strings.TrimSpace(auth[7:])
		}
	}
	if p.adminToken != "" && hdr != "" && subtle.ConstantTimeCompare([]byte(hdr), []byte(p.adminToken)) == 1 {
		return true
	}
	idTok := r.Header.Get("X-TwinBox-Identity-Token")
	if idTok == "" {
		idTok = r.Header.Get("Authorization")
	}
	if p.identitySecret != "" && idTok != "" {
		res := policy.VerifyAgentIdentityTokenWithOptions(idTok, p.identitySecret, policy.VerifyIdentityOptions{
			RequireExpiry:    p.profile == policy.ProfileProduction,
			MaxTTLSeconds:    p.identityMaxTTL,
			ExpectedIssuer:   p.identityIssuer,
			ExpectedAudience: p.identityAudience,
			IsRevoked:        p.store.IsTokenRevoked,
		})
		if res.Valid && res.Claims != nil && (res.Claims.AgentRole == "admin" || res.Claims.AgentRole == "operator") {
			return true
		}
	}
	return false
}

func (p *Proxy) HandleJSONRPC(ctx context.Context, rawReq []byte) ([]byte, int) {
	return p.HandleJSONRPCWithMeta(ctx, rawReq, RequestMeta{})
}

func (p *Proxy) recordTrace(
	toolName string,
	args map[string]any,
	respObj any,
	status int,
	start time.Time,
	decision, ruleID, msg string,
	swarm RequestMeta,
) {
	safeArgs, safeResp := p.minimizeForPrimaryTrace(args, respObj)
	reqJSON, _ := json.Marshal(safeArgs)
	respJSON, _ := json.Marshal(safeResp)
	_, _ = p.store.RecordTrace(&storage.Trace{
		Protocol:       "mcp",
		Twin:           "guard",
		Method:         "tools/call",
		Operation:      toolName,
		RequestJSON:    string(reqJSON),
		ResponseJSON:   string(respJSON),
		StatusCode:     status,
		LatencyMs:      time.Since(start).Milliseconds(),
		PolicyDecision: decision,
		PolicyRuleID:   ruleID,
		PolicyMessage:  msg,
		AgentID:        swarm.AgentID,
		AgentRole:      swarm.AgentRole,
		DelegatorID:    swarm.DelegatorID,
		DelegatorRole:  swarm.DelegatorRole,
		WorkflowID:     swarm.WorkflowID,
	})
	if p.shadowRec != nil {
		_ = p.shadowRec.Record(toolName, args, respObj, status, decision, ruleID)
	}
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

	// TB-01 & TB-05: Authenticate agent identity & token lifecycle BEFORE any method reaches upstream
	swarm := meta
	if p.requireSignedIdentity {
		idRes := policy.VerifyAgentIdentityTokenWithOptions(meta.IdentityToken, p.identitySecret, policy.VerifyIdentityOptions{
			RequireExpiry:    p.profile == policy.ProfileProduction,
			MaxTTLSeconds:    p.identityMaxTTL,
			ExpectedIssuer:   p.identityIssuer,
			ExpectedAudience: p.identityAudience,
			IsRevoked:        p.store.IsTokenRevoked,
		})
		if !idRes.Valid || idRes.Claims == nil {
			errMsg := "Guardrail identity authentication failed: " + idRes.Reason
			respBytes := rpcErrorBytes(id, -32001, errMsg, map[string]any{
				"ruleId":   "identity_auth_failed",
				"severity": "critical",
				"decision": "deny",
			})
			op := method
			args := map[string]any{}
			if method == "tools/call" {
				if tn, ok := params["name"].(string); ok && tn != "" {
					op = tn
				}
				if a, ok := params["arguments"].(map[string]any); ok {
					args = a
				}
			}
			var respObj any
			_ = json.Unmarshal(respBytes, &respObj)
			p.recordTrace(op, args, respObj, 401, start, "deny", "identity_auth_failed", errMsg, RequestMeta{})
			return respBytes, http.StatusOK
		}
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

	// TB-06: Enforce MCP protocol method allowlist & policy gating for non-tools/call methods in production
	if method != "tools/call" {
		if p.profile == policy.ProfileProduction {
			if !p.allowedMcpMethods[method] {
				errMsg := fmt.Sprintf("MCP method %q is not permitted in production profile", method)
				respBytes := rpcErrorBytes(id, -32001, errMsg, map[string]any{
					"ruleId":   "mcp_method_denied",
					"severity": "critical",
					"decision": "deny",
				})
				var respObj any
				_ = json.Unmarshal(respBytes, &respObj)
				p.recordTrace("mcp:"+method, params, respObj, 403, start, "deny", "mcp_method_denied", errMsg, swarm)
				return respBytes, http.StatusOK
			}
			if policyGatedMcpMethods[method] {
				pJSON, _ := json.Marshal(params)
				mEval := p.policyEng.Evaluate(policy.EvalInput{
					ToolOrRoute:     "mcp:" + method,
					Tool:            "mcp:" + method,
					Args:            params,
					Payload:         string(pJSON),
					AgentID:         swarm.AgentID,
					AgentRole:       swarm.AgentRole,
					DelegatorID:     swarm.DelegatorID,
					DelegatorRole:   swarm.DelegatorRole,
					DelegationDepth: swarm.DelegationDepth,
					WorkflowID:      swarm.WorkflowID,
				})
				if mEval.Decision != "allow" && mEval.Decision != "warn" {
					errMsg := fmt.Sprintf("Guardrail policy denied MCP method %q (%s): %s", method, mEval.RuleID, mEval.Message)
					respBytes := rpcErrorBytes(id, -32001, errMsg, map[string]any{
						"ruleId":   mEval.RuleID,
						"severity": mEval.Severity,
						"decision": mEval.Decision,
					})
					var respObj any
					_ = json.Unmarshal(respBytes, &respObj)
					p.recordTrace("mcp:"+method, params, respObj, 403, start, mEval.Decision, mEval.RuleID, mEval.Message, swarm)
					return respBytes, http.StatusOK
				}
			}
		}
		respBytes, _, _, err := p.forwardUpstream(ctx, rawReq)
		if err != nil {
			return rpcErrorBytes(id, -32603, "Upstream MCP error: "+err.Error(), nil), http.StatusOK
		}
		return respBytes, http.StatusOK
	}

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
		var respObj any
		_ = json.Unmarshal(respBytes, &respObj)
		p.recordTrace(toolName, args, respObj, 403, start, "deny", evalRes.RuleID, errMsg, swarm)
		return respBytes, http.StatusOK
	}

	if evalRes.Decision == "require_approval" {
		// TB-03: Minimize args held in approval queue when primary trace scrubbing is active
		safeApprovalArgs, _ := p.minimizeForPrimaryTrace(args, nil)
		approved, reason := p.awaitApproval(ctx, toolName, safeApprovalArgs, evalRes)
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
			var respObj any
			_ = json.Unmarshal(respBytes, &respObj)
			p.recordTrace(toolName, args, respObj, 403, start, "require_approval", evalRes.RuleID, errMsg, swarm)
			return respBytes, http.StatusOK
		}

		// TB-04: Re-evaluate current policy and atomically reserve budgets AFTER approval & BEFORE forwarding!
		evalRes = p.policyEng.Evaluate(policy.EvalInput{
			ToolOrRoute:     toolName,
			Tool:            toolName,
			Args:            args,
			Payload:         string(argsJSON),
			RequestID:       reqID,
			Approved:        true,
			AgentID:         swarm.AgentID,
			AgentRole:       swarm.AgentRole,
			DelegatorID:     swarm.DelegatorID,
			DelegatorRole:   swarm.DelegatorRole,
			DelegationDepth: swarm.DelegationDepth,
			WorkflowID:      swarm.WorkflowID,
		})
		if evalRes.Decision != "allow" && evalRes.Decision != "warn" {
			errMsg := fmt.Sprintf("Post-approval guardrail policy denied (%s): %s", evalRes.RuleID, evalRes.Message)
			errData := map[string]any{
				"ruleId":   evalRes.RuleID,
				"severity": evalRes.Severity,
				"decision": evalRes.Decision,
			}
			if evalRes.Budget != nil {
				errData["budget"] = evalRes.Budget
			}
			respBytes := rpcErrorBytes(id, -32001, errMsg, errData)
			var respObj any
			_ = json.Unmarshal(respBytes, &respObj)
			p.recordTrace(toolName, args, respObj, 403, start, "deny", evalRes.RuleID, errMsg, swarm)
			return respBytes, http.StatusOK
		}
	}

	// Forward allowed call upstream
	respBytes, status, uncertain, err := p.forwardUpstream(ctx, rawReq)
	confirmedFail := false
	if err != nil {
		if errors.Is(err, errRedirectBlocked) {
			respBytes = rpcErrorBytes(id, -32603, err.Error(), map[string]any{"ruleId": "upstream_redirect_blocked"})
			status = http.StatusBadGateway
			confirmedFail = true
			uncertain = false
		} else {
			respBytes = rpcErrorBytes(id, -32603, "Upstream MCP error: "+err.Error(), nil)
			status = http.StatusBadGateway
		}
	} else {
		var parsedResp map[string]any
		if status >= 500 || (json.Unmarshal(respBytes, &parsedResp) == nil && parsedResp["error"] != nil) {
			confirmedFail = true
		}
	}

	// TB-04: Reconcile budget reservation cleanly on uncertain outcome vs confirmed upstream error
	budgetKey := evalRes.BudgetRequestKey
	if budgetKey == "" {
		budgetKey = reqID
	}
	if uncertain {
		_, _ = p.policyEng.MarkBudgetUncertain(budgetKey)
	} else if confirmedFail && p.policyEng.ShouldReleaseBudgetOnUpstreamError(toolName) {
		_, _ = p.policyEng.RollbackBudgetRequest(budgetKey)
	}

	var respObj any
	_ = json.Unmarshal(respBytes, &respObj)
	p.recordTrace(toolName, args, respObj, status, start, evalRes.Decision, evalRes.RuleID, evalRes.Message, swarm)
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

func (p *Proxy) forwardUpstream(ctx context.Context, rawReq []byte) ([]byte, int, bool, error) {
	up := strings.TrimSpace(p.opts.Upstream)
	if strings.HasPrefix(up, "http://") || strings.HasPrefix(up, "https://") {
		if err := validateUpstreamHost(up, p.opts.AllowedUpstreamHosts, p.profile, p.offline); err != nil {
			return nil, 403, false, err
		}
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, up, bytes.NewReader(rawReq))
		if err != nil {
			return nil, 502, false, err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		if p.upstreamAuthName != "" {
			httpReq.Header.Set(p.upstreamAuthName, p.upstreamAuthValue)
		}
		resp, err := p.client.Do(httpReq)
		if err != nil {
			if errors.Is(err, errRedirectBlocked) {
				return nil, 502, false, errRedirectBlocked
			}
			// Network/timeout failure -> uncertain upstream execution outcome (TB-04)
			return nil, 502, true, err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return nil, 502, false, errRedirectBlocked
		}
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, 502, true, err
		}
		return b, resp.StatusCode, false, nil
	}

	// Stdio upstream command
	p.upMu.Lock()
	defer p.upMu.Unlock()
	if p.upCmd == nil {
		cmd := exec.Command("sh", "-c", up)
		if p.offline {
			// TB-02: Strip proxy env vars and mark air-gapped offline mode for child processes
			filtered := make([]string, 0, len(os.Environ())+2)
			for _, kv := range os.Environ() {
				upper := strings.ToUpper(kv)
				if strings.HasPrefix(upper, "HTTP_PROXY=") || strings.HasPrefix(upper, "HTTPS_PROXY=") || strings.HasPrefix(upper, "ALL_PROXY=") {
					continue
				}
				filtered = append(filtered, kv)
			}
			filtered = append(filtered, "TWINBOX_OFFLINE=1", "NO_PROXY=*")
			cmd.Env = filtered
		}
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return nil, 502, false, err
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return nil, 502, false, err
		}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			return nil, 502, false, err
		}
		p.upCmd = cmd
		p.upStdin = stdin
		p.upStdout = bufio.NewReader(stdout)
	}
	line := append(bytes.TrimSpace(rawReq), '\n')
	if _, err := p.upStdin.Write(line); err != nil {
		return nil, 502, true, err
	}
	respLine, err := p.upStdout.ReadBytes('\n')
	if err != nil {
		return nil, 502, true, err
	}
	return bytes.TrimSpace(respLine), http.StatusOK, false, nil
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
			"primaryTraceScrubbing":  p.traceScrubber != nil,
			"upstream":               p.opts.Upstream,
		})
	}
	mux.HandleFunc("/health", healthFn)
	mux.HandleFunc("/api/v1/health", healthFn)

	requireAdmin := func(w http.ResponseWriter, r *http.Request) bool {
		if !p.isAdminAuthorized(r) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Unauthorized: admin/operator authentication required"})
			return false
		}
		return true
	}

	mux.HandleFunc("/api/v1/traces", func(w http.ResponseWriter, r *http.Request) {
		if !requireAdmin(w, r) {
			return
		}
		traces, _ := p.store.ListTraces(200, "")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"traces": traces})
	})

	mux.HandleFunc("/api/v1/tokens/revoke", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !requireAdmin(w, r) {
			return
		}
		var body struct {
			Jti    string `json:"jti"`
			Reason string `json:"reason"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if strings.TrimSpace(body.Jti) == "" {
			http.Error(w, "missing jti", http.StatusBadRequest)
			return
		}
		_ = p.RevokeToken(body.Jti, body.Reason)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "revoked": strings.TrimSpace(body.Jti)})
	})

	mux.HandleFunc("/api/v1/retention/purge", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !requireAdmin(w, r) {
			return
		}
		res, err := p.PurgeExpired(time.Now().UTC())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		res["ok"] = true
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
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

	approvalsListFn := func(w http.ResponseWriter, r *http.Request) {
		if !requireAdmin(w, r) {
			return
		}
		p.mu.Lock()
		list := make([]*ApprovalRequest, 0, len(p.approvals))
		for _, a := range p.approvals {
			list = append(list, a)
		}
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"approvals": list})
	}
	approvalsResolveFn := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !requireAdmin(w, r) {
			return
		}
		trimmed := strings.TrimPrefix(r.URL.Path, "/api/v1/approvals/")
		trimmed = strings.TrimPrefix(trimmed, "/approvals/")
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
	}
	mux.HandleFunc("/approvals", approvalsListFn)
	mux.HandleFunc("/api/v1/approvals", approvalsListFn)
	mux.HandleFunc("/approvals/", approvalsResolveFn)
	mux.HandleFunc("/api/v1/approvals/", approvalsResolveFn)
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
