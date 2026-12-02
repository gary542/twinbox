package guard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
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

var minimalChildEnvKeys = []string{"PATH", "HOME", "TMPDIR", "LANG", "TZ", "NODE_ENV"}

var errRedirectBlocked = errors.New("upstream HTTP redirect blocked by egress containment policy")

type Options struct {
	PolicyPath             string
	PolicyEngine           *policy.Engine
	Profile                string // "dev" | "production"
	PrivacyProfile         string // "standard" | "strict"
	Upstream               string // HTTP URL (http://...) or shell command for stdio upstream
	Port                   int
	Stdio                  bool
	DataDir                string
	SandboxID              string
	StudioURL              string
	ApprovalTimeout        time.Duration
	RecordShadowPath       string
	ShadowAllowFields      []string
	ShadowOmitResponses    *bool
	ShadowRetentionDays    int
	ScrubTraces            *bool
	TraceRetentionDays     int
	IdentitySecret         string
	IdentitySecrets        []string
	RequireSignedIdentity  bool
	RequireSingleUseTokens bool
	IdentityMaxTTLSeconds  int64
	IdentityIssuer         string
	IdentityAudience       string
	AdminToken             string
	CheckpointSecret       string
	AllowedUpstreamHosts   []string
	AllowedMcpMethods      []string
	UpstreamAuthHeader     string
	StdioUpstreamEnv       map[string]string
	Offline                bool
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

// ApprovalSummary provides decision-critical context for human approvers without leaking secrets (TB-11).
type ApprovalSummary struct {
	Action      string   `json:"action"`
	Recipient   string   `json:"recipient,omitempty"`
	Destination string   `json:"destination,omitempty"`
	Amount      *float64 `json:"amount,omitempty"`
	Currency    string   `json:"currency,omitempty"`
	Consequence string   `json:"consequence"`
	Principal   string   `json:"principal"`
	WorkflowID  string   `json:"workflowId"`
}

type ApprovalRequest struct {
	ID            string           `json:"id"`
	Tool          string           `json:"tool"`
	Arguments     map[string]any   `json:"arguments"`
	Summary       *ApprovalSummary `json:"summary,omitempty"`
	RequestDigest string           `json:"requestDigest,omitempty"`
	Principal     string           `json:"principal,omitempty"`
	PolicySha256  string           `json:"policySha256,omitempty"`
	ExpiresAt     string           `json:"expiresAt,omitempty"`
	ApprovedBy    string           `json:"approvedBy,omitempty"`
	RuleID        string           `json:"ruleId"`
	Message       string           `json:"message"`
	Status        string           `json:"status"` // pending|approved|denied|timeout
	CreatedAt     string           `json:"createdAt"`
	ResolvedAt    string           `json:"resolvedAt,omitempty"`
	Reason        string           `json:"reason,omitempty"`
}

type Proxy struct {
	opts                   Options
	profile                string
	privacyProfile         string
	offline                bool
	identitySecretRing     []string
	requireSignedIdentity  bool
	requireSingleUseTokens bool
	identityMaxTTL         int64
	identityIssuer         string
	identityAudience       string
	adminToken             string
	checkpointSecret       string
	allowedMcpMethods      map[string]bool
	upstreamAuthName       string
	upstreamAuthValue      string
	policyEng              *policy.Engine
	store                  *storage.Store
	shadowRec              *shadow.Recorder
	traceScrubber          *shadow.Scrubber
	summaryScrubber        *shadow.Scrubber
	omitTraceResponses     bool
	traceRetentionDays     int
	client                 *http.Client

	mu        sync.Mutex
	approvals map[string]*ApprovalRequest
	waiters   map[string]chan string

	// Optional stdio upstream child process
	upMu     sync.Mutex
	upCmd    *exec.Cmd
	upStdin  io.WriteCloser
	upStdout *bufio.Reader
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func resolvePrivacyProfile(explicit string) string {
	v := strings.ToLower(strings.TrimSpace(explicit))
	if v == "strict" || v == "standard" {
		return v
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("TWINBOX_PRIVACY_PROFILE")), "strict") {
		return "strict"
	}
	return "standard"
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

	if offline && !isLoopbackHost(host) {
		return fmt.Errorf("air-gapped offline mode blocks non-loopback HTTP upstream host %q (only loopback or stdio permitted)", host)
	}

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

func buildApprovalSummary(tool string, args map[string]any, principal, workflowID string, sc *shadow.Scrubber) *ApprovalSummary {
	cleanStr := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := args[k].(string); ok && strings.TrimSpace(v) != "" {
				s, _, _ := sc.ScrubValue(strings.TrimSpace(v), false)
				str, _ := s.(string)
				if len(str) > 120 {
					str = str[:120]
				}
				return str
			}
		}
		return ""
	}
	recipient := cleanStr("recipient", "to", "charge", "charge_id", "user_id")
	dest := cleanStr("destination", "channel", "uri")
	if dest == "" {
		if o, ok := args["owner"].(string); ok {
			if r, ok2 := args["repo"].(string); ok2 && o != "" && r != "" {
				dest = o + "/" + r
			}
		}
	}
	var amount *float64
	if rawAmt, exists := args["amount"]; exists {
		switch v := rawAmt.(type) {
		case float64:
			cp := v
			amount = &cp
		case int:
			cp := float64(v)
			amount = &cp
		case int64:
			cp := float64(v)
			amount = &cp
		}
	}
	currency := cleanStr("currency")
	if currency == "" && amount != nil {
		currency = "usd"
	}
	consequence := fmt.Sprintf("Execute external tool %q", tool)
	if amount != nil {
		consequence = fmt.Sprintf("Financial action %q for amount=%g (%s)", tool, *amount, currency)
		if recipient != "" {
			consequence += " targeting " + recipient
		}
	} else if dest != "" {
		consequence = fmt.Sprintf("Action %q targeting destination %s", tool, dest)
	}
	if principal == "" {
		principal = "default"
	}
	if workflowID == "" {
		workflowID = "default"
	}
	return &ApprovalSummary{
		Action:      tool,
		Recipient:   recipient,
		Destination: dest,
		Amount:      amount,
		Currency:    currency,
		Consequence: consequence,
		Principal:   principal,
		WorkflowID:  workflowID,
	}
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
	privProf := resolvePrivacyProfile(opts.PrivacyProfile)
	offline := opts.Offline || os.Getenv("TWINBOX_OFFLINE") == "1" || strings.EqualFold(os.Getenv("TWINBOX_OFFLINE"), "true")

	// TB-14: Support comma-separated or slice signing secret ring for zero-downtime key rotation
	rawRing := append([]string{}, opts.IdentitySecrets...)
	idSecStr := strings.TrimSpace(opts.IdentitySecret)
	if idSecStr == "" {
		idSecStr = strings.TrimSpace(os.Getenv("TWINBOX_IDENTITY_SECRET"))
	}
	if idSecStr != "" {
		rawRing = append(rawRing, strings.Split(idSecStr, ",")...)
	}
	secretRing := make([]string, 0, len(rawRing))
	for _, s := range rawRing {
		if t := strings.TrimSpace(s); len(t) >= 16 {
			secretRing = append(secretRing, t)
		}
	}

	adminTok := strings.TrimSpace(opts.AdminToken)
	if adminTok == "" {
		adminTok = strings.TrimSpace(os.Getenv("TWINBOX_ADMIN_TOKEN"))
	}
	ckptSec := strings.TrimSpace(opts.CheckpointSecret)
	if ckptSec == "" {
		ckptSec = strings.TrimSpace(os.Getenv("TWINBOX_CHECKPOINT_SECRET"))
	}
	if ckptSec == "" && len(secretRing) > 0 {
		ckptSec = secretRing[0]
	}
	if ckptSec == "" {
		ckptSec = adminTok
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
	requireSigned := opts.RequireSignedIdentity || len(secretRing) > 0
	if prof == policy.ProfileProduction {
		requireSigned = true
	}
	if requireSigned && len(secretRing) == 0 {
		return nil, fmt.Errorf("twinbox guard requires a valid --identity-secret / TWINBOX_IDENTITY_SECRET (>= 16 chars) when production profile or signed identity is enabled (TB-01 fail-closed)")
	}

	// TB-13: Strict privacy profile & non-overridable production trace scrubbing
	if prof == policy.ProfileProduction && opts.ScrubTraces != nil && !*opts.ScrubTraces {
		return nil, fmt.Errorf("primary trace scrubbing cannot be disabled in production profile (TB-13 fail-closed)")
	}
	if privProf == "strict" {
		if opts.ScrubTraces != nil && !*opts.ScrubTraces {
			return nil, fmt.Errorf("strict privacy profile prohibits disabling trace scrubbing (TB-13)")
		}
		if opts.ShadowOmitResponses != nil && !*opts.ShadowOmitResponses {
			return nil, fmt.Errorf("strict privacy profile prohibits persisting response bodies (TB-13)")
		}
		if len(opts.ShadowAllowFields) == 0 {
			return nil, fmt.Errorf("strict privacy profile requires explicit recursive --shadow-allow-fields schema allowlist (TB-13)")
		}
	}

	upAuthRaw := opts.UpstreamAuthHeader
	if upAuthRaw == "" {
		upAuthRaw = os.Getenv("TWINBOX_UPSTREAM_AUTH_HEADER")
	}
	upAuthName, upAuthVal := parseAuthHeader(upAuthRaw)

	if err := validateUpstreamHost(opts.Upstream, opts.AllowedUpstreamHosts, prof, offline); err != nil {
		return nil, err
	}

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

	scrubPrimary := privProf == "strict" || prof == policy.ProfileProduction
	if opts.ScrubTraces != nil {
		scrubPrimary = *opts.ScrubTraces
	}
	var traceScrubber *shadow.Scrubber
	if scrubPrimary {
		traceScrubber = shadow.NewScrubber(opts.ShadowAllowFields)
	}
	omitResp := privProf == "strict"
	if opts.ShadowOmitResponses != nil {
		omitResp = *opts.ShadowOmitResponses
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
			OmitResponses: omitResp,
			RetentionDays: opts.ShadowRetentionDays,
		})
		if err != nil {
			_ = st.Close()
			return nil, fmt.Errorf("init shadow recorder: %w", err)
		}
		_, _ = shadowRec.PurgeExpired(time.Now().UTC())
	}

	httpClient := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errRedirectBlocked
		},
	}

	return &Proxy{
		opts:                   opts,
		profile:                prof,
		privacyProfile:         privProf,
		offline:                offline,
		identitySecretRing:     secretRing,
		requireSignedIdentity:  requireSigned,
		requireSingleUseTokens: opts.RequireSingleUseTokens,
		identityMaxTTL:         maxTTL,
		identityIssuer:         issuer,
		identityAudience:       audience,
		adminToken:             adminTok,
		checkpointSecret:       ckptSec,
		allowedMcpMethods:      allowedMethods,
		upstreamAuthName:       upAuthName,
		upstreamAuthValue:      upAuthVal,
		policyEng:              eng,
		store:                  st,
		shadowRec:              shadowRec,
		traceScrubber:          traceScrubber,
		summaryScrubber:        shadow.NewScrubber(nil),
		omitTraceResponses:     omitResp,
		traceRetentionDays:     traceRet,
		client:                 httpClient,
		approvals:              make(map[string]*ApprovalRequest),
		waiters:                make(map[string]chan string),
	}, nil
}

func (p *Proxy) RevokeToken(jti, reason string) error {
	return p.store.RevokeToken(jti, reason)
}

func (p *Proxy) ReconcileExecution(executionKey, status, responseJSON string) (bool, error) {
	return p.store.ReconcileExecution(executionKey, status, responseJSON, time.Now().UnixMilli())
}

func (p *Proxy) VerifyTraceChain() (storage.TraceChainVerification, error) {
	return p.store.VerifyTraceChain(p.checkpointSecret)
}

func (p *Proxy) PurgeExpired(now time.Time) (map[string]any, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tRem, tKept, ckpt, err := p.store.PurgeExpiredTracesWithCheckpoint(float64(p.traceRetentionDays), now.UnixMilli(), p.checkpointSecret)
	if err != nil {
		return nil, err
	}
	traceInfo := map[string]any{"removed": tRem, "kept": tKept}
	if ckpt != nil {
		traceInfo["checkpoint"] = ckpt
	}
	out := map[string]any{"traces": traceInfo}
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

func (p *Proxy) authenticateAdmin(r *http.Request) (bool, string) {
	if p.profile != policy.ProfileProduction && p.adminToken == "" {
		return true, "dev-operator"
	}
	hdr := strings.TrimSpace(r.Header.Get("X-TwinBox-Admin-Token"))
	if hdr == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
			hdr = strings.TrimSpace(auth[7:])
		}
	}
	if p.adminToken != "" && hdr != "" && subtle.ConstantTimeCompare([]byte(hdr), []byte(p.adminToken)) == 1 {
		if approver := strings.TrimSpace(r.Header.Get("X-TwinBox-Approver")); approver != "" {
			return true, approver
		}
		return true, "admin-token-operator"
	}
	idTok := r.Header.Get("X-TwinBox-Identity-Token")
	if idTok == "" {
		idTok = r.Header.Get("Authorization")
	}
	if len(p.identitySecretRing) > 0 && idTok != "" {
		res := policy.VerifyAgentIdentityTokenWithOptions(idTok, "", policy.VerifyIdentityOptions{
			RequireExpiry:    p.profile == policy.ProfileProduction,
			MaxTTLSeconds:    p.identityMaxTTL,
			ExpectedIssuer:   p.identityIssuer,
			ExpectedAudience: p.identityAudience,
			SecretRing:       p.identitySecretRing,
			IsRevoked:        p.store.IsTokenRevoked,
		})
		if res.Valid && res.Claims != nil && (res.Claims.AgentRole == "admin" || res.Claims.AgentRole == "operator") {
			return true, res.Claims.AgentRole + ":" + res.Claims.AgentID
		}
	}
	return false, ""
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

	// TB-01, TB-05 & TB-14: Authenticate agent identity, key ring, strict typed lifecycle, revocation & replay
	swarm := meta
	if p.requireSignedIdentity {
		var consumeFn func(string, int64) bool
		if p.requireSingleUseTokens {
			consumeFn = func(jti string, expMs int64) bool {
				ok, err := p.store.TryConsumeTokenJti(jti, expMs, time.Now().UnixMilli())
				return err == nil && ok
			}
		}
		idRes := policy.VerifyAgentIdentityTokenWithOptions(meta.IdentityToken, "", policy.VerifyIdentityOptions{
			RequireExpiry:    p.profile == policy.ProfileProduction,
			MaxTTLSeconds:    p.identityMaxTTL,
			ExpectedIssuer:   p.identityIssuer,
			ExpectedAudience: p.identityAudience,
			SecretRing:       p.identitySecretRing,
			IsRevoked:        p.store.IsTokenRevoked,
			TryConsumeJti:    consumeFn,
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
		respBytes, _, _, err := p.forwardUpstream(ctx, rawReq, "")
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
	canonBytes, _ := json.Marshal(map[string]any{"args": args, "tool": toolName})
	canonicalPayloadDigest := sha256Hex(string(canonBytes))

	principal := swarm.AgentID
	if principal == "" {
		principal = "default"
	}
	rawIdemKey := strings.TrimSpace(swarm.IdempotencyKey)
	reqID := rawIdemKey
	if reqID == "" {
		reqID = "grd_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	}

	// TB-09: Durable execution idempotency registry bound to principal, operation & canonical payload digest
	execKey := ""
	if rawIdemKey != "" {
		execKey = rawIdemKey
		claim, cerr := p.store.ClaimExecution(execKey, principal, toolName, canonicalPayloadDigest, time.Now().UnixMilli())
		if cerr == nil {
			if claim.Action == "replay" && claim.ResponseJSON != "" {
				var cached map[string]any
				if json.Unmarshal([]byte(claim.ResponseJSON), &cached) == nil {
					cached["id"] = id
					replayed, _ := json.Marshal(cached)
					return replayed, http.StatusOK
				}
			}
			if claim.Action == "conflict" || claim.Action == "in_flight" || claim.Action == "uncertain" {
				ruleID := "execution_" + claim.Action
				if claim.Action == "conflict" {
					ruleID = "idempotency_key_conflict"
				} else if claim.Action == "uncertain" {
					ruleID = "execution_uncertain_pending_reconciliation"
				}
				errMsg := fmt.Sprintf("Execution idempotency guard (%s): %s", ruleID, claim.Reason)
				respBytes := rpcErrorBytes(id, -32001, errMsg, map[string]any{
					"ruleId":       ruleID,
					"executionKey": execKey,
					"status":       claim.Action,
				})
				var respObj any
				_ = json.Unmarshal(respBytes, &respObj)
				p.recordTrace(toolName, args, respObj, 409, start, "deny", ruleID, errMsg, swarm)
				return respBytes, http.StatusOK
			}
		}
	}

	releaseFailed := func(respBytes []byte) {
		if execKey != "" {
			_ = p.store.CompleteExecution(execKey, "failed", string(respBytes), time.Now().UnixMilli())
		}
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
		releaseFailed(respBytes)
		var respObj any
		_ = json.Unmarshal(respBytes, &respObj)
		p.recordTrace(toolName, args, respObj, 403, start, "deny", evalRes.RuleID, errMsg, swarm)
		return respBytes, http.StatusOK
	}

	if evalRes.Decision == "require_approval" {
		// TB-11: Action-bound approval with decision summary, digest, principal, policySha256 & expiry
		safeApprovalArgs, _ := p.minimizeForPrimaryTrace(args, nil)
		summary := buildApprovalSummary(toolName, args, principal, swarm.WorkflowID, p.summaryScrubber)
		polHash := sha256Hex(p.policyEng.GetDocument().YAML)
		reqObj, approved, reason := p.awaitApproval(ctx, toolName, safeApprovalArgs, summary, canonicalPayloadDigest, principal, polHash, evalRes)
		if !approved {
			errMsg := evalRes.Message
			if reason != "" {
				errMsg = reason
			}
			if errMsg == "" {
				errMsg = fmt.Sprintf("Approval denied or timed out for tool %q", toolName)
			}
			respBytes := rpcErrorBytes(id, -32002, errMsg, map[string]any{
				"approvalId": reqObj.ID,
				"ruleId":     evalRes.RuleID,
				"severity":   evalRes.Severity,
				"decision":   "require_approval",
			})
			releaseFailed(respBytes)
			var respObj any
			_ = json.Unmarshal(respBytes, &respObj)
			p.recordTrace(toolName, args, respObj, 403, start, "require_approval", evalRes.RuleID, errMsg, swarm)
			return respBytes, http.StatusOK
		}

		// TB-11: Re-verify binding (digest, principal, policy version & expiry) before executing!
		currentPolHash := sha256Hex(p.policyEng.GetDocument().YAML)
		bindErr := ""
		if reqObj.RequestDigest != canonicalPayloadDigest {
			bindErr = "Approval requestDigest mismatch"
		} else if reqObj.Principal != principal {
			bindErr = "Approval principal mismatch"
		} else if reqObj.PolicySha256 != currentPolHash {
			bindErr = "Active policy changed after approval was created"
		} else if expT, err := time.Parse(time.RFC3339, reqObj.ExpiresAt); err == nil && !expT.After(time.Now().UTC()) {
			bindErr = "Approval expired before execution"
		}
		if bindErr != "" {
			errMsg := "Approval binding check failed: " + bindErr
			respBytes := rpcErrorBytes(id, -32001, errMsg, map[string]any{
				"ruleId":     "approval_binding_failed",
				"approvalId": reqObj.ID,
			})
			releaseFailed(respBytes)
			var respObj any
			_ = json.Unmarshal(respBytes, &respObj)
			p.recordTrace(toolName, args, respObj, 403, start, "deny", "approval_binding_failed", errMsg, swarm)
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
			releaseFailed(respBytes)
			var respObj any
			_ = json.Unmarshal(respBytes, &respObj)
			p.recordTrace(toolName, args, respObj, 403, start, "deny", evalRes.RuleID, errMsg, swarm)
			return respBytes, http.StatusOK
		}
	}

	// Forward allowed call upstream (passing Idempotency-Key where supported)
	respBytes, status, uncertain, err := p.forwardUpstream(ctx, rawReq, rawIdemKey)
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

	// TB-04 & TB-09: Persist execution outcome & reconcile budget reservations
	budgetKey := evalRes.BudgetRequestKey
	if budgetKey == "" {
		budgetKey = reqID
	}
	if uncertain {
		_, _ = p.policyEng.MarkBudgetUncertain(budgetKey)
		if execKey != "" {
			_ = p.store.CompleteExecution(execKey, "uncertain", string(respBytes), time.Now().UnixMilli())
		}
	} else if confirmedFail {
		if p.policyEng.ShouldReleaseBudgetOnUpstreamError(toolName) {
			_, _ = p.policyEng.RollbackBudgetRequest(budgetKey)
		}
		if execKey != "" {
			_ = p.store.CompleteExecution(execKey, "failed", string(respBytes), time.Now().UnixMilli())
		}
	} else if execKey != "" {
		_ = p.store.CompleteExecution(execKey, "completed", string(respBytes), time.Now().UnixMilli())
	}

	var respObj any
	_ = json.Unmarshal(respBytes, &respObj)
	p.recordTrace(toolName, args, respObj, status, start, evalRes.Decision, evalRes.RuleID, evalRes.Message, swarm)
	return respBytes, http.StatusOK
}

func (p *Proxy) awaitApproval(
	ctx context.Context,
	tool string,
	args map[string]any,
	summary *ApprovalSummary,
	requestDigest, principal, policySha256 string,
	evalRes policy.EvalResult,
) (*ApprovalRequest, bool, string) {
	id := "apr_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:10]
	now := time.Now().UTC()
	req := &ApprovalRequest{
		ID:            id,
		Tool:          tool,
		Arguments:     args,
		Summary:       summary,
		RequestDigest: requestDigest,
		Principal:     principal,
		PolicySha256:  policySha256,
		ExpiresAt:     now.Add(p.opts.ApprovalTimeout).Format(time.RFC3339),
		RuleID:        evalRes.RuleID,
		Message:       evalRes.Message,
		Status:        "pending",
		CreatedAt:     now.Format(time.RFC3339),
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
		return req, decision == "approve", ""
	case <-timer.C:
		p.mu.Lock()
		req.Status = "timeout"
		req.Reason = "approval_timeout"
		req.ResolvedAt = time.Now().UTC().Format(time.RFC3339)
		delete(p.waiters, id)
		p.mu.Unlock()
		return req, false, "Approval request timed out"
	case <-ctx.Done():
		return req, false, "Request canceled"
	}
}

func (p *Proxy) ResolveApproval(id, decision, reason string) (*ApprovalRequest, bool) {
	return p.ResolveApprovalWithOptions(id, decision, reason, "", "")
}

func (p *Proxy) ResolveApprovalWithOptions(id, decision, reason, approvedBy, expectedDigest string) (*ApprovalRequest, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	req, ok := p.approvals[id]
	if !ok || req.Status != "pending" {
		return nil, false
	}
	now := time.Now().UTC()
	if decision == "approve" {
		if expT, err := time.Parse(time.RFC3339, req.ExpiresAt); err == nil && !expT.After(now) {
			req.Status = "timeout"
			req.Reason = "Approval expired before resolution"
			req.ResolvedAt = now.Format(time.RFC3339)
			if ch, exists := p.waiters[id]; exists {
				ch <- "deny"
				delete(p.waiters, id)
			}
			return nil, false
		}
		if expectedDigest != "" && req.RequestDigest != "" && expectedDigest != req.RequestDigest {
			return nil, false
		}
		req.Status = "approved"
	} else {
		req.Status = "denied"
	}
	req.Reason = reason
	req.ApprovedBy = approvedBy
	req.ResolvedAt = now.Format(time.RFC3339)
	if ch, exists := p.waiters[id]; exists {
		ch <- decision
		delete(p.waiters, id)
	}
	return req, true
}

func (p *Proxy) forwardUpstream(ctx context.Context, rawReq []byte, idempotencyKey string) ([]byte, int, bool, error) {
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
		if strings.TrimSpace(idempotencyKey) != "" {
			httpReq.Header.Set("Idempotency-Key", strings.TrimSpace(idempotencyKey))
		}
		resp, err := p.client.Do(httpReq)
		if err != nil {
			if errors.Is(err, errRedirectBlocked) {
				return nil, 502, false, errRedirectBlocked
			}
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
		// TB-12: Minimal explicit child environment — NEVER inherit parent secrets!
		childEnv := make([]string, 0, len(minimalChildEnvKeys)+len(p.opts.StdioUpstreamEnv)+2)
		for _, k := range minimalChildEnvKeys {
			if v, ok := os.LookupEnv(k); ok {
				childEnv = append(childEnv, k+"="+v)
			}
		}
		for k, v := range p.opts.StdioUpstreamEnv {
			upper := strings.ToUpper(k)
			if strings.HasPrefix(upper, "TWINBOX_IDENTITY_") || strings.HasPrefix(upper, "TWINBOX_ADMIN_") {
				continue
			}
			childEnv = append(childEnv, k+"="+v)
		}
		if p.offline {
			childEnv = append(childEnv, "TWINBOX_OFFLINE=1", "NO_PROXY=*")
		}
		cmd.Env = childEnv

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
			"privacyProfile":         p.privacyProfile,
			"offline":                p.offline,
			"signedIdentityRequired": p.requireSignedIdentity,
			"primaryTraceScrubbing":  p.traceScrubber != nil,
			"upstream":               p.opts.Upstream,
		})
	}
	mux.HandleFunc("/health", healthFn)
	mux.HandleFunc("/api/v1/health", healthFn)

	requireAdmin := func(w http.ResponseWriter, r *http.Request) (bool, string) {
		ok, opID := p.authenticateAdmin(r)
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "Unauthorized: admin/operator authentication required"})
			return false, ""
		}
		return true, opID
	}

	mux.HandleFunc("/api/v1/traces", func(w http.ResponseWriter, r *http.Request) {
		if ok, _ := requireAdmin(w, r); !ok {
			return
		}
		traces, _ := p.store.ListTraces(200, "")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"traces": traces})
	})

	mux.HandleFunc("/api/v1/traces/verify", func(w http.ResponseWriter, r *http.Request) {
		if ok, _ := requireAdmin(w, r); !ok {
			return
		}
		res, err := p.VerifyTraceChain()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})

	mux.HandleFunc("/api/v1/executions/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if ok, _ := requireAdmin(w, r); !ok {
			return
		}
		trimmed := strings.TrimPrefix(r.URL.Path, "/api/v1/executions/")
		key := strings.TrimSuffix(trimmed, "/reconcile")
		var body struct {
			Status   string `json:"status"`
			Response any    `json:"response"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Status != "completed" && body.Status != "failed" {
			http.Error(w, "status must be completed or failed", http.StatusBadRequest)
			return
		}
		respJSON := ""
		if body.Response != nil {
			b, _ := json.Marshal(body.Response)
			respJSON = string(b)
		}
		found, err := p.ReconcileExecution(key, body.Status, respJSON)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !found {
			http.Error(w, "execution key not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "executionKey": key, "status": body.Status})
	})

	mux.HandleFunc("/api/v1/tokens/revoke", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if ok, _ := requireAdmin(w, r); !ok {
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
		if ok, _ := requireAdmin(w, r); !ok {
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
		if ok, _ := requireAdmin(w, r); !ok {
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
		ok, opID := requireAdmin(w, r)
		if !ok {
			return
		}
		trimmed := strings.TrimPrefix(r.URL.Path, "/api/v1/approvals/")
		trimmed = strings.TrimPrefix(trimmed, "/approvals/")
		id := strings.TrimSuffix(trimmed, "/resolve")
		var body struct {
			Decision      string `json:"decision"`
			Reason        string `json:"reason"`
			RequestDigest string `json:"requestDigest"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		req, resolved := p.ResolveApprovalWithOptions(id, body.Decision, body.Reason, opID, body.RequestDigest)
		if !resolved {
			http.Error(w, "approval not found, expired, or digest mismatch", http.StatusConflict)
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
	fmt.Fprintf(os.Stderr, "[twinbox guard] Listening on http://127.0.0.1:%d/mcp (profile=%s, privacy=%s, signedIdentity=%v, offline=%v) -> upstream %s\n",
		p.opts.Port, p.profile, p.privacyProfile, p.requireSignedIdentity, p.offline, p.opts.Upstream)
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
