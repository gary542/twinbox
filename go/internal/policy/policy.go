package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/twinbox-dev/twinbox/internal/chaos"
	"github.com/twinbox-dev/twinbox/internal/storage"
)

const (
	ProfileDev        = "dev"
	ProfileProduction = "production"
)

// ResolveProfile determines whether to run in "dev" or strict fail-closed "production" mode.
func ResolveProfile(explicit string) string {
	v := strings.ToLower(strings.TrimSpace(explicit))
	if v == "production" || v == "prod" {
		return ProfileProduction
	}
	if v == "dev" {
		return ProfileDev
	}
	env := strings.ToLower(strings.TrimSpace(os.Getenv("TWINBOX_PROFILE")))
	if env == "production" || env == "prod" {
		return ProfileProduction
	}
	return ProfileDev
}

func isValidAction(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "allow", "deny", "require_approval", "warn":
		return true
	default:
		return false
	}
}

type BudgetConfig struct {
	Field                  string  `json:"field,omitempty" yaml:"field,omitempty"`
	MaxTotal               float64 `json:"max_total" yaml:"max_total"`
	WindowSeconds          float64 `json:"window_seconds,omitempty" yaml:"window_seconds,omitempty"`
	Scope                  string  `json:"scope,omitempty" yaml:"scope,omitempty"` // global | workflow | agent
	ReleaseOnUpstreamError bool    `json:"release_on_upstream_error,omitempty" yaml:"release_on_upstream_error,omitempty"`
}

type BudgetStatus struct {
	RuleID        string  `json:"ruleId"`
	ToolOrRoute   string  `json:"toolOrRoute"`
	Field         string  `json:"field"`
	Scope         string  `json:"scope,omitempty"`
	Used          float64 `json:"used"`
	MaxTotal      float64 `json:"maxTotal"`
	Remaining     float64 `json:"remaining"`
	WindowSeconds float64 `json:"windowSeconds"`
	CallCount     int     `json:"callCount"`
	PercentUsed   float64 `json:"percentUsed"`
	Action        string  `json:"action"`
}

type BudgetDecisionInfo struct {
	RuleID        string  `json:"ruleId"`
	Field         string  `json:"field"`
	Used          float64 `json:"used"`
	Projected     float64 `json:"projected"`
	MaxTotal      float64 `json:"maxTotal"`
	Remaining     float64 `json:"remaining"`
	WindowSeconds float64 `json:"windowSeconds"`
}

type Rule struct {
	ID                  string        `json:"id" yaml:"id"`
	Description         string        `json:"description,omitempty" yaml:"description,omitempty"`
	Enabled             *bool         `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	ToolOrRoute         string        `json:"tool_or_route" yaml:"tool_or_route"`
	When                string        `json:"when,omitempty" yaml:"when,omitempty"`
	PayloadRegex        string        `json:"payload_regex,omitempty" yaml:"payload_regex,omitempty"`
	AgentRole           string        `json:"agent_role,omitempty" yaml:"agent_role,omitempty"`
	DelegatedByRole     string        `json:"delegated_by_role,omitempty" yaml:"delegated_by_role,omitempty"`
	MaxDelegationDepth  int           `json:"max_delegation_depth,omitempty" yaml:"max_delegation_depth,omitempty"`
	DetectCovertChannel bool          `json:"detect_covert_channel,omitempty" yaml:"detect_covert_channel,omitempty"`
	Budget              *BudgetConfig `json:"budget,omitempty" yaml:"budget,omitempty"`
	Action              string        `json:"action" yaml:"action"` // allow|deny|require_approval|warn
	Severity            string        `json:"severity,omitempty" yaml:"severity,omitempty"`
	Message             string        `json:"message,omitempty" yaml:"message,omitempty"`
}

func (r Rule) IsEnabled() bool {
	if r.Enabled == nil {
		return true
	}
	return *r.Enabled
}

type Document struct {
	Version       string         `json:"version,omitempty" yaml:"version,omitempty"`
	Name          string         `json:"name,omitempty" yaml:"name,omitempty"`
	Description   string         `json:"description,omitempty" yaml:"description,omitempty"`
	DefaultAction string         `json:"default_action,omitempty" yaml:"default_action,omitempty"`
	Rules         []Rule         `json:"rules" yaml:"rules"`
	YAML          string         `json:"yaml,omitempty" yaml:"-"`
	Budgets       []BudgetStatus `json:"budgets,omitempty" yaml:"-"`
}

type EvalInput struct {
	ToolOrRoute     string         `json:"toolOrRoute"`
	Tool            string         `json:"tool,omitempty"`
	Route           string         `json:"route,omitempty"`
	Args            map[string]any `json:"args,omitempty"`
	Payload         string         `json:"payload,omitempty"`
	DryRun          bool           `json:"dryRun,omitempty"`
	NowMs           int64          `json:"nowMs,omitempty"`
	RequestID       string         `json:"requestId,omitempty"`
	Approved        bool           `json:"approved,omitempty"`
	AgentID         string         `json:"agentId,omitempty"`
	AgentRole       string         `json:"agentRole,omitempty"`
	DelegatorID     string         `json:"delegatorId,omitempty"`
	DelegatorRole   string         `json:"delegatorRole,omitempty"`
	DelegationDepth int            `json:"delegationDepth,omitempty"`
	WorkflowID      string         `json:"workflowId,omitempty"`
}

// DetectCovertChannel detects hidden Unicode steganography or high-entropy opaque covert blobs.
func DetectCovertChannel(text string) (bool, string) {
	if text == "" {
		return false, ""
	}
	invis := 0
	for _, r := range text {
		if r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF || r == 0x00AD || (r >= 0xE0000 && r <= 0xE007F) {
			invis++
		}
	}
	if invis >= 2 {
		return true, fmt.Sprintf("Detected %d invisible/zero-width Unicode steganography characters", invis)
	}
	splitter := regexp.MustCompile(`[\s"'\{\}\[\],:;]+`)
	for _, tok := range splitter.Split(text, -1) {
		if len(tok) < 48 {
			continue
		}
		if strings.HasPrefix(tok, "http://") || strings.HasPrefix(tok, "https://") || strings.HasPrefix(tok, "data:") {
			continue
		}
		freq := map[rune]int{}
		total := 0
		for _, r := range tok {
			freq[r]++
			total++
		}
		entropy := 0.0
		for _, c := range freq {
			p := float64(c) / float64(total)
			entropy -= p * math.Log2(p)
		}
		if entropy >= 4.6 {
			return true, fmt.Sprintf("Detected high-entropy covert payload token (len=%d, H=%.2f bits/char)", total, entropy)
		}
	}
	return false, ""
}

type EvalResult struct {
	Decision         string              `json:"decision"`
	RuleID           string              `json:"ruleId,omitempty"`
	Severity         string              `json:"severity,omitempty"`
	Message          string              `json:"message,omitempty"`
	BudgetRequestKey string              `json:"budgetRequestKey,omitempty"`
	Budget           *BudgetDecisionInfo `json:"budget,omitempty"`
}

type budgetLedgerEntry struct {
	ts     int64
	amount float64
}

type EngineOptions struct {
	Profile     string
	BudgetStore *storage.Store
}

type Engine struct {
	mu           sync.Mutex
	profile      string
	budgetStore  *storage.Store
	doc          Document
	budgetLedger map[string][]budgetLedgerEntry
	seenReqIDs   map[string]map[string]bool
}

func NewEngine(doc *Document) *Engine {
	eng, _ := NewEngineWithOptions(doc, EngineOptions{Profile: ProfileDev})
	return eng
}

func NewEngineWithOptions(doc *Document, opts EngineOptions) (*Engine, error) {
	prof := ResolveProfile(opts.Profile)
	if doc == nil {
		if prof == ProfileProduction {
			return nil, fmt.Errorf("twinbox production profile requires an explicit policy file or YAML (fail-closed)")
		}
		d := Document{
			Version:       "1",
			Name:          "default",
			DefaultAction: "allow",
			Rules:         []Rule{},
		}
		b, _ := yaml.Marshal(d)
		d.YAML = string(b)
		return &Engine{
			profile:      prof,
			budgetStore:  opts.BudgetStore,
			doc:          d,
			budgetLedger: map[string][]budgetLedgerEntry{},
			seenReqIDs:   map[string]map[string]bool{},
		}, nil
	}
	d, err := ValidateAndNormalize(*doc, prof)
	if err != nil {
		return nil, err
	}
	if d.YAML == "" {
		b, _ := yaml.Marshal(d)
		d.YAML = string(b)
	}
	return &Engine{
		profile:      prof,
		budgetStore:  opts.BudgetStore,
		doc:          d,
		budgetLedger: map[string][]budgetLedgerEntry{},
		seenReqIDs:   map[string]map[string]bool{},
	}, nil
}

func (e *Engine) Profile() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.profile
}

func (e *Engine) SetBudgetStore(st *storage.Store) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.budgetStore = st
}

func (e *Engine) RollbackBudgetRequest(requestID string) (int64, error) {
	e.mu.Lock()
	st := e.budgetStore
	e.mu.Unlock()
	if st == nil || strings.TrimSpace(requestID) == "" {
		return 0, nil
	}
	return st.RollbackBudgetRequest(requestID)
}

func (e *Engine) MarkBudgetUncertain(requestID string) (int64, error) {
	e.mu.Lock()
	st := e.budgetStore
	e.mu.Unlock()
	if st == nil || strings.TrimSpace(requestID) == "" {
		return 0, nil
	}
	return st.MarkBudgetUncertain(requestID)
}

// ScopeRequestID binds an idempotency key to principal, operation, and delta so retries cannot cross boundaries (TB-04).
func ScopeRequestID(rawRequestID, agentID, operation string, delta float64) string {
	clean := strings.TrimSpace(rawRequestID)
	if clean == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%g|%s", agentID, operation, delta, clean)))
	return hex.EncodeToString(sum[:])[:32]
}

func (e *Engine) ShouldReleaseBudgetOnUpstreamError(toolOrRoute string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range e.doc.Rules {
		if !r.IsEnabled() || r.Budget == nil {
			continue
		}
		if r.Budget.ReleaseOnUpstreamError && chaos.MatchesTarget(r.ToolOrRoute, toolOrRoute) {
			return true
		}
	}
	return false
}

// ValidateAndNormalize checks actions, regexes, and budget limits strictly when profile == "production".
func ValidateAndNormalize(doc Document, profile string) (Document, error) {
	strict := ResolveProfile(profile) == ProfileProduction
	if doc.Version == "" {
		doc.Version = "1"
	}
	if strings.TrimSpace(doc.DefaultAction) == "" {
		if strict {
			doc.DefaultAction = "deny"
		} else {
			doc.DefaultAction = "allow"
		}
	} else if !isValidAction(doc.DefaultAction) {
		if strict {
			return Document{}, fmt.Errorf("invalid policy default_action %q in production profile", doc.DefaultAction)
		}
		doc.DefaultAction = "deny"
	}
	if doc.Rules == nil {
		doc.Rules = []Rule{}
	}
	for i := range doc.Rules {
		r := &doc.Rules[i]
		if r.ID == "" {
			r.ID = fmt.Sprintf("rule-%d", i+1)
		}
		if strings.TrimSpace(r.Action) == "" {
			if strict {
				return Document{}, fmt.Errorf("policy rule %q missing required action in production profile", r.ID)
			}
			r.Action = "allow"
		} else if !isValidAction(r.Action) {
			if strict {
				return Document{}, fmt.Errorf("invalid action %q on policy rule %q in production profile", r.Action, r.ID)
			}
			r.Action = "deny"
		}
		if strict && strings.TrimSpace(r.PayloadRegex) != "" {
			if _, err := regexp.Compile(r.PayloadRegex); err != nil {
				return Document{}, fmt.Errorf("invalid payload_regex on rule %q: %w", r.ID, err)
			}
		}
		if strict && r.Budget != nil && (math.IsNaN(r.Budget.MaxTotal) || math.IsInf(r.Budget.MaxTotal, 0) || r.Budget.MaxTotal < 0) {
			return Document{}, fmt.Errorf("invalid budget max_total on rule %q", r.ID)
		}
	}
	return doc, nil
}

func ParseYAML(raw []byte) (*Document, error) {
	return ParseYAMLWithProfile(raw, ProfileDev)
}

func ParseYAMLWithProfile(raw []byte, profile string) (*Document, error) {
	strict := ResolveProfile(profile) == ProfileProduction
	if strings.TrimSpace(string(raw)) == "" {
		if strict {
			return nil, fmt.Errorf("empty policy YAML rejected in production profile (fail-closed)")
		}
	}
	// Verify root YAML node is a mapping in production mode
	if strict {
		var node yaml.Node
		if err := yaml.Unmarshal(raw, &node); err != nil {
			return nil, fmt.Errorf("parse policy yaml: %w", err)
		}
		if len(node.Content) == 0 || node.Content[0].Kind != yaml.MappingNode {
			return nil, fmt.Errorf("policy YAML must be a mapping object in production profile")
		}
	}
	var doc Document
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse policy yaml: %w", err)
	}
	norm, err := ValidateAndNormalize(doc, profile)
	if err != nil {
		return nil, err
	}
	norm.YAML = string(raw)
	return &norm, nil
}

func LoadFile(path string) (*Document, error) {
	return LoadFileWithProfile(path, ProfileDev)
}

func LoadFileWithProfile(path, profile string) (*Document, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseYAMLWithProfile(b, profile)
}

func (e *Engine) pruneAndSumLocked(ruleID string, windowSeconds float64, nowMs int64) (float64, int) {
	if e.budgetStore != nil {
		used, cnt, err := e.budgetStore.GetBudgetUsage(ruleID, windowSeconds, nowMs)
		if err == nil {
			return used, cnt
		}
	}
	entries := e.budgetLedger[ruleID]
	if len(entries) == 0 {
		return 0, 0
	}
	if windowSeconds > 0 {
		cutoff := nowMs - int64(windowSeconds*1000)
		filtered := entries[:0]
		for _, item := range entries {
			if item.ts >= cutoff {
				filtered = append(filtered, item)
			}
		}
		e.budgetLedger[ruleID] = filtered
		entries = filtered
	}
	var sum float64
	for _, item := range entries {
		sum += item.amount
	}
	return sum, len(entries)
}

func (e *Engine) ResetBudgets() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.budgetLedger = map[string][]budgetLedgerEntry{}
	e.seenReqIDs = map[string]map[string]bool{}
	if e.budgetStore != nil {
		_ = e.budgetStore.ResetBudgets()
	}
}

func (e *Engine) getBudgetStatusesLocked(nowMs int64) []BudgetStatus {
	out := make([]BudgetStatus, 0)
	for _, r := range e.doc.Rules {
		if r.Budget == nil {
			continue
		}
		win := r.Budget.WindowSeconds
		if win < 0 {
			win = 0
		}
		used, count := e.pruneAndSumLocked(r.ID, win, nowMs)
		maxTotal := r.Budget.MaxTotal
		rem := maxTotal - used
		if rem < 0 {
			rem = 0
		}
		pct := 100.0
		if maxTotal > 0 {
			pct = math.Min(100, math.Round((used/maxTotal)*1000)/10)
		}
		field := r.Budget.Field
		if strings.TrimSpace(field) == "" {
			field = "calls"
		}
		out = append(out, BudgetStatus{
			RuleID:        r.ID,
			ToolOrRoute:   r.ToolOrRoute,
			Field:         field,
			Used:          used,
			MaxTotal:      maxTotal,
			Remaining:     rem,
			WindowSeconds: win,
			CallCount:     count,
			PercentUsed:   pct,
			Action:        r.Action,
		})
	}
	return out
}

func (e *Engine) GetBudgetStatuses(nowMs ...int64) []BudgetStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now().UnixMilli()
	if len(nowMs) > 0 && nowMs[0] > 0 {
		now = nowMs[0]
	}
	return e.getBudgetStatusesLocked(now)
}

func (e *Engine) GetDocument() Document {
	e.mu.Lock()
	defer e.mu.Unlock()
	rulesCopy := make([]Rule, len(e.doc.Rules))
	copy(rulesCopy, e.doc.Rules)
	d := e.doc
	d.Rules = rulesCopy
	d.Budgets = e.getBudgetStatusesLocked(time.Now().UnixMilli())
	return d
}

func (e *Engine) SetDocument(doc Document) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if doc.Version == "" {
		doc.Version = "1"
	}
	if doc.DefaultAction == "" {
		doc.DefaultAction = "allow"
	}
	if doc.Rules == nil {
		doc.Rules = []Rule{}
	}
	if doc.YAML == "" {
		b, _ := yaml.Marshal(doc)
		doc.YAML = string(b)
	}
	e.doc = doc
	e.budgetLedger = map[string][]budgetLedgerEntry{}
	e.seenReqIDs = map[string]map[string]bool{}
	if e.budgetStore != nil {
		_ = e.budgetStore.ResetBudgets()
	}
}

func actionPriority(action string) int {
	switch strings.ToLower(action) {
	case "deny":
		return 4
	case "require_approval":
		return 3
	case "warn":
		return 2
	case "allow":
		return 1
	default:
		return 0
	}
}

// Evaluate evaluates an EvalInput against the active policy ruleset without eval().
func (e *Engine) Evaluate(in EvalInput) EvalResult {
	e.mu.Lock()
	defer e.mu.Unlock()

	nowMs := in.NowMs
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}

	doc := e.doc
	rules := doc.Rules

	candidates := []string{}
	if in.ToolOrRoute != "" {
		candidates = append(candidates, in.ToolOrRoute)
	}
	if in.Tool != "" {
		candidates = append(candidates, in.Tool)
	}
	if in.Route != "" {
		candidates = append(candidates, in.Route)
	}

	serialized := in.Payload
	if serialized == "" && len(in.Args) > 0 {
		b, _ := json.Marshal(in.Args)
		serialized = string(b)
	} else if serialized != "" && len(in.Args) > 0 {
		b, _ := json.Marshal(in.Args)
		serialized = serialized + " " + string(b)
	}

	agentID := in.AgentID
	if agentID == "" {
		agentID = "default"
	}
	workflowID := in.WorkflowID
	if workflowID == "" {
		workflowID = "default"
	}
	depth := in.DelegationDepth
	if depth == 0 && (in.DelegatorID != "" || in.DelegatorRole != "") {
		depth = 1
	}

	ctx := map[string]any{
		"args":             in.Args,
		"payload":          serialized,
		"route":            firstNonEmpty(in.Route, in.ToolOrRoute),
		"tool":             firstNonEmpty(in.Tool, in.ToolOrRoute),
		"agent":            map[string]any{"id": agentID, "role": in.AgentRole},
		"delegator":        map[string]any{"id": in.DelegatorID, "role": in.DelegatorRole},
		"delegation_depth": depth,
		"workflow_id":      workflowID,
	}

	type budgetCandidate struct {
		rule  Rule
		field string
		scope string
		item  storage.BudgetCheckItem
	}
	var budgetCandidates []budgetCandidate

	var best *EvalResult
	bestPrio := -1

	for _, r := range rules {
		if !r.IsEnabled() {
			continue
		}
		if !chaos.MatchesTarget(r.ToolOrRoute, candidates...) {
			continue
		}
		if strings.TrimSpace(r.AgentRole) != "" {
			if in.AgentRole == "" || !chaos.MatchesTarget(r.AgentRole, in.AgentRole) {
				continue
			}
		}
		if strings.TrimSpace(r.DelegatedByRole) != "" {
			if in.DelegatorRole == "" || !chaos.MatchesTarget(r.DelegatedByRole, in.DelegatorRole) {
				continue
			}
		}
		if r.MaxDelegationDepth > 0 {
			if depth <= r.MaxDelegationDepth {
				continue
			}
		}
		if r.DetectCovertChannel {
			if ok, _ := DetectCovertChannel(serialized); !ok {
				continue
			}
		}
		if strings.TrimSpace(r.When) != "" {
			if !evalWhen(r.When, ctx) {
				continue
			}
		}
		if strings.TrimSpace(r.PayloadRegex) != "" {
			re, err := regexp.Compile(r.PayloadRegex)
			if err != nil {
				if e.profile == ProfileProduction {
					return EvalResult{
						Decision: "deny",
						RuleID:   "policy_eval_error",
						Severity: "critical",
						Message:  fmt.Sprintf("Fail-closed: invalid payload_regex on rule %q: %v", r.ID, err),
					}
				}
				continue
			}
			if !re.MatchString(serialized) {
				continue
			}
		}

		if r.Budget != nil {
			win := r.Budget.WindowSeconds
			if win < 0 {
				win = 0
			}
			delta := 1.0
			field := strings.TrimSpace(r.Budget.Field)
			if field != "" {
				v := resolveValue(field, ctx)
				f, ok := toFloat64(v)
				if !ok || f <= 0 {
					continue
				}
				delta = f
			} else {
				field = "calls"
			}
			scope := strings.ToLower(strings.TrimSpace(r.Budget.Scope))
			ledgerKey := r.ID
			switch scope {
			case "workflow":
				ledgerKey = r.ID + "::wf::" + workflowID
			case "agent":
				ledgerKey = r.ID + "::ag::" + agentID
			default:
				scope = "global"
			}
			budgetCandidates = append(budgetCandidates, budgetCandidate{
				rule:  r,
				field: field,
				scope: scope,
				item: storage.BudgetCheckItem{
					RuleID:        r.ID,
					LedgerKey:     ledgerKey,
					Delta:         delta,
					MaxTotal:      r.Budget.MaxTotal,
					WindowSeconds: win,
				},
			})
			continue
		}

		action := r.Action
		sev := r.Severity
		msg := r.Message
		if in.Approved && strings.EqualFold(action, "require_approval") {
			action = "allow"
			sev = "info"
			msg = fmt.Sprintf("Approved by human operator (%s)", r.ID)
		}
		if sev == "" {
			sev = "warning"
		}
		res := EvalResult{
			Decision: action,
			RuleID:   r.ID,
			Severity: sev,
			Message:  msg,
		}
		prio := actionPriority(action)
		if prio > bestPrio {
			bestPrio = prio
			cp := res
			best = &cp
		}
	}

	def := doc.DefaultAction
	if def == "" {
		if e.profile == ProfileProduction {
			def = "deny"
		} else {
			def = "allow"
		}
	}
	provisionalDecision := def
	if best != nil {
		provisionalDecision = best.Decision
	}
	provisionallyAllowed := provisionalDecision == "allow" || provisionalDecision == "warn"

	opKey := firstNonEmpty(in.ToolOrRoute, in.Tool, in.Route)
	totalDelta := 0.0
	for _, c := range budgetCandidates {
		totalDelta += c.item.Delta
	}
	scopedReqID := ScopeRequestID(in.RequestID, agentID, opKey, totalDelta)

	if provisionallyAllowed && len(budgetCandidates) > 0 {
		if e.budgetStore != nil {
			items := make([]storage.BudgetCheckItem, len(budgetCandidates))
			for i, c := range budgetCandidates {
				items[i] = c.item
			}
			reserveRes, err := e.budgetStore.TryReserveBudgets(items, nowMs, scopedReqID, in.DryRun)
			if err != nil {
				return EvalResult{
					Decision: "deny",
					RuleID:   "budget_store_error",
					Severity: "critical",
					Message:  fmt.Sprintf("Fail-closed: durable budget ledger error: %v", err),
				}
			}
			if !reserveRes.Allowed && reserveRes.Exceeded != nil {
				ex := reserveRes.Exceeded
				cand := budgetCandidates[0]
				for _, c := range budgetCandidates {
					if c.rule.ID == ex.RuleID {
						cand = c
						break
					}
				}
				sev := cand.rule.Severity
				if sev == "" {
					if cand.rule.Action == "deny" {
						sev = "critical"
					} else {
						sev = "warning"
					}
				}
				msg := cand.rule.Message
				if msg == "" {
					msg = fmt.Sprintf("Cumulative budget cap exceeded for %s (%s): %.0f > %.0f", cand.rule.ID, cand.scope, ex.Projected, ex.MaxTotal)
				}
				res := EvalResult{
					Decision: cand.rule.Action,
					RuleID:   cand.rule.ID,
					Severity: sev,
					Message:  msg,
					Budget: &BudgetDecisionInfo{
						RuleID:        cand.rule.ID,
						Field:         cand.field,
						Used:          ex.Used,
						Projected:     ex.Projected,
						MaxTotal:      ex.MaxTotal,
						Remaining:     ex.Remaining,
						WindowSeconds: ex.WindowSeconds,
					},
				}
				if actionPriority(cand.rule.Action) > bestPrio {
					bestPrio = actionPriority(cand.rule.Action)
					cp := res
					best = &cp
				}
			}
		} else {
			reqID := scopedReqID
			allDedup := false
			if reqID != "" {
				allDedup = true
				for _, c := range budgetCandidates {
					if e.seenReqIDs[c.item.LedgerKey] == nil || !e.seenReqIDs[c.item.LedgerKey][reqID] {
						allDedup = false
						break
					}
				}
			}
			if !allDedup {
				var exceeded *budgetCandidate
				var exceededUsed float64
				for i := range budgetCandidates {
					c := &budgetCandidates[i]
					used, _ := e.pruneAndSumLocked(c.item.LedgerKey, c.item.WindowSeconds, nowMs)
					if used+c.item.Delta > c.item.MaxTotal {
						exceeded = c
						exceededUsed = used
						break
					}
				}
				if exceeded != nil {
					projected := exceededUsed + exceeded.item.Delta
					rem := exceeded.item.MaxTotal - exceededUsed
					if rem < 0 {
						rem = 0
					}
					sev := exceeded.rule.Severity
					if sev == "" {
						if exceeded.rule.Action == "deny" {
							sev = "critical"
						} else {
							sev = "warning"
						}
					}
					msg := exceeded.rule.Message
					if msg == "" {
						msg = fmt.Sprintf("Cumulative budget cap exceeded for %s: %.0f > %.0f", exceeded.rule.ID, projected, exceeded.item.MaxTotal)
					}
					res := EvalResult{
						Decision: exceeded.rule.Action,
						RuleID:   exceeded.rule.ID,
						Severity: sev,
						Message:  msg,
						Budget: &BudgetDecisionInfo{
							RuleID:        exceeded.rule.ID,
							Field:         exceeded.field,
							Used:          exceededUsed,
							Projected:     projected,
							MaxTotal:      exceeded.item.MaxTotal,
							Remaining:     rem,
							WindowSeconds: exceeded.item.WindowSeconds,
						},
					}
					if actionPriority(exceeded.rule.Action) > bestPrio {
						bestPrio = actionPriority(exceeded.rule.Action)
						cp := res
						best = &cp
					}
				} else if !in.DryRun {
					for _, c := range budgetCandidates {
						e.budgetLedger[c.item.LedgerKey] = append(e.budgetLedger[c.item.LedgerKey], budgetLedgerEntry{ts: nowMs, amount: c.item.Delta})
						if reqID != "" {
							if e.seenReqIDs[c.item.LedgerKey] == nil {
								e.seenReqIDs[c.item.LedgerKey] = map[string]bool{}
							}
							e.seenReqIDs[c.item.LedgerKey][reqID] = true
						}
					}
				}
			}
		}
	}

	if best != nil {
		out := *best
		out.BudgetRequestKey = scopedReqID
		return out
	}
	if def == "deny" {
		return EvalResult{
			Decision:         "deny",
			RuleID:           "default_deny",
			Severity:         "critical",
			Message:          "Denied by default_action: deny (production fail-closed policy).",
			BudgetRequestKey: scopedReqID,
		}
	}
	return EvalResult{Decision: def, BudgetRequestKey: scopedReqID}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// Safe expression evaluator for `when` predicates supporting:
// ||, &&, parentheses, >, >=, <, <=, ==, !=, contains, startsWith.
func evalWhen(expr string, ctx map[string]any) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true
	}
	// Strip outer balanced parentheses
	for strings.HasPrefix(expr, "(") && strings.HasSuffix(expr, ")") && isBalancedWrapped(expr) {
		expr = strings.TrimSpace(expr[1 : len(expr)-1])
	}

	// Split by top-level ||
	if parts := splitTopLevel(expr, "||"); len(parts) > 1 {
		for _, p := range parts {
			if evalWhen(p, ctx) {
				return true
			}
		}
		return false
	}

	// Split by top-level &&
	if parts := splitTopLevel(expr, "&&"); len(parts) > 1 {
		for _, p := range parts {
			if !evalWhen(p, ctx) {
				return false
			}
		}
		return true
	}

	// Handle leading negation '!'
	if strings.HasPrefix(expr, "!") && !strings.HasPrefix(expr, "!=") {
		return !evalWhen(expr[1:], ctx)
	}

	// Comparison operators (order longest first!)
	ops := []string{">=", "<=", "==", "!=", ">", "<", " contains ", " startsWith "}
	for _, op := range ops {
		if idx := findTopLevelOp(expr, op); idx >= 0 {
			lhs := strings.TrimSpace(expr[:idx])
			rhs := strings.TrimSpace(expr[idx+len(op):])
			lv := resolveValue(lhs, ctx)
			rv := resolveValue(rhs, ctx)
			return compareValues(strings.TrimSpace(op), lv, rv)
		}
	}

	// Truthy check
	v := resolveValue(expr, ctx)
	return isTruthy(v)
}

func isBalancedWrapped(s string) bool {
	depth := 0
	inQuote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == inQuote && (i == 0 || s[i-1] != '\\') {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
		} else if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth == 0 && i < len(s)-1 {
				return false
			}
		}
	}
	return depth == 0
}

func splitTopLevel(expr, sep string) []string {
	parts := []string{}
	depth := 0
	inQuote := byte(0)
	start := 0
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if inQuote != 0 {
			if c == inQuote && (i == 0 || expr[i-1] != '\\') {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
		} else if c == '(' {
			depth++
		} else if c == ')' {
			depth--
		} else if depth == 0 && strings.HasPrefix(expr[i:], sep) {
			parts = append(parts, strings.TrimSpace(expr[start:i]))
			i += len(sep) - 1
			start = i + 1
		}
	}
	parts = append(parts, strings.TrimSpace(expr[start:]))
	return parts
}

func findTopLevelOp(expr, op string) int {
	depth := 0
	inQuote := byte(0)
	for i := 0; i <= len(expr)-len(op); i++ {
		c := expr[i]
		if inQuote != 0 {
			if c == inQuote && (i == 0 || expr[i-1] != '\\') {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
		} else if c == '(' {
			depth++
		} else if c == ')' {
			depth--
		} else if depth == 0 && strings.HasPrefix(expr[i:], op) {
			// Avoid matching '>' inside '>=' or '<' inside '<='
			if (op == ">" || op == "<") && i+1 < len(expr) && expr[i+1] == '=' {
				continue
			}
			return i
		}
	}
	return -1
}

func resolveValue(token string, ctx map[string]any) any {
	token = strings.TrimSpace(token)
	if len(token) >= 2 && ((token[0] == '"' && token[len(token)-1] == '"') || (token[0] == '\'' && token[len(token)-1] == '\'')) {
		return token[1 : len(token)-1]
	}
	if token == "true" {
		return true
	}
	if token == "false" {
		return false
	}
	if token == "null" || token == "nil" {
		return nil
	}
	if f, err := strconv.ParseFloat(token, 64); err == nil {
		return f
	}
	// Dot path lookup into ctx
	parts := strings.Split(token, ".")
	var cur any = ctx
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok || m == nil {
			return nil
		}
		cur, ok = m[p]
		if !ok {
			return nil
		}
	}
	return cur
}

func toFloat64(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func compareValues(op string, lv, rv any) bool {
	switch op {
	case ">", ">=", "<", "<=":
		lf, lok := toFloat64(lv)
		rf, rok := toFloat64(rv)
		if !lok || !rok {
			return false
		}
		switch op {
		case ">":
			return lf > rf
		case ">=":
			return lf >= rf
		case "<":
			return lf < rf
		case "<=":
			return lf <= rf
		}
	case "==":
		if lf, lok := toFloat64(lv); lok {
			if rf, rok := toFloat64(rv); rok {
				return lf == rf
			}
		}
		return fmt.Sprintf("%v", lv) == fmt.Sprintf("%v", rv)
	case "!=":
		return !compareValues("==", lv, rv)
	case "contains":
		return strings.Contains(strings.ToLower(fmt.Sprintf("%v", lv)), strings.ToLower(fmt.Sprintf("%v", rv)))
	case "startsWith":
		return strings.HasPrefix(fmt.Sprintf("%v", lv), fmt.Sprintf("%v", rv))
	}
	return false
}

func isTruthy(v any) bool {
	if v == nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case int:
		return x != 0
	case int64:
		return x != 0
	case string:
		return x != ""
	default:
		return true
	}
}
