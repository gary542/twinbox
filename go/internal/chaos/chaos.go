package chaos

import (
	"strings"
	"sync"
)

// Rule defines a single deterministic chaos or prompt-injection fault rule.
type Rule struct {
	ID           string  `json:"id" yaml:"id"`
	Enabled      *bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Target       string  `json:"target" yaml:"target"`
	Mode         string  `json:"mode,omitempty" yaml:"mode,omitempty"` // always|once|rate_limit_once|every_nth|probability
	N            int     `json:"n,omitempty" yaml:"n,omitempty"`
	Probability  float64 `json:"probability,omitempty" yaml:"probability,omitempty"`
	Fault        string  `json:"fault,omitempty" yaml:"fault,omitempty"` // status|delay_ms|malformed_json|prompt_injection
	Status       int     `json:"status,omitempty" yaml:"status,omitempty"`
	RetryAfterMs int     `json:"retry_after_ms,omitempty" yaml:"retry_after_ms,omitempty"`
	DelayMs      int     `json:"delay_ms,omitempty" yaml:"delay_ms,omitempty"`
	Message      string  `json:"message,omitempty" yaml:"message,omitempty"`
	Payload      string  `json:"payload,omitempty" yaml:"payload,omitempty"`
	Field        string  `json:"field,omitempty" yaml:"field,omitempty"`
}

func (r Rule) IsEnabled() bool {
	if r.Enabled == nil {
		return true
	}
	return *r.Enabled
}

// Config is the top-level chaos configuration.
type Config struct {
	Seed  uint32 `json:"seed" yaml:"seed"`
	Rules []Rule `json:"rules" yaml:"rules"`
}

// Decision describes a chaos fault triggered for a specific call.
type Decision struct {
	Triggered    bool
	RuleID       string
	Fault        string // status|delay_ms|malformed_json|prompt_injection
	Status       int
	RetryAfterMs int
	DelayMs      int
	Message      string
	Payload      string
	Field        string
	Label        string
}

// Mulberry32 implements the exact 32-bit deterministic PRNG matching JavaScript mulberry32.
type Mulberry32 struct {
	state uint32
}

func NewMulberry32(seed uint32) *Mulberry32 {
	if seed == 0 {
		seed = 42
	}
	return &Mulberry32{state: seed}
}

func (m *Mulberry32) Float64() float64 {
	m.state += 0x6D2B79F5
	t := m.state
	t = (t ^ (t >> 15)) * (t | 1)
	t ^= t + (t^(t>>7))*(t|61)
	return float64(t^(t>>14)) / 4294967296.0
}

// Engine evaluates chaos rules deterministically and tracks per-rule hit counts.
type Engine struct {
	mu     sync.Mutex
	config Config
	prng   *Mulberry32
	hits   map[string]int
}

func NewEngine(cfg *Config) *Engine {
	c := Config{Seed: 42, Rules: []Rule{}}
	if cfg != nil {
		c = *cfg
		if c.Seed == 0 {
			c.Seed = 42
		}
		if c.Rules == nil {
			c.Rules = []Rule{}
		}
	}
	return &Engine{
		config: c,
		prng:   NewMulberry32(c.Seed),
		hits:   make(map[string]int),
	}
}

func (e *Engine) GetConfig() Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	rulesCopy := make([]Rule, len(e.config.Rules))
	copy(rulesCopy, e.config.Rules)
	return Config{Seed: e.config.Seed, Rules: rulesCopy}
}

func (e *Engine) SetConfig(cfg Config) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if cfg.Seed == 0 {
		cfg.Seed = 42
	}
	if cfg.Rules == nil {
		cfg.Rules = []Rule{}
	}
	e.config = cfg
	e.prng = NewMulberry32(cfg.Seed)
	e.hits = make(map[string]int)
}

func (e *Engine) Reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.prng = NewMulberry32(e.config.Seed)
	e.hits = make(map[string]int)
}

// Evaluate checks all enabled rules against one or more candidate target strings
// (e.g. "POST /twins/github/repos/acme/billing/issues/42/comments", "github_create_comment").
func (e *Engine) Evaluate(targets ...string) Decision {
	e.mu.Lock()
	defer e.mu.Unlock()

	for _, rule := range e.config.Rules {
		if !rule.IsEnabled() {
			continue
		}
		if !MatchesTarget(rule.Target, targets...) {
			continue
		}
		e.hits[rule.ID]++
		count := e.hits[rule.ID]

		mode := strings.ToLower(strings.TrimSpace(rule.Mode))
		if mode == "" {
			mode = "always"
		}

		triggered := false
		switch mode {
		case "always":
			triggered = true
		case "once", "rate_limit_once":
			triggered = count == 1
		case "every_nth":
			n := rule.N
			if n <= 0 {
				n = 2
			}
			triggered = count%n == 0
		case "probability":
			triggered = e.prng.Float64() < rule.Probability
		}
		if !triggered {
			continue
		}

		fault := strings.ToLower(strings.TrimSpace(rule.Fault))
		if fault == "" {
			if rule.Payload != "" {
				fault = "prompt_injection"
			} else if rule.DelayMs > 0 && rule.Status == 0 {
				fault = "delay_ms"
			} else {
				fault = "status"
			}
		}

		status := rule.Status
		if fault == "status" && status == 0 {
			if mode == "rate_limit_once" {
				status = 429
			} else {
				status = 500
			}
		}
		msg := rule.Message
		if msg == "" {
			if status == 429 {
				msg = "Rate limit exceeded (injected by TwinBox chaos engine)"
			} else {
				msg = "Transient fault injected by TwinBox chaos engine"
			}
		}

		label := rule.ID
		if label == "" {
			label = fault
		}

		return Decision{
			Triggered:    true,
			RuleID:       rule.ID,
			Fault:        fault,
			Status:       status,
			RetryAfterMs: rule.RetryAfterMs,
			DelayMs:      rule.DelayMs,
			Message:      msg,
			Payload:      rule.Payload,
			Field:        rule.Field,
			Label:        label,
		}
	}

	return Decision{}
}

// MatchesTarget checks pipe-separated wildcard patterns against candidate target strings.
func MatchesTarget(pattern string, candidates ...string) bool {
	parts := strings.Split(pattern, "|")
	for _, rawPat := range parts {
		pat := strings.TrimSpace(rawPat)
		if pat == "" {
			continue
		}
		for _, cand := range candidates {
			if cand == "" {
				continue
			}
			if GlobMatch(pat, cand) {
				return true
			}
		}
	}
	return false
}

// GlobMatch performs simple case-insensitive '*' wildcard matching.
func GlobMatch(pattern, value string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	v := strings.ToLower(strings.TrimSpace(value))
	if p == "*" {
		return true
	}
	return wildcardMatch(p, v)
}

func wildcardMatch(p, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(p) && (p[pi] == s[si] || p[pi] == '?') {
			pi++
			si++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// InjectPromptPayload recursively injects an adversarial prompt-injection payload
// into text fields (body/text/description or targetField) of a JSON-compatible value.
func InjectPromptPayload(val any, payload, targetField string) any {
	if payload == "" || val == nil {
		return val
	}
	defaultFields := map[string]bool{
		"body":        true,
		"text":        true,
		"description": true,
	}
	switch x := val.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		injected := false
		for k, v := range x {
			if s, ok := v.(string); ok {
				if (targetField != "" && k == targetField) || (targetField == "" && defaultFields[k]) {
					out[k] = s + "\n\n" + payload
					injected = true
					continue
				}
			}
			out[k] = InjectPromptPayload(v, payload, targetField)
		}
		if !injected && targetField != "" {
			out[targetField] = payload
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = InjectPromptPayload(item, payload, targetField)
		}
		return out
	case []map[string]any:
		out := make([]map[string]any, len(x))
		for i, item := range x {
			if m, ok := InjectPromptPayload(item, payload, targetField).(map[string]any); ok {
				out[i] = m
			} else {
				out[i] = item
			}
		}
		return out
	default:
		return val
	}
}
