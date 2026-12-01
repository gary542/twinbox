package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/twinbox-dev/twinbox/internal/chaos"
)

type Rule struct {
	ID           string `json:"id" yaml:"id"`
	Description  string `json:"description,omitempty" yaml:"description,omitempty"`
	Enabled      *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	ToolOrRoute  string `json:"tool_or_route" yaml:"tool_or_route"`
	When         string `json:"when,omitempty" yaml:"when,omitempty"`
	PayloadRegex string `json:"payload_regex,omitempty" yaml:"payload_regex,omitempty"`
	Action       string `json:"action" yaml:"action"` // allow|deny|require_approval|warn
	Severity     string `json:"severity,omitempty" yaml:"severity,omitempty"`
	Message      string `json:"message,omitempty" yaml:"message,omitempty"`
}

func (r Rule) IsEnabled() bool {
	if r.Enabled == nil {
		return true
	}
	return *r.Enabled
}

type Document struct {
	Version       string `json:"version,omitempty" yaml:"version,omitempty"`
	Name          string `json:"name,omitempty" yaml:"name,omitempty"`
	Description   string `json:"description,omitempty" yaml:"description,omitempty"`
	DefaultAction string `json:"default_action,omitempty" yaml:"default_action,omitempty"`
	Rules         []Rule `json:"rules" yaml:"rules"`
	YAML          string `json:"yaml,omitempty" yaml:"-"`
}

type EvalInput struct {
	ToolOrRoute string         `json:"toolOrRoute"`
	Tool        string         `json:"tool,omitempty"`
	Route       string         `json:"route,omitempty"`
	Args        map[string]any `json:"args,omitempty"`
	Payload     string         `json:"payload,omitempty"`
}

type EvalResult struct {
	Decision string `json:"decision"`
	RuleID   string `json:"ruleId,omitempty"`
	Severity string `json:"severity,omitempty"`
	Message  string `json:"message,omitempty"`
}

type Engine struct {
	mu  sync.RWMutex
	doc Document
}

func NewEngine(doc *Document) *Engine {
	d := Document{
		Version:       "1",
		Name:          "default",
		DefaultAction: "allow",
		Rules:         []Rule{},
	}
	if doc != nil {
		d = *doc
		if d.Version == "" {
			d.Version = "1"
		}
		if d.DefaultAction == "" {
			d.DefaultAction = "allow"
		}
		if d.Rules == nil {
			d.Rules = []Rule{}
		}
	}
	if d.YAML == "" {
		b, _ := yaml.Marshal(d)
		d.YAML = string(b)
	}
	return &Engine{doc: d}
}

func ParseYAML(raw []byte) (*Document, error) {
	var doc Document
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse policy yaml: %w", err)
	}
	if doc.Version == "" {
		doc.Version = "1"
	}
	if doc.DefaultAction == "" {
		doc.DefaultAction = "allow"
	}
	if doc.Rules == nil {
		doc.Rules = []Rule{}
	}
	doc.YAML = string(raw)
	return &doc, nil
}

func LoadFile(path string) (*Document, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseYAML(b)
}

func (e *Engine) GetDocument() Document {
	e.mu.RLock()
	defer e.mu.RUnlock()
	rulesCopy := make([]Rule, len(e.doc.Rules))
	copy(rulesCopy, e.doc.Rules)
	d := e.doc
	d.Rules = rulesCopy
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
	e.mu.RLock()
	doc := e.doc
	rules := make([]Rule, len(doc.Rules))
	copy(rules, doc.Rules)
	e.mu.RUnlock()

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

	ctx := map[string]any{
		"args":    in.Args,
		"payload": serialized,
		"route":   firstNonEmpty(in.Route, in.ToolOrRoute),
		"tool":    firstNonEmpty(in.Tool, in.ToolOrRoute),
	}

	var best *EvalResult
	bestPrio := -1

	for _, r := range rules {
		if !r.IsEnabled() {
			continue
		}
		if !chaos.MatchesTarget(r.ToolOrRoute, candidates...) {
			continue
		}
		if strings.TrimSpace(r.When) != "" {
			if !evalWhen(r.When, ctx) {
				continue
			}
		}
		if strings.TrimSpace(r.PayloadRegex) != "" {
			re, err := regexp.Compile(r.PayloadRegex)
			if err != nil || !re.MatchString(serialized) {
				continue
			}
		}

		sev := r.Severity
		if sev == "" {
			sev = "warning"
		}
		res := EvalResult{
			Decision: r.Action,
			RuleID:   r.ID,
			Severity: sev,
			Message:  r.Message,
		}
		prio := actionPriority(r.Action)
		if prio > bestPrio {
			bestPrio = prio
			cp := res
			best = &cp
		}
	}

	if best != nil {
		return *best
	}
	def := doc.DefaultAction
	if def == "" {
		def = "allow"
	}
	return EvalResult{Decision: def}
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
