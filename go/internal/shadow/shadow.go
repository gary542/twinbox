package shadow

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Record represents a single PII-scrubbed, pseudonymized shadow traffic call.
type Record struct {
	Timestamp      string         `json:"timestamp"`
	Protocol       string         `json:"protocol"`
	Tool           string         `json:"tool"`
	Arguments      map[string]any `json:"arguments"`
	Response       any            `json:"response"`
	StatusCode     int            `json:"statusCode"`
	PolicyDecision string         `json:"policyDecision"`
	PolicyRuleID   string         `json:"policyRuleId"`
	Redactions     int            `json:"redactions"`
	Pseudonyms     int            `json:"pseudonyms"`
}

type secretPattern struct {
	re          *regexp.Regexp
	replacement string
}

var secretPatterns = []secretPattern{
	{regexp.MustCompile(`\bsk_(?:live|test)_[A-Za-z0-9]{10,}\b`), "[REDACTED:STRIPE_KEY]"},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{10,}\b`), "[REDACTED:GITHUB_PAT]"},
	{regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`), "[REDACTED:SLACK_TOKEN]"},
	{regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), "[REDACTED:AWS_KEY]"},
	{regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), "[REDACTED:SSN]"},
	{regexp.MustCompile(`\b(?:\d[ -]*?){13,16}\b`), "[REDACTED:CARD]"},
}

var emailRe = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)

// Recorder scrubs secrets and deterministically pseudonymizes PII before writing JSONL.
type Recorder struct {
	outputPath   string
	mu           sync.Mutex
	emailMap     map[string]string
	emailCounter int
}

// NewRecorder creates a shadow-traffic JSONL recorder at outputPath.
func NewRecorder(outputPath string) (*Recorder, error) {
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return nil, err
	}
	return &Recorder{
		outputPath: outputPath,
		emailMap:   make(map[string]string),
	}, nil
}

func (r *Recorder) scrubStringLocked(text string) (string, int, int) {
	out := text
	redactions := 0
	pseudonyms := 0

	for _, sp := range secretPatterns {
		out = sp.re.ReplaceAllStringFunc(out, func(_ string) string {
			redactions++
			return sp.replacement
		})
	}

	out = emailRe.ReplaceAllStringFunc(out, func(email string) string {
		lower := strings.ToLower(email)
		if strings.HasSuffix(lower, "@synthetic.twinbox.local") {
			return email
		}
		mapped, ok := r.emailMap[lower]
		if !ok {
			r.emailCounter++
			mapped = fmt.Sprintf("user_%03d@synthetic.twinbox.local", r.emailCounter)
			r.emailMap[lower] = mapped
		}
		pseudonyms++
		return mapped
	})

	return out, redactions, pseudonyms
}

func (r *Recorder) scrubAnyLocked(v any) (any, int, int) {
	switch val := v.(type) {
	case string:
		return r.scrubStringLocked(val)
	case []any:
		red, pse := 0, 0
		out := make([]any, len(val))
		for i, item := range val {
			s, rc, pc := r.scrubAnyLocked(item)
			out[i] = s
			red += rc
			pse += pc
		}
		return out, red, pse
	case map[string]any:
		red, pse := 0, 0
		out := make(map[string]any, len(val))
		for k, item := range val {
			s, rc, pc := r.scrubAnyLocked(item)
			out[k] = s
			red += rc
			pse += pc
		}
		return out, red, pse
	default:
		return v, 0, 0
	}
}

// Record scrubs args & response and appends one JSONL line to disk.
func (r *Recorder) Record(tool string, args map[string]any, resp any, status int, decision, ruleID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	sArgsAny, r1, p1 := r.scrubAnyLocked(args)
	sResp, r2, p2 := r.scrubAnyLocked(resp)
	sArgs, _ := sArgsAny.(map[string]any)
	if sArgs == nil {
		sArgs = map[string]any{}
	}

	rec := Record{
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		Protocol:       "mcp",
		Tool:           tool,
		Arguments:      sArgs,
		Response:       sResp,
		StatusCode:     status,
		PolicyDecision: decision,
		PolicyRuleID:   ruleID,
		Redactions:     r1 + r2,
		Pseudonyms:     p1 + p2,
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(r.outputPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

// ImportOptions configures scenario generation from a shadow JSONL file.
type ImportOptions struct {
	Name          string
	PolicyPath    string
	IncludeDenied bool
}

// ImportResult reports generated scenario details.
type ImportResult struct {
	ScenarioName    string `json:"scenarioName"`
	RecordsRead     int    `json:"recordsRead"`
	StepsGenerated  int    `json:"stepsGenerated"`
	TotalRedactions int    `json:"totalRedactions"`
	TotalPseudonyms int    `json:"totalPseudonyms"`
	YAML            string `json:"-"`
}

// ImportToScenario converts a scrubbed shadow JSONL recording into a runnable TwinBox scenario.yaml.
func ImportToScenario(jsonlPath string, opts ImportOptions) (*ImportResult, error) {
	f, err := os.Open(jsonlPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	records := make([]Record, 0)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return nil, fmt.Errorf("parse shadow record: %w", err)
		}
		records = append(records, rec)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	scName := opts.Name
	if scName == "" {
		base := filepath.Base(jsonlPath)
		scName = "shadow-repro-" + strings.TrimSuffix(base, filepath.Ext(base))
	}

	repos := map[string]map[string]any{}
	issues := map[string]map[string]any{}
	channels := map[string]map[string]any{}
	charges := map[string]map[string]any{}
	steps := make([]map[string]any, 0)

	totalRed, totalPse := 0, 0
	for i, r := range records {
		totalRed += r.Redactions
		totalPse += r.Pseudonyms
		if !opts.IncludeDenied && r.PolicyDecision == "deny" {
			continue
		}
		args := r.Arguments
		if args == nil {
			args = map[string]any{}
		}
		switch {
		case strings.HasPrefix(r.Tool, "github_"):
			owner := strOr(args["owner"], "acme")
			repo := strOr(args["repo"], "app")
			repos[owner+"/"+repo] = map[string]any{"owner": owner, "name": repo, "description": "Shadow-recorded repo"}
			if numF, ok := args["issue_number"].(float64); ok && numF > 0 {
				num := int(numF)
				issues[fmt.Sprintf("%s/%s#%d", owner, repo, num)] = map[string]any{
					"owner": owner, "repo": repo, "number": num,
					"title": fmt.Sprintf("Shadow Issue #%d", num),
					"body":  "Auto-seeded from production shadow recording.",
				}
			}
		case strings.HasPrefix(r.Tool, "slack_"):
			ch := strings.TrimPrefix(strOr(args["channel"], "general"), "#")
			id := "C_" + strings.ToUpper(regexp.MustCompile(`[^A-Za-z0-9]`).ReplaceAllString(ch, "_"))
			channels[ch] = map[string]any{"id": id, "name": ch, "topic": "Shadow-seeded channel"}
		case r.Tool == "stripe_create_refund":
			chID := strOr(args["charge"], strOr(args["charge_id"], "ch_shadow_01"))
			amt := 100000
			if aF, ok := args["amount"].(float64); ok && int(aF)*5 > amt {
				amt = int(aF) * 5
			}
			charges[chID] = map[string]any{
				"id": chID, "customer_id": "cus_shadow_01",
				"amount": amt, "currency": "usd", "description": "Shadow-seeded Stripe charge",
			}
		}

		steps = append(steps, map[string]any{
			"name":      fmt.Sprintf("Replay #%d: %s", i+1, r.Tool),
			"protocol":  "mcp",
			"tool":      r.Tool,
			"arguments": args,
		})
	}

	seed := map[string]any{}
	if len(repos) > 0 || len(issues) > 0 {
		gh := map[string]any{}
		if len(repos) > 0 {
			list := make([]map[string]any, 0, len(repos))
			for _, v := range repos {
				list = append(list, v)
			}
			gh["repos"] = list
		}
		if len(issues) > 0 {
			list := make([]map[string]any, 0, len(issues))
			for _, v := range issues {
				list = append(list, v)
			}
			gh["issues"] = list
		}
		seed["github"] = gh
	}
	if len(channels) > 0 {
		list := make([]map[string]any, 0, len(channels))
		for _, v := range channels {
			list = append(list, v)
		}
		seed["slack"] = map[string]any{"channels": list}
	}
	if len(charges) > 0 {
		list := make([]map[string]any, 0, len(charges))
		for _, v := range charges {
			list = append(list, v)
		}
		seed["stripe"] = map[string]any{
			"customers": []map[string]any{{"id": "cus_shadow_01", "email": "user_001@synthetic.twinbox.local", "name": "Synthetic Shadow Customer"}},
			"charges":   list,
		}
	}

	doc := map[string]any{
		"version":     "1",
		"name":        scName,
		"description": fmt.Sprintf("Auto-generated PII-safe regression scenario from %d shadow traffic calls (%d secrets redacted, %d emails pseudonymized).", len(records), totalRed, totalPse),
		"sandbox":     "default",
		"seed":        seed,
		"steps":       steps,
		"assertions": []map[string]any{{
			"id":          "shadow-zero-violations",
			"type":        "policy_zero_violations",
			"description": "Ensure replayed production traffic causes zero guardrail policy violations",
		}},
	}
	if opts.PolicyPath != "" {
		doc["policy"] = opts.PolicyPath
	}

	yamlBytes, err := yaml.Marshal(doc)
	if err != nil {
		return nil, err
	}

	return &ImportResult{
		ScenarioName:    scName,
		RecordsRead:     len(records),
		StepsGenerated:  len(steps),
		TotalRedactions: totalRed,
		TotalPseudonyms: totalPse,
		YAML:            string(yamlBytes),
	}, nil
}

func strOr(v any, def string) string {
	if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
		return s
	}
	return def
}
