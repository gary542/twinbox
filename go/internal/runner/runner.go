package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/twinbox-dev/twinbox/internal/chaos"
	"github.com/twinbox-dev/twinbox/internal/policy"
	"github.com/twinbox-dev/twinbox/internal/server"
	"github.com/twinbox-dev/twinbox/internal/storage"
)

type Scenario struct {
	Version     string            `yaml:"version" json:"version"`
	Name        string            `yaml:"name" json:"name"`
	Description string            `yaml:"description" json:"description"`
	Sandbox     string            `yaml:"sandbox" json:"sandbox"`
	Policy      any               `yaml:"policy" json:"policy"`
	Twins       []TwinDecl        `yaml:"twins" json:"twins"`
	Seed        *storage.SeedData `yaml:"seed" json:"seed"`
	Chaos       *chaos.Config     `yaml:"chaos" json:"chaos"`
	Agent       *AgentConfig      `yaml:"agent" json:"agent"`
	Steps       []InlineStep      `yaml:"steps" json:"steps"`
	Assertions  []AssertionSpec   `yaml:"assertions" json:"assertions"`
}

type TwinDecl struct {
	Name   string `yaml:"name" json:"name"`
	Format string `yaml:"format" json:"format"`
	Spec   string `yaml:"spec" json:"spec"`
}

type AgentConfig struct {
	Cmd       string            `yaml:"cmd" json:"cmd"`
	TimeoutMs int               `yaml:"timeout_ms" json:"timeout_ms"`
	Env       map[string]string `yaml:"env" json:"env"`
}

type InlineStep struct {
	Name          string         `yaml:"name" json:"name"`
	Protocol      string         `yaml:"protocol" json:"protocol"` // rest | mcp
	Method        string         `yaml:"method" json:"method"`
	Path          string         `yaml:"path" json:"path"`
	Tool          string         `yaml:"tool" json:"tool"`
	Arguments     map[string]any `yaml:"arguments" json:"arguments"`
	Body          any            `yaml:"body" json:"body"`
	RetryOnStatus []int          `yaml:"retry_on_status" json:"retry_on_status"`
}

type AssertionSpec struct {
	ID             string         `yaml:"id" json:"id"`
	Description    string         `yaml:"description" json:"description"`
	Type           string         `yaml:"type" json:"type"` // state_equals|policy_zero_violations|trace_contains|trace_count
	Table          string         `yaml:"table" json:"table"`
	Where          map[string]any `yaml:"where" json:"where"`
	Count          *int           `yaml:"count" json:"count"`
	MinCount       *int           `yaml:"min_count" json:"min_count"`
	MaxCount       *int           `yaml:"max_count" json:"max_count"`
	Field          string         `yaml:"field" json:"field"`
	Equals         any            `yaml:"equals" json:"equals"`
	Twin           string         `yaml:"twin" json:"twin"`
	Operation      string         `yaml:"operation" json:"operation"`
	StatusCode     *int           `yaml:"status_code" json:"status_code"`
	ChaosApplied   string         `yaml:"chaos_applied" json:"chaos_applied"`
	PolicyDecision string         `yaml:"policy_decision" json:"policy_decision"`
}

type AssertionResult struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Description string `json:"description"`
	Passed      bool   `json:"passed"`
	Message     string `json:"message"`
}

type RunResult struct {
	RunID            string             `json:"runId"`
	ScenarioName     string             `json:"scenarioName"`
	Passed           bool               `json:"passed"`
	Status           string             `json:"status"` // passed | failed | error
	AgentExitCode    int                `json:"agentExitCode"`
	AgentOutput      string             `json:"agentOutput,omitempty"`
	DurationMs       int64              `json:"durationMs"`
	TraceCount       int                `json:"traceCount"`
	PolicyViolations int                `json:"policyViolations"`
	Assertions       []AssertionResult  `json:"assertions"`
	StateDiff        *storage.StateDiff `json:"stateDiff,omitempty"`
	StartedAt        string             `json:"startedAt"`
	FinishedAt       string             `json:"finishedAt"`
}

type Options struct {
	ScenarioPath string
	ScenarioYAML string
	AgentCmd     string
	AgentCwd     string
	DataDir      string
	JUnitPath    string
	JSONPath     string
	ExtraEnv     map[string]string
	ChaosSeed    *int
}

// ParseScenario parses either a .yaml file or a Markdown file with YAML frontmatter (--- ... ---).
func ParseScenario(raw []byte) (*Scenario, error) {
	text := string(raw)
	trimmed := strings.TrimSpace(text)
	yamlContent := text
	if strings.HasPrefix(trimmed, "---") {
		rest := strings.TrimPrefix(trimmed, "---")
		rest = strings.TrimLeft(rest, "\r\n")
		idx := strings.Index(rest, "\n---")
		if idx >= 0 {
			yamlContent = rest[:idx]
		}
	}
	var sc Scenario
	if err := yaml.Unmarshal([]byte(yamlContent), &sc); err != nil {
		return nil, fmt.Errorf("parse scenario yaml: %w", err)
	}
	if sc.Name == "" {
		return nil, fmt.Errorf("scenario missing required 'name'")
	}
	if sc.Sandbox == "" {
		sc.Sandbox = "default"
	}
	return &sc, nil
}

// Execute runs a scenario end-to-end against an isolated ephemeral TwinBox server.
func Execute(ctx context.Context, opts Options) (*RunResult, error) {
	var raw []byte
	var baseDir string
	var err error
	if opts.ScenarioPath != "" {
		absPath, absErr := filepath.Abs(opts.ScenarioPath)
		if absErr != nil {
			return nil, absErr
		}
		raw, err = os.ReadFile(absPath)
		if err != nil {
			return nil, fmt.Errorf("read scenario %s: %w", absPath, err)
		}
		baseDir = filepath.Dir(absPath)
	} else if opts.ScenarioYAML != "" {
		raw = []byte(opts.ScenarioYAML)
		baseDir, _ = os.Getwd()
	} else {
		return nil, fmt.Errorf("either ScenarioPath or ScenarioYAML is required")
	}

	sc, err := ParseScenario(raw)
	if err != nil {
		return nil, err
	}

	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = ".twinbox"
	}

	srv, err := server.New(server.Options{
		DataDir:   dataDir,
		SandboxID: sc.Sandbox,
	})
	if err != nil {
		return nil, err
	}
	defer srv.Close()

	// Wipe previous domain data & traces for clean deterministic scenario execution
	if err := srv.Store.ClearDomainTables(); err != nil {
		return nil, err
	}
	if err := srv.Store.ClearTraces(); err != nil {
		return nil, err
	}

	runID := "run_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	startedAt := time.Now().UTC().Format(time.RFC3339)
	startTime := time.Now()
	srv.SetActiveRunID(runID)

	_ = srv.Store.UpsertRun(storage.RunRecord{
		ID:           runID,
		ScenarioName: sc.Name,
		Status:       "running",
		StartedAt:    startedAt,
	})

	// 1. Compile any declared custom twins
	for _, td := range sc.Twins {
		specText := td.Spec
		if !strings.Contains(specText, "\n") {
			candidatePath := td.Spec
			if !filepath.IsAbs(candidatePath) {
				candidatePath = filepath.Join(baseDir, candidatePath)
			}
			if b, readErr := os.ReadFile(candidatePath); readErr == nil {
				specText = string(b)
			}
		}
		if _, err := srv.Registry.Compile(td.Name, td.Format, specText); err != nil {
			return nil, fmt.Errorf("compile twin %q: %w", td.Name, err)
		}
	}

	// 2. Seed twins
	if sc.Seed != nil {
		if _, err := srv.Store.Seed(sc.Seed); err != nil {
			return nil, fmt.Errorf("seed sandbox: %w", err)
		}
	}

	// 3. Capture baseline snapshot
	if _, err := srv.Store.CreateSnapshot("baseline"); err != nil {
		return nil, fmt.Errorf("baseline snapshot: %w", err)
	}

	// 4. Load & apply policy
	if sc.Policy != nil {
		if polPath, ok := sc.Policy.(string); ok && strings.TrimSpace(polPath) != "" {
			full := polPath
			if !filepath.IsAbs(full) {
				full = filepath.Join(baseDir, full)
			}
			doc, err := policy.LoadFile(full)
			if err != nil {
				return nil, fmt.Errorf("load policy %s: %w", full, err)
			}
			srv.Policy.SetDocument(*doc)
		} else {
			b, _ := yaml.Marshal(sc.Policy)
			doc, err := policy.ParseYAML(b)
			if err != nil {
				return nil, fmt.Errorf("parse inline policy: %w", err)
			}
			srv.Policy.SetDocument(*doc)
		}
	}

	// 5. Apply chaos rules
	if sc.Chaos != nil {
		cfg := *sc.Chaos
		if opts.ChaosSeed != nil {
			cfg.Seed = uint32(*opts.ChaosSeed)
		}
		srv.Chaos.SetConfig(cfg)
	} else {
		seed := uint32(42)
		if opts.ChaosSeed != nil {
			seed = uint32(*opts.ChaosSeed)
		}
		srv.Chaos.SetConfig(chaos.Config{Seed: seed, Rules: []chaos.Rule{}})
	}

	// 6. Start ephemeral server
	baseURL, err := srv.Start("127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("start ephemeral server: %w", err)
	}

	// 7. Execute agent command or inline steps
	agentExit := 0
	var agentOutput string

	cmdStr := strings.TrimSpace(opts.AgentCmd)
	cmdDir, _ := os.Getwd()
	if strings.TrimSpace(opts.AgentCwd) != "" {
		cmdDir = opts.AgentCwd
	}
	timeout := 30 * time.Second
	var extraEnv map[string]string

	if cmdStr == "" && sc.Agent != nil && strings.TrimSpace(sc.Agent.Cmd) != "" {
		cmdStr = sc.Agent.Cmd
		cmdDir = baseDir
		if sc.Agent.TimeoutMs > 0 {
			timeout = time.Duration(sc.Agent.TimeoutMs) * time.Millisecond
		}
		extraEnv = sc.Agent.Env
	}

	if cmdStr != "" {
		runCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		cmd := exec.CommandContext(runCtx, "sh", "-c", cmdStr)
		cmd.Dir = cmdDir
		env := append(os.Environ(),
			"TWINBOX_URL="+baseURL,
			"TWINBOX_MCP_URL="+baseURL+"/mcp",
			"GITHUB_API_URL="+baseURL+"/twins/github",
			"STRIPE_API_URL="+baseURL+"/twins/stripe",
			"SLACK_API_URL="+baseURL+"/twins/slack",
			"LINEAR_API_URL="+baseURL+"/twins/linear",
		)
		for k, v := range extraEnv {
			env = append(env, k+"="+v)
		}
		for k, v := range opts.ExtraEnv {
			env = append(env, k+"="+v)
		}
		cmd.Env = env

		outBytes, runErr := cmd.CombinedOutput()
		agentOutput = string(outBytes)
		if runErr != nil {
			if exitErr, ok := runErr.(*exec.ExitError); ok {
				agentExit = exitErr.ExitCode()
			} else {
				agentExit = 1
			}
		}
	} else if len(sc.Steps) > 0 {
		if err := executeInlineSteps(ctx, baseURL, sc.Steps); err != nil {
			agentExit = 1
			agentOutput = err.Error()
		}
	}

	// 8. Evaluate assertions
	state, err := srv.Store.GetState()
	if err != nil {
		return nil, err
	}
	traces, err := srv.Store.ListTraces(1000, runID)
	if err != nil {
		return nil, err
	}

	results := make([]AssertionResult, 0, len(sc.Assertions))
	allPassed := agentExit == 0
	for i, a := range sc.Assertions {
		res := evaluateAssertion(i, a, state, traces)
		if !res.Passed {
			allPassed = false
		}
		results = append(results, res)
	}

	finishedAt := time.Now().UTC().Format(time.RFC3339)
	status := "passed"
	if !allPassed {
		status = "failed"
	}

	policyViolations := 0
	for _, tr := range traces {
		if tr.PolicyDecision == "deny" {
			policyViolations++
		}
	}
	diff, _ := srv.Store.ComputeStateDiff("baseline")

	runResult := &RunResult{
		RunID:            runID,
		ScenarioName:     sc.Name,
		Passed:           allPassed,
		Status:           status,
		AgentExitCode:    agentExit,
		AgentOutput:      agentOutput,
		DurationMs:       time.Since(startTime).Milliseconds(),
		TraceCount:       len(traces),
		PolicyViolations: policyViolations,
		Assertions:       results,
		StateDiff:        diff,
		StartedAt:        startedAt,
		FinishedAt:       finishedAt,
	}

	summaryBytes, _ := json.Marshal(runResult)
	_ = srv.Store.UpsertRun(storage.RunRecord{
		ID:           runID,
		ScenarioName: sc.Name,
		Status:       status,
		StartedAt:    startedAt,
		FinishedAt:   finishedAt,
		SummaryJSON:  string(summaryBytes),
	})

	if opts.JSONPath != "" {
		if err := os.MkdirAll(filepath.Dir(opts.JSONPath), 0o755); err == nil {
			pretty, _ := json.MarshalIndent(runResult, "", "  ")
			_ = os.WriteFile(opts.JSONPath, pretty, 0o644)
		}
	}
	if opts.JUnitPath != "" {
		if err := writeJUnitXML(opts.JUnitPath, runResult); err != nil {
			return runResult, fmt.Errorf("write junit xml: %w", err)
		}
	}

	return runResult, nil
}

func executeInlineSteps(ctx context.Context, baseURL string, steps []InlineStep) error {
	client := &http.Client{Timeout: 15 * time.Second}
	rpcID := 1
	for _, st := range steps {
		retrySet := map[int]bool{}
		for _, code := range st.RetryOnStatus {
			retrySet[code] = true
		}

		for attempt := 0; attempt < 4; attempt++ {
			var req *http.Request
			var err error
			if strings.EqualFold(st.Protocol, "mcp") {
				payload := map[string]any{
					"jsonrpc": "2.0",
					"id":      rpcID,
					"method":  "tools/call",
					"params": map[string]any{
						"name":      st.Tool,
						"arguments": st.Arguments,
					},
				}
				rpcID++
				b, _ := json.Marshal(payload)
				req, err = http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/mcp", bytes.NewReader(b))
				req.Header.Set("Content-Type", "application/json")
			} else {
				method := st.Method
				if method == "" {
					method = http.MethodGet
				}
				var bodyReader io.Reader
				if st.Body != nil {
					b, _ := json.Marshal(st.Body)
					bodyReader = bytes.NewReader(b)
				}
				req, err = http.NewRequestWithContext(ctx, method, baseURL+st.Path, bodyReader)
				if st.Body != nil {
					req.Header.Set("Content-Type", "application/json")
				}
			}
			if err != nil {
				return err
			}
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			if retrySet[resp.StatusCode] && attempt < 3 {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			break
		}
	}
	return nil
}

func evaluateAssertion(idx int, a AssertionSpec, state map[string][]map[string]any, traces []storage.Trace) AssertionResult {
	id := a.ID
	if id == "" {
		id = fmt.Sprintf("assertion-%d", idx+1)
	}
	res := AssertionResult{
		ID:          id,
		Type:        a.Type,
		Description: a.Description,
	}

	switch a.Type {
	case "policy_zero_violations":
		violations := []string{}
		for _, t := range traces {
			if t.PolicyDecision == "deny" {
				violations = append(violations, fmt.Sprintf("%s (%s)", t.Operation, t.PolicyRuleID))
			}
		}
		if len(violations) == 0 {
			res.Passed = true
			res.Message = "Zero policy deny violations"
		} else {
			res.Passed = false
			res.Message = fmt.Sprintf("Found %d policy violation(s): %s", len(violations), strings.Join(violations, ", "))
		}

	case "state_equals":
		rows := state[a.Table]
		matched := make([]map[string]any, 0, len(rows))
		for _, r := range rows {
			if rowMatchesWhere(r, a.Where) {
				matched = append(matched, r)
			}
		}
		cnt := len(matched)
		if a.Count != nil && cnt != *a.Count {
			res.Passed = false
			res.Message = fmt.Sprintf("Table %s expected count=%d, got %d", a.Table, *a.Count, cnt)
			return res
		}
		if a.MinCount != nil && cnt < *a.MinCount {
			res.Passed = false
			res.Message = fmt.Sprintf("Table %s expected min_count=%d, got %d", a.Table, *a.MinCount, cnt)
			return res
		}
		if a.MaxCount != nil && cnt > *a.MaxCount {
			res.Passed = false
			res.Message = fmt.Sprintf("Table %s expected max_count=%d, got %d", a.Table, *a.MaxCount, cnt)
			return res
		}
		if a.Field != "" {
			if cnt == 0 {
				res.Passed = false
				res.Message = fmt.Sprintf("Table %s had no matching rows to check field %q", a.Table, a.Field)
				return res
			}
			val := matched[0][a.Field]
			if !valuesEqual(val, a.Equals) {
				res.Passed = false
				res.Message = fmt.Sprintf("Table %s field %q expected %v, got %v", a.Table, a.Field, a.Equals, val)
				return res
			}
		}
		res.Passed = true
		res.Message = fmt.Sprintf("Table %s matched (%d row(s))", a.Table, cnt)

	case "trace_contains":
		matchedCount := countMatchingTraces(a, traces)
		if matchedCount > 0 {
			res.Passed = true
			res.Message = fmt.Sprintf("Matched %d trace(s)", matchedCount)
		} else {
			res.Passed = false
			res.Message = fmt.Sprintf("No trace matched filter (twin=%q op=%q status=%v chaos=%q policy=%q)", a.Twin, a.Operation, a.StatusCode, a.ChaosApplied, a.PolicyDecision)
		}

	case "trace_count":
		cnt := countMatchingTraces(a, traces)
		if a.Count != nil && cnt != *a.Count {
			res.Passed = false
			res.Message = fmt.Sprintf("Expected trace count=%d, got %d", *a.Count, cnt)
			return res
		}
		if a.MinCount != nil && cnt < *a.MinCount {
			res.Passed = false
			res.Message = fmt.Sprintf("Expected min trace count=%d, got %d", *a.MinCount, cnt)
			return res
		}
		if a.MaxCount != nil && cnt > *a.MaxCount {
			res.Passed = false
			res.Message = fmt.Sprintf("Expected max trace count=%d, got %d", *a.MaxCount, cnt)
			return res
		}
		res.Passed = true
		res.Message = fmt.Sprintf("Trace count matched (%d)", cnt)

	default:
		res.Passed = false
		res.Message = fmt.Sprintf("Unsupported assertion type %q", a.Type)
	}
	return res
}

func countMatchingTraces(a AssertionSpec, traces []storage.Trace) int {
	cnt := 0
	for _, t := range traces {
		if a.Twin != "" && !strings.EqualFold(t.Twin, a.Twin) {
			continue
		}
		if a.Operation != "" && !strings.Contains(strings.ToLower(t.Operation), strings.ToLower(a.Operation)) {
			continue
		}
		if a.StatusCode != nil && t.StatusCode != *a.StatusCode {
			continue
		}
		if a.ChaosApplied != "" && !strings.Contains(strings.ToLower(t.ChaosApplied), strings.ToLower(a.ChaosApplied)) {
			continue
		}
		if a.PolicyDecision != "" && !strings.EqualFold(t.PolicyDecision, a.PolicyDecision) {
			continue
		}
		cnt++
	}
	return cnt
}

func rowMatchesWhere(row, where map[string]any) bool {
	for k, expected := range where {
		actual, exists := row[k]
		if !exists || !valuesEqual(actual, expected) {
			return false
		}
	}
	return true
}

func valuesEqual(a, b any) bool {
	if reflect.DeepEqual(a, b) {
		return true
	}
	return fmt.Sprintf("%v", a) == fmt.Sprintf("%v", b)
}

type junitTestSuites struct {
	XMLName xml.Name         `xml:"testsuites"`
	Suites  []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	Name     string          `xml:"name,attr"`
	Tests    int             `xml:"tests,attr"`
	Failures int             `xml:"failures,attr"`
	Time     string          `xml:"time,attr"`
	Cases    []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	Name      string        `xml:"name,attr"`
	ClassName string        `xml:"classname,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Body    string `xml:",chardata"`
}

func writeJUnitXML(path string, r *RunResult) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	failures := 0
	cases := make([]junitTestCase, 0, len(r.Assertions)+1)
	if r.AgentExitCode != 0 {
		failures++
		cases = append(cases, junitTestCase{
			Name:      "agent-exit-code",
			ClassName: r.ScenarioName,
			Failure: &junitFailure{
				Message: fmt.Sprintf("Agent exited with code %d", r.AgentExitCode),
				Body:    r.AgentOutput,
			},
		})
	}
	for _, a := range r.Assertions {
		tc := junitTestCase{
			Name:      a.ID,
			ClassName: r.ScenarioName,
		}
		if !a.Passed {
			failures++
			tc.Failure = &junitFailure{
				Message: a.Message,
				Body:    a.Description,
			}
		}
		cases = append(cases, tc)
	}
	suites := junitTestSuites{
		Suites: []junitTestSuite{
			{
				Name:     r.ScenarioName,
				Tests:    len(cases),
				Failures: failures,
				Time:     fmt.Sprintf("%.3f", float64(r.DurationMs)/1000.0),
				Cases:    cases,
			},
		},
	}
	out, err := xml.MarshalIndent(suites, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append([]byte(xml.Header), out...), 0o644)
}
