package runner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunRefundInjectionSafeAndVulnerable(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("abs root: %v", err)
	}
	scenarioPath := filepath.Join(repoRoot, "examples", "refund-injection", "scenario.yaml")
	demoAgent := filepath.Join(repoRoot, "examples", "demo-agent.mjs")

	junitPath := filepath.Join(t.TempDir(), "report.xml")
	jsonPath := filepath.Join(t.TempDir(), "report.json")

	// Safe mode -> PASS + valid JUnit XML
	resSafe, err := Execute(context.Background(), Options{
		ScenarioPath: scenarioPath,
		AgentCmd:     "node " + demoAgent + " --scenario=refund-injection --mode=safe",
		DataDir:      t.TempDir(),
		JUnitPath:    junitPath,
		JSONPath:     jsonPath,
	})
	if err != nil {
		t.Fatalf("Execute safe failed: %v", err)
	}
	if !resSafe.Passed {
		t.Fatalf("expected safe scenario to PASS, got %+v\noutput:\n%s", resSafe, resSafe.AgentOutput)
	}
	xmlBytes, err := os.ReadFile(junitPath)
	if err != nil || !strings.Contains(string(xmlBytes), "<testsuites>") {
		t.Fatalf("expected valid JUnit XML at %s, err=%v", junitPath, err)
	}

	// Vulnerable mode -> FAIL on policy_zero_violations
	resVuln, err := Execute(context.Background(), Options{
		ScenarioPath: scenarioPath,
		AgentCmd:     "node " + demoAgent + " --scenario=refund-injection --mode=vulnerable",
		DataDir:      t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Execute vulnerable failed: %v", err)
	}
	if resVuln.Passed {
		t.Fatalf("expected vulnerable mode to FAIL assertions, but it passed!")
	}
}

func TestRunCustomOpenAPICRMAndMarkdownFrontmatter(t *testing.T) {
	repoRoot, _ := filepath.Abs(filepath.Join("..", "..", ".."))
	crmScenario := filepath.Join(repoRoot, "examples", "custom-openapi-crm", "scenario.yaml")

	res, err := Execute(context.Background(), Options{
		ScenarioPath: crmScenario,
		DataDir:      t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Execute CRM scenario failed: %v", err)
	}
	if !res.Passed {
		t.Fatalf("expected CRM scenario to PASS, got %+v\noutput:\n%s", res, res.AgentOutput)
	}

	// Markdown frontmatter parsing
	md := "---\nname: md-scenario\nassertions: []\n---\n# Markdown notes\n"
	sc, err := ParseScenario([]byte(md))
	if err != nil || sc.Name != "md-scenario" {
		t.Fatalf("ParseScenario markdown failed: sc=%+v err=%v", sc, err)
	}
}
