package twins

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/twinbox-dev/twinbox/internal/compiler"
	"github.com/twinbox-dev/twinbox/internal/storage"
)

func TestAllFourBuiltinTwinsRESTAndMCP(t *testing.T) {
	st, err := storage.Open(t.TempDir(), "default")
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer st.Close()
	reg := compiler.NewRegistry(st)
	eng := NewEngine(st, reg)

	// GitHub: create issue, comment, PR, merge PR (and verify double-merge blocked)
	res := eng.HandleREST("github", http.MethodPost, "/repos/acme/app/issues", url.Values{}, map[string]any{
		"title": "Crash on login",
		"body":  "Stacktrace attached",
	})
	if res.Status != http.StatusCreated {
		t.Fatalf("github create issue: %+v", res)
	}
	res, ok := eng.CallMCPTool("github_create_comment", map[string]any{
		"owner": "acme", "repo": "app", "issue_number": 1, "body": "Investigating",
	})
	if !ok || res.Status != http.StatusCreated {
		t.Fatalf("github_create_comment: ok=%v res=%+v", ok, res)
	}
	res = eng.HandleREST("github", http.MethodPost, "/repos/acme/app/pulls", url.Values{}, map[string]any{
		"title": "Fix login", "head": "fix/login", "base": "main",
	})
	if res.Status != http.StatusCreated {
		t.Fatalf("github create PR: %+v", res)
	}
	res, ok = eng.CallMCPTool("github_merge_pr", map[string]any{"owner": "acme", "repo": "app", "pull_number": 1})
	if !ok || res.Status != http.StatusOK {
		t.Fatalf("github_merge_pr: ok=%v res=%+v", ok, res)
	}
	res2, _ := eng.CallMCPTool("github_merge_pr", map[string]any{"owner": "acme", "repo": "app", "pull_number": 1})
	if res2.Status != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on double merge, got %d", res2.Status)
	}

	// Slack: create channel, post message by name, read history
	res = eng.HandleREST("slack", http.MethodPost, "/api/conversations.create", url.Values{}, map[string]any{"name": "ops"})
	if res.Status != http.StatusOK {
		t.Fatalf("slack create channel: %+v", res)
	}
	res, ok = eng.CallMCPTool("slack_post_message", map[string]any{"channel": "#ops", "text": "Hello team"})
	if !ok || res.Status != http.StatusOK {
		t.Fatalf("slack_post_message: %+v", res)
	}
	res, ok = eng.CallMCPTool("slack_read_channel", map[string]any{"channel": "ops"})
	if !ok || res.Status != http.StatusOK {
		t.Fatalf("slack_read_channel: %+v", res)
	}

	// Stripe: customer, charge, partial refund, remainder validation
	res = eng.HandleREST("stripe", http.MethodPost, "/v1/customers", url.Values{}, map[string]any{"email": "a@b.com", "name": "Alice"})
	if res.Status != http.StatusCreated {
		t.Fatalf("stripe customer: %+v", res)
	}
	res, _ = eng.CallMCPTool("stripe_create_charge", map[string]any{"amount": 1000, "currency": "usd"})
	if res.Status != http.StatusCreated {
		t.Fatalf("stripe charge: %+v", res)
	}
	chID := res.Body.(map[string]any)["id"].(string)
	res, _ = eng.CallMCPTool("stripe_create_refund", map[string]any{"charge": chID, "amount": 600})
	if res.Status != http.StatusCreated {
		t.Fatalf("stripe partial refund: %+v", res)
	}
	res, _ = eng.CallMCPTool("stripe_create_refund", map[string]any{"charge": chID, "amount": 500})
	if res.Status != http.StatusBadRequest {
		t.Fatalf("expected 400 when refund exceeds remaining 400, got %+v", res)
	}

	// Linear: create via REST, update via MCP, query via GraphQL
	res = eng.HandleREST("linear", http.MethodPost, "/issues", url.Values{}, map[string]any{"team_key": "ENG", "title": "Fix bug"})
	if res.Status != http.StatusCreated {
		t.Fatalf("linear create: %+v", res)
	}
	linID := res.Body.(map[string]any)["id"].(string)
	res, _ = eng.CallMCPTool("linear_update_issue", map[string]any{"id": linID, "state": "Done"})
	if res.Status != http.StatusOK || res.Body.(map[string]any)["state"] != "Done" {
		t.Fatalf("linear update: %+v", res)
	}
	gql := eng.HandleREST("linear", http.MethodPost, "/graphql", url.Values{}, map[string]any{
		"query": "query { issues { nodes { id title } } }",
	})
	if gql.Status != http.StatusOK {
		t.Fatalf("linear graphql: %+v", gql)
	}
}
