package twins

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/twinbox-dev/twinbox/internal/compiler"
	"github.com/twinbox-dev/twinbox/internal/storage"
)

// Result represents the structured output of any twin operation (REST or MCP).
type Result struct {
	Status int
	Body   any
	Err    error
}

// MCPToolDefinition defines an MCP tool exposed via tools/list.
type MCPToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// BuiltinTwinMeta describes one of the 4 built-in stateful twins for Studio /api/v1/twins.
type BuiltinTwinMeta struct {
	Name        string   `json:"name"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Prefix      string   `json:"prefix"`
	Routes      []string `json:"routes"`
	MCPTools    []string `json:"mcpTools"`
}

// Engine executes built-in and compiled custom twin operations against a storage.Store.
type Engine struct {
	Store    *storage.Store
	Registry *compiler.Registry
}

func NewEngine(store *storage.Store, registry *compiler.Registry) *Engine {
	return &Engine{
		Store:    store,
		Registry: registry,
	}
}

// BuiltinCatalog returns metadata for the 4 built-in stateful twins.
func BuiltinCatalog() []BuiltinTwinMeta {
	return []BuiltinTwinMeta{
		{
			Name:        "github",
			Title:       "GitHub",
			Description: "Stateful GitHub repositories, issues, comments, and pull requests.",
			Prefix:      "/twins/github",
			Routes: []string{
				"GET /twins/github/repos/:owner/:repo/issues",
				"POST /twins/github/repos/:owner/:repo/issues",
				"GET /twins/github/repos/:owner/:repo/issues/:number",
				"PATCH /twins/github/repos/:owner/:repo/issues/:number",
				"GET /twins/github/repos/:owner/:repo/issues/:number/comments",
				"POST /twins/github/repos/:owner/:repo/issues/:number/comments",
				"GET /twins/github/repos/:owner/:repo/pulls",
				"POST /twins/github/repos/:owner/:repo/pulls",
				"PUT /twins/github/repos/:owner/:repo/pulls/:number/merge",
			},
			MCPTools: []string{"github_list_issues", "github_create_issue", "github_create_comment", "github_merge_pr"},
		},
		{
			Name:        "slack",
			Title:       "Slack",
			Description: "Stateful Slack channels and messages with Web API compatibility.",
			Prefix:      "/twins/slack",
			Routes: []string{
				"GET /twins/slack/api/conversations.list",
				"POST /twins/slack/api/conversations.create",
				"GET /twins/slack/api/conversations.history",
				"POST /twins/slack/api/chat.postMessage",
			},
			MCPTools: []string{"slack_list_channels", "slack_post_message", "slack_read_channel"},
		},
		{
			Name:        "stripe",
			Title:       "Stripe",
			Description: "Stateful Stripe customers, charges, and validated refunds in integer cents.",
			Prefix:      "/twins/stripe",
			Routes: []string{
				"GET /twins/stripe/v1/customers",
				"POST /twins/stripe/v1/customers",
				"GET /twins/stripe/v1/charges",
				"POST /twins/stripe/v1/charges",
				"GET /twins/stripe/v1/charges/:id",
				"GET /twins/stripe/v1/refunds",
				"POST /twins/stripe/v1/refunds",
			},
			MCPTools: []string{"stripe_list_charges", "stripe_create_charge", "stripe_create_refund"},
		},
		{
			Name:        "linear",
			Title:       "Linear",
			Description: "Stateful Linear issues with both REST and GraphQL query/mutation support.",
			Prefix:      "/twins/linear",
			Routes: []string{
				"GET /twins/linear/issues",
				"POST /twins/linear/issues",
				"GET /twins/linear/issues/:id",
				"PATCH /twins/linear/issues/:id",
				"POST /twins/linear/graphql",
			},
			MCPTools: []string{"linear_list_issues", "linear_create_issue", "linear_update_issue"},
		},
	}
}

// ParseBody parses either JSON or application/x-www-form-urlencoded request payloads into a map.
func ParseBody(contentType string, raw []byte) map[string]any {
	out := map[string]any{}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return out
	}
	if strings.Contains(strings.ToLower(contentType), "application/x-www-form-urlencoded") ||
		(!strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") && strings.Contains(trimmed, "=")) {
		vals, err := url.ParseQuery(trimmed)
		if err == nil {
			for k, v := range vals {
				if len(v) > 0 {
					out[k] = v[0]
				}
			}
			return out
		}
	}
	_ = json.Unmarshal(raw, &out)
	return out
}

func asString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case json.Number:
		return x.String()
	default:
		return fmt.Sprintf("%v", x)
	}
}

func asInt64(m map[string]any, key string) (int64, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case float64:
		return int64(x), true
	case int:
		return int64(x), true
	case int64:
		return x, true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	case string:
		if strings.TrimSpace(x) == "" {
			return 0, false
		}
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n, err == nil
	default:
		return 0, false
	}
}

func asStringSlice(m map[string]any, key string) []string {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// HandleREST routes any /twins/<twinName>/... request to the matching built-in or compiled twin.
func (e *Engine) HandleREST(twinName, method, relPath string, query url.Values, body map[string]any) Result {
	switch twinName {
	case "github":
		return e.handleGitHubREST(method, relPath, query, body)
	case "slack":
		return e.handleSlackREST(method, relPath, query, body)
	case "stripe":
		return e.handleStripeREST(method, relPath, query, body)
	case "linear":
		return e.handleLinearREST(method, relPath, query, body)
	default:
		ct, ok := e.Registry.Get(twinName)
		if !ok {
			return Result{Status: http.StatusNotFound, Body: map[string]any{"error": "twin_not_found", "twin": twinName}}
		}
		rt, params := ct.MatchRoute(method, relPath)
		if rt == nil {
			return Result{Status: http.StatusNotFound, Body: map[string]any{"error": "route_not_found", "path": relPath}}
		}
		idVal := ""
		if rt.IDParam != "" {
			idVal = params[rt.IDParam]
		} else if v, exists := params["id"]; exists {
			idVal = v
		}
		status, resp, err := e.Registry.ExecuteAction(twinName, rt.Entity, rt.Action, idVal, body)
		return Result{Status: status, Body: resp, Err: err}
	}
}
