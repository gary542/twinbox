package twins

import (
	"fmt"
	"net/http"
	"strings"
)

// ListMCPTools returns all 13 built-in MCP tools plus all compiled custom twin MCP tools.
func (e *Engine) ListMCPTools() []MCPToolDefinition {
	tools := []MCPToolDefinition{
		{
			Name:        "github_list_issues",
			Description: "List GitHub issues in a repository.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"owner", "repo"},
				"properties": map[string]any{
					"owner": map[string]any{"type": "string"},
					"repo":  map[string]any{"type": "string"},
					"state": map[string]any{"type": "string", "enum": []string{"open", "closed", "all"}},
				},
			},
		},
		{
			Name:        "github_create_issue",
			Description: "Create a new GitHub issue.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"owner", "repo", "title"},
				"properties": map[string]any{
					"owner":  map[string]any{"type": "string"},
					"repo":   map[string]any{"type": "string"},
					"title":  map[string]any{"type": "string"},
					"body":   map[string]any{"type": "string"},
					"labels": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
		},
		{
			Name:        "github_create_comment",
			Description: "Post a comment on a GitHub issue.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"owner", "repo", "issue_number", "body"},
				"properties": map[string]any{
					"owner":        map[string]any{"type": "string"},
					"repo":         map[string]any{"type": "string"},
					"issue_number": map[string]any{"type": "integer"},
					"body":         map[string]any{"type": "string"},
					"author":       map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "github_merge_pr",
			Description: "Merge an open GitHub pull request.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"owner", "repo", "pull_number"},
				"properties": map[string]any{
					"owner":        map[string]any{"type": "string"},
					"repo":         map[string]any{"type": "string"},
					"pull_number":  map[string]any{"type": "integer"},
					"commit_title": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "slack_list_channels",
			Description: "List all Slack channels.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "slack_post_message",
			Description: "Post a message to a Slack channel.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"channel", "text"},
				"properties": map[string]any{
					"channel":   map[string]any{"type": "string"},
					"text":      map[string]any{"type": "string"},
					"thread_ts": map[string]any{"type": "string"},
					"user":      map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "slack_read_channel",
			Description: "Read recent messages from a Slack channel.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"channel"},
				"properties": map[string]any{
					"channel": map[string]any{"type": "string"},
					"limit":   map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "stripe_list_charges",
			Description: "List Stripe charges.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"customer": map[string]any{"type": "string"},
					"limit":    map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "stripe_create_charge",
			Description: "Create a Stripe charge in integer cents.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"amount"},
				"properties": map[string]any{
					"amount":      map[string]any{"type": "integer"},
					"currency":    map[string]any{"type": "string"},
					"customer":    map[string]any{"type": "string"},
					"description": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "stripe_create_refund",
			Description: "Create a Stripe refund against an existing charge.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"charge"},
				"properties": map[string]any{
					"charge": map[string]any{"type": "string"},
					"amount": map[string]any{"type": "integer"},
					"reason": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "linear_list_issues",
			Description: "List Linear issues.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"team_key": map[string]any{"type": "string"},
					"state":    map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "linear_create_issue",
			Description: "Create a new Linear issue.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"title"},
				"properties": map[string]any{
					"title":       map[string]any{"type": "string"},
					"description": map[string]any{"type": "string"},
					"team_key":    map[string]any{"type": "string"},
					"priority":    map[string]any{"type": "integer"},
					"state":       map[string]any{"type": "string"},
					"assignee":    map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "linear_update_issue",
			Description: "Update an existing Linear issue.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id"},
				"properties": map[string]any{
					"id":          map[string]any{"type": "string"},
					"title":       map[string]any{"type": "string"},
					"description": map[string]any{"type": "string"},
					"state":       map[string]any{"type": "string"},
					"priority":    map[string]any{"type": "integer"},
					"assignee":    map[string]any{"type": "string"},
				},
			},
		},
	}

	if e.Registry != nil {
		for _, ct := range e.Registry.List() {
			for _, mt := range ct.MCPTools {
				tools = append(tools, MCPToolDefinition{
					Name:        mt.Name,
					Description: mt.Description,
					InputSchema: mt.InputSchema,
				})
			}
		}
	}
	return tools
}

// TwinNameForTool returns the twin name owning a given MCP tool.
func (e *Engine) TwinNameForTool(toolName string) string {
	switch {
	case strings.HasPrefix(toolName, "github_"):
		return "github"
	case strings.HasPrefix(toolName, "slack_"):
		return "slack"
	case strings.HasPrefix(toolName, "stripe_"):
		return "stripe"
	case strings.HasPrefix(toolName, "linear_"):
		return "linear"
	default:
		if e.Registry != nil {
			if ct, _ := e.Registry.FindMCPTool(toolName); ct != nil {
				return ct.Name
			}
		}
		if idx := strings.IndexByte(toolName, '_'); idx > 0 {
			return toolName[:idx]
		}
		return "custom"
	}
}

// CallMCPTool executes a built-in or compiled custom twin MCP tool.
func (e *Engine) CallMCPTool(name string, args map[string]any) (Result, bool) {
	if args == nil {
		args = map[string]any{}
	}
	switch name {
	case "github_list_issues":
		return e.GitHubListIssues(asString(args, "owner"), asString(args, "repo"), asString(args, "state")), true
	case "github_create_issue":
		return e.GitHubCreateIssue(asString(args, "owner"), asString(args, "repo"), args), true
	case "github_create_comment":
		num, _ := asInt64(args, "issue_number")
		return e.GitHubCreateComment(asString(args, "owner"), asString(args, "repo"), int(num), args), true
	case "github_merge_pr":
		num, _ := asInt64(args, "pull_number")
		return e.GitHubMergePR(asString(args, "owner"), asString(args, "repo"), int(num), asString(args, "commit_title")), true
	case "slack_list_channels":
		return e.SlackListChannels(), true
	case "slack_post_message":
		return e.SlackPostMessage(args), true
	case "slack_read_channel":
		limit, _ := asInt64(args, "limit")
		return e.SlackReadChannel(asString(args, "channel"), int(limit)), true
	case "stripe_list_charges":
		limit, _ := asInt64(args, "limit")
		return e.StripeListCharges(asString(args, "customer"), int(limit)), true
	case "stripe_create_charge":
		return e.StripeCreateCharge(args), true
	case "stripe_create_refund":
		return e.StripeCreateRefund(args), true
	case "linear_list_issues":
		return e.LinearListIssues(asString(args, "team_key"), asString(args, "state")), true
	case "linear_create_issue":
		return e.LinearCreateIssue(args), true
	case "linear_update_issue":
		return e.LinearUpdateIssue(asString(args, "id"), args), true
	}

	if e.Registry != nil {
		if ct, mt := e.Registry.FindMCPTool(name); ct != nil && mt != nil {
			id := asString(args, "id")
			status, body, err := e.Registry.ExecuteAction(ct.Name, mt.Entity, mt.Action, id, args)
			return Result{Status: status, Body: body, Err: err}, true
		}
	}

	return Result{
		Status: http.StatusNotFound,
		Body:   map[string]any{"error": fmt.Sprintf("unknown tool: %s", name)},
	}, false
}
