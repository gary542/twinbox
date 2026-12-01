package compiler

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/twinbox-dev/twinbox/internal/storage"
)

func TestOpenAPIAndMCPCompiler(t *testing.T) {
	st, err := storage.Open(t.TempDir(), "default")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	reg := NewRegistry(st)

	// Compile actual example OpenAPI spec if present, else inline
	specBytes, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "custom-openapi-crm", "openapi.yaml"))
	if err != nil {
		t.Fatalf("read example openapi.yaml: %v", err)
	}
	ct, err := reg.Compile("crm", "openapi", string(specBytes))
	if err != nil {
		t.Fatalf("compile crm: %v", err)
	}
	if len(ct.Routes) < 8 || len(ct.MCPTools) < 8 {
		t.Fatalf("expected >=8 routes and tools, got %d routes / %d tools", len(ct.Routes), len(ct.MCPTools))
	}

	// Create, Get, Update, List, Delete via ExecuteAction
	status, created, err := reg.ExecuteAction("crm", "contacts", "create", "", map[string]any{
		"name":  "Ada Lovelace",
		"email": "ada@example.com",
	})
	if err != nil || status != 201 {
		t.Fatalf("create failed: status=%d err=%v", status, err)
	}
	id := created.(map[string]any)["id"].(string)

	status, updated, err := reg.ExecuteAction("crm", "contacts", "update", id, map[string]any{"tier": "enterprise"})
	if err != nil || status != 200 || updated.(map[string]any)["tier"] != "enterprise" {
		t.Fatalf("update failed: status=%d body=%+v err=%v", status, updated, err)
	}

	status, list, err := reg.ExecuteAction("crm", "contacts", "list", "", nil)
	if err != nil || status != 200 || len(list.([]map[string]any)) != 1 {
		t.Fatalf("list failed: status=%d list=%+v", status, list)
	}

	status, _, err = reg.ExecuteAction("crm", "contacts", "delete", id, nil)
	if err != nil || status != 200 {
		t.Fatalf("delete failed: status=%d err=%v", status, err)
	}

	// MCP manifest format
	mcpTwin, err := reg.Compile("inventory", "mcp", map[string]any{
		"title": "Inventory",
		"tools": []map[string]any{
			{"name": "list_items", "description": "List items", "inputSchema": map[string]any{"type": "object"}},
			{"name": "create_item", "description": "Create item", "inputSchema": map[string]any{"type": "object"}},
		},
	})
	if err != nil {
		t.Fatalf("compile mcp manifest: %v", err)
	}
	if len(mcpTwin.MCPTools) != 2 {
		t.Fatalf("expected 2 mcp tools, got %d", len(mcpTwin.MCPTools))
	}
}
