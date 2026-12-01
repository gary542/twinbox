package compiler

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/twinbox-dev/twinbox/internal/storage"
)

type EntitySpec struct {
	Name    string                    `json:"name"`
	IDField string                    `json:"idField"`
	Fields  map[string]map[string]any `json:"fields,omitempty"`
}

type RouteSpec struct {
	Method      string `json:"method"`
	Path        string `json:"path"`
	Entity      string `json:"entity"`
	Action      string `json:"action"`
	OperationID string `json:"operationId"`
	Summary     string `json:"summary,omitempty"`
	IDParam     string `json:"idParam,omitempty"`
}

type MCPToolSpec struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Entity      string         `json:"entity"`
	Action      string         `json:"action"`
	InputSchema map[string]any `json:"inputSchema"`
}

type CompiledTwin struct {
	Name         string        `json:"name"`
	Title        string        `json:"title,omitempty"`
	Version      string        `json:"version"`
	SourceFormat string        `json:"sourceFormat"`
	CreatedAt    string        `json:"createdAt"`
	Entities     []EntitySpec  `json:"entities"`
	Routes       []RouteSpec   `json:"routes"`
	MCPTools     []MCPToolSpec `json:"mcpTools"`
}

// Registry holds compiled custom twins in memory and persists manifests under <sandboxDir>/twins/.
type Registry struct {
	mu    sync.RWMutex
	store *storage.Store
	twins map[string]*CompiledTwin
}

func NewRegistry(store *storage.Store) *Registry {
	r := &Registry{
		store: store,
		twins: make(map[string]*CompiledTwin),
	}
	_ = r.LoadPersisted()
	return r
}

func (r *Registry) LoadPersisted() error {
	dir := r.store.TwinsDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var twin CompiledTwin
		if err := json.Unmarshal(raw, &twin); err == nil && twin.Name != "" {
			r.twins[twin.Name] = &twin
		}
	}
	return nil
}

func (r *Registry) List() []*CompiledTwin {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*CompiledTwin, 0, len(r.twins))
	for _, t := range r.twins {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (r *Registry) Get(name string) (*CompiledTwin, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.twins[name]
	return t, ok
}

func (r *Registry) FindMCPTool(toolName string) (*CompiledTwin, *MCPToolSpec) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, t := range r.twins {
		for i := range t.MCPTools {
			if t.MCPTools[i].Name == toolName {
				return t, &t.MCPTools[i]
			}
		}
	}
	return nil, nil
}

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
var pathParamRe = regexp.MustCompile(`\{([^}]+)\}`)

// Compile parses an OpenAPI 3.x YAML/JSON or MCP manifest into a live CompiledTwin and persists it.
func (r *Registry) Compile(name, format string, rawSpec any) (*CompiledTwin, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !nameRe.MatchString(name) {
		return nil, fmt.Errorf("invalid twin name %q: must match ^[a-z][a-z0-9_-]*$", name)
	}

	doc, err := parseSpecToMap(rawSpec)
	if err != nil {
		return nil, fmt.Errorf("parse spec: %w", err)
	}

	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		if _, hasTools := doc["tools"]; hasTools {
			format = "mcp"
		} else {
			format = "openapi"
		}
	}

	var twin *CompiledTwin
	switch format {
	case "openapi":
		twin, err = compileOpenAPI(name, doc)
	case "mcp":
		twin, err = compileMCPManifest(name, doc)
	default:
		return nil, fmt.Errorf("unsupported format %q (expected openapi or mcp)", format)
	}
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(r.store.TwinsDir(), 0o755); err != nil {
		return nil, err
	}
	manifestBytes, err := json.MarshalIndent(twin, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(r.store.TwinsDir(), twin.Name+".json"), manifestBytes, 0o644); err != nil {
		return nil, err
	}

	r.mu.Lock()
	r.twins[twin.Name] = twin
	r.mu.Unlock()
	return twin, nil
}

func parseSpecToMap(rawSpec any) (map[string]any, error) {
	switch v := rawSpec.(type) {
	case string:
		var m map[string]any
		if err := yaml.Unmarshal([]byte(v), &m); err != nil {
			return nil, err
		}
		if m == nil {
			return nil, fmt.Errorf("empty spec document")
		}
		return normalizeYAMLMap(m), nil
	case []byte:
		var m map[string]any
		if err := yaml.Unmarshal(v, &m); err != nil {
			return nil, err
		}
		if m == nil {
			return nil, fmt.Errorf("empty spec document")
		}
		return normalizeYAMLMap(m), nil
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, err
		}
		return m, nil
	}
}

func normalizeYAMLValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return normalizeYAMLMap(x)
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[fmt.Sprintf("%v", k)] = normalizeYAMLValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = normalizeYAMLValue(item)
		}
		return out
	default:
		return v
	}
}

func normalizeYAMLMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = normalizeYAMLValue(v)
	}
	return out
}

func compileOpenAPI(name string, doc map[string]any) (*CompiledTwin, error) {
	paths, ok := doc["paths"].(map[string]any)
	if !ok || len(paths) == 0 {
		return nil, fmt.Errorf("OpenAPI spec missing non-empty 'paths'")
	}

	title := name
	ver := "1.0.0"
	if info, ok := doc["info"].(map[string]any); ok {
		if t, ok := info["title"].(string); ok && t != "" {
			title = t
		}
		if v, ok := info["version"].(string); ok && v != "" {
			ver = v
		}
	}

	schemas := map[string]map[string]any{}
	if comps, ok := doc["components"].(map[string]any); ok {
		if sch, ok := comps["schemas"].(map[string]any); ok {
			for k, v := range sch {
				if sm, ok := v.(map[string]any); ok {
					schemas[k] = sm
				}
			}
		}
	}

	entityMap := map[string]EntitySpec{}
	routes := []RouteSpec{}
	mcpTools := []MCPToolSpec{}

	pathKeys := make([]string, 0, len(paths))
	for p := range paths {
		pathKeys = append(pathKeys, p)
	}
	sort.Strings(pathKeys)

	httpMethods := []string{"get", "post", "put", "patch", "delete"}

	for _, rawPath := range pathKeys {
		pathItem, ok := paths[rawPath].(map[string]any)
		if !ok {
			continue
		}
		idParam := ""
		matches := pathParamRe.FindStringSubmatch(rawPath)
		if len(matches) == 2 {
			idParam = matches[1]
		}
		normPath := pathParamRe.ReplaceAllString(rawPath, ":$1")
		if !strings.HasPrefix(normPath, "/") {
			normPath = "/" + normPath
		}
		entity := extractEntityFromPath(rawPath)
		if _, exists := entityMap[entity]; !exists {
			entityMap[entity] = EntitySpec{Name: entity, IDField: "id"}
		}

		for _, m := range httpMethods {
			opObj, ok := pathItem[m].(map[string]any)
			if !ok {
				continue
			}
			methodUpper := strings.ToUpper(m)
			action := inferAction(methodUpper, idParam != "")
			opID, _ := opObj["operationId"].(string)
			if opID == "" {
				opID = action + "_" + entity
			}
			summary, _ := opObj["summary"].(string)
			if summary == "" {
				summary = fmt.Sprintf("%s %s", methodUpper, normPath)
			}

			route := RouteSpec{
				Method:      methodUpper,
				Path:        normPath,
				Entity:      entity,
				Action:      action,
				OperationID: opID,
				Summary:     summary,
			}
			if idParam != "" {
				route.IDParam = idParam
			}
			routes = append(routes, route)

			inputSchema := buildOpenAPIInputSchema(opObj, idParam, schemas)
			toolName := name + "_" + opID
			if strings.HasPrefix(opID, name+"_") {
				toolName = opID
			}
			mcpTools = append(mcpTools, MCPToolSpec{
				Name:        toolName,
				Description: summary,
				Entity:      entity,
				Action:      action,
				InputSchema: inputSchema,
			})
		}
	}

	entities := make([]EntitySpec, 0, len(entityMap))
	for _, e := range entityMap {
		entities = append(entities, e)
	}
	sort.Slice(entities, func(i, j int) bool { return entities[i].Name < entities[j].Name })

	return &CompiledTwin{
		Name:         name,
		Title:        title,
		Version:      ver,
		SourceFormat: "openapi",
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
		Entities:     entities,
		Routes:       routes,
		MCPTools:     mcpTools,
	}, nil
}

func compileMCPManifest(name string, doc map[string]any) (*CompiledTwin, error) {
	rawTools, ok := doc["tools"].([]any)
	if !ok || len(rawTools) == 0 {
		return nil, fmt.Errorf("MCP manifest missing non-empty 'tools' array")
	}

	title, _ := doc["title"].(string)
	if title == "" {
		title = name
	}
	ver, _ := doc["version"].(string)
	if ver == "" {
		ver = "1.0.0"
	}

	entityMap := map[string]EntitySpec{}
	routes := []RouteSpec{}
	routeSeen := map[string]bool{}
	mcpTools := []MCPToolSpec{}

	for _, rt := range rawTools {
		tm, ok := rt.(map[string]any)
		if !ok {
			continue
		}
		rawName, _ := tm["name"].(string)
		if rawName == "" {
			continue
		}
		desc, _ := tm["description"].(string)
		inputSchema, _ := tm["inputSchema"].(map[string]any)
		if inputSchema == nil {
			inputSchema = map[string]any{"type": "object", "properties": map[string]any{}}
		}

		entity, _ := tm["entity"].(string)
		action, _ := tm["action"].(string)
		if entity == "" || action == "" {
			inferredAction, inferredEntity := inferFromToolName(rawName, name)
			if action == "" {
				action = inferredAction
			}
			if entity == "" {
				entity = inferredEntity
			}
		}

		if _, exists := entityMap[entity]; !exists {
			entityMap[entity] = EntitySpec{Name: entity, IDField: "id"}
		}

		toolName := rawName
		if !strings.HasPrefix(toolName, name+"_") {
			toolName = name + "_" + rawName
		}

		mcpTools = append(mcpTools, MCPToolSpec{
			Name:        toolName,
			Description: desc,
			Entity:      entity,
			Action:      action,
			InputSchema: inputSchema,
		})

		// Ensure corresponding REST CRUD routes exist for this entity
		entityRoutes := []RouteSpec{
			{Method: "GET", Path: "/" + entity, Entity: entity, Action: "list", OperationID: "list_" + entity, Summary: "List " + entity},
			{Method: "POST", Path: "/" + entity, Entity: entity, Action: "create", OperationID: "create_" + entity, Summary: "Create " + entity},
			{Method: "GET", Path: "/" + entity + "/:id", Entity: entity, Action: "get", OperationID: "get_" + entity, Summary: "Get " + entity, IDParam: "id"},
			{Method: "PATCH", Path: "/" + entity + "/:id", Entity: entity, Action: "update", OperationID: "update_" + entity, Summary: "Update " + entity, IDParam: "id"},
			{Method: "DELETE", Path: "/" + entity + "/:id", Entity: entity, Action: "delete", OperationID: "delete_" + entity, Summary: "Delete " + entity, IDParam: "id"},
		}
		for _, er := range entityRoutes {
			key := er.Method + " " + er.Path
			if !routeSeen[key] {
				routeSeen[key] = true
				routes = append(routes, er)
			}
		}
	}

	entities := make([]EntitySpec, 0, len(entityMap))
	for _, e := range entityMap {
		entities = append(entities, e)
	}
	sort.Slice(entities, func(i, j int) bool { return entities[i].Name < entities[j].Name })

	return &CompiledTwin{
		Name:         name,
		Title:        title,
		Version:      ver,
		SourceFormat: "mcp",
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
		Entities:     entities,
		Routes:       routes,
		MCPTools:     mcpTools,
	}, nil
}

func extractEntityFromPath(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	for _, seg := range parts {
		if seg == "" || strings.HasPrefix(seg, "{") || strings.HasPrefix(seg, ":") || seg == "v1" || seg == "v2" || seg == "api" {
			continue
		}
		return strings.ToLower(seg)
	}
	return "items"
}

func inferAction(method string, hasID bool) string {
	switch method {
	case "GET":
		if hasID {
			return "get"
		}
		return "list"
	case "POST":
		return "create"
	case "PUT", "PATCH":
		return "update"
	case "DELETE":
		return "delete"
	default:
		return "list"
	}
}

func inferFromToolName(toolName, twinName string) (action, entity string) {
	trimmed := strings.TrimPrefix(toolName, twinName+"_")
	lower := strings.ToLower(trimmed)
	prefixes := []struct {
		p string
		a string
	}{
		{"list_", "list"}, {"get_", "get"}, {"create_", "create"}, {"add_", "create"},
		{"update_", "update"}, {"patch_", "update"}, {"delete_", "delete"}, {"remove_", "delete"},
		{"list", "list"}, {"get", "get"}, {"create", "create"}, {"update", "update"}, {"delete", "delete"},
	}
	for _, pref := range prefixes {
		if strings.HasPrefix(lower, pref.p) {
			rest := strings.Trim(strings.TrimPrefix(lower, pref.p), "_-")
			if rest == "" {
				rest = "items"
			}
			return pref.a, rest
		}
	}
	return "create", "items"
}

func buildOpenAPIInputSchema(opObj map[string]any, idParam string, schemas map[string]map[string]any) map[string]any {
	props := map[string]any{}
	reqSet := map[string]bool{}

	if idParam != "" {
		props[idParam] = map[string]any{"type": "string", "description": "Record identifier"}
		reqSet[idParam] = true
	}

	if rb, ok := opObj["requestBody"].(map[string]any); ok {
		if content, ok := rb["content"].(map[string]any); ok {
			if appJSON, ok := content["application/json"].(map[string]any); ok {
				if sch, ok := appJSON["schema"].(map[string]any); ok {
					resolved := resolveSchemaRef(sch, schemas)
					if p, ok := resolved["properties"].(map[string]any); ok {
						for k, v := range p {
							props[k] = v
						}
					}
					if req, ok := resolved["required"].([]any); ok {
						for _, rv := range req {
							if rs, ok := rv.(string); ok {
								reqSet[rs] = true
							}
						}
					}
				}
			}
		}
	}

	required := make([]string, 0, len(reqSet))
	for k := range reqSet {
		required = append(required, k)
	}
	sort.Strings(required)

	out := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}

func resolveSchemaRef(sch map[string]any, schemas map[string]map[string]any) map[string]any {
	if ref, ok := sch["$ref"].(string); ok {
		parts := strings.Split(ref, "/")
		name := parts[len(parts)-1]
		if target, exists := schemas[name]; exists {
			return resolveSchemaRef(target, schemas)
		}
	}
	if allOf, ok := sch["allOf"].([]any); ok {
		mergedProps := map[string]any{}
		mergedReq := []any{}
		for _, item := range allOf {
			if im, ok := item.(map[string]any); ok {
				res := resolveSchemaRef(im, schemas)
				if p, ok := res["properties"].(map[string]any); ok {
					for k, v := range p {
						mergedProps[k] = v
					}
				}
				if r, ok := res["required"].([]any); ok {
					mergedReq = append(mergedReq, r...)
				}
			}
		}
		return map[string]any{"type": "object", "properties": mergedProps, "required": mergedReq}
	}
	return sch
}

// MatchRoute matches an HTTP method and relative path (e.g. "/contacts/cnt_001") against a compiled twin.
func (t *CompiledTwin) MatchRoute(method, relPath string) (*RouteSpec, map[string]string) {
	relParts := splitPath(relPath)
	for i := range t.Routes {
		rt := &t.Routes[i]
		if !strings.EqualFold(rt.Method, method) {
			continue
		}
		rtParts := splitPath(rt.Path)
		if len(rtParts) != len(relParts) {
			continue
		}
		params := map[string]string{}
		matched := true
		for idx := range rtParts {
			if strings.HasPrefix(rtParts[idx], ":") {
				params[strings.TrimPrefix(rtParts[idx], ":")] = relParts[idx]
			} else if rtParts[idx] != relParts[idx] {
				matched = false
				break
			}
		}
		if matched {
			return rt, params
		}
	}
	return nil, nil
}

func splitPath(p string) []string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return []string{}
	}
	return strings.Split(trimmed, "/")
}

// ExecuteAction runs a CRUD action against SQLite custom_records for a compiled twin.
func (r *Registry) ExecuteAction(twinName, entity, action, id string, payload map[string]any) (int, any, error) {
	now := time.Now().UTC().Format(time.RFC3339)

	switch action {
	case "list":
		items := []map[string]any{}
		err := r.store.WithDB(func(db *sql.DB) error {
			rows, err := db.Query(`SELECT id, data_json FROM custom_records WHERE twin=? AND entity=? ORDER BY created_at ASC`, twinName, entity)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var recID, dataJSON string
				if err := rows.Scan(&recID, &dataJSON); err != nil {
					return err
				}
				obj := map[string]any{}
				_ = json.Unmarshal([]byte(dataJSON), &obj)
				if _, ok := obj["id"]; !ok {
					obj["id"] = recID
				}
				items = append(items, obj)
			}
			return rows.Err()
		})
		if err != nil {
			return http.StatusInternalServerError, nil, err
		}
		return http.StatusOK, items, nil

	case "get":
		var dataJSON string
		err := r.store.WithDB(func(db *sql.DB) error {
			return db.QueryRow(`SELECT data_json FROM custom_records WHERE twin=? AND entity=? AND id=?`, twinName, entity, id).Scan(&dataJSON)
		})
		if err == sql.ErrNoRows {
			return http.StatusNotFound, map[string]any{"error": "not_found", "id": id}, nil
		}
		if err != nil {
			return http.StatusInternalServerError, nil, err
		}
		obj := map[string]any{}
		_ = json.Unmarshal([]byte(dataJSON), &obj)
		obj["id"] = id
		return http.StatusOK, obj, nil

	case "create":
		obj := map[string]any{}
		for k, v := range payload {
			obj[k] = v
		}
		recID := id
		if recID == "" {
			if existing, ok := obj["id"].(string); ok && existing != "" {
				recID = existing
			} else {
				recID = entity[:min(3, len(entity))] + "_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:8]
			}
		}
		obj["id"] = recID
		dataBytes, _ := json.Marshal(obj)
		err := r.store.WithDB(func(db *sql.DB) error {
			_, err := db.Exec(`
				INSERT OR REPLACE INTO custom_records (twin, entity, id, data_json, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?)`,
				twinName, entity, recID, string(dataBytes), now, now,
			)
			return err
		})
		if err != nil {
			return http.StatusInternalServerError, nil, err
		}
		return http.StatusCreated, obj, nil

	case "update":
		if id == "" {
			if existing, ok := payload["id"].(string); ok {
				id = existing
			}
		}
		var existingJSON string
		err := r.store.WithDB(func(db *sql.DB) error {
			return db.QueryRow(`SELECT data_json FROM custom_records WHERE twin=? AND entity=? AND id=?`, twinName, entity, id).Scan(&existingJSON)
		})
		if err == sql.ErrNoRows {
			return http.StatusNotFound, map[string]any{"error": "not_found", "id": id}, nil
		}
		if err != nil {
			return http.StatusInternalServerError, nil, err
		}
		obj := map[string]any{}
		_ = json.Unmarshal([]byte(existingJSON), &obj)
		for k, v := range payload {
			obj[k] = v
		}
		obj["id"] = id
		dataBytes, _ := json.Marshal(obj)
		err = r.store.WithDB(func(db *sql.DB) error {
			_, err := db.Exec(`UPDATE custom_records SET data_json=?, updated_at=? WHERE twin=? AND entity=? AND id=?`,
				string(dataBytes), now, twinName, entity, id)
			return err
		})
		if err != nil {
			return http.StatusInternalServerError, nil, err
		}
		return http.StatusOK, obj, nil

	case "delete":
		if id == "" {
			if existing, ok := payload["id"].(string); ok {
				id = existing
			}
		}
		var affected int64
		err := r.store.WithDB(func(db *sql.DB) error {
			res, err := db.Exec(`DELETE FROM custom_records WHERE twin=? AND entity=? AND id=?`, twinName, entity, id)
			if err != nil {
				return err
			}
			affected, _ = res.RowsAffected()
			return nil
		})
		if err != nil {
			return http.StatusInternalServerError, nil, err
		}
		if affected == 0 {
			return http.StatusNotFound, map[string]any{"error": "not_found", "id": id}, nil
		}
		return http.StatusOK, map[string]any{"deleted": true, "id": id}, nil

	default:
		return http.StatusBadRequest, map[string]any{"error": "unsupported_action"}, nil
	}
}
