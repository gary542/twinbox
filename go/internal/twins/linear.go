package twins

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

func (e *Engine) handleLinearREST(method, relPath string, query url.Values, body map[string]any) Result {
	parts := strings.Split(strings.Trim(relPath, "/"), "/")
	if len(parts) == 0 {
		return Result{Status: http.StatusNotFound, Body: map[string]any{"error": "not_found"}}
	}
	switch parts[0] {
	case "issues":
		if len(parts) == 1 {
			switch method {
			case http.MethodGet:
				return e.LinearListIssues(query.Get("team_key"), query.Get("state"))
			case http.MethodPost:
				return e.LinearCreateIssue(body)
			}
		} else if len(parts) == 2 {
			switch method {
			case http.MethodGet:
				return e.LinearGetIssue(parts[1])
			case http.MethodPatch:
				return e.LinearUpdateIssue(parts[1], body)
			}
		}
	case "graphql":
		if method == http.MethodPost {
			return e.LinearGraphQL(body)
		}
	}
	return Result{Status: http.StatusNotFound, Body: map[string]any{"error": "not_found"}}
}

func (e *Engine) LinearListIssues(teamKey, state string) Result {
	issues := []map[string]any{}
	err := e.Store.WithDB(func(db *sql.DB) error {
		q := `SELECT id, identifier, team_key, title, description, state, priority, assignee, labels_json, created_at, updated_at FROM linear_issues WHERE 1=1`
		args := []any{}
		if teamKey != "" {
			q += ` AND team_key = ?`
			args = append(args, teamKey)
		}
		if state != "" {
			q += ` AND state = ?`
			args = append(args, state)
		}
		q += ` ORDER BY created_at ASC`
		rows, err := db.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			iss, err := scanLinearIssue(rows)
			if err != nil {
				return err
			}
			issues = append(issues, iss)
		}
		return rows.Err()
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{Status: http.StatusOK, Body: map[string]any{"issues": issues, "nodes": issues}}
}

func (e *Engine) LinearGetIssue(idOrIdent string) Result {
	var iss map[string]any
	err := e.Store.WithDB(func(db *sql.DB) error {
		row := db.QueryRow(`SELECT id, identifier, team_key, title, description, state, priority, assignee, labels_json, created_at, updated_at FROM linear_issues WHERE id=? OR identifier=?`, idOrIdent, idOrIdent)
		var id, ident, teamKey, title, desc, state, assignee, labelsJSON, ca, ua string
		var prio int
		if err := row.Scan(&id, &ident, &teamKey, &title, &desc, &state, &prio, &assignee, &labelsJSON, &ca, &ua); err != nil {
			return err
		}
		labels := []string{}
		_ = json.Unmarshal([]byte(labelsJSON), &labels)
		iss = map[string]any{
			"id":          id,
			"identifier":  ident,
			"team_key":    teamKey,
			"title":       title,
			"description": desc,
			"state":       state,
			"priority":    prio,
			"assignee":    assignee,
			"labels":      labels,
			"created_at":  ca,
			"updated_at":  ua,
		}
		return nil
	})
	if err == sql.ErrNoRows {
		return Result{Status: http.StatusNotFound, Body: map[string]any{"error": "not_found"}}
	}
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{Status: http.StatusOK, Body: iss}
}

func (e *Engine) LinearCreateIssue(body map[string]any) Result {
	title := asString(body, "title")
	if title == "" {
		return Result{Status: http.StatusBadRequest, Body: map[string]any{"error": "title is required"}}
	}
	teamKey := strings.ToUpper(asString(body, "team_key"))
	if teamKey == "" {
		teamKey = strings.ToUpper(asString(body, "teamKey"))
	}
	if teamKey == "" {
		teamKey = "ENG"
	}
	desc := asString(body, "description")
	state := asString(body, "state")
	if state == "" {
		state = "Todo"
	}
	prio := 2
	if p, ok := asInt64(body, "priority"); ok {
		prio = int(p)
	}
	assignee := asString(body, "assignee")
	labels := asStringSlice(body, "labels")
	if labels == nil {
		labels = []string{}
	}
	labelsBytes, _ := json.Marshal(labels)
	id := "lin_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	now := time.Now().UTC().Format(time.RFC3339)

	var ident string
	err := e.Store.WithTx(func(tx *sql.Tx) error {
		var cnt int
		_ = tx.QueryRow(`SELECT COUNT(*) FROM linear_issues WHERE team_key=?`, teamKey).Scan(&cnt)
		for n := cnt + 1; ; n++ {
			cand := fmt.Sprintf("%s-%d", teamKey, n)
			var exists int
			_ = tx.QueryRow(`SELECT COUNT(*) FROM linear_issues WHERE identifier=?`, cand).Scan(&exists)
			if exists == 0 {
				ident = cand
				break
			}
		}
		_, err := tx.Exec(`
			INSERT INTO linear_issues (id, identifier, team_key, title, description, state, priority, assignee, labels_json, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, ident, teamKey, title, desc, state, prio, assignee, string(labelsBytes), now, now,
		)
		return err
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{
		Status: http.StatusCreated,
		Body: map[string]any{
			"id":          id,
			"identifier":  ident,
			"team_key":    teamKey,
			"title":       title,
			"description": desc,
			"state":       state,
			"priority":    prio,
			"assignee":    assignee,
			"labels":      labels,
			"created_at":  now,
			"updated_at":  now,
		},
	}
}

func (e *Engine) LinearUpdateIssue(idOrIdent string, body map[string]any) Result {
	existing := e.LinearGetIssue(idOrIdent)
	if existing.Status != http.StatusOK {
		return existing
	}
	iss := existing.Body.(map[string]any)
	id := iss["id"].(string)
	title := iss["title"].(string)
	if v := asString(body, "title"); v != "" {
		title = v
	}
	desc := iss["description"].(string)
	if _, ok := body["description"]; ok {
		desc = asString(body, "description")
	}
	state := iss["state"].(string)
	if v := asString(body, "state"); v != "" {
		state = v
	}
	prio := iss["priority"].(int)
	if p, ok := asInt64(body, "priority"); ok {
		prio = int(p)
	}
	assignee := iss["assignee"].(string)
	if _, ok := body["assignee"]; ok {
		assignee = asString(body, "assignee")
	}
	now := time.Now().UTC().Format(time.RFC3339)

	err := e.Store.WithDB(func(db *sql.DB) error {
		_, err := db.Exec(`UPDATE linear_issues SET title=?, description=?, state=?, priority=?, assignee=?, updated_at=? WHERE id=?`,
			title, desc, state, prio, assignee, now, id)
		return err
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return e.LinearGetIssue(id)
}

func (e *Engine) LinearGraphQL(body map[string]any) Result {
	q := asString(body, "query")
	vars, _ := body["variables"].(map[string]any)
	if vars == nil {
		vars = map[string]any{}
	}
	if strings.Contains(q, "issueCreate") {
		input, _ := vars["input"].(map[string]any)
		if input == nil {
			input = vars
		}
		res := e.LinearCreateIssue(input)
		if res.Status >= 400 {
			return Result{Status: http.StatusOK, Body: map[string]any{"errors": []any{res.Body}}}
		}
		return Result{Status: http.StatusOK, Body: map[string]any{"data": map[string]any{"issueCreate": map[string]any{"success": true, "issue": res.Body}}}}
	}
	if strings.Contains(q, "issueUpdate") {
		id := asString(vars, "id")
		input, _ := vars["input"].(map[string]any)
		if input == nil {
			input = vars
		}
		res := e.LinearUpdateIssue(id, input)
		if res.Status >= 400 {
			return Result{Status: http.StatusOK, Body: map[string]any{"errors": []any{res.Body}}}
		}
		return Result{Status: http.StatusOK, Body: map[string]any{"data": map[string]any{"issueUpdate": map[string]any{"success": true, "issue": res.Body}}}}
	}
	if strings.Contains(q, "issues") {
		res := e.LinearListIssues(asString(vars, "team_key"), asString(vars, "state"))
		if m, ok := res.Body.(map[string]any); ok {
			return Result{Status: http.StatusOK, Body: map[string]any{"data": map[string]any{"issues": map[string]any{"nodes": m["nodes"]}}}}
		}
	}
	return Result{Status: http.StatusBadRequest, Body: map[string]any{"errors": []map[string]any{{"message": "Unsupported GraphQL operation"}}}}
}

func scanLinearIssue(rows *sql.Rows) (map[string]any, error) {
	var id, ident, teamKey, title, desc, state, assignee, labelsJSON, ca, ua string
	var prio int
	if err := rows.Scan(&id, &ident, &teamKey, &title, &desc, &state, &prio, &assignee, &labelsJSON, &ca, &ua); err != nil {
		return nil, err
	}
	labels := []string{}
	_ = json.Unmarshal([]byte(labelsJSON), &labels)
	return map[string]any{
		"id":          id,
		"identifier":  ident,
		"team_key":    teamKey,
		"title":       title,
		"description": desc,
		"state":       state,
		"priority":    prio,
		"assignee":    assignee,
		"labels":      labels,
		"created_at":  ca,
		"updated_at":  ua,
	}, nil
}
