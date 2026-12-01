package twins

import (
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func (e *Engine) handleGitHubREST(method, relPath string, query url.Values, body map[string]any) Result {
	parts := strings.Split(strings.Trim(relPath, "/"), "/")
	// Expected: repos/:owner/:repo/issues[/:number[/comments]] or repos/:owner/:repo/pulls[/:number[/merge]]
	if len(parts) < 4 || parts[0] != "repos" {
		return Result{Status: http.StatusNotFound, Body: map[string]any{"message": "Not Found"}}
	}
	owner, repo, resource := parts[1], parts[2], parts[3]

	switch resource {
	case "issues":
		if len(parts) == 4 {
			switch method {
			case http.MethodGet:
				return e.GitHubListIssues(owner, repo, query.Get("state"))
			case http.MethodPost:
				return e.GitHubCreateIssue(owner, repo, body)
			}
		} else if len(parts) == 5 {
			num, err := strconv.Atoi(parts[4])
			if err != nil {
				return Result{Status: http.StatusBadRequest, Body: map[string]any{"message": "Invalid issue number"}}
			}
			switch method {
			case http.MethodGet:
				return e.GitHubGetIssue(owner, repo, num)
			case http.MethodPatch:
				return e.GitHubUpdateIssue(owner, repo, num, body)
			}
		} else if len(parts) == 6 && parts[5] == "comments" {
			num, err := strconv.Atoi(parts[4])
			if err != nil {
				return Result{Status: http.StatusBadRequest, Body: map[string]any{"message": "Invalid issue number"}}
			}
			switch method {
			case http.MethodGet:
				return e.GitHubListComments(owner, repo, num)
			case http.MethodPost:
				return e.GitHubCreateComment(owner, repo, num, body)
			}
		}

	case "pulls":
		if len(parts) == 4 {
			switch method {
			case http.MethodGet:
				return e.GitHubListPulls(owner, repo, query.Get("state"))
			case http.MethodPost:
				return e.GitHubCreatePull(owner, repo, body)
			}
		} else if len(parts) == 6 && parts[5] == "merge" && method == http.MethodPut {
			num, err := strconv.Atoi(parts[4])
			if err != nil {
				return Result{Status: http.StatusBadRequest, Body: map[string]any{"message": "Invalid pull number"}}
			}
			return e.GitHubMergePR(owner, repo, num, asString(body, "commit_title"))
		}
	}

	return Result{Status: http.StatusNotFound, Body: map[string]any{"message": "Not Found"}}
}

func (e *Engine) GitHubListIssues(owner, repo, state string) Result {
	if state == "" {
		state = "open"
	}
	issues := []map[string]any{}
	err := e.Store.WithDB(func(db *sql.DB) error {
		var rows *sql.Rows
		var err error
		if state == "all" {
			rows, err = db.Query(`SELECT id, owner, repo, number, title, body, state, labels_json, author, created_at, updated_at FROM github_issues WHERE owner=? AND repo=? ORDER BY number ASC`, owner, repo)
		} else {
			rows, err = db.Query(`SELECT id, owner, repo, number, title, body, state, labels_json, author, created_at, updated_at FROM github_issues WHERE owner=? AND repo=? AND state=? ORDER BY number ASC`, owner, repo, state)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			iss, err := scanGitHubIssue(rows)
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
	return Result{Status: http.StatusOK, Body: issues}
}

func (e *Engine) GitHubGetIssue(owner, repo string, number int) Result {
	var issue map[string]any
	err := e.Store.WithDB(func(db *sql.DB) error {
		row := db.QueryRow(`SELECT id, owner, repo, number, title, body, state, labels_json, author, created_at, updated_at FROM github_issues WHERE owner=? AND repo=? AND number=?`, owner, repo, number)
		var err error
		issue, err = scanGitHubIssueRow(row)
		return err
	})
	if err == sql.ErrNoRows {
		return Result{Status: http.StatusNotFound, Body: map[string]any{"message": "Not Found"}}
	}
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{Status: http.StatusOK, Body: issue}
}

func (e *Engine) GitHubCreateIssue(owner, repo string, body map[string]any) Result {
	title := asString(body, "title")
	if title == "" {
		return Result{Status: http.StatusUnprocessableEntity, Body: map[string]any{"message": "Validation Failed: title is required"}}
	}
	issueBody := asString(body, "body")
	author := asString(body, "author")
	if author == "" {
		author = "octocat"
	}
	labels := asStringSlice(body, "labels")
	if labels == nil {
		labels = []string{}
	}
	labelsBytes, _ := json.Marshal(labels)
	now := time.Now().UTC().Format(time.RFC3339)

	var id int64
	var nextNum int
	err := e.Store.WithTx(func(tx *sql.Tx) error {
		var maxNum sql.NullInt64
		_ = tx.QueryRow(`SELECT MAX(number) FROM github_issues WHERE owner=? AND repo=?`, owner, repo).Scan(&maxNum)
		nextNum = int(maxNum.Int64) + 1
		res, err := tx.Exec(`
			INSERT INTO github_issues (owner, repo, number, title, body, state, labels_json, author, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?, ?)`,
			owner, repo, nextNum, title, issueBody, string(labelsBytes), author, now, now,
		)
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		return nil
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{
		Status: http.StatusCreated,
		Body: map[string]any{
			"id":         id,
			"owner":      owner,
			"repo":       repo,
			"number":     nextNum,
			"title":      title,
			"body":       issueBody,
			"state":      "open",
			"labels":     labels,
			"author":     author,
			"created_at": now,
			"updated_at": now,
		},
	}
}

func (e *Engine) GitHubUpdateIssue(owner, repo string, number int, body map[string]any) Result {
	existing := e.GitHubGetIssue(owner, repo, number)
	if existing.Status != http.StatusOK {
		return existing
	}
	iss := existing.Body.(map[string]any)
	title := iss["title"].(string)
	if v := asString(body, "title"); v != "" {
		title = v
	}
	issueBody := iss["body"].(string)
	if _, ok := body["body"]; ok {
		issueBody = asString(body, "body")
	}
	state := iss["state"].(string)
	if v := asString(body, "state"); v != "" {
		state = v
	}
	labels := iss["labels"].([]string)
	if v := asStringSlice(body, "labels"); v != nil {
		labels = v
	}
	labelsBytes, _ := json.Marshal(labels)
	now := time.Now().UTC().Format(time.RFC3339)

	err := e.Store.WithDB(func(db *sql.DB) error {
		_, err := db.Exec(`UPDATE github_issues SET title=?, body=?, state=?, labels_json=?, updated_at=? WHERE owner=? AND repo=? AND number=?`,
			title, issueBody, state, string(labelsBytes), now, owner, repo, number)
		return err
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return e.GitHubGetIssue(owner, repo, number)
}

func (e *Engine) GitHubListComments(owner, repo string, issueNumber int) Result {
	comments := []map[string]any{}
	err := e.Store.WithDB(func(db *sql.DB) error {
		rows, err := db.Query(`SELECT id, owner, repo, issue_number, body, author, created_at FROM github_comments WHERE owner=? AND repo=? AND issue_number=? ORDER BY id ASC`, owner, repo, issueNumber)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			var o, r, b, a, ca string
			var num int
			if err := rows.Scan(&id, &o, &r, &num, &b, &a, &ca); err != nil {
				return err
			}
			comments = append(comments, map[string]any{
				"id":           id,
				"owner":        o,
				"repo":         r,
				"issue_number": num,
				"body":         b,
				"author":       a,
				"created_at":   ca,
			})
		}
		return rows.Err()
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{Status: http.StatusOK, Body: comments}
}

func (e *Engine) GitHubCreateComment(owner, repo string, issueNumber int, body map[string]any) Result {
	// Verify issue exists
	check := e.GitHubGetIssue(owner, repo, issueNumber)
	if check.Status != http.StatusOK {
		return Result{Status: http.StatusNotFound, Body: map[string]any{"message": "Issue Not Found"}}
	}
	commentBody := asString(body, "body")
	if commentBody == "" {
		return Result{Status: http.StatusUnprocessableEntity, Body: map[string]any{"message": "body is required"}}
	}
	author := asString(body, "author")
	if author == "" {
		author = "twinbox-agent"
	}
	now := time.Now().UTC().Format(time.RFC3339)

	var id int64
	err := e.Store.WithDB(func(db *sql.DB) error {
		res, err := db.Exec(`INSERT INTO github_comments (owner, repo, issue_number, body, author, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
			owner, repo, issueNumber, commentBody, author, now)
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		return nil
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{
		Status: http.StatusCreated,
		Body: map[string]any{
			"id":           id,
			"owner":        owner,
			"repo":         repo,
			"issue_number": issueNumber,
			"body":         commentBody,
			"author":       author,
			"created_at":   now,
		},
	}
}

func (e *Engine) GitHubListPulls(owner, repo, state string) Result {
	if state == "" {
		state = "open"
	}
	pulls := []map[string]any{}
	err := e.Store.WithDB(func(db *sql.DB) error {
		var rows *sql.Rows
		var err error
		if state == "all" {
			rows, err = db.Query(`SELECT id, owner, repo, number, title, body, head, base, state, merged, COALESCE(merged_at,''), author, created_at, updated_at FROM github_pulls WHERE owner=? AND repo=? ORDER BY number ASC`, owner, repo)
		} else {
			rows, err = db.Query(`SELECT id, owner, repo, number, title, body, head, base, state, merged, COALESCE(merged_at,''), author, created_at, updated_at FROM github_pulls WHERE owner=? AND repo=? AND state=? ORDER BY number ASC`, owner, repo, state)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			var num, merged int
			var o, r, title, body, head, base, st, mergedAt, author, ca, ua string
			if err := rows.Scan(&id, &o, &r, &num, &title, &body, &head, &base, &st, &merged, &mergedAt, &author, &ca, &ua); err != nil {
				return err
			}
			pulls = append(pulls, map[string]any{
				"id":         id,
				"owner":      o,
				"repo":       r,
				"number":     num,
				"title":      title,
				"body":       body,
				"head":       head,
				"base":       base,
				"state":      st,
				"merged":     merged == 1,
				"merged_at":  mergedAt,
				"author":     author,
				"created_at": ca,
				"updated_at": ua,
			})
		}
		return rows.Err()
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{Status: http.StatusOK, Body: pulls}
}

func (e *Engine) GitHubCreatePull(owner, repo string, body map[string]any) Result {
	title := asString(body, "title")
	if title == "" {
		return Result{Status: http.StatusUnprocessableEntity, Body: map[string]any{"message": "title is required"}}
	}
	prBody := asString(body, "body")
	head := asString(body, "head")
	if head == "" {
		head = "feature"
	}
	base := asString(body, "base")
	if base == "" {
		base = "main"
	}
	author := asString(body, "author")
	if author == "" {
		author = "octocat"
	}
	now := time.Now().UTC().Format(time.RFC3339)

	var id int64
	var nextNum int
	err := e.Store.WithTx(func(tx *sql.Tx) error {
		var maxNum sql.NullInt64
		_ = tx.QueryRow(`SELECT MAX(number) FROM github_pulls WHERE owner=? AND repo=?`, owner, repo).Scan(&maxNum)
		nextNum = int(maxNum.Int64) + 1
		res, err := tx.Exec(`
			INSERT INTO github_pulls (owner, repo, number, title, body, head, base, state, merged, author, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, 'open', 0, ?, ?, ?)`,
			owner, repo, nextNum, title, prBody, head, base, author, now, now,
		)
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		return nil
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{
		Status: http.StatusCreated,
		Body: map[string]any{
			"id":         id,
			"owner":      owner,
			"repo":       repo,
			"number":     nextNum,
			"title":      title,
			"body":       prBody,
			"head":       head,
			"base":       base,
			"state":      "open",
			"merged":     false,
			"author":     author,
			"created_at": now,
			"updated_at": now,
		},
	}
}

func (e *Engine) GitHubMergePR(owner, repo string, number int, commitTitle string) Result {
	now := time.Now().UTC().Format(time.RFC3339)
	var alreadyMerged bool
	var notFound bool
	err := e.Store.WithTx(func(tx *sql.Tx) error {
		var merged int
		err := tx.QueryRow(`SELECT merged FROM github_pulls WHERE owner=? AND repo=? AND number=?`, owner, repo, number).Scan(&merged)
		if err == sql.ErrNoRows {
			notFound = true
			return nil
		}
		if err != nil {
			return err
		}
		if merged == 1 {
			alreadyMerged = true
			return nil
		}
		_, err = tx.Exec(`UPDATE github_pulls SET merged=1, state='closed', merged_at=?, updated_at=? WHERE owner=? AND repo=? AND number=?`,
			now, now, owner, repo, number)
		return err
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	if notFound {
		return Result{Status: http.StatusNotFound, Body: map[string]any{"message": "Pull Request Not Found"}}
	}
	if alreadyMerged {
		return Result{Status: http.StatusMethodNotAllowed, Body: map[string]any{"message": "Pull Request is already merged", "merged": false}}
	}
	h := sha1.Sum([]byte(fmt.Sprintf("%s/%s#%d@%s", owner, repo, number, now)))
	sha := hex.EncodeToString(h[:])
	msg := "Pull Request successfully merged"
	if commitTitle != "" {
		msg = commitTitle
	}
	return Result{
		Status: http.StatusOK,
		Body: map[string]any{
			"merged":  true,
			"sha":     sha,
			"message": msg,
		},
	}
}

func scanGitHubIssue(rows *sql.Rows) (map[string]any, error) {
	var id int64
	var num int
	var owner, repo, title, body, state, labelsJSON, author, createdAt, updatedAt string
	if err := rows.Scan(&id, &owner, &repo, &num, &title, &body, &state, &labelsJSON, &author, &createdAt, &updatedAt); err != nil {
		return nil, err
	}
	labels := []string{}
	_ = json.Unmarshal([]byte(labelsJSON), &labels)
	return map[string]any{
		"id":         id,
		"owner":      owner,
		"repo":       repo,
		"number":     num,
		"title":      title,
		"body":       body,
		"state":      state,
		"labels":     labels,
		"author":     author,
		"created_at": createdAt,
		"updated_at": updatedAt,
	}, nil
}

func scanGitHubIssueRow(row *sql.Row) (map[string]any, error) {
	var id int64
	var num int
	var owner, repo, title, body, state, labelsJSON, author, createdAt, updatedAt string
	if err := row.Scan(&id, &owner, &repo, &num, &title, &body, &state, &labelsJSON, &author, &createdAt, &updatedAt); err != nil {
		return nil, err
	}
	labels := []string{}
	_ = json.Unmarshal([]byte(labelsJSON), &labels)
	return map[string]any{
		"id":         id,
		"owner":      owner,
		"repo":       repo,
		"number":     num,
		"title":      title,
		"body":       body,
		"state":      state,
		"labels":     labels,
		"author":     author,
		"created_at": createdAt,
		"updated_at": updatedAt,
	}, nil
}
