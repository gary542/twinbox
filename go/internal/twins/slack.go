package twins

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

var slackTSSeq atomic.Int64

func (e *Engine) handleSlackREST(method, relPath string, query url.Values, body map[string]any) Result {
	clean := strings.Trim(relPath, "/")
	switch clean {
	case "api/conversations.list":
		return e.SlackListChannels()
	case "api/conversations.create":
		if method == http.MethodPost {
			return e.SlackCreateChannel(body)
		}
	case "api/conversations.history":
		ch := query.Get("channel")
		if ch == "" {
			ch = asString(body, "channel")
		}
		limit := 100
		if ls := query.Get("limit"); ls != "" {
			if n, err := strconv.Atoi(ls); err == nil && n > 0 {
				limit = n
			}
		} else if n, ok := asInt64(body, "limit"); ok && n > 0 {
			limit = int(n)
		}
		return e.SlackReadChannel(ch, limit)
	case "api/chat.postMessage":
		if method == http.MethodPost {
			return e.SlackPostMessage(body)
		}
	}
	return Result{Status: http.StatusNotFound, Body: map[string]any{"ok": false, "error": "unknown_method"}}
}

func (e *Engine) SlackListChannels() Result {
	channels := []map[string]any{}
	err := e.Store.WithDB(func(db *sql.DB) error {
		rows, err := db.Query(`SELECT id, name, topic, is_private, created_at FROM slack_channels ORDER BY name ASC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, name, topic, createdAt string
			var isPrivate int
			if err := rows.Scan(&id, &name, &topic, &isPrivate, &createdAt); err != nil {
				return err
			}
			channels = append(channels, map[string]any{
				"id":         id,
				"name":       name,
				"topic":      topic,
				"is_private": isPrivate == 1,
				"created_at": createdAt,
			})
		}
		return rows.Err()
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{Status: http.StatusOK, Body: map[string]any{"ok": true, "channels": channels}}
}

func (e *Engine) SlackCreateChannel(body map[string]any) Result {
	name := strings.TrimPrefix(strings.TrimSpace(asString(body, "name")), "#")
	if name == "" {
		return Result{Status: http.StatusBadRequest, Body: map[string]any{"ok": false, "error": "invalid_name"}}
	}
	topic := asString(body, "topic")
	isPrivate := 0
	if b, ok := body["is_private"].(bool); ok && b {
		isPrivate = 1
	}
	id := "C" + strings.ToUpper(strings.ReplaceAll(uuid.NewString(), "-", "")[:8])
	now := time.Now().UTC().Format(time.RFC3339)

	err := e.Store.WithDB(func(db *sql.DB) error {
		_, err := db.Exec(`INSERT INTO slack_channels (id, name, topic, is_private, created_at) VALUES (?, ?, ?, ?, ?)`,
			id, name, topic, isPrivate, now)
		return err
	})
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return Result{Status: http.StatusConflict, Body: map[string]any{"ok": false, "error": "name_taken"}}
		}
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{
		Status: http.StatusOK,
		Body: map[string]any{
			"ok": true,
			"channel": map[string]any{
				"id":         id,
				"name":       name,
				"topic":      topic,
				"is_private": isPrivate == 1,
				"created_at": now,
			},
		},
	}
}

func (e *Engine) resolveSlackChannelID(channelRef string) (string, error) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(channelRef), "#")
	if trimmed == "" {
		return "", fmt.Errorf("channel_not_found")
	}
	var resolved string
	err := e.Store.WithDB(func(db *sql.DB) error {
		err := db.QueryRow(`SELECT id FROM slack_channels WHERE id=? OR name=?`, trimmed, trimmed).Scan(&resolved)
		return err
	})
	if err == sql.ErrNoRows {
		return "", fmt.Errorf("channel_not_found")
	}
	if err != nil {
		return "", err
	}
	return resolved, nil
}

func (e *Engine) SlackReadChannel(channelRef string, limit int) Result {
	if limit <= 0 {
		limit = 100
	}
	channelID, err := e.resolveSlackChannelID(channelRef)
	if err != nil {
		return Result{Status: http.StatusNotFound, Body: map[string]any{"ok": false, "error": "channel_not_found"}}
	}
	messages := []map[string]any{}
	err = e.Store.WithDB(func(db *sql.DB) error {
		rows, err := db.Query(`SELECT id, channel_id, ts, user_id, text, COALESCE(thread_ts,''), created_at FROM slack_messages WHERE channel_id=? ORDER BY id DESC LIMIT ?`, channelID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			var chID, ts, userID, text, threadTS, createdAt string
			if err := rows.Scan(&id, &chID, &ts, &userID, &text, &threadTS, &createdAt); err != nil {
				return err
			}
			msg := map[string]any{
				"id":         id,
				"channel":    chID,
				"channel_id": chID,
				"ts":         ts,
				"user":       userID,
				"user_id":    userID,
				"text":       text,
				"created_at": createdAt,
			}
			if threadTS != "" {
				msg["thread_ts"] = threadTS
			}
			messages = append(messages, msg)
		}
		return rows.Err()
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}
	return Result{Status: http.StatusOK, Body: map[string]any{"ok": true, "messages": messages}}
}

func (e *Engine) SlackPostMessage(body map[string]any) Result {
	channelRef := asString(body, "channel")
	text := asString(body, "text")
	if channelRef == "" || text == "" {
		return Result{Status: http.StatusBadRequest, Body: map[string]any{"ok": false, "error": "invalid_arguments"}}
	}
	channelID, err := e.resolveSlackChannelID(channelRef)
	if err != nil {
		return Result{Status: http.StatusNotFound, Body: map[string]any{"ok": false, "error": "channel_not_found"}}
	}
	userID := asString(body, "user")
	if userID == "" {
		userID = asString(body, "user_id")
	}
	if userID == "" {
		userID = "U_AGENT"
	}
	threadTS := asString(body, "thread_ts")
	seq := slackTSSeq.Add(1)
	ts := fmt.Sprintf("%d.%06d", time.Now().Unix(), seq%1000000)
	now := time.Now().UTC().Format(time.RFC3339)

	var id int64
	err = e.Store.WithDB(func(db *sql.DB) error {
		var threadVal sql.NullString
		if threadTS != "" {
			threadVal = sql.NullString{String: threadTS, Valid: true}
		}
		res, err := db.Exec(`INSERT INTO slack_messages (channel_id, ts, user_id, text, thread_ts, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
			channelID, ts, userID, text, threadVal, now)
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		return nil
	})
	if err != nil {
		return Result{Status: http.StatusInternalServerError, Err: err}
	}

	msg := map[string]any{
		"id":         id,
		"channel":    channelID,
		"channel_id": channelID,
		"ts":         ts,
		"user":       userID,
		"user_id":    userID,
		"text":       text,
		"created_at": now,
	}
	if threadTS != "" {
		msg["thread_ts"] = threadTS
	}

	return Result{
		Status: http.StatusOK,
		Body: map[string]any{
			"ok":      true,
			"channel": channelID,
			"ts":      ts,
			"message": msg,
		},
	}
}
