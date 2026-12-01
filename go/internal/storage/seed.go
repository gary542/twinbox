package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// SnapshotInfo describes a point-in-time SQLite snapshot file.
type SnapshotInfo struct {
	Label     string `json:"label"`
	CreatedAt string `json:"createdAt"`
	SizeBytes int64  `json:"sizeBytes"`
}

// ListSnapshotInfos returns snapshot metadata sorted by label.
func (s *Store) ListSnapshotInfos() ([]SnapshotInfo, error) {
	entries, err := os.ReadDir(s.SnapshotsDir())
	if err != nil {
		if os.IsNotExist(err) {
			return []SnapshotInfo{}, nil
		}
		return nil, err
	}
	out := make([]SnapshotInfo, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".db") {
			info, err := e.Info()
			if err != nil {
				continue
			}
			out = append(out, SnapshotInfo{
				Label:     strings.TrimSuffix(e.Name(), ".db"),
				CreatedAt: info.ModTime().UTC().Format(time.RFC3339),
				SizeBytes: info.Size(),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out, nil
}

// SeedData defines the structured seed payload matching spec/scenario.schema.json.
type SeedData struct {
	GitHub *GitHubSeed  `json:"github,omitempty" yaml:"github,omitempty"`
	Slack  *SlackSeed   `json:"slack,omitempty" yaml:"slack,omitempty"`
	Stripe *StripeSeed  `json:"stripe,omitempty" yaml:"stripe,omitempty"`
	Linear *LinearSeed  `json:"linear,omitempty" yaml:"linear,omitempty"`
	Custom []CustomSeed `json:"custom,omitempty" yaml:"custom,omitempty"`
}

type GitHubSeed struct {
	Repos    []GitHubRepoSeed    `json:"repos,omitempty" yaml:"repos,omitempty"`
	Issues   []GitHubIssueSeed   `json:"issues,omitempty" yaml:"issues,omitempty"`
	Comments []GitHubCommentSeed `json:"comments,omitempty" yaml:"comments,omitempty"`
	Pulls    []GitHubPullSeed    `json:"pulls,omitempty" yaml:"pulls,omitempty"`
}

type GitHubRepoSeed struct {
	Owner         string `json:"owner" yaml:"owner"`
	Name          string `json:"name" yaml:"name"`
	Description   string `json:"description,omitempty" yaml:"description,omitempty"`
	DefaultBranch string `json:"default_branch,omitempty" yaml:"default_branch,omitempty"`
	Private       bool   `json:"private,omitempty" yaml:"private,omitempty"`
}

type GitHubIssueSeed struct {
	Owner  string   `json:"owner" yaml:"owner"`
	Repo   string   `json:"repo" yaml:"repo"`
	Number int      `json:"number,omitempty" yaml:"number,omitempty"`
	Title  string   `json:"title" yaml:"title"`
	Body   string   `json:"body,omitempty" yaml:"body,omitempty"`
	State  string   `json:"state,omitempty" yaml:"state,omitempty"`
	Labels []string `json:"labels,omitempty" yaml:"labels,omitempty"`
	Author string   `json:"author,omitempty" yaml:"author,omitempty"`
}

type GitHubCommentSeed struct {
	Owner       string `json:"owner" yaml:"owner"`
	Repo        string `json:"repo" yaml:"repo"`
	IssueNumber int    `json:"issue_number" yaml:"issue_number"`
	Body        string `json:"body" yaml:"body"`
	Author      string `json:"author,omitempty" yaml:"author,omitempty"`
}

type GitHubPullSeed struct {
	Owner  string `json:"owner" yaml:"owner"`
	Repo   string `json:"repo" yaml:"repo"`
	Number int    `json:"number,omitempty" yaml:"number,omitempty"`
	Title  string `json:"title" yaml:"title"`
	Body   string `json:"body,omitempty" yaml:"body,omitempty"`
	Head   string `json:"head,omitempty" yaml:"head,omitempty"`
	Base   string `json:"base,omitempty" yaml:"base,omitempty"`
	State  string `json:"state,omitempty" yaml:"state,omitempty"`
	Merged bool   `json:"merged,omitempty" yaml:"merged,omitempty"`
	Author string `json:"author,omitempty" yaml:"author,omitempty"`
}

type SlackSeed struct {
	Channels []SlackChannelSeed `json:"channels,omitempty" yaml:"channels,omitempty"`
	Messages []SlackMessageSeed `json:"messages,omitempty" yaml:"messages,omitempty"`
}

type SlackChannelSeed struct {
	ID        string `json:"id,omitempty" yaml:"id,omitempty"`
	Name      string `json:"name" yaml:"name"`
	Topic     string `json:"topic,omitempty" yaml:"topic,omitempty"`
	IsPrivate bool   `json:"is_private,omitempty" yaml:"is_private,omitempty"`
}

type SlackMessageSeed struct {
	ChannelID string `json:"channel_id" yaml:"channel_id"`
	Channel   string `json:"channel,omitempty" yaml:"channel,omitempty"`
	UserID    string `json:"user_id,omitempty" yaml:"user_id,omitempty"`
	Text      string `json:"text" yaml:"text"`
	TS        string `json:"ts,omitempty" yaml:"ts,omitempty"`
	ThreadTS  string `json:"thread_ts,omitempty" yaml:"thread_ts,omitempty"`
}

type StripeSeed struct {
	Customers []StripeCustomerSeed `json:"customers,omitempty" yaml:"customers,omitempty"`
	Charges   []StripeChargeSeed   `json:"charges,omitempty" yaml:"charges,omitempty"`
	Refunds   []StripeRefundSeed   `json:"refunds,omitempty" yaml:"refunds,omitempty"`
}

type StripeCustomerSeed struct {
	ID       string         `json:"id,omitempty" yaml:"id,omitempty"`
	Email    string         `json:"email,omitempty" yaml:"email,omitempty"`
	Name     string         `json:"name,omitempty" yaml:"name,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty" yaml:"metadata,omitempty"`
}

type StripeChargeSeed struct {
	ID             string         `json:"id,omitempty" yaml:"id,omitempty"`
	CustomerID     string         `json:"customer_id,omitempty" yaml:"customer_id,omitempty"`
	Customer       string         `json:"customer,omitempty" yaml:"customer,omitempty"`
	Amount         int64          `json:"amount" yaml:"amount"`
	AmountRefunded int64          `json:"amount_refunded,omitempty" yaml:"amount_refunded,omitempty"`
	Currency       string         `json:"currency,omitempty" yaml:"currency,omitempty"`
	Status         string         `json:"status,omitempty" yaml:"status,omitempty"`
	Description    string         `json:"description,omitempty" yaml:"description,omitempty"`
	Metadata       map[string]any `json:"metadata,omitempty" yaml:"metadata,omitempty"`
}

type StripeRefundSeed struct {
	ID       string `json:"id,omitempty" yaml:"id,omitempty"`
	ChargeID string `json:"charge_id" yaml:"charge_id"`
	Charge   string `json:"charge,omitempty" yaml:"charge,omitempty"`
	Amount   int64  `json:"amount" yaml:"amount"`
	Currency string `json:"currency,omitempty" yaml:"currency,omitempty"`
	Reason   string `json:"reason,omitempty" yaml:"reason,omitempty"`
	Status   string `json:"status,omitempty" yaml:"status,omitempty"`
}

type LinearSeed struct {
	Issues []LinearIssueSeed `json:"issues,omitempty" yaml:"issues,omitempty"`
}

type LinearIssueSeed struct {
	ID          string   `json:"id,omitempty" yaml:"id,omitempty"`
	Identifier  string   `json:"identifier,omitempty" yaml:"identifier,omitempty"`
	TeamKey     string   `json:"team_key,omitempty" yaml:"team_key,omitempty"`
	Title       string   `json:"title" yaml:"title"`
	Description string   `json:"description,omitempty" yaml:"description,omitempty"`
	State       string   `json:"state,omitempty" yaml:"state,omitempty"`
	Priority    int      `json:"priority,omitempty" yaml:"priority,omitempty"`
	Assignee    string   `json:"assignee,omitempty" yaml:"assignee,omitempty"`
	Labels      []string `json:"labels,omitempty" yaml:"labels,omitempty"`
}

type CustomSeed struct {
	Twin   string         `json:"twin" yaml:"twin"`
	Entity string         `json:"entity" yaml:"entity"`
	ID     string         `json:"id,omitempty" yaml:"id,omitempty"`
	Data   map[string]any `json:"data" yaml:"data"`
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Seed inserts initial records into built-in and custom twin tables.
func (s *Store) Seed(seed *SeedData) (map[string]int, error) {
	counts := map[string]int{}
	if seed == nil {
		return counts, nil
	}
	now := time.Now().UTC().Format(time.RFC3339)

	err := s.WithTx(func(tx *sql.Tx) error {
		if seed.GitHub != nil {
			for _, r := range seed.GitHub.Repos {
				branch := r.DefaultBranch
				if branch == "" {
					branch = "main"
				}
				fullName := r.Owner + "/" + r.Name
				_, err := tx.Exec(`
					INSERT INTO github_repos (owner, name, full_name, description, default_branch, private, created_at)
					VALUES (?, ?, ?, ?, ?, ?, ?)
					ON CONFLICT(full_name) DO UPDATE SET description=excluded.description, default_branch=excluded.default_branch`,
					r.Owner, r.Name, fullName, r.Description, branch, boolToInt(r.Private), now,
				)
				if err != nil {
					return err
				}
				counts["github_repos"]++
			}
			for _, iss := range seed.GitHub.Issues {
				num := iss.Number
				if num <= 0 {
					var maxNum sql.NullInt64
					_ = tx.QueryRow(`SELECT MAX(number) FROM github_issues WHERE owner=? AND repo=?`, iss.Owner, iss.Repo).Scan(&maxNum)
					num = int(maxNum.Int64) + 1
				}
				state := iss.State
				if state == "" {
					state = "open"
				}
				author := iss.Author
				if author == "" {
					author = "octocat"
				}
				labels := iss.Labels
				if labels == nil {
					labels = []string{}
				}
				labelsJSON, _ := json.Marshal(labels)
				_, err := tx.Exec(`
					INSERT INTO github_issues (owner, repo, number, title, body, state, labels_json, author, created_at, updated_at)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
					ON CONFLICT(owner, repo, number) DO UPDATE SET title=excluded.title, body=excluded.body, state=excluded.state, labels_json=excluded.labels_json, updated_at=excluded.updated_at`,
					iss.Owner, iss.Repo, num, iss.Title, iss.Body, state, string(labelsJSON), author, now, now,
				)
				if err != nil {
					return err
				}
				counts["github_issues"]++
			}
			for _, c := range seed.GitHub.Comments {
				author := c.Author
				if author == "" {
					author = "twinbox-agent"
				}
				_, err := tx.Exec(`
					INSERT INTO github_comments (owner, repo, issue_number, body, author, created_at)
					VALUES (?, ?, ?, ?, ?, ?)`,
					c.Owner, c.Repo, c.IssueNumber, c.Body, author, now,
				)
				if err != nil {
					return err
				}
				counts["github_comments"]++
			}
			for _, p := range seed.GitHub.Pulls {
				num := p.Number
				if num <= 0 {
					var maxNum sql.NullInt64
					_ = tx.QueryRow(`SELECT MAX(number) FROM github_pulls WHERE owner=? AND repo=?`, p.Owner, p.Repo).Scan(&maxNum)
					num = int(maxNum.Int64) + 1
				}
				head := p.Head
				if head == "" {
					head = "feature"
				}
				base := p.Base
				if base == "" {
					base = "main"
				}
				state := p.State
				if state == "" {
					state = "open"
				}
				author := p.Author
				if author == "" {
					author = "octocat"
				}
				var mergedAt sql.NullString
				if p.Merged {
					mergedAt = sql.NullString{String: now, Valid: true}
					state = "closed"
				}
				_, err := tx.Exec(`
					INSERT INTO github_pulls (owner, repo, number, title, body, head, base, state, merged, merged_at, author, created_at, updated_at)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
					ON CONFLICT(owner, repo, number) DO UPDATE SET title=excluded.title, body=excluded.body, state=excluded.state, merged=excluded.merged, merged_at=excluded.merged_at, updated_at=excluded.updated_at`,
					p.Owner, p.Repo, num, p.Title, p.Body, head, base, state, boolToInt(p.Merged), mergedAt, author, now, now,
				)
				if err != nil {
					return err
				}
				counts["github_pulls"]++
			}
		}

		if seed.Slack != nil {
			for _, ch := range seed.Slack.Channels {
				id := ch.ID
				if id == "" {
					id = "C" + strings.ToUpper(strings.ReplaceAll(uuid.NewString(), "-", "")[:8])
				}
				_, err := tx.Exec(`
					INSERT INTO slack_channels (id, name, topic, is_private, created_at)
					VALUES (?, ?, ?, ?, ?)
					ON CONFLICT(name) DO UPDATE SET topic=excluded.topic`,
					id, strings.TrimPrefix(ch.Name, "#"), ch.Topic, boolToInt(ch.IsPrivate), now,
				)
				if err != nil {
					return err
				}
				counts["slack_channels"]++
			}
			for i, m := range seed.Slack.Messages {
				chID := m.ChannelID
				if chID == "" {
					chID = m.Channel
				}
				userID := m.UserID
				if userID == "" {
					userID = "U_AGENT"
				}
				ts := m.TS
				if ts == "" {
					ts = fmt.Sprintf("%d.%06d", time.Now().Unix(), i+1)
				}
				var threadTS sql.NullString
				if m.ThreadTS != "" {
					threadTS = sql.NullString{String: m.ThreadTS, Valid: true}
				}
				_, err := tx.Exec(`
					INSERT OR REPLACE INTO slack_messages (channel_id, ts, user_id, text, thread_ts, created_at)
					VALUES (?, ?, ?, ?, ?, ?)`,
					chID, ts, userID, m.Text, threadTS, now,
				)
				if err != nil {
					return err
				}
				counts["slack_messages"]++
			}
		}

		if seed.Stripe != nil {
			for _, c := range seed.Stripe.Customers {
				id := c.ID
				if id == "" {
					id = "cus_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:14]
				}
				meta := c.Metadata
				if meta == nil {
					meta = map[string]any{}
				}
				metaJSON, _ := json.Marshal(meta)
				_, err := tx.Exec(`
					INSERT OR REPLACE INTO stripe_customers (id, email, name, metadata_json, created_at)
					VALUES (?, ?, ?, ?, ?)`,
					id, c.Email, c.Name, string(metaJSON), now,
				)
				if err != nil {
					return err
				}
				counts["stripe_customers"]++
			}
			for _, ch := range seed.Stripe.Charges {
				id := ch.ID
				if id == "" {
					id = "ch_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:14]
				}
				custID := ch.CustomerID
				if custID == "" {
					custID = ch.Customer
				}
				curr := ch.Currency
				if curr == "" {
					curr = "usd"
				}
				status := ch.Status
				if status == "" {
					status = "succeeded"
				}
				meta := ch.Metadata
				if meta == nil {
					meta = map[string]any{}
				}
				metaJSON, _ := json.Marshal(meta)
				_, err := tx.Exec(`
					INSERT OR REPLACE INTO stripe_charges (id, customer_id, amount, amount_refunded, currency, status, description, metadata_json, created_at)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
					id, custID, ch.Amount, ch.AmountRefunded, curr, status, ch.Description, string(metaJSON), now,
				)
				if err != nil {
					return err
				}
				counts["stripe_charges"]++
			}
			for _, rf := range seed.Stripe.Refunds {
				id := rf.ID
				if id == "" {
					id = "re_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:14]
				}
				chargeID := rf.ChargeID
				if chargeID == "" {
					chargeID = rf.Charge
				}
				curr := rf.Currency
				if curr == "" {
					curr = "usd"
				}
				status := rf.Status
				if status == "" {
					status = "succeeded"
				}
				_, err := tx.Exec(`
					INSERT OR REPLACE INTO stripe_refunds (id, charge_id, amount, currency, reason, status, metadata_json, created_at)
					VALUES (?, ?, ?, ?, ?, ?, '{}', ?)`,
					id, chargeID, rf.Amount, curr, rf.Reason, status, now,
				)
				if err != nil {
					return err
				}
				counts["stripe_refunds"]++
			}
		}

		if seed.Linear != nil {
			for _, iss := range seed.Linear.Issues {
				id := iss.ID
				if id == "" {
					id = "lin_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
				}
				teamKey := iss.TeamKey
				if teamKey == "" {
					teamKey = "ENG"
				}
				ident := iss.Identifier
				if ident == "" {
					var cnt int
					_ = tx.QueryRow(`SELECT COUNT(*) FROM linear_issues WHERE team_key=?`, teamKey).Scan(&cnt)
					ident = fmt.Sprintf("%s-%d", teamKey, cnt+1)
				}
				state := iss.State
				if state == "" {
					state = "Todo"
				}
				prio := iss.Priority
				if prio == 0 {
					prio = 2
				}
				labels := iss.Labels
				if labels == nil {
					labels = []string{}
				}
				labelsJSON, _ := json.Marshal(labels)
				_, err := tx.Exec(`
					INSERT OR REPLACE INTO linear_issues (id, identifier, team_key, title, description, state, priority, assignee, labels_json, created_at, updated_at)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
					id, ident, teamKey, iss.Title, iss.Description, state, prio, iss.Assignee, string(labelsJSON), now, now,
				)
				if err != nil {
					return err
				}
				counts["linear_issues"]++
			}
		}

		for _, rec := range seed.Custom {
			id := rec.ID
			if id == "" {
				if existingID, ok := rec.Data["id"].(string); ok && existingID != "" {
					id = existingID
				} else {
					id = uuid.NewString()[:12]
				}
			}
			data := map[string]any{}
			for k, v := range rec.Data {
				data[k] = v
			}
			data["id"] = id
			dataJSON, _ := json.Marshal(data)
			_, err := tx.Exec(`
				INSERT OR REPLACE INTO custom_records (twin, entity, id, data_json, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?)`,
				rec.Twin, rec.Entity, id, string(dataJSON), now, now,
			)
			if err != nil {
				return err
			}
			counts["custom_records"]++
		}

		return nil
	})
	return counts, err
}

// SaveSandboxFile writes a persisted config file (e.g. chaos.json, policy.yaml) inside the sandbox dir.
func (s *Store) SaveSandboxFile(name string, data []byte) error {
	return os.WriteFile(filepath.Join(s.SandboxDir(), name), data, 0o644)
}

// ReadSandboxFile reads a persisted config file inside the sandbox dir.
func (s *Store) ReadSandboxFile(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(s.SandboxDir(), name))
}
