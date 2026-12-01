package cloud

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type UserInfo struct {
	Email string `json:"email"`
	Name  string `json:"name"`
	Plan  string `json:"plan"`
}

type Session struct {
	Authenticated bool      `json:"authenticated"`
	Mode          string    `json:"mode"` // local | demo-preview | cloud
	User          *UserInfo `json:"user,omitempty"`
	Token         string    `json:"token,omitempty"`
	CloudURL      string    `json:"cloudUrl"`
	LoggedInAt    string    `json:"loggedInAt,omitempty"`
}

type StatusResponse struct {
	Authenticated bool      `json:"authenticated"`
	Mode          string    `json:"mode"`
	User          *UserInfo `json:"user,omitempty"`
	CloudURL      string    `json:"cloudUrl"`
}

type LoginResponse struct {
	OK            bool    `json:"ok"`
	Authenticated bool    `json:"authenticated"`
	Session       Session `json:"session"`
}

type ShareResponse struct {
	OK            bool   `json:"ok"`
	RequiresLogin bool   `json:"requiresLogin"`
	ShareURL      string `json:"shareUrl,omitempty"`
	ShareID       string `json:"shareId,omitempty"`
	Message       string `json:"message,omitempty"`
}

type EnterpriseTwin struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Category    string   `json:"category"`
	Description string   `json:"description"`
	Tier        string   `json:"tier"`
	Protocols   []string `json:"protocols"`
}

type Adapter struct {
	mu      sync.Mutex
	dataDir string
	session Session
}

func NewAdapter(dataDir string) *Adapter {
	if dataDir == "" {
		dataDir = ".twinbox"
	}
	a := &Adapter{
		dataDir: dataDir,
		session: Session{
			Authenticated: false,
			Mode:          "local",
			CloudURL:      "https://cloud.twinbox.dev",
		},
	}
	_ = a.load()
	return a
}

func (a *Adapter) sessionPath() string {
	return filepath.Join(a.dataDir, "cloud-session.json")
}

func (a *Adapter) load() error {
	b, err := os.ReadFile(a.sessionPath())
	if err != nil {
		return err
	}
	var s Session
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if s.CloudURL == "" {
		s.CloudURL = "https://cloud.twinbox.dev"
	}
	if s.Mode == "" {
		s.Mode = "local"
	}
	a.session = s
	return nil
}

func (a *Adapter) saveLocked() error {
	if err := os.MkdirAll(a.dataDir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(a.session, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(a.sessionPath(), b, 0o600)
}

func (a *Adapter) Status() StatusResponse {
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.load()
	return StatusResponse{
		Authenticated: a.session.Authenticated,
		Mode:          a.session.Mode,
		User:          a.session.User,
		CloudURL:      a.session.CloudURL,
	}
}

func (a *Adapter) Login(demo bool, token, email, cloudURL string) (LoginResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if cloudURL == "" {
		cloudURL = "https://cloud.twinbox.dev"
	}
	cloudURL = strings.TrimRight(cloudURL, "/")

	if demo {
		if email == "" {
			email = "demo@twinbox.dev"
		}
		a.session = Session{
			Authenticated: true,
			Mode:          "demo-preview",
			Token:         "tbx_demo_preview_token",
			CloudURL:      cloudURL,
			LoggedInAt:    time.Now().UTC().Format(time.RFC3339),
			User: &UserInfo{
				Email: email,
				Name:  "TwinBox Demo Preview",
				Plan:  "cloud-preview",
			},
		}
	} else {
		if strings.TrimSpace(token) == "" {
			return LoginResponse{}, fmt.Errorf("token is required when demo is false")
		}
		if email == "" {
			email = "developer@twinbox.dev"
		}
		a.session = Session{
			Authenticated: true,
			Mode:          "cloud",
			Token:         token,
			CloudURL:      cloudURL,
			LoggedInAt:    time.Now().UTC().Format(time.RFC3339),
			User: &UserInfo{
				Email: email,
				Name:  "TwinBox Cloud User",
				Plan:  "team",
			},
		}
	}
	if err := a.saveLocked(); err != nil {
		return LoginResponse{}, err
	}
	return LoginResponse{
		OK:            true,
		Authenticated: true,
		Session:       a.session,
	}, nil
}

func (a *Adapter) Share(runID, title string) ShareResponse {
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.load()

	if !a.session.Authenticated {
		return ShareResponse{
			OK:            false,
			RequiresLogin: true,
			Message:       "Run `twinbox login --demo` or sign in to TwinBox Cloud to generate shareable trace permalinks.",
		}
	}
	if runID == "" {
		runID = "latest"
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%d", runID, title, time.Now().UnixNano())))
	shareID := "shr_" + hex.EncodeToString(sum[:])[:12]
	shareURL := fmt.Sprintf("%s/traces/%s?run=%s", strings.TrimRight(a.session.CloudURL, "/"), shareID, runID)
	return ShareResponse{
		OK:            true,
		RequiresLogin: false,
		ShareID:       shareID,
		ShareURL:      shareURL,
	}
}

func EnterpriseCatalog() []EnterpriseTwin {
	return []EnterpriseTwin{
		{ID: "salesforce", Name: "Salesforce CRM", Category: "CRM & Revenue", Description: "Full SOQL, Leads, Opportunities, and Accounts stateful twin.", Tier: "Cloud", Protocols: []string{"REST", "MCP"}},
		{ID: "jira", Name: "Atlassian Jira", Category: "Project Management", Description: "Projects, Issues, Transitions, Sprint Boards, and Webhooks.", Tier: "Cloud", Protocols: []string{"REST", "MCP"}},
		{ID: "okta", Name: "Okta Identity", Category: "IAM & Security", Description: "Users, Groups, RBAC Policies, and SCIM provisioning.", Tier: "Enterprise", Protocols: []string{"REST", "MCP"}},
		{ID: "aws-iam", Name: "AWS IAM & S3", Category: "Cloud Infra", Description: "Buckets, IAM Roles, Policy Simulation, and STS Tokens.", Tier: "Enterprise", Protocols: []string{"REST", "MCP"}},
		{ID: "datadog", Name: "Datadog Observability", Category: "Monitoring", Description: "Metrics, Monitors, Incidents, and Log Pipelines.", Tier: "Cloud", Protocols: []string{"REST", "MCP"}},
		{ID: "pagerduty", Name: "PagerDuty", Category: "Incident Response", Description: "Incidents, Escalation Policies, and On-Call Schedules.", Tier: "Cloud", Protocols: []string{"REST", "MCP"}},
		{ID: "zendesk", Name: "Zendesk Support", Category: "Customer Support", Description: "Tickets, Macros, SLA Policies, and Customer Orgs.", Tier: "Cloud", Protocols: []string{"REST", "MCP"}},
		{ID: "hubspot", Name: "HubSpot", Category: "CRM & Marketing", Description: "Contacts, Companies, Deals, and Marketing Workflows.", Tier: "Cloud", Protocols: []string{"REST", "MCP"}},
	}
}
