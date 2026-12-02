package cloud

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var clientDLPPatterns = []struct {
	label string
	re    *regexp.Regexp
}{
	{"STRIPE_KEY", regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}\b`)},
	{"GITHUB_TOKEN", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b`)},
	{"GITHUB_PAT", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`)},
	{"SLACK_TOKEN", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{"AWS_ACCESS_KEY", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"TWINBOX_TOKEN", regexp.MustCompile(`\btbx_(?:live|demo|pat)_[A-Za-z0-9_-]{8,}\b`)},
	{"BEARER_TOKEN", regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b`)},
}

// IsOfflineMode reports whether TwinBox is locked into offline/air-gapped mode via TWINBOX_OFFLINE.
func IsOfflineMode() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("TWINBOX_OFFLINE")))
	return v == "1" || v == "true" || v == "yes"
}

func assertCloudAllowed() error {
	if IsOfflineMode() {
		return fmt.Errorf("twinbox is running in offline/air-gapped mode (TWINBOX_OFFLINE=1): outbound TwinBox Cloud network requests are blocked")
	}
	return nil
}

func RedactString(s string) (string, int) {
	out := s
	count := 0
	for _, pat := range clientDLPPatterns {
		matches := pat.re.FindAllStringIndex(out, -1)
		if len(matches) > 0 {
			count += len(matches)
			out = pat.re.ReplaceAllString(out, "[REDACTED:"+pat.label+"]")
		}
	}
	return out, count
}

func RedactAny(v any) (any, int) {
	switch x := v.(type) {
	case string:
		return RedactString(x)
	case []any:
		out := make([]any, len(x))
		total := 0
		for i, item := range x {
			r, c := RedactAny(item)
			out[i] = r
			total += c
		}
		return out, total
	case map[string]any:
		out := make(map[string]any, len(x))
		total := 0
		for k, val := range x {
			r, c := RedactAny(val)
			out[k] = r
			total += c
		}
		return out, total
	default:
		return v, 0
	}
}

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
	RedactedCount int    `json:"redactedCount,omitempty"`
	ExpiresAt     string `json:"expiresAt,omitempty"`
	Message       string `json:"message,omitempty"`
}

type DeviceStartResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

type OrgPolicyResponse struct {
	OK      bool   `json:"ok"`
	Name    string `json:"name,omitempty"`
	Version int    `json:"version,omitempty"`
	YAML    string `json:"yaml,omitempty"`
	Error   string `json:"error,omitempty"`
}

type CloudSandboxInfo struct {
	ID          string `json:"id"`
	TwinType    string `json:"twinType"`
	Name        string `json:"name"`
	MCPURL      string `json:"mcpUrl"`
	RestBaseURL string `json:"restBaseUrl"`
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

func (a *Adapter) StartDeviceLogin(cloudURL string) (*DeviceStartResponse, error) {
	if err := assertCloudAllowed(); err != nil {
		return nil, err
	}
	if cloudURL == "" {
		cloudURL = "https://cloud.twinbox.dev"
	}
	base := strings.TrimRight(cloudURL, "/")
	resp, err := http.Post(base+"/v1/auth/device/start", "application/json", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("device login start failed (HTTP %d)", resp.StatusCode)
	}
	var out DeviceStartResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (a *Adapter) PollDeviceLogin(cloudURL, deviceCode string, timeout time.Duration) (LoginResponse, error) {
	base := strings.TrimRight(cloudURL, "/")
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		body, _ := json.Marshal(map[string]string{"device_code": deviceCode})
		resp, err := http.Post(base+"/v1/auth/device/poll", "application/json", bytes.NewReader(body))
		if err != nil {
			return LoginResponse{}, err
		}
		var data struct {
			Status      string `json:"status"`
			AccessToken string `json:"access_token"`
			Error       string `json:"error"`
			User        struct {
				Email string `json:"email"`
				Name  string `json:"name"`
				Plan  string `json:"plan"`
			} `json:"user"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&data)
		resp.Body.Close()

		if data.Status == "approved" && data.AccessToken != "" {
			return a.Login(false, data.AccessToken, data.User.Email, base)
		}
		if data.Status == "expired" || data.Status == "consumed" {
			return LoginResponse{}, fmt.Errorf("device login failed: %s", data.Error)
		}
		time.Sleep(1 * time.Second)
	}
	return LoginResponse{}, fmt.Errorf("timed out waiting for browser device authorization")
}

func (a *Adapter) PullOrgPolicy() (*OrgPolicyResponse, error) {
	if err := assertCloudAllowed(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	_ = a.load()
	sess := a.session
	a.mu.Unlock()

	if !sess.Authenticated || sess.Mode != "cloud" {
		return nil, fmt.Errorf("sign in to TwinBox Cloud first (`twinbox login --cloud-url ...`)")
	}
	req, _ := http.NewRequest(http.MethodGet, strings.TrimRight(sess.CloudURL, "/")+"/v1/policies/active", nil)
	req.Header.Set("Authorization", "Bearer "+sess.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out OrgPolicyResponse
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode >= 400 || !out.OK {
		if out.Error == "" {
			out.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return &out, fmt.Errorf("%s", out.Error)
	}
	return &out, nil
}

func (a *Adapter) ConnectEnterpriseTwin(twinType, name string) (*CloudSandboxInfo, error) {
	if err := assertCloudAllowed(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	_ = a.load()
	sess := a.session
	a.mu.Unlock()

	if !sess.Authenticated || sess.Mode != "cloud" {
		return nil, fmt.Errorf("sign in to TwinBox Cloud first (`twinbox login --cloud-url ...`)")
	}
	payload, _ := json.Marshal(map[string]string{"twinType": twinType, "name": name})
	req, _ := http.NewRequest(http.MethodPost, strings.TrimRight(sess.CloudURL, "/")+"/v1/sandboxes", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+sess.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var data struct {
		OK      bool              `json:"ok"`
		Sandbox *CloudSandboxInfo `json:"sandbox"`
		Error   string            `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&data)
	if resp.StatusCode >= 400 || !data.OK || data.Sandbox == nil {
		if data.Error == "" {
			data.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return nil, fmt.Errorf("%s", data.Error)
	}
	return data.Sandbox, nil
}

type PublishCertResponse struct {
	OK        bool   `json:"ok"`
	CertID    string `json:"certId"`
	VerifyURL string `json:"verifyUrl"`
	Error     string `json:"error,omitempty"`
}

func (a *Adapter) PublishCertificate(certObj any, visibility string) (*PublishCertResponse, error) {
	if err := assertCloudAllowed(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	_ = a.load()
	sess := a.session
	a.mu.Unlock()

	if !sess.Authenticated || sess.Mode != "cloud" {
		return nil, fmt.Errorf("sign in to TwinBox Cloud first (`twinbox login --device`)")
	}
	if visibility == "" {
		visibility = "unlisted"
	}
	payload, _ := json.Marshal(map[string]any{"certificate": certObj, "visibility": visibility})
	req, _ := http.NewRequest(http.MethodPost, strings.TrimRight(sess.CloudURL, "/")+"/v1/certifications", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+sess.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out PublishCertResponse
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode >= 400 || !out.OK {
		if out.Error == "" {
			out.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return &out, fmt.Errorf("%s", out.Error)
	}
	return &out, nil
}

func (a *Adapter) Share(runID, title string) ShareResponse {
	return a.ShareWithTraces(runID, title, "unlisted", nil)
}

func (a *Adapter) ShareWithTraces(runID, title, visibility string, traces []any) ShareResponse {
	a.mu.Lock()
	_ = a.load()
	sess := a.session
	a.mu.Unlock()

	if !sess.Authenticated {
		return ShareResponse{
			OK:            false,
			RequiresLogin: true,
			Message:       "Run `twinbox login --demo` or sign in to TwinBox Cloud to generate shareable trace permalinks.",
		}
	}
	if runID == "" {
		runID = "latest"
	}
	if visibility != "private" {
		visibility = "unlisted"
	}

	// Client-side DLP redaction before upload
	safeTitle, c1 := RedactString(title)
	if safeTitle == "" {
		safeTitle = "TwinBox Run " + runID
	}
	safeTracesAny, c2 := RedactAny(traces)
	clientRedacted := c1 + c2

	if sess.Mode == "cloud" {
		if err := assertCloudAllowed(); err != nil {
			return ShareResponse{OK: false, Message: err.Error()}
		}
		base := strings.TrimRight(sess.CloudURL, "/")
		bodyBytes, _ := json.Marshal(map[string]any{
			"runId":      runID,
			"title":      safeTitle,
			"visibility": visibility,
			"traces":     safeTracesAny,
			"summary":    map[string]any{"runtime": "go", "runId": runID},
		})
		req, _ := http.NewRequest(http.MethodPost, base+"/v1/shares", bytes.NewReader(bodyBytes))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+sess.Token)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			var data struct {
				OK            bool   `json:"ok"`
				ShareID       string `json:"shareId"`
				ShareURL      string `json:"shareUrl"`
				RedactedCount int    `json:"redactedCount"`
				ExpiresAt     string `json:"expiresAt"`
				Error         string `json:"error"`
			}
			_ = json.Unmarshal(raw, &data)
			if resp.StatusCode < 400 && data.OK {
				return ShareResponse{
					OK:            true,
					RequiresLogin: false,
					ShareID:       data.ShareID,
					ShareURL:      data.ShareURL,
					RedactedCount: clientRedacted + data.RedactedCount,
					ExpiresAt:     data.ExpiresAt,
				}
			}
			return ShareResponse{
				OK:      false,
				Message: data.Error,
			}
		}
	}

	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%d", runID, safeTitle, time.Now().UnixNano())))
	shareID := "shr_" + hex.EncodeToString(sum[:])[:12]
	shareURL := fmt.Sprintf("%s/traces/%s?run=%s", strings.TrimRight(sess.CloudURL, "/"), shareID, runID)
	return ShareResponse{
		OK:            true,
		RequiresLogin: false,
		ShareID:       shareID,
		ShareURL:      shareURL,
		RedactedCount: clientRedacted,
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
