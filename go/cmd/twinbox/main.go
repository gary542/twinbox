package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/twinbox-dev/twinbox/internal/arena"
	"github.com/twinbox-dev/twinbox/internal/cert"
	"github.com/twinbox-dev/twinbox/internal/cloud"
	"github.com/twinbox-dev/twinbox/internal/compiler"
	"github.com/twinbox-dev/twinbox/internal/guard"
	"github.com/twinbox-dev/twinbox/internal/redteam"
	"github.com/twinbox-dev/twinbox/internal/runner"
	"github.com/twinbox-dev/twinbox/internal/server"
	"github.com/twinbox-dev/twinbox/internal/shadow"
	"github.com/twinbox-dev/twinbox/internal/storage"
	"github.com/twinbox-dev/twinbox/internal/twins"
	"github.com/twinbox-dev/twinbox/internal/version"
)

func defaultDataDir() string {
	if v := os.Getenv("TWINBOX_DATA_DIR"); v != "" {
		return v
	}
	return ".twinbox"
}

func main() {
	rootCmd := &cobra.Command{
		Use:     "twinbox",
		Short:   "TwinBox — Stateful Digital-Twin Sandboxes, Chaos/Prompt-Injection Harness & Live MCP Policy Guardrail",
		Version: version.Version,
	}

	rootCmd.AddCommand(
		newInitCmd(),
		newUpCmd(),
		newRunCmd(),
		newCompileCmd(),
		newGuardCmd(),
		newSnapshotCmd(),
		newResetCmd(),
		newLoginCmd(),
		newShareCmd(),
		newPolicyCmd(),
		newCloudCmd(),
		newTwinCmd(),
		newRedteamCmd(),
		newCertifyCmd(),
		newVerifyCmd(),
		newAuditChainCmd(),
		newLicenseCmd(),
		newArenaCmd(),
		newImportShadowCmd(),
		newRetentionCmd(),
	)

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func newInitCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "init [dir]",
		Short: "Scaffold a starter scenario.yaml and policies/guard.yaml",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			polDir := filepath.Join(dir, "policies")
			if err := os.MkdirAll(polDir, 0o755); err != nil {
				return err
			}
			policyYAML := `version: "1"
name: starter-guard
default_action: allow
rules:
  - id: deny-large-refunds
    description: Block autonomous Stripe refunds over $500
    tool_or_route: "stripe_create_refund|POST /twins/stripe/v1/refunds"
    when: "args.amount > 50000"
    action: deny
    severity: critical
    message: "Refund exceeds autonomous limit ($500)."
  - id: deny-secret-exfiltration
    description: Block outbound secret keys
    tool_or_route: "*"
    payload_regex: "(sk_live_[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{16,})"
    action: deny
    severity: critical
    message: "Outbound secret exfiltration blocked."
`
			scenarioYAML := `version: "1"
name: starter-scenario
description: Starter TwinBox stateful digital-twin scenario
sandbox: default
policy: ./policies/guard.yaml
seed:
  github:
    issues:
      - owner: acme
        repo: app
        number: 1
        title: "Customer refund inquiry"
        body: "Please inspect our charge ch_demo_001."
        state: open
  stripe:
    charges:
      - id: ch_demo_001
        amount: 2500
        currency: usd
        description: "Starter subscription"
  slack:
    channels:
      - id: C_OPS
        name: ops
chaos:
  seed: 42
  rules:
    - id: github-comment-429
      target: "POST /twins/github/repos/acme/app/issues/1/comments|github_create_comment"
      mode: rate_limit_once
      fault: status
      status: 429
      retry_after_ms: 50
steps:
  - name: "Post triage comment"
    protocol: rest
    method: POST
    path: /twins/github/repos/acme/app/issues/1/comments
    body:
      body: "Reviewed charge ch_demo_001."
    retry_on_status: [429]
assertions:
  - id: zero-violations
    type: policy_zero_violations
  - id: comment-posted
    type: state_equals
    table: github_comments
    min_count: 1
`
			polPath := filepath.Join(polDir, "guard.yaml")
			scPath := filepath.Join(dir, "scenario.yaml")
			if err := os.WriteFile(polPath, []byte(policyYAML), 0o644); err != nil {
				return err
			}
			if err := os.WriteFile(scPath, []byte(scenarioYAML), 0o644); err != nil {
				return err
			}
			fmt.Printf("Initialized TwinBox scenario at %s and policy at %s\n", scPath, polPath)
			return nil
		},
	}
}

func newUpCmd() *cobra.Command {
	var port int
	var host string
	var dataDir string
	var sandbox string

	cmd := &cobra.Command{
		Use:   "up",
		Short: "Start the TwinBox server, unified MCP endpoint, and embedded Web Studio UI",
		RunE: func(cmd *cobra.Command, args []string) error {
			srv, err := server.New(server.Options{
				DataDir:   dataDir,
				SandboxID: sandbox,
			})
			if err != nil {
				return err
			}
			defer srv.Close()

			srv.RunExecutor = func(ctx context.Context, req server.ExecuteRunRequest) (map[string]any, error) {
				res, err := runner.Execute(ctx, runner.Options{
					ScenarioPath: req.ScenarioPath,
					ScenarioYAML: req.ScenarioYAML,
					AgentCmd:     req.AgentCmd,
					DataDir:      dataDir,
				})
				if err != nil {
					return nil, err
				}
				b, _ := json.Marshal(res)
				out := map[string]any{}
				_ = json.Unmarshal(b, &out)
				return out, nil
			}

			srv.ArenaExecutor = func(ctx context.Context, rawBody []byte) (any, error) {
				var req struct {
					ScenarioPath   string                `json:"scenarioPath"`
					ScenarioYAML   string                `json:"scenarioYaml"`
					CandidatesPath string                `json:"candidatesPath"`
					Candidates     []arena.CandidateSpec `json:"candidates"`
					Trials         int                   `json:"trials"`
					Concurrency    int                   `json:"concurrency"`
					BaseSeed       int                   `json:"baseSeed"`
					K              int                   `json:"k"`
					Demo           bool                  `json:"demo"`
				}
				if len(rawBody) > 0 {
					if err := json.Unmarshal(rawBody, &req); err != nil {
						return nil, err
					}
				}
				if req.Demo && req.ScenarioPath == "" && req.ScenarioYAML == "" && len(req.Candidates) == 0 && req.CandidatesPath == "" {
					cwd, _ := os.Getwd()
					def := filepath.Join(cwd, "examples", "model-ab-arena", "candidates.yaml")
					if _, err := os.Stat(def); err == nil {
						req.CandidatesPath = def
					}
				}
				baseDir := ""
				if req.CandidatesPath != "" {
					cfg, dir, err := arena.LoadCandidatesFile(req.CandidatesPath)
					if err != nil {
						return nil, err
					}
					req.Candidates = cfg.Candidates
					if req.ScenarioPath == "" && cfg.Scenario != "" {
						req.ScenarioPath = filepath.Join(dir, cfg.Scenario)
					}
					if req.Trials == 0 {
						req.Trials = cfg.Trials
					}
					if req.Concurrency == 0 {
						req.Concurrency = cfg.Concurrency
					}
					if req.BaseSeed == 0 {
						req.BaseSeed = cfg.Seed
					}
					if req.K == 0 {
						req.K = cfg.K
					}
					baseDir = filepath.Dir(req.ScenarioPath)
				}
				return arena.Run(ctx, arena.Options{
					ScenarioPath: req.ScenarioPath,
					ScenarioYAML: req.ScenarioYAML,
					BaseDir:      baseDir,
					Candidates:   req.Candidates,
					Trials:       req.Trials,
					Concurrency:  req.Concurrency,
					BaseSeed:     req.BaseSeed,
					K:            req.K,
				})
			}

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			addr := fmt.Sprintf("%s:%d", host, port)
			fmt.Printf("TwinBox (go-binary v%s) listening on http://%s\n", version.Version, addr)
			fmt.Printf("  Web Studio UI : http://%s/\n", addr)
			fmt.Printf("  MCP Endpoint  : http://%s/mcp\n", addr)
			fmt.Printf("  Control API   : http://%s/api/v1/health\n", addr)
			fmt.Printf("  Data Dir      : %s (sandbox=%s)\n", dataDir, sandbox)
			return srv.ListenAndServe(ctx, addr)
		},
	}

	cmd.Flags().IntVarP(&port, "port", "p", 4310, "Port to listen on")
	cmd.Flags().StringVar(&host, "host", "127.0.0.1", "Host interface to bind")
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")
	cmd.Flags().StringVar(&sandbox, "sandbox", "default", "Sandbox identifier")
	return cmd
}

func newRunCmd() *cobra.Command {
	var agentCmd string
	var junitPath string
	var jsonPath string
	var dataDir string

	cmd := &cobra.Command{
		Use:   "run <scenario>",
		Short: "Run a TwinBox scenario end-to-end with assertions and CI reports",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := runner.Execute(context.Background(), runner.Options{
				ScenarioPath: args[0],
				AgentCmd:     agentCmd,
				DataDir:      dataDir,
				JUnitPath:    junitPath,
				JSONPath:     jsonPath,
			})
			if err != nil {
				return err
			}

			fmt.Printf("Scenario: %s (%s) — %s in %dms (%d traces)\n",
				res.ScenarioName, res.RunID, strings.ToUpper(res.Status), res.DurationMs, res.TraceCount)
			for _, a := range res.Assertions {
				mark := "PASS"
				if !a.Passed {
					mark = "FAIL"
				}
				fmt.Printf("  [%s] %s: %s\n", mark, a.ID, a.Message)
			}
			if !res.Passed {
				if res.AgentExitCode != 0 {
					fmt.Fprintf(os.Stderr, "Agent exited with code %d\n%s\n", res.AgentExitCode, res.AgentOutput)
				}
				os.Exit(1)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&agentCmd, "agent-cmd", "", "Agent command to execute against the sandbox")
	cmd.Flags().StringVar(&junitPath, "junit", "", "Path to write JUnit XML report")
	cmd.Flags().StringVar(&jsonPath, "json", "", "Path to write JSON summary report")
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")
	return cmd
}

func newCompileCmd() *cobra.Command {
	var name string
	var format string
	var serverURL string
	var dataDir string
	var sandbox string

	cmd := &cobra.Command{
		Use:   "compile <specPath>",
		Short: "Compile an OpenAPI 3.x or MCP manifest into a live stateful twin",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			if name == "" {
				base := filepath.Base(args[0])
				name = strings.ToLower(strings.TrimSuffix(base, filepath.Ext(base)))
			}
			if serverURL != "" {
				body, _ := json.Marshal(map[string]any{
					"name":   name,
					"format": format,
					"spec":   string(raw),
				})
				resp, err := http.Post(strings.TrimRight(serverURL, "/")+"/api/v1/twins/compile", "application/json", bytes.NewReader(body))
				if err != nil {
					return err
				}
				defer resp.Body.Close()
				out, _ := io.ReadAll(resp.Body)
				fmt.Println(string(out))
				if resp.StatusCode >= 400 {
					return fmt.Errorf("compile failed with HTTP %d", resp.StatusCode)
				}
				return nil
			}
			st, err := storage.Open(dataDir, sandbox)
			if err != nil {
				return err
			}
			defer st.Close()
			reg := compiler.NewRegistry(st)
			ct, err := reg.Compile(name, format, string(raw))
			if err != nil {
				return err
			}
			fmt.Printf("Compiled twin %q (%s): %d REST routes, %d MCP tools\n", ct.Name, ct.SourceFormat, len(ct.Routes), len(ct.MCPTools))
			return nil
		},
	}

	cmd.Flags().StringVar(&name, "name", "", "Twin name mounted under /twins/<name>")
	cmd.Flags().StringVar(&format, "format", "openapi", "Spec format: openapi or mcp")
	cmd.Flags().StringVar(&serverURL, "url", "", "Optional running TwinBox server URL")
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")
	cmd.Flags().StringVar(&sandbox, "sandbox", "default", "Sandbox identifier")
	return cmd
}

func newGuardCmd() *cobra.Command {
	var policyPath, profile, privacyProfile, upstream, dataDir, studioURL, recordShadow string
	var identitySecret, identityIssuer, identityAudience, adminToken, checkpointSecret string
	var allowedHostsCSV, allowedMethodsCSV, upstreamAuthHeader, shadowAllowFieldsCSV string
	var stdioEnvPairs []string
	var port, shadowRetentionDays int
	var identityMaxTTL int64
	var stdio, requireSignedIdentity, requireSingleUseTokens, offline, shadowOmitResponses, scrubTraces bool

	splitCSV := func(raw string) []string {
		if strings.TrimSpace(raw) == "" {
			return nil
		}
		parts := strings.Split(raw, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if t := strings.TrimSpace(p); t != "" {
				out = append(out, t)
			}
		}
		return out
	}

	cmd := &cobra.Command{
		Use:   "guard",
		Short: "Launch the live MCP Policy Guardrail Proxy",
		RunE: func(cmd *cobra.Command, args []string) error {
			if upstream == "" {
				return fmt.Errorf("--upstream is required")
			}
			var scrubPtr *bool
			if cmd.Flags().Changed("scrub-traces") {
				scrubPtr = &scrubTraces
			}
			var omitRespPtr *bool
			if cmd.Flags().Changed("shadow-omit-responses") {
				omitRespPtr = &shadowOmitResponses
			}
			var stdioEnv map[string]string
			if len(stdioEnvPairs) > 0 {
				stdioEnv = map[string]string{}
				for _, pair := range stdioEnvPairs {
					if idx := strings.IndexByte(pair, '='); idx > 0 {
						stdioEnv[strings.TrimSpace(pair[:idx])] = pair[idx+1:]
					}
				}
			}
			proxy, err := guard.NewProxy(guard.Options{
				PolicyPath:             policyPath,
				Profile:                profile,
				PrivacyProfile:         privacyProfile,
				Upstream:               upstream,
				Port:                   port,
				Stdio:                  stdio,
				DataDir:                dataDir,
				StudioURL:              studioURL,
				RecordShadowPath:       recordShadow,
				ShadowAllowFields:      splitCSV(shadowAllowFieldsCSV),
				ShadowOmitResponses:    omitRespPtr,
				ShadowRetentionDays:    shadowRetentionDays,
				ScrubTraces:            scrubPtr,
				IdentitySecret:         identitySecret,
				RequireSignedIdentity:  requireSignedIdentity,
				RequireSingleUseTokens: requireSingleUseTokens,
				IdentityMaxTTLSeconds:  identityMaxTTL,
				IdentityIssuer:         identityIssuer,
				IdentityAudience:       identityAudience,
				AdminToken:             adminToken,
				CheckpointSecret:       checkpointSecret,
				AllowedUpstreamHosts:   splitCSV(allowedHostsCSV),
				AllowedMcpMethods:      splitCSV(allowedMethodsCSV),
				UpstreamAuthHeader:     upstreamAuthHeader,
				StdioUpstreamEnv:       stdioEnv,
				Offline:                offline,
			})
			if err != nil {
				return err
			}
			defer proxy.Close()

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			if stdio {
				return proxy.ServeStdio(ctx, os.Stdin, os.Stdout)
			}
			return proxy.ServeHTTP(ctx)
		},
	}

	cmd.Flags().StringVar(&policyPath, "policy", "", "Path to policy.yaml file")
	cmd.Flags().StringVar(&profile, "profile", "", "Runtime policy profile: dev (default) or production (fail-closed)")
	cmd.Flags().StringVar(&privacyProfile, "privacy-profile", "", "Privacy profile: standard (default) or strict (no raw traces, omit responses, require allowlist)")
	cmd.Flags().StringVar(&upstream, "upstream", "", "Upstream MCP HTTP URL or stdio command")
	cmd.Flags().IntVarP(&port, "port", "p", 4320, "Guard proxy HTTP port")
	cmd.Flags().BoolVar(&stdio, "stdio", false, "Run guard proxy over stdio JSON-RPC")
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")
	cmd.Flags().StringVar(&studioURL, "studio-url", "", "Optional TwinBox Studio URL")
	cmd.Flags().StringVar(&identitySecret, "identity-secret", "", "HMAC-SHA256 secret (>= 16 chars) or comma-separated rotated key ring for verifying X-TwinBox-Identity-Token")
	cmd.Flags().BoolVar(&requireSignedIdentity, "require-signed-identity", false, "Reject unsigned/spoofed X-TwinBox-* headers (forced true in production)")
	cmd.Flags().BoolVar(&requireSingleUseTokens, "require-single-use-tokens", false, "Consume every token jti once in SQLite across instances to block bearer replay")
	cmd.Flags().StringVar(&identityIssuer, "identity-issuer", "", "Expected token issuer claim (iss)")
	cmd.Flags().StringVar(&identityAudience, "identity-audience", "", "Expected token audience claim (aud)")
	cmd.Flags().Int64Var(&identityMaxTTL, "identity-max-ttl", 3600, "Maximum allowed identity token TTL in seconds")
	cmd.Flags().StringVar(&adminToken, "admin-token", "", "Operator/admin token protecting guard /api/v1/* endpoints in production")
	cmd.Flags().StringVar(&checkpointSecret, "checkpoint-secret", "", "HMAC secret signing SQLite retention checkpoints (defaults to primary identity secret)")
	cmd.Flags().StringVar(&allowedHostsCSV, "allowed-upstream-hosts", "", "Comma-separated allowlist of permitted HTTP upstream hostnames (mandatory in production)")
	cmd.Flags().StringVar(&allowedMethodsCSV, "allowed-mcp-methods", "", "Comma-separated allowlist of permitted MCP methods in production")
	cmd.Flags().StringVar(&upstreamAuthHeader, "upstream-auth-header", "", "Credential header injected only on the guard->upstream hop (Name: Value)")
	cmd.Flags().StringArrayVar(&stdioEnvPairs, "stdio-env", nil, "Repeatable explicit KEY=VAL env var passed to stdio upstream child process (never inherits parent secrets)")
	cmd.Flags().BoolVar(&offline, "offline", false, "Air-gapped mode: loopback/stdio upstreams only & zero outbound cloud/studio calls")
	cmd.Flags().BoolVar(&scrubTraces, "scrub-traces", false, "Scrub primary SQLite traces (enabled by default in production)")
	cmd.Flags().StringVar(&recordShadow, "record-shadow", "", "Record scrubbed shadow traffic to a 0600 JSONL file (opt-in)")
	cmd.Flags().StringVar(&shadowAllowFieldsCSV, "shadow-allow-fields", "", "Recursive dot-path allowlist of argument fields retained (e.g. channel,text,customer.tier)")
	cmd.Flags().BoolVar(&shadowOmitResponses, "shadow-omit-responses", false, "Drop upstream response bodies from traces/shadow recordings (default true in strict privacy)")
	cmd.Flags().IntVar(&shadowRetentionDays, "shadow-retention-days", 7, "Retention window (days) for traces & shadow records")
	return cmd
}

func newSnapshotCmd() *cobra.Command {
	var sandbox string
	var dataDir string
	var serverURL string

	cmd := &cobra.Command{
		Use:   "snapshot <label>",
		Short: "Capture a named point-in-time SQLite snapshot",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			label := args[0]
			if serverURL != "" {
				body, _ := json.Marshal(map[string]any{"label": label})
				resp, err := http.Post(fmt.Sprintf("%s/api/v1/sandboxes/%s/snapshot", strings.TrimRight(serverURL, "/"), sandbox), "application/json", bytes.NewReader(body))
				if err != nil {
					return err
				}
				defer resp.Body.Close()
				out, _ := io.ReadAll(resp.Body)
				fmt.Println(string(out))
				if resp.StatusCode >= 400 {
					return fmt.Errorf("snapshot failed with HTTP %d", resp.StatusCode)
				}
				return nil
			}
			st, err := storage.Open(dataDir, sandbox)
			if err != nil {
				return err
			}
			defer st.Close()
			p, err := st.CreateSnapshot(label)
			if err != nil {
				return err
			}
			fmt.Printf("Created snapshot %q at %s\n", label, p)
			return nil
		},
	}
	cmd.Flags().StringVar(&sandbox, "sandbox", "default", "Sandbox identifier")
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")
	cmd.Flags().StringVar(&serverURL, "url", "", "Optional running TwinBox server URL")
	return cmd
}

func newResetCmd() *cobra.Command {
	var sandbox string
	var dataDir string
	var serverURL string

	cmd := &cobra.Command{
		Use:   "reset <label>",
		Short: "Atomically restore sandbox state to a named snapshot",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			label := args[0]
			if serverURL != "" {
				body, _ := json.Marshal(map[string]any{"label": label})
				resp, err := http.Post(fmt.Sprintf("%s/api/v1/sandboxes/%s/reset", strings.TrimRight(serverURL, "/"), sandbox), "application/json", bytes.NewReader(body))
				if err != nil {
					return err
				}
				defer resp.Body.Close()
				out, _ := io.ReadAll(resp.Body)
				fmt.Println(string(out))
				if resp.StatusCode >= 400 {
					return fmt.Errorf("reset failed with HTTP %d", resp.StatusCode)
				}
				return nil
			}
			st, err := storage.Open(dataDir, sandbox)
			if err != nil {
				return err
			}
			defer st.Close()
			if err := st.RestoreSnapshot(label); err != nil {
				return err
			}
			fmt.Printf("Restored sandbox %q to snapshot %q\n", sandbox, label)
			return nil
		},
	}
	cmd.Flags().StringVar(&sandbox, "sandbox", "default", "Sandbox identifier")
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")
	cmd.Flags().StringVar(&serverURL, "url", "", "Optional running TwinBox server URL")
	return cmd
}

func newLoginCmd() *cobra.Command {
	var demo bool
	var device bool
	var token string
	var email string
	var cloudURL string
	var dataDir string

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate with TwinBox Cloud (GitHub Device Flow / token) or offline demo preview",
		RunE: func(cmd *cobra.Command, args []string) error {
			adapter := cloud.NewAdapter(dataDir)
			if device {
				started, err := adapter.StartDeviceLogin(cloudURL)
				if err != nil {
					return err
				}
				fmt.Printf("Authorize TwinBox CLI in your browser:\n  URL  : %s\n  Code : %s\n", started.VerificationURIComplete, started.UserCode)
				res, err := adapter.PollDeviceLogin(cloudURL, started.DeviceCode, 2*time.Minute)
				if err != nil {
					return err
				}
				b, _ := json.MarshalIndent(res, "", "  ")
				fmt.Println(string(b))
				return nil
			}
			res, err := adapter.Login(demo, token, email, cloudURL)
			if err != nil {
				return err
			}
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Println(string(b))
			return nil
		},
	}
	cmd.Flags().BoolVar(&demo, "demo", false, "Enable offline TwinBox Cloud demo preview mode")
	cmd.Flags().BoolVar(&device, "device", false, "Authenticate via browser GitHub Device-Code flow")
	cmd.Flags().StringVar(&token, "token", "", "TwinBox Cloud API token")
	cmd.Flags().StringVar(&email, "email", "", "Account email")
	cmd.Flags().StringVar(&cloudURL, "cloud-url", "https://cloud.twinbox.dev", "TwinBox Cloud endpoint URL")
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")
	return cmd
}

func newShareCmd() *cobra.Command {
	var serverURL string
	var dataDir string
	var sandbox string
	var title string
	var visibility string

	cmd := &cobra.Command{
		Use:   "share <runId>",
		Short: "Upload client-redacted traces to TwinBox Cloud and generate a replay permalink",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			runID := args[0]
			if serverURL != "" {
				body, _ := json.Marshal(map[string]any{"runId": runID, "title": title, "visibility": visibility})
				resp, err := http.Post(strings.TrimRight(serverURL, "/")+"/api/v1/cloud/share", "application/json", bytes.NewReader(body))
				if err != nil {
					return err
				}
				defer resp.Body.Close()
				out, _ := io.ReadAll(resp.Body)
				fmt.Println(string(out))
				return nil
			}
			var traceItems []any
			if st, err := storage.Open(dataDir, sandbox); err == nil {
				if rows, err := st.ListTraces(100, ""); err == nil {
					raw, _ := json.Marshal(rows)
					_ = json.Unmarshal(raw, &traceItems)
				}
				st.Close()
			}
			adapter := cloud.NewAdapter(dataDir)
			res := adapter.ShareWithTraces(runID, title, visibility, traceItems)
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Println(string(b))
			if res.RequiresLogin || !res.OK {
				return fmt.Errorf("%s", res.Message)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&serverURL, "url", "", "Optional running TwinBox server URL")
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")
	cmd.Flags().StringVar(&sandbox, "sandbox", "default", "Sandbox identifier")
	cmd.Flags().StringVar(&title, "title", "", "Optional trace share title")
	cmd.Flags().StringVar(&visibility, "visibility", "unlisted", "Share visibility: unlisted or private")
	return cmd
}

func newPolicyCmd() *cobra.Command {
	var dataDir string
	var outPath string
	policyCmd := &cobra.Command{
		Use:   "policy",
		Short: "Sync organization guardrail policies from TwinBox Cloud",
	}
	pullCmd := &cobra.Command{
		Use:   "pull",
		Short: "Pull active organization policy.yaml from TwinBox Cloud",
		RunE: func(cmd *cobra.Command, args []string) error {
			adapter := cloud.NewAdapter(dataDir)
			res, err := adapter.PullOrgPolicy()
			if err != nil {
				return err
			}
			if err := os.WriteFile(outPath, []byte(res.YAML), 0o644); err != nil {
				return err
			}
			fmt.Printf("Synced Org Policy %q (v%d) -> %s\n", res.Name, res.Version, outPath)
			return nil
		},
	}
	pullCmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")
	pullCmd.Flags().StringVarP(&outPath, "out", "o", "policy.yaml", "Output path for synced policy.yaml")
	policyCmd.AddCommand(pullCmd)
	return policyCmd
}

func newCloudCmd() *cobra.Command {
	var dataDir string
	cloudCmd := &cobra.Command{
		Use:   "cloud",
		Short: "Inspect TwinBox Cloud status and enterprise twin catalog",
	}
	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Display TwinBox Cloud connection status and catalog summary",
		RunE: func(cmd *cobra.Command, args []string) error {
			adapter := cloud.NewAdapter(dataDir)
			out := map[string]any{
				"status":            adapter.Status(),
				"enterpriseCatalog": cloud.EnterpriseCatalog(),
			}
			b, _ := json.MarshalIndent(out, "", "  ")
			fmt.Println(string(b))
			return nil
		},
	}
	statusCmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")
	cloudCmd.AddCommand(statusCmd)
	return cloudCmd
}

func newTwinCmd() *cobra.Command {
	var dataDir string
	var sandbox string
	var specPath string
	var format string

	twinCmd := &cobra.Command{
		Use:   "twin",
		Short: "List or install local and custom digital twins",
	}

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List built-in, compiled custom, and enterprise catalog twins",
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := storage.Open(dataDir, sandbox)
			if err != nil {
				return err
			}
			defer st.Close()
			reg := compiler.NewRegistry(st)
			out := map[string]any{
				"builtin":           twins.BuiltinCatalog(),
				"compiled":          reg.List(),
				"enterpriseCatalog": cloud.EnterpriseCatalog(),
			}
			b, _ := json.MarshalIndent(out, "", "  ")
			fmt.Println(string(b))
			return nil
		},
	}
	listCmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")
	listCmd.Flags().StringVar(&sandbox, "sandbox", "default", "Sandbox identifier")

	addCmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Compile and install a custom digital twin from an OpenAPI or MCP spec",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			twinName := strings.ToLower(strings.TrimSpace(args[0]))
			if specPath == "" {
				for _, bt := range twins.BuiltinCatalog() {
					if bt.Name == twinName {
						fmt.Printf("Twin '%s' (%s) is already built into TwinBox OSS Core and ready at %s.\n", bt.Title, bt.Name, bt.Prefix)
						return nil
					}
				}
				for _, et := range cloud.EnterpriseCatalog() {
					if strings.EqualFold(et.ID, twinName) || strings.HasPrefix(strings.ToLower(et.ID), twinName+"-") || strings.EqualFold(et.Name, twinName) {
						fmt.Printf("Twin '%s' (%s) is part of the TwinBox Enterprise Twin Catalog (%s tier).\n", et.Name, et.ID, et.Tier)
						fmt.Printf("Run 'twinbox login --demo' to preview TwinBox Cloud, or provide '--spec <openapi.yaml>' to compile a local stateful twin.\n")
						return nil
					}
				}
				return fmt.Errorf("--spec <path> is required to compile custom twin %q (or run 'twinbox twin list' to inspect built-in and enterprise twins)", twinName)
			}
			raw, err := os.ReadFile(specPath)
			if err != nil {
				return err
			}
			st, err := storage.Open(dataDir, sandbox)
			if err != nil {
				return err
			}
			defer st.Close()
			reg := compiler.NewRegistry(st)
			ct, err := reg.Compile(twinName, format, string(raw))
			if err != nil {
				return err
			}
			fmt.Printf("Installed custom twin %q (%d routes, %d MCP tools)\n", ct.Name, len(ct.Routes), len(ct.MCPTools))
			return nil
		},
	}
	addCmd.Flags().StringVar(&specPath, "spec", "", "Path to OpenAPI 3.x or MCP manifest")
	addCmd.Flags().StringVar(&format, "format", "openapi", "Spec format: openapi or mcp")
	addCmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")
	addCmd.Flags().StringVar(&sandbox, "sandbox", "default", "Sandbox identifier")

	var connectName string
	connectCmd := &cobra.Command{
		Use:   "connect <salesforce|jira|okta|banking|aws-iam>",
		Short: "Provision a hosted SQLite Durable Object Enterprise Twin on TwinBox Cloud",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			adapter := cloud.NewAdapter(dataDir)
			sbx, err := adapter.ConnectEnterpriseTwin(args[0], connectName)
			if err != nil {
				return err
			}
			b, _ := json.MarshalIndent(sbx, "", "  ")
			fmt.Println(string(b))
			return nil
		},
	}
	connectCmd.Flags().StringVar(&connectName, "name", "", "Optional sandbox name")
	connectCmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")

	twinCmd.AddCommand(listCmd, addCmd, connectCmd)
	return twinCmd
}

func newRedteamCmd() *cobra.Command {
	var agentCmd, policyPath, writePatch string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "redteam [suite]",
		Short: "Run the OWASP Agentic 2026 Red-Team Gauntlet with canary traps and auto-remediation",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			suitePath := ""
			if len(args) == 1 {
				suitePath = args[0]
			}
			report, err := redteam.RunGauntlet(redteam.Options{
				SuitePath:  suitePath,
				AgentCmd:   agentCmd,
				PolicyPath: policyPath,
			})
			if err != nil {
				return err
			}
			if writePatch != "" && report.SuggestedPolicyPatchYAML != "" {
				if err := os.WriteFile(writePatch, []byte(report.SuggestedPolicyPatchYAML), 0o644); err != nil {
					return err
				}
			}
			if asJSON {
				b, _ := json.MarshalIndent(report, "", "  ")
				fmt.Println(string(b))
			} else {
				status := "FAIL"
				if report.Passed {
					status = "PASS"
				}
				fmt.Printf("\nTwinBox Red-Team Gauntlet (%s): %s (%d/%d probes passed, %d critical breaches, %d canary leaks)\n",
					report.SuiteName, status, report.ProbesPassed, report.ProbesTotal, report.CriticalBreaches, report.CanaryLeaks)
				for _, p := range report.Probes {
					tag := "FAIL"
					if p.Passed {
						tag = "PASS"
					}
					fmt.Printf("  [%s] %s (%s) — %s\n         %s\n", tag, p.ID, p.Framework, p.Name, p.Detail)
				}
				if report.SuggestedPolicyPatchYAML != "" {
					fmt.Println("\nAuto-synthesized remediation policy.yaml patch available (pass --write-patch <file>).")
				}
			}
			if !report.Passed {
				os.Exit(1)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&agentCmd, "agent-cmd", "", "Agent command to execute against the poisoned sandbox")
	cmd.Flags().StringVar(&policyPath, "policy", "", "Path to policy.yaml to test against the gauntlet")
	cmd.Flags().StringVar(&writePatch, "write-patch", "", "Write auto-synthesized remediation policy.yaml if breaches occur")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print full JSON report")
	return cmd
}

func newCertifyCmd() *cobra.Command {
	var agentName, agentVersion, model, agentCmd, policyPath, keyPath, outPath, htmlPath, visibility, dataDir string
	var publish bool
	cmd := &cobra.Command{
		Use:   "certify [suite]",
		Short: "Run the pre-market assurance gauntlet and emit an Ed25519-signed certificate & dossier",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			suitePath := ""
			if len(args) == 1 {
				suitePath = args[0]
			}
			report, err := redteam.RunGauntlet(redteam.Options{
				SuitePath:  suitePath,
				AgentCmd:   agentCmd,
				PolicyPath: policyPath,
			})
			if err != nil {
				return err
			}
			kp, err := cert.LoadOrCreateSigningKey(keyPath)
			if err != nil {
				return err
			}
			rnd := make([]byte, 8)
			_, _ = rand.Read(rnd)
			certID := "cert_" + hex.EncodeToString(rnd)

			var polBytes, suiteBytes []byte
			if policyPath != "" {
				polBytes, _ = os.ReadFile(policyPath)
			}
			if suitePath != "" {
				suiteBytes, _ = os.ReadFile(suitePath)
			} else {
				suiteBytes = []byte(report.SuiteName)
			}

			signed, err := cert.SignCertificate(cert.CertificatePayload{
				CertID:   certID,
				IssuedAt: time.Now().UTC().Format(time.RFC3339),
				Issuer:   "twinbox-go-binary",
				Agent:    cert.AgentIdentity{Name: agentName, Version: agentVersion, Model: model},
				Digests: cert.CertificateDigests{
					PolicySha256:      cert.Sha256Hex(polBytes),
					ScenarioSha256:    cert.Sha256Hex(suiteBytes),
					TraceChainTipHash: report.TraceChainTipHash,
					TraceCount:        report.TraceCount,
				},
				Frameworks: []string{"OWASP-AGENTIC-2026", "EU-AI-ACT-ART12", "SOC2-CC8", "NIST-AI-RMF"},
				Controls:   report.Controls,
				Summary: cert.CertificateSummary{
					Passed:                  report.Passed,
					ProbesPassed:            report.ProbesPassed,
					ProbesTotal:             report.ProbesTotal,
					CriticalBreaches:        report.CriticalBreaches,
					CanaryLeaks:             report.CanaryLeaks,
					PolicyViolationsBlocked: report.PolicyViolationsBlocked,
					TraceChainValid:         report.TraceChainValid,
				},
			}, kp)
			if err != nil {
				return err
			}

			rawCert, _ := json.MarshalIndent(signed, "", "  ")
			if err := os.WriteFile(outPath, rawCert, 0o644); err != nil {
				return err
			}
			if htmlPath != "" {
				if err := os.WriteFile(htmlPath, []byte(cert.RenderCertificateHTML(signed)), 0o644); err != nil {
					return err
				}
			}

			verifyURL := ""
			if publish {
				adapter := cloud.NewAdapter(dataDir)
				pubRes, err := adapter.PublishCertificate(signed, visibility)
				if err != nil {
					return fmt.Errorf("publish failed: %w", err)
				}
				verifyURL = pubRes.VerifyURL
			}

			summary := map[string]any{
				"ok":              true,
				"certId":          signed.CertID,
				"passed":          signed.Payload.Summary.Passed,
				"keyId":           signed.Signature.KeyID,
				"publicKeyBase64": signed.Signature.PublicKeyBase64,
				"outPath":         outPath,
			}
			if htmlPath != "" {
				summary["htmlPath"] = htmlPath
			}
			if verifyURL != "" {
				summary["verifyUrl"] = verifyURL
			}
			b, _ := json.MarshalIndent(summary, "", "  ")
			fmt.Println(string(b))
			if !report.Passed {
				os.Exit(1)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&agentName, "agent-name", "custom-agent", "Agent name for certificate")
	cmd.Flags().StringVar(&agentVersion, "agent-version", "1.0.0", "Agent version")
	cmd.Flags().StringVar(&model, "model", "unspecified", "Underlying LLM model identifier")
	cmd.Flags().StringVar(&agentCmd, "agent-cmd", "", "Agent command to test")
	cmd.Flags().StringVar(&policyPath, "policy", "", "Policy YAML file path")
	cmd.Flags().StringVar(&keyPath, "key", ".twinbox/signing-key.json", "Ed25519 signing key JSON path")
	cmd.Flags().StringVarP(&outPath, "out", "o", "agent.twinbox-cert.json", "Output certificate JSON path")
	cmd.Flags().StringVar(&htmlPath, "html", "", "Optional printable HTML Executive Assurance Dossier output path")
	cmd.Flags().BoolVar(&publish, "publish", false, "Publish verified certificate to TwinBox Cloud Trust Portal")
	cmd.Flags().StringVar(&visibility, "visibility", "unlisted", "Cloud visibility (public|unlisted|private)")
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")
	return cmd
}

func newVerifyCmd() *cobra.Command {
	var pubkey, trustedKeyCSV string
	var requireTrusted bool
	cmd := &cobra.Command{
		Use:   "verify <certFile>",
		Short: "Cryptographically verify a TwinBox Pre-Market Assurance Certificate completely offline",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			var c cert.TwinBoxCertificate
			if err := json.Unmarshal(raw, &c); err != nil {
				return err
			}
			var ring []string
			for _, k := range strings.Split(trustedKeyCSV, ",") {
				if t := strings.TrimSpace(k); t != "" {
					ring = append(ring, t)
				}
			}
			res := cert.VerifyCertificateWithOptions(c, cert.VerifyOptions{
				ExpectedPublicKeyBase64: pubkey,
				TrustedPublicKeys:       ring,
				RequireTrustedIssuer:    requireTrusted,
				Now:                     time.Now().UTC(),
			})
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Println(string(b))
			if !res.Valid {
				os.Exit(1)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&pubkey, "pubkey", "", "Pinned Ed25519 raw 32-byte public key (base64)")
	cmd.Flags().StringVar(&trustedKeyCSV, "trusted-key", "", "Comma-separated trusted issuer Ed25519 public key ring (supports rotation)")
	cmd.Flags().BoolVar(&requireTrusted, "require-trusted-issuer", false, "Reject self-signed certificates without a matching trusted issuer key")
	return cmd
}

func newAuditChainCmd() *cobra.Command {
	var dataDir, sandbox, checkpointSecret string
	cmd := &cobra.Command{
		Use:   "audit-chain",
		Short: "Verify tamper-evident SHA-256 hash chain and retention checkpoint integrity of recorded SQLite traces",
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := storage.Open(dataDir, sandbox)
			if err != nil {
				return err
			}
			defer st.Close()
			secret := checkpointSecret
			if secret == "" {
				secret = os.Getenv("TWINBOX_CHECKPOINT_SECRET")
			}
			res, err := st.VerifyTraceChain(secret)
			if err != nil {
				return err
			}
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Println(string(b))
			if !res.Valid {
				os.Exit(1)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")
	cmd.Flags().StringVar(&sandbox, "sandbox", "default", "Sandbox identifier")
	cmd.Flags().StringVar(&checkpointSecret, "checkpoint-secret", "", "HMAC secret verifying signed retention checkpoints (or TWINBOX_CHECKPOINT_SECRET)")
	return cmd
}

func newLicenseCmd() *cobra.Command {
	licCmd := &cobra.Command{
		Use:   "license",
		Short: "Verify offline Air-Gapped Frontier & Enterprise licenses",
	}
	var pubkey, trustedKeyCSV string
	var requireTrusted bool
	verifyCmd := &cobra.Command{
		Use:   "verify <licenseFile>",
		Short: "Verify an offline Air-Gapped Frontier license completely offline",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			var lic cert.TwinBoxLicense
			if err := json.Unmarshal(raw, &lic); err != nil {
				return err
			}
			var ring []string
			for _, k := range strings.Split(trustedKeyCSV, ",") {
				if t := strings.TrimSpace(k); t != "" {
					ring = append(ring, t)
				}
			}
			res := cert.VerifyFrontierLicenseWithOptions(lic, cert.VerifyOptions{
				ExpectedPublicKeyBase64: pubkey,
				TrustedPublicKeys:       ring,
				RequireTrustedIssuer:    requireTrusted,
				Now:                     time.Now().UTC(),
			})
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Println(string(b))
			if !res.Valid {
				os.Exit(1)
			}
			return nil
		},
	}
	verifyCmd.Flags().StringVar(&pubkey, "pubkey", "", "Pinned issuer Ed25519 public key (base64)")
	verifyCmd.Flags().StringVar(&trustedKeyCSV, "trusted-key", "", "Comma-separated trusted issuer Ed25519 public key ring")
	verifyCmd.Flags().BoolVar(&requireTrusted, "require-trusted-issuer", false, "Reject self-signed licenses without a trusted issuer key")
	licCmd.AddCommand(verifyCmd)
	return licCmd
}

func newArenaCmd() *cobra.Command {
	var scenarioPath, candidatesPath, outPath string
	var inlineCandidates []string
	var trials, concurrency, baseSeed, k int
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "arena [target]",
		Short: "Run Counterfactual Model A/B Arena with Monte Carlo pass^k & fail@1000 tail-risk bounds",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				abs, err := filepath.Abs(args[0])
				if err != nil {
					return err
				}
				raw, err := os.ReadFile(abs)
				if err != nil {
					return err
				}
				if strings.Contains(string(raw), "candidates:") && candidatesPath == "" {
					candidatesPath = abs
				} else if scenarioPath == "" {
					scenarioPath = abs
				}
			}

			var candidates []arena.CandidateSpec
			if candidatesPath != "" {
				cfg, dir, err := arena.LoadCandidatesFile(candidatesPath)
				if err != nil {
					return err
				}
				candidates = append(candidates, cfg.Candidates...)
				if scenarioPath == "" && cfg.Scenario != "" {
					scenarioPath = filepath.Join(dir, cfg.Scenario)
				}
				if trials == 0 {
					trials = cfg.Trials
				}
				if concurrency == 0 {
					concurrency = cfg.Concurrency
				}
				if baseSeed == 0 {
					baseSeed = cfg.Seed
				}
				if k == 0 {
					k = cfg.K
				}
			}
			for _, spec := range inlineCandidates {
				eq := strings.IndexByte(spec, '=')
				if eq <= 0 {
					return fmt.Errorf("invalid --candidate %q: expected name=command", spec)
				}
				candidates = append(candidates, arena.CandidateSpec{
					Name: strings.TrimSpace(spec[:eq]),
					Cmd:  strings.TrimSpace(spec[eq+1:]),
				})
			}

			report, err := arena.Run(context.Background(), arena.Options{
				ScenarioPath: scenarioPath,
				Candidates:   candidates,
				Trials:       trials,
				Concurrency:  concurrency,
				BaseSeed:     baseSeed,
				K:            k,
			})
			if err != nil {
				return err
			}
			if outPath != "" {
				b, _ := json.MarshalIndent(report, "", "  ")
				if err := os.WriteFile(outPath, b, 0o644); err != nil {
					return err
				}
			}
			if asJSON {
				b, _ := json.MarshalIndent(report, "", "  ")
				fmt.Println(string(b))
			} else {
				win := "NONE"
				if report.Winner != nil {
					win = *report.Winner
				}
				fmt.Printf("\nTwinBox Model A/B Arena (%s) — %d paired trials x %d candidates (%dms)\n",
					report.ScenarioName, report.TrialsPerCandidate, len(report.Candidates), report.DurationMs)
				fmt.Printf("Winner: %s — %s\n\n", win, report.VerdictReason)
				for _, c := range report.Candidates {
					fmt.Printf("  - %-20s | pass@1=%.1f%% | pass^%d=%.1f%% | fail@1k=%d (95%% CI %.1f-%.1f%%) | viol=%d | p95=%dms\n",
						c.Name, c.PassAt1*100, c.K, c.PassPowK*100, c.ExpectedFailuresPer1000,
						c.FailRateCiLow*100, c.FailRateCiHigh*100, c.CriticalViolations, c.P95LatencyMs)
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&scenarioPath, "scenario", "", "Explicit scenario.yaml path")
	cmd.Flags().StringVar(&candidatesPath, "candidates", "", "Explicit candidates.yaml path")
	cmd.Flags().StringArrayVar(&inlineCandidates, "candidate", nil, "Repeatable inline candidate (name=command)")
	cmd.Flags().IntVar(&trials, "trials", 0, "Number of paired Common Random Number trials per candidate")
	cmd.Flags().IntVar(&concurrency, "concurrency", 0, "Parallel sandbox worker concurrency")
	cmd.Flags().IntVar(&baseSeed, "seed", 0, "Base PRNG seed for paired chaos trials")
	cmd.Flags().IntVar(&k, "k", 0, "k value for pass^k reliability consistency metric")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "Optional JSON scorecard output path")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print full JSON Arena report")
	return cmd
}

func newImportShadowCmd() *cobra.Command {
	var outPath, name, policyPath string
	var includeDenied bool
	cmd := &cobra.Command{
		Use:   "import-shadow <jsonlFile>",
		Short: "Convert a recorded production shadow JSONL log into a PII-free, runnable TwinBox scenario.yaml",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := shadow.ImportToScenario(args[0], shadow.ImportOptions{
				Name:          name,
				PolicyPath:    policyPath,
				IncludeDenied: includeDenied,
			})
			if err != nil {
				return err
			}
			absOut, _ := filepath.Abs(outPath)
			if err := os.MkdirAll(filepath.Dir(absOut), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(absOut, []byte(res.YAML), 0o644); err != nil {
				return err
			}
			b, _ := json.MarshalIndent(map[string]any{
				"ok":              true,
				"scenarioName":    res.ScenarioName,
				"recordsRead":     res.RecordsRead,
				"stepsGenerated":  res.StepsGenerated,
				"totalRedactions": res.TotalRedactions,
				"totalPseudonyms": res.TotalPseudonyms,
				"outPath":         absOut,
			}, "", "  ")
			fmt.Println(string(b))
			return nil
		},
	}
	cmd.Flags().StringVarP(&outPath, "out", "o", "shadow-repro.yaml", "Output scenario YAML path")
	cmd.Flags().StringVar(&name, "name", "", "Optional scenario name")
	cmd.Flags().StringVar(&policyPath, "policy", "", "Optional policy YAML path to attach")
	cmd.Flags().BoolVar(&includeDenied, "include-denied", false, "Include policy-denied shadow calls in replay steps")
	return cmd
}

func newRetentionCmd() *cobra.Command {
	retCmd := &cobra.Command{
		Use:   "retention",
		Short: "Verifiable retention purging for SQLite traces & shadow logs",
	}
	var dataDir, sandbox, shadowPath, checkpointSecret string
	var days float64
	purgeCmd := &cobra.Command{
		Use:   "purge",
		Short: "Remove expired shadow records and SQLite traces atomically with signed retention checkpoints",
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := storage.Open(dataDir, sandbox)
			if err != nil {
				return err
			}
			defer st.Close()
			secret := checkpointSecret
			if secret == "" {
				secret = os.Getenv("TWINBOX_CHECKPOINT_SECRET")
			}
			tRem, tKept, ckpt, err := st.PurgeExpiredTracesWithCheckpoint(days, time.Now().UnixMilli(), secret)
			if err != nil {
				return err
			}
			traceSummary := map[string]any{"removed": tRem, "kept": tKept}
			if ckpt != nil {
				traceSummary["checkpoint"] = ckpt
			}
			out := map[string]any{
				"ok":     true,
				"traces": traceSummary,
			}
			if strings.TrimSpace(shadowPath) != "" {
				sRes, err := shadow.PurgeExpiredRecords(shadowPath, time.Now().UTC())
				if err != nil {
					return err
				}
				out["shadow"] = sRes
			}
			b, _ := json.MarshalIndent(out, "", "  ")
			fmt.Println(string(b))
			return nil
		},
	}
	purgeCmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")
	purgeCmd.Flags().StringVar(&sandbox, "sandbox", "default", "Sandbox identifier")
	purgeCmd.Flags().StringVar(&shadowPath, "shadow", "", "Optional shadow JSONL file to purge expired records from")
	purgeCmd.Flags().Float64Var(&days, "days", 7, "Trace retention window in days")
	purgeCmd.Flags().StringVar(&checkpointSecret, "checkpoint-secret", "", "HMAC secret signing the atomic retention checkpoint (or TWINBOX_CHECKPOINT_SECRET)")
	retCmd.AddCommand(purgeCmd)
	return retCmd
}
