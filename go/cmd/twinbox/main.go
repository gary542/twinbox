package main

import (
	"bytes"
	"context"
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

	"github.com/twinbox-dev/twinbox/internal/cloud"
	"github.com/twinbox-dev/twinbox/internal/compiler"
	"github.com/twinbox-dev/twinbox/internal/guard"
	"github.com/twinbox-dev/twinbox/internal/runner"
	"github.com/twinbox-dev/twinbox/internal/server"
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
	var policyPath string
	var upstream string
	var port int
	var stdio bool
	var dataDir string
	var studioURL string

	cmd := &cobra.Command{
		Use:   "guard",
		Short: "Launch the live MCP Policy Guardrail Proxy",
		RunE: func(cmd *cobra.Command, args []string) error {
			if upstream == "" {
				return fmt.Errorf("--upstream is required")
			}
			proxy, err := guard.NewProxy(guard.Options{
				PolicyPath: policyPath,
				Upstream:   upstream,
				Port:       port,
				Stdio:      stdio,
				DataDir:    dataDir,
				StudioURL:  studioURL,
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
	cmd.Flags().StringVar(&upstream, "upstream", "", "Upstream MCP HTTP URL or stdio command")
	cmd.Flags().IntVarP(&port, "port", "p", 4320, "Guard proxy HTTP port")
	cmd.Flags().BoolVar(&stdio, "stdio", false, "Run guard proxy over stdio JSON-RPC")
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "TwinBox data directory")
	cmd.Flags().StringVar(&studioURL, "studio-url", "", "Optional TwinBox Studio URL")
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
		Use:   "connect <salesforce|jira|okta>",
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
