package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"

	"github.com/coppertone/bug-hunter/app/aegis/internal/api"
	"github.com/coppertone/bug-hunter/app/aegis/internal/connector"
	"github.com/coppertone/bug-hunter/app/aegis/internal/crawler"
	"github.com/coppertone/bug-hunter/app/aegis/internal/intel"
	"github.com/coppertone/bug-hunter/app/aegis/internal/logger"
	"github.com/coppertone/bug-hunter/app/aegis/internal/scanner"
	"github.com/coppertone/bug-hunter/app/aegis/internal/scrape"
	"github.com/coppertone/bug-hunter/app/aegis/internal/session"
	"github.com/coppertone/bug-hunter/app/aegis/internal/validator"
	"github.com/go-rod/rod"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"gopkg.in/yaml.v3"
)

var (
	log           = logger.New()
	sessionKey    []byte
	connectorMode bool
	bridgeURL     string
)

func main() {
	root := &cobra.Command{
		Use:   "aegis",
		Short: "Project Aegis orchestration",
		Long:  "Control the authenticated crawler, mirroring, and audit workflow.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if scrapeFlag {
				return runScrapeScope(cmd, args, scrapeOpts)
			}
			return cmd.Help()
		},
	}

	root.PersistentFlags().BytesHexVar(&sessionKey, "key", nil, "32-byte hex-encoded encryption key for session file")
	root.PersistentFlags().BoolVar(&connectorMode, "connector", false, "Use user's live browser via Aegis Extension (Chrome/Firefox/Brave)")
	root.PersistentFlags().StringVar(&bridgeURL, "bridge-url", "", "WebSocket URL of the bridge server (ws://127.0.0.1:<port>/ws). Auto-started if empty.")
	root.PersistentFlags().BoolVar(&scrapeFlag, "scrape-scope", false, "Scrape all in-scope targets (requires <projectDir> <scopeConfig>)")
	root.PersistentFlags().StringVar(&scrapeConfigPath, "scrape-config", "", "Scrape configuration file (YAML)")
	bindScrapeFlags(root.PersistentFlags(), &scrapeOpts)

	root.AddCommand(authCmd(), crawlCmd(), scanCmd(), apiCmd(), benchCmd(), intelCmd(), reconCmd(), scrapeScopeCmd(), exploitCmd(), screenshotCmd(), rendercheckCmd(), connectCmd(), workflowCmd(), scheduleCmd())

	if err := root.Execute(); err != nil {
		log.Error("Execution failed", "error", err)
		os.Exit(1)
	}
}

var (
	scrapeFlag       bool
	scrapeOpts       scrape.Config
	scrapeConfigPath string
)

func scrapeScopeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scrape-scope <projectDir> <scopeConfig>",
		Short: "Crawl and scrape all in-scope targets",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScrapeScope(cmd, args, scrapeOpts)
		},
	}
	return cmd
}

func runScrapeScope(cmd *cobra.Command, args []string, opts scrape.Config) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: aegis --scrape-scope <projectDir> <scopeConfig>")
	}
	cfg := opts
	if scrapeConfigPath != "" {
		fileCfg, err := loadScrapeConfig(scrapeConfigPath)
		if err != nil {
			return err
		}
		cfg = fileCfg
		applyScrapeOverrides(cmd, opts, &cfg)
	}
	cfg.SessionKey = sessionKey
	return scrape.ScrapeScope(args[0], args[1], cfg)
}

func bindScrapeFlags(flags *pflag.FlagSet, opts *scrape.Config) {
	flags.IntVar(&opts.MaxDepth, "scrape-max-depth", 2, "Maximum crawl depth for scope scraping")
	flags.IntVar(&opts.WorkerCount, "scrape-workers", 2, "Concurrent crawl workers for scope scraping")
	flags.BoolVar(&opts.Headless, "scrape-headless", true, "Run browser in headless mode for scope scraping")
	flags.BoolVar(&opts.Scroll, "scrape-scroll", false, "Scroll to bottom to trigger lazy loading")
	flags.BoolVar(&opts.IncludeExternal, "scrape-include-external", false, "Include out-of-scope links/assets")
	flags.BoolVar(&opts.AllowPrivateHosts, "scrape-allow-private-hosts", false, "Allow localhost/private IP targets")
	flags.StringVar(&opts.UserAgent, "scrape-user-agent", "", "Custom User-Agent for scraping")
	flags.StringVar(&opts.OutputDir, "scrape-output-dir", "", "Output directory for scraped content")
	flags.StringToStringVar(&opts.Headers, "scrape-header", nil, "Extra HTTP headers (key=value)")
	flags.IntVar(&opts.MaxPages, "scrape-max-pages", 0, "Max pages to scrape (0 = unlimited)")
	flags.IntVar(&opts.MaxLinksPerPage, "scrape-max-links", 0, "Max links to enqueue per page (0 = unlimited)")
	flags.IntVar(&opts.RequestDelayMillis, "scrape-request-delay-ms", 0, "Delay between HTTP requests in milliseconds")
	flags.BoolVar(&opts.EnableScreenshot, "scrape-enable-screenshot", false, "Capture screenshots during scope scraping")
	flags.StringVar(&opts.ScreenshotPath, "scrape-screenshot-path", "", "Directory for screenshots during scope scraping")
	flags.StringVar(&opts.SessionPath, "scrape-session", "", "Path to session file (optional)")
	flags.StringVar(&opts.ManifestFormat, "scrape-format", "json", "Manifest format: json or yaml")
	flags.IntVar(&opts.PageTimeoutSeconds, "scrape-page-timeout", 30, "Page timeout in seconds")
	flags.IntVar(&opts.DownloadTimeoutSeconds, "scrape-download-timeout", 30, "Download timeout in seconds")
	flags.Int64Var(&opts.MaxDownloadBytes, "scrape-max-download-bytes", 20*1024*1024, "Max bytes per downloaded asset")
}

func loadScrapeConfig(path string) (scrape.Config, error) {
	configData, err := os.ReadFile(path)
	if err != nil {
		return scrape.Config{}, fmt.Errorf("failed to read scrape config file %s: %w", path, err)
	}

	var cfg scrape.Config
	if err := yaml.Unmarshal(configData, &cfg); err != nil {
		return scrape.Config{}, fmt.Errorf("failed to parse scrape config file: %w", err)
	}
	return cfg, nil
}

func applyScrapeOverrides(cmd *cobra.Command, cli scrape.Config, cfg *scrape.Config) {
	if flagChanged(cmd, "scrape-max-depth") {
		cfg.MaxDepth = cli.MaxDepth
	}
	if flagChanged(cmd, "scrape-workers") {
		cfg.WorkerCount = cli.WorkerCount
	}
	if flagChanged(cmd, "scrape-headless") {
		cfg.Headless = cli.Headless
	}
	if flagChanged(cmd, "scrape-scroll") {
		cfg.Scroll = cli.Scroll
	}
	if flagChanged(cmd, "scrape-include-external") {
		cfg.IncludeExternal = cli.IncludeExternal
	}
	if flagChanged(cmd, "scrape-allow-private-hosts") {
		cfg.AllowPrivateHosts = cli.AllowPrivateHosts
	}
	if flagChanged(cmd, "scrape-user-agent") {
		cfg.UserAgent = cli.UserAgent
	}
	if flagChanged(cmd, "scrape-output-dir") {
		cfg.OutputDir = cli.OutputDir
	}
	if flagChanged(cmd, "scrape-header") {
		cfg.Headers = cli.Headers
	}
	if flagChanged(cmd, "scrape-max-pages") {
		cfg.MaxPages = cli.MaxPages
	}
	if flagChanged(cmd, "scrape-max-links") {
		cfg.MaxLinksPerPage = cli.MaxLinksPerPage
	}
	if flagChanged(cmd, "scrape-request-delay-ms") {
		cfg.RequestDelayMillis = cli.RequestDelayMillis
	}
	if flagChanged(cmd, "scrape-enable-screenshot") {
		cfg.EnableScreenshot = cli.EnableScreenshot
	}
	if flagChanged(cmd, "scrape-screenshot-path") {
		cfg.ScreenshotPath = cli.ScreenshotPath
	}
	if flagChanged(cmd, "scrape-session") {
		cfg.SessionPath = cli.SessionPath
	}
	if flagChanged(cmd, "scrape-format") {
		cfg.ManifestFormat = cli.ManifestFormat
	}
	if flagChanged(cmd, "scrape-page-timeout") {
		cfg.PageTimeoutSeconds = cli.PageTimeoutSeconds
	}
	if flagChanged(cmd, "scrape-download-timeout") {
		cfg.DownloadTimeoutSeconds = cli.DownloadTimeoutSeconds
	}
	if flagChanged(cmd, "scrape-max-download-bytes") {
		cfg.MaxDownloadBytes = cli.MaxDownloadBytes
	}
}

func flagChanged(cmd *cobra.Command, name string) bool {
	if cmd.Flags().Changed(name) {
		return true
	}
	if cmd.PersistentFlags().Changed(name) {
		return true
	}
	return cmd.InheritedFlags().Changed(name)
}

// getBrowserOrConnector returns either a rod.Browser or a connector.Connector
// depending on the --connector flag. Returns (*rod.Browser, *connector.Connector, cleanup).
func getBrowserOrConnector(headless bool) (*rod.Browser, *connector.Connector, func()) {
	if !connectorMode {
		return nil, nil, nil
	}

	var c *connector.Connector
	var err error
	cleanup := func() {
		if c != nil {
			if err := c.Close(); err != nil {
				log.Warn("connector cleanup failed", "error", err)
			}
		}
	}

	if bridgeURL != "" {
		c, err = connector.Connect(bridgeURL, connector.WithToken(discoveredBridgeToken(bridgeURL)), connector.WithReconnectDiscovery(discoveredBridge))
	} else {
		// Reuse a native-host/manual bridge before starting another listener.
		url, token := discoveredBridge()
		c, err = connector.Connect(url, connector.WithToken(token), connector.WithReconnectDiscovery(discoveredBridge))
		if err != nil {
			// Auto-start bridge server and wait for extension
			var addr string
			c, addr, err = connector.ConnectWithBridge("127.0.0.1")
			if err == nil {
				fmt.Printf("[aegis] Bridge server started at %s\n", addr)
				fmt.Println("[aegis] Install the Aegis Browser Extension and connect to this bridge.")
				fmt.Println("[aegis] Waiting for extension connection...")
			}
		}
	}

	if err != nil {
		log.Error("Failed to connect via extension, falling back to direct browser", "error", err)
		return nil, nil, nil
	}

	fmt.Println("[aegis] Connected to user's browser via extension")
	return nil, c, cleanup
}

func apiCmd() *cobra.Command {
	var addr string
	cmd := &cobra.Command{
		Use:   "api",
		Short: "Start the REST API server",
		RunE: func(cmd *cobra.Command, args []string) error {
			srv := api.NewServer()
			return srv.Start(addr)
		},
	}
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:8080", "Address to listen on")
	return cmd
}

// benchCmd is intentionally not implemented. Run benchmarks with `go test -bench`
// against internal packages instead. The cobra command is registered as a
// stub so users who scripted against the v0.0.1 CLI surface get a clear error
// rather than a silent no-op.
func benchCmd() *cobra.Command {
	var target string
	cmd := &cobra.Command{
		Use:   "bench",
		Short: "Placeholder — use `go test -bench` for actual benchmarks",
		RunE: func(cmd *cobra.Command, args []string) error {
			return fmt.Errorf("bench command is not implemented; run 'go test -bench=. ./...' in the package you want to benchmark (target hint: %q)", target)
		},
	}
	cmd.Flags().StringVar(&target, "target", "", "Ignored — kept for v0.0.1 CLI compatibility")
	return cmd
}

func authCmd() *cobra.Command {
	var sessionPath, targetURL string

	cmd := &cobra.Command{
		Use:   "auth",
		Short: "Capture and persist the authenticated browser session.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if targetURL == "" {
				return fmt.Errorf("--target-url is required for authentication")
			}

			mgr := session.NewSessionManager(sessionPath, sessionKey)

			// Connector mode: capture from user's live browser
			if connectorMode {
				_, conn, cleanup := getBrowserOrConnector(true)
				defer cleanup()

				if conn == nil {
					return fmt.Errorf("connector mode failed to initialize")
				}

				fmt.Printf("Capturing session from your live browser for %s\n", targetURL)
				fmt.Println("Make sure you are logged in to the target site in your browser.")
				fmt.Println("Press Enter to capture the session...")
				fmt.Scanln()

				if err := conn.ExportSession(mgr); err != nil {
					return fmt.Errorf("failed to capture session from browser: %w", err)
				}

				log.Info("Session captured from live browser", "path", mgr.Path())
				return nil
			}

			// Default mode: launch Chromium
			browser := rod.New().MustConnect()
			defer browser.MustClose()

			page := browser.MustPage(targetURL)
			fmt.Printf("Navigated to %s. Please authenticate in the browser.\n", targetURL)
			fmt.Println("After authenticating, press Enter to save the session...")
			fmt.Scanln()

			if err := mgr.Save(page); err != nil {
				return fmt.Errorf("failed to save session: %w", err)
			}

			log.Info("Session saved", "path", mgr.Path())
			return nil
		},
	}

	cmd.Flags().StringVar(&sessionPath, "session", "session_lock.json", "file where the session lock is stored")
	cmd.Flags().StringVar(&targetURL, "target-url", "", "URL to authenticate against (required)")
	return cmd
}

func crawlCmd() *cobra.Command {
	var cfgPath, dumpPath, sessionPath string
	var includeExternal bool
	var renderVerify string
	var renderBorderLow int
	var renderBorderHigh int
	var renderTextDeltaMin int
	var renderMaxBytes int64
	var captureConsole, captureNetwork, capturePageState bool
	var captureDir string

	cmd := &cobra.Command{
		Use:   "crawl",
		Short: "Run the discovery spider against the target application",
		RunE: func(cmd *cobra.Command, args []string) error {
			configData, err := os.ReadFile(cfgPath)
			if err != nil {
				return fmt.Errorf("failed to read config file %s: %w", cfgPath, err)
			}

			var config crawler.Config
			if err := yaml.Unmarshal(configData, &config); err != nil {
				return fmt.Errorf("failed to parse config file: %w", err)
			}
			if cmd.Flags().Changed("include-external") {
				config.IncludeExternal = includeExternal
			}
			if cmd.Flags().Changed("render-verify") {
				config.RenderVerify = renderVerify
			}
			if cmd.Flags().Changed("render-border-low") {
				config.RenderBorderLow = renderBorderLow
			}
			if cmd.Flags().Changed("render-border-high") {
				config.RenderBorderHigh = renderBorderHigh
			}
			if cmd.Flags().Changed("render-text-delta-min") {
				config.RenderTextDeltaMin = renderTextDeltaMin
			}
			if cmd.Flags().Changed("render-max-bytes") {
				config.RenderMaxBytes = renderMaxBytes
			}
			if cmd.Flags().Changed("capture-console") {
				config.CaptureConsole = captureConsole
			}
			if cmd.Flags().Changed("capture-network") {
				config.CaptureNetwork = captureNetwork
			}
			if cmd.Flags().Changed("capture-page-state") {
				config.CapturePageState = capturePageState
			}
			if cmd.Flags().Changed("capture-dir") {
				config.CaptureDir = captureDir
			}
			if len(sessionKey) > 0 {
				config.SessionKey = sessionKey
			}

			// Connector mode: pass bridge URL to crawler
			if connectorMode {
				if bridgeURL != "" {
					config.BridgeURL = bridgeURL
					config.BridgeToken = discoveredBridgeToken(bridgeURL)
					config.BridgeDiscovery = discoveredBridge
				}
				config.ConnectorMode = true
			}

			c := crawler.NewCrawler(config, sessionPath)
			if err := c.Run(dumpPath); err != nil {
				return fmt.Errorf("crawler failed: %w", err)
			}

			log.Info("Crawling completed", "dump", dumpPath)
			return nil
		},
	}

	cmd.Flags().StringVar(&cfgPath, "config", "configs/config.yaml", "crawler configuration file")
	cmd.Flags().StringVar(&dumpPath, "dump", "crawl", "local mirror directory")
	cmd.Flags().StringVar(&sessionPath, "session", "session_lock.json", "file where the session lock is stored")
	cmd.Flags().BoolVar(&includeExternal, "include-external", false, "Allow crawling external domains")
	cmd.Flags().StringVar(&renderVerify, "render-verify", "auto", "Render verification mode: auto, never, always")
	cmd.Flags().IntVar(&renderBorderLow, "render-border-low", 3, "Rendercheck borderline low score")
	cmd.Flags().IntVar(&renderBorderHigh, "render-border-high", 8, "Rendercheck borderline high score")
	cmd.Flags().IntVar(&renderTextDeltaMin, "render-text-delta-min", 350, "Rendercheck visible text delta threshold")
	cmd.Flags().Int64Var(&renderMaxBytes, "render-max-bytes", 2<<20, "Rendercheck/static HTML max bytes")
	cmd.Flags().BoolVar(&captureConsole, "capture-console", false, "Capture console/page errors via connector (best-effort)")
	cmd.Flags().BoolVar(&captureNetwork, "capture-network", false, "Capture network metadata via connector (best-effort)")
	cmd.Flags().BoolVar(&capturePageState, "capture-page-state", false, "Capture bounded page-state snapshots via connector (best-effort)")
	cmd.Flags().StringVar(&captureDir, "capture-dir", "", "Directory for capture artifacts (defaults to <dump>/captures)")
	return cmd
}

func scanCmd() *cobra.Command {
	var inputPath, outputFormat, outputFile string

	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Analyze the mirrored dump for secret or dangerous artifacts",
		RunE: func(cmd *cobra.Command, args []string) error {
			s := scanner.NewScanner(inputPath)
			findings, err := s.Scan()
			if err != nil {
				return fmt.Errorf("scanner failed: %w", err)
			}

			if len(findings) == 0 {
				log.Info("No security issues found")
			}

			switch outputFormat {
			case "console":
				printFindingsConsole(findings)
			case "json":
				return outputFindingsJSON(findings, outputFile)
			case "html":
				return outputFindingsHTML(findings, outputFile)
			default:
				return fmt.Errorf("unsupported format: %s", outputFormat)
			}

			return nil
		},
	}

	cmd.Flags().StringVar(&inputPath, "input", "crawl", "path to the mirrored dump")
	cmd.Flags().StringVar(&outputFormat, "format", "console", "output format (console, json, html)")
	cmd.Flags().StringVar(&outputFile, "output", "", "output file")
	return cmd
}

func reconCmd() *cobra.Command {
	var target string
	cmd := &cobra.Command{
		Use:   "recon",
		Short: "Perform Web2 and Web3 reconnaissance",
		RunE: func(cmd *cobra.Command, args []string) error {
			if target == "" {
				return fmt.Errorf("target is required")
			}

			return fmt.Errorf("target-backed reconnaissance is not implemented; no synthetic findings generated")
		},
	}
	cmd.Flags().StringVar(&target, "target", "", "Target domain or address")
	return cmd
}

func intelCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "intel",
		Short: "Gather and process threat intelligence feeds",
		RunE: func(cmd *cobra.Command, args []string) error {
			manager := intel.NewIntelManager()
			log.Info("Gathering threat intelligence...")
			return manager.FetchUpdates()
		},
	}
	return cmd
}

func printFindingsConsole(findings []scanner.Finding) {
	for _, f := range findings {
		fmt.Printf("[%s] %s in %s:%d\n  Summary: %s\n", f.Severity, f.Type, f.File, f.Line, f.Summary)
	}
}

func outputFindingsJSON(findings []scanner.Finding, outputFile string) error {
	if findings == nil {
		findings = []scanner.Finding{}
	}
	data, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		return err
	}
	if outputFile != "" {
		return validator.WriteArtifact(filepath.Dir(outputFile), outputFile, bytes.NewReader(data), 32*1024*1024)
	}
	_, err = fmt.Fprintln(os.Stdout, string(data))
	return err
}

func outputFindingsHTML(findings []scanner.Finding, outputFile string) error {
	const tpl = `<html><body><h1>Findings</h1><ul>{{range .}}<li>[{{.Severity}}] {{.Type}} in {{.File}}</li>{{end}}</ul></body></html>`
	t, err := template.New("report").Parse(tpl)
	if err != nil {
		return err
	}
	if outputFile != "" {
		var buf bytes.Buffer
		if err := t.Execute(&buf, findings); err != nil {
			return err
		}
		return validator.WriteArtifact(filepath.Dir(outputFile), outputFile, &buf, 32*1024*1024)
	}
	return t.Execute(os.Stdout, findings)
}
