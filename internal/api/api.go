// Package api provides a RESTful interface for interacting with Aegis's
// crawling and scanning capabilities.
package api

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coppertone/bug-hunter/app/aegis/internal/crawler"
	"github.com/coppertone/bug-hunter/app/aegis/internal/logger"
)

// Server represents the HTTP API server instance.
type Server struct {
	logger               *logger.Logger
	token                string
	allowUnauthenticated bool
	crawlRunner          func(crawler.Config, string) error
	crawlSlots           chan struct{}

	// Rate limiting
	rateMu       sync.Mutex
	rateBuckets  map[string]*clientBucket
	ratePerMin   int
	rateWindow   time.Duration
	rateMaxBurst int

	// Rate-limit map eviction to prevent unbounded memory growth.
	// A bucket is evicted when it is older than this TTL OR when the
	// total bucket count exceeds maxBuckets (LRU-style: oldest lastRefill first).
	bucketTTL   time.Duration
	maxBuckets  int
	lastSweepAt time.Time
	sweepEvery  time.Duration
}

type clientBucket struct {
	tokens     float64
	lastRefill time.Time
}

// NewServer initializes a new API server with default logging.
func NewServer() *Server {
	return &Server{
		logger:               logger.New(),
		crawlSlots:           make(chan struct{}, 2),
		token:                firstNonEmpty(os.Getenv("AEGIS_API_TOKEN"), os.Getenv("API_TOKEN")),
		allowUnauthenticated: parseBoolEnv("AEGIS_API_ALLOW_UNAUTH"),
		rateBuckets:          make(map[string]*clientBucket),
		ratePerMin:           parseIntEnv("AEGIS_API_RATE_PER_MIN", 60),
		rateWindow:           time.Minute,
		rateMaxBurst:         parseIntEnv("AEGIS_API_RATE_BURST", 10),
		bucketTTL:            time.Duration(parseIntEnv("AEGIS_API_BUCKET_TTL_SEC", 600)) * time.Second,
		maxBuckets:           parseIntEnv("AEGIS_API_MAX_BUCKETS", 10000),
		lastSweepAt:          time.Now(),
		sweepEvery:           time.Duration(parseIntEnv("AEGIS_API_SWEEP_EVERY_SEC", 60)) * time.Second,
	}
}

// Start begins listening for HTTP requests on the specified address.
//
// Registered Endpoints:
//   - POST /crawl: Start a new crawl job with provided configuration.
//   - GET /health: Check server status.
func (s *Server) Start(addr string) error {
	if s.token == "" && !s.allowUnauthenticated {
		return fmt.Errorf("AEGIS_API_TOKEN is required unless AEGIS_API_ALLOW_UNAUTH=true")
	}

	host, _, err := net.SplitHostPort(addr)
	if err != nil || (host != "localhost" && (net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback())) {
		return fmt.Errorf("API must bind to loopback; use an authenticated local reverse proxy if needed")
	}

	mux := http.NewServeMux()
	mux.Handle("/crawl", s.rateLimitMiddleware(s.authMiddleware(http.HandlerFunc(s.handleCrawl))))
	mux.HandleFunc("/health", s.handleHealth)

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    16 * 1024,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	s.logger.Info("Starting API server", "addr", addr)
	return srv.ListenAndServe()
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write([]byte(`{"status":"ok"}`)); err != nil {
		s.logger.Warn("health response write failed", "error", err)
	}
}

func (s *Server) handleCrawl(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var cfg crawler.Config
	if err := decoder.Decode(&cfg); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		http.Error(w, "Unexpected trailing request data", http.StatusBadRequest)
		return
	}
	// HTTP callers cannot opt into local network or privileged browser access.
	if cfg.AllowPrivateHosts || cfg.ConnectorMode || cfg.BridgeURL != "" || len(cfg.SessionKey) != 0 || cfg.IncludeExternal {
		http.Error(w, "Unsupported remote crawl configuration", http.StatusBadRequest)
		return
	}
	if cfg.WorkerCount > 8 || cfg.MaxDepth > 5 || cfg.MaxPages > 100 || cfg.PageTimeoutSeconds > 60 || cfg.RenderMaxBytes > 8*1024*1024 {
		http.Error(w, "Crawl limits exceeded", http.StatusBadRequest)
		return
	}
	if cfg.MaxPages == 0 {
		cfg.MaxPages = 100
	}
	if cfg.RenderMaxBytes == 0 {
		cfg.RenderMaxBytes = 8 * 1024 * 1024
	}
	cfg.ScreenshotPath, cfg.DownloadPath, cfg.CaptureDir = "", "", ""
	// Admit before DNS resolution to bound pending validation as well as jobs.
	select {
	case s.crawlSlots <- struct{}{}:
	default:
		http.Error(w, "Crawl capacity reached", http.StatusTooManyRequests)
		return
	}
	normalized, err := cfg.Normalize()
	if err != nil {
		<-s.crawlSlots
		s.logger.Warn("Rejected invalid crawl config", "error", err)
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}
	cfg = normalized
	// The built-in browser runner does not yet have enforced egress isolation.
	// Keep the HTTP admission surface closed until that release gate is met.
	// A fixture runner is injected only by in-process tests.
	runner := s.crawlRunner
	if runner == nil {
		<-s.crawlSlots
		http.Error(w, "Browser crawl unavailable pending network isolation", http.StatusServiceUnavailable)
		return
	}
	dumpPath, err := reserveCrawlDumpDir()
	if err != nil {
		<-s.crawlSlots
		s.logger.Error("Failed to prepare crawl dump directory", "error", err)
		http.Error(w, "Unable to allocate crawl storage", http.StatusServiceUnavailable)
		return
	}
	go func() {
		defer func() {
			releaseCrawlDumpDir(dumpPath)
			<-s.crawlSlots
		}()
		cfg.CaptureDir = filepath.Join(dumpPath, "captures")
		if cfg.EnableScreenshot {
			cfg.ScreenshotPath = filepath.Join(dumpPath, "screenshots")
		}
		if cfg.EnableDownload {
			cfg.DownloadPath = filepath.Join(dumpPath, "downloads")
		}

		if err := runner(cfg, dumpPath); err != nil {
			s.logger.Error("API Crawl failed", "error", err)
		}
	}()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	if _, err := w.Write([]byte(`{"message":"Crawl started"}`)); err != nil {
		s.logger.Warn("crawl response write failed", "error", err)
	}
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	if s.token == "" && s.allowUnauthenticated {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authorized(r *http.Request) bool {
	token := ""
	if authHeader := r.Header.Get("Authorization"); strings.HasPrefix(authHeader, "Bearer ") {
		token = strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	}
	if token == "" {
		token = r.Header.Get("X-API-Key")
	}
	return s.token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) == 1
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func parseBoolEnv(name string) bool {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return false
	}
	parsed, err := strconv.ParseBool(value)
	return err == nil && parsed
}

func parseIntEnv(name string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

// rateLimitMiddleware applies a per-client token bucket rate limit.
// The token bucket is keyed on client IP and refills at ratePerMin tokens/minute
// up to rateMaxBurst tokens. Excess requests are rejected with 429 Too Many Requests.
func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.allowRequest(r.RemoteAddr) {
			http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) allowRequest(remoteAddr string) bool {
	if s.ratePerMin <= 0 {
		return true
	}
	clientKey := clientKey(remoteAddr)

	s.rateMu.Lock()
	defer s.rateMu.Unlock()

	now := time.Now()
	if now.Sub(s.lastSweepAt) > s.sweepEvery {
		s.sweepStaleBuckets(now)
		s.lastSweepAt = now
	}

	bucket, ok := s.rateBuckets[clientKey]
	if !ok {
		if s.maxBuckets > 0 && len(s.rateBuckets) >= s.maxBuckets {
			s.evictOldestLocked(now)
		}
		s.rateBuckets[clientKey] = &clientBucket{
			tokens:     float64(s.rateMaxBurst - 1),
			lastRefill: now,
		}
		return true
	}

	elapsed := now.Sub(bucket.lastRefill).Seconds()
	refill := elapsed * (float64(s.ratePerMin) / 60.0)
	bucket.tokens += refill
	if bucket.tokens > float64(s.rateMaxBurst) {
		bucket.tokens = float64(s.rateMaxBurst)
	}
	bucket.lastRefill = now

	if bucket.tokens < 1 {
		return false
	}
	bucket.tokens--
	return true
}

// sweepStaleBuckets removes buckets whose lastRefill is older than bucketTTL.
// Must be called with s.rateMu held.
func (s *Server) sweepStaleBuckets(now time.Time) {
	if s.bucketTTL <= 0 {
		return
	}
	for k, b := range s.rateBuckets {
		if now.Sub(b.lastRefill) > s.bucketTTL {
			delete(s.rateBuckets, k)
		}
	}
}

// evictOldestLocked removes the bucket with the oldest lastRefill.
// Must be called with s.rateMu held and only when len >= maxBuckets.
func (s *Server) evictOldestLocked(now time.Time) {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, b := range s.rateBuckets {
		if first || b.lastRefill.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastRefill
			first = false
		}
	}
	if oldestKey != "" {
		delete(s.rateBuckets, oldestKey)
	}
}

// clientKey extracts a stable identifier from a remote address.
// Returns "unknown" for malformed addresses so they share a single bucket.
func clientKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return "unknown"
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return "unknown"
}

// Crawl-dump directory management. Each /crawl invocation creates a
// timestamped directory under api_dump/. To prevent unbounded disk
// growth we cap the number of retained directories (configurable via
// AEGIS_API_DUMP_MAX_DIRS) and prune the oldest ones before creating
// a new dump directory. The sweep runs synchronously per request
// so the cap is enforced even under bursts.

const (
	apiDumpRoot        = "api_dump"
	defaultMaxDumpDirs = 16
)

var crawlDumpMu sync.Mutex
var activeCrawlDumps = make(map[string]bool)

// parseIntEnv (defined earlier) provides safe integer env parsing.

func prepareCrawlDumpDir() (string, error) {
	crawlDumpMu.Lock()
	defer crawlDumpMu.Unlock()
	return prepareCrawlDumpDirLocked()
}

func reserveCrawlDumpDir() (string, error) {
	crawlDumpMu.Lock()
	defer crawlDumpMu.Unlock()
	path, err := prepareCrawlDumpDirLocked()
	if err == nil {
		activeCrawlDumps[path] = true
	}
	return path, err
}

func releaseCrawlDumpDir(path string) {
	crawlDumpMu.Lock()
	defer crawlDumpMu.Unlock()
	delete(activeCrawlDumps, path)
}

const dumpNameFormat = "20060102_150405.000000000"
const dumpOwnershipMarker = ".aegis-api-dump-v1"

func prepareCrawlDumpDirLocked() (string, error) {
	maxDirs := parseIntEnv("AEGIS_API_DUMP_MAX_DIRS", defaultMaxDumpDirs)
	root := os.Getenv("AEGIS_API_DUMP_ROOT")
	if root == "" {
		root = apiDumpRoot
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", fmt.Errorf("create dump root: %w", err)
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("dump root must be a real directory and not writable by group or others")
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return "", err
	}
	defer func() { _ = dir.Close() }()
	opened, err := dir.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		return "", fmt.Errorf("dump root changed while opening")
	}
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return "", err
	}
	var owned []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := time.Parse(dumpNameFormat, entry.Name()); err != nil {
			continue
		}
		marker, err := dir.Lstat(filepath.Join(entry.Name(), dumpOwnershipMarker))
		if err == nil && marker.Mode().IsRegular() && marker.Size() == 0 && marker.Mode().Perm()&0o077 == 0 {
			owned = append(owned, entry.Name())
		}
	}
	sort.Strings(owned)
	count := len(owned)
	for _, name := range owned {
		if count < maxDirs {
			break
		}
		if activeCrawlDumps[filepath.Join(root, name)] {
			continue
		}
		if err := dir.RemoveAll(name); err != nil {
			return "", fmt.Errorf("prune old crawl dump: %w", err)
		}
		count--
	}
	if count >= maxDirs {
		return "", fmt.Errorf("all retained crawl dumps are active")
	}
	name := time.Now().UTC().Format(dumpNameFormat)
	if err := dir.Mkdir(name, 0o700); err != nil {
		return "", fmt.Errorf("create dump directory: %w", err)
	}
	f, err := dir.OpenFile(filepath.Join(name, dumpOwnershipMarker), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		_ = dir.Remove(name)
		return "", fmt.Errorf("create ownership marker: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = dir.Remove(filepath.Join(name, dumpOwnershipMarker))
		_ = dir.Remove(name)
		return "", fmt.Errorf("close ownership marker: %w", err)
	}
	return filepath.Join(root, name), nil
}
