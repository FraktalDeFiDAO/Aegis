// Package content provides platform-aware content acquisition.
package content

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"time"

	"github.com/coppertone/bug-hunter/app/aegis/internal/platform"
	"github.com/coppertone/bug-hunter/app/aegis/internal/validator"
)

// Content represents acquired web content
type Content struct {
	URL                string            `json:"url"`
	HTML               string            `json:"html"`
	Headers            map[string]string `json:"headers,omitempty"`
	StatusCode         int               `json:"status_code"`
	ContentType        string            `json:"content_type"`
	JavaScriptExecuted bool              `json:"javascript_executed"`
	RenderTime         time.Duration     `json:"render_time"`
	Assets             []string          `json:"assets,omitempty"`
	ConsoleLogs        []string          `json:"console_logs,omitempty"`
	NetworkCalls       []NetworkCall     `json:"network_calls,omitempty"`
}

// NetworkCall represents a network request made during rendering
type NetworkCall struct {
	URL    string `json:"url"`
	Method string `json:"method"`
	Type   string `json:"type"`
	Status int    `json:"status,omitempty"`
}

// AcquisitionStrategy determines how to acquire content
type AcquisitionStrategy int

const (
	AutoDetect AcquisitionStrategy = iota
	StaticOnly
	RenderAlways
)

// Acquirer handles content acquisition
type Acquirer struct {
	httpClient        *http.Client
	strategy          AcquisitionStrategy
	timeout           time.Duration
	detector          *platform.Detector
	allowPrivateHosts bool
}

// AcquirerOption configures the acquirer
type AcquirerOption func(*Acquirer)

// WithStrategy sets the acquisition strategy
func WithStrategy(strategy AcquisitionStrategy) AcquirerOption {
	return func(a *Acquirer) {
		a.strategy = strategy
	}
}

// WithTimeout sets the timeout
func WithTimeout(timeout time.Duration) AcquirerOption {
	return func(a *Acquirer) {
		a.timeout = timeout
	}
}

// WithAllowPrivateHosts permits localhost and RFC1918 targets.
func WithAllowPrivateHosts(allow bool) AcquirerOption {
	return func(a *Acquirer) {
		a.allowPrivateHosts = allow
	}
}

// NewAcquirer creates a new content acquirer
func NewAcquirer(opts ...AcquirerOption) (*Acquirer, error) {
	a := &Acquirer{
		strategy:          AutoDetect,
		timeout:           30 * time.Second,
		allowPrivateHosts: false,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			},
		},
	}

	for _, opt := range opts {
		opt(a)
	}

	if a.timeout <= 0 {
		return nil, fmt.Errorf("acquisition timeout must be positive")
	}
	a.httpClient.Timeout = a.timeout
	a.httpClient.Transport.(*http.Transport).DialContext = validator.TargetDialContext(a.allowPrivateHosts)
	a.httpClient.CheckRedirect = validator.RedirectPolicy(a.allowPrivateHosts)
	a.detector = platform.NewDetector(a.timeout, platform.WithAllowPrivateHosts(a.allowPrivateHosts))

	// Browser subrequests do not yet share the HTTP destination policy.
	// Fail closed until renderer egress is independently constrained.
	switch a.strategy {
	case StaticOnly, AutoDetect:
	case RenderAlways:
		return nil, fmt.Errorf("rendered acquisition unavailable pending browser egress validation")
	default:
		return nil, fmt.Errorf("invalid acquisition strategy")
	}

	return a, nil
}

// Acquire fetches content from URL using appropriate method
func (a *Acquirer) Acquire(url string) (*Content, error) {
	if a.allowPrivateHosts {
		if err := validator.ValidateURL(url); err != nil {
			return nil, err
		}
	} else {
		if err := validator.ValidateTargetURL(url); err != nil {
			return nil, err
		}
	}

	switch a.strategy {
	case StaticOnly, AutoDetect:
		return a.acquireStatic(url)
	case RenderAlways:
		return nil, fmt.Errorf("rendered acquisition unavailable pending browser egress validation")
	default:
		return nil, fmt.Errorf("invalid acquisition strategy")
	}
}

// acquireStatic fetches content using HTTP
func (a *Acquirer) acquireStatic(url string) (*Content, error) {
	start := time.Now()

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := validator.ReadBoundedBody(resp.Body)
	if err != nil {
		return nil, err
	}

	headers := make(map[string]string)
	for k, v := range resp.Header {
		if len(v) > 0 {
			headers[k] = v[0]
		}
	}

	return &Content{
		URL:                url,
		HTML:               string(body),
		Headers:            headers,
		StatusCode:         resp.StatusCode,
		ContentType:        resp.Header.Get("Content-Type"),
		JavaScriptExecuted: false,
		RenderTime:         time.Since(start),
	}, nil
}

// Close releases idle HTTP connections. It is safe to call repeatedly.
func (a *Acquirer) Close() error {
	if a.httpClient != nil {
		a.httpClient.CloseIdleConnections()
	}
	if a.detector != nil {
		a.detector.Close()
	}
	return nil
}

// ShouldRender checks if URL should use rendering
func (a *Acquirer) ShouldRender(url string) (bool, error) {
	detection, err := a.detector.Detect(url)
	if err != nil {
		return false, err
	}
	return detection.IsSPA(), nil
}
