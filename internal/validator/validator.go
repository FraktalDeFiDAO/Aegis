// Package validator provides utilities for sanitizing and validating
// inputs to ensure secure operation of the platform.
package validator

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"net/url"
	"strings"
	"time"
)

// ValidateURL checks if a raw string is a well-formed URL and uses
// allowed protocols (http or https).
//
// Parameters:
//   - rawURL: The string to validate.
//
// Returns an error if the URL is invalid or uses an insecure scheme.
func ValidateURL(rawURL string) error {
	u, err := url.ParseRequestURI(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL format: %w", err)
	}

	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported protocol: %s", u.Scheme)
	}

	if u.Hostname() == "" {
		return fmt.Errorf("missing host in URL")
	}
	if u.User != nil {
		return fmt.Errorf("URL userinfo is not permitted")
	}
	if port := u.Port(); port != "" {
		if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
			return fmt.Errorf("invalid URL port")
		}
	}

	return nil
}

// ValidateTargetURL validates a crawl target URL and blocks localhost/private IPs.
func ValidateTargetURL(rawURL string) error {
	if err := ValidateURL(rawURL); err != nil {
		return err
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL format: %w", err)
	}

	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("missing host")
	}

	return ValidateTargetHost(host)
}

// ValidateTargetHost validates a hostname or IP and blocks private/local targets.
// Hostnames are resolved to ensure public-looking names that point to private IPs
// are rejected before network access occurs.
func ValidateTargetHost(host string) error {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return fmt.Errorf("missing host")
	}

	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return fmt.Errorf("blocked target host")
	}

	if ip := net.ParseIP(host); ip != nil {
		if blockedIP(ip) {
			return fmt.Errorf("blocked target host")
		}
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return fmt.Errorf("resolve host: %w", err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("resolve host: no addresses found")
	}
	for _, ip := range ips {
		if blockedIP(ip) {
			return fmt.Errorf("blocked target host")
		}
	}

	return nil
}

// RedirectPolicy revalidates every redirect target to preserve the same host
// safety guarantees as the original request.
func RedirectPolicy(allowPrivate bool) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("too many redirects")
		}
		if allowPrivate {
			return ValidateURL(req.URL.String())
		}
		return ValidateTargetURL(req.URL.String())
	}
}

// Special-purpose ranges not covered by net.IP.IsPrivate.
var blockedNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2002::/16"),
}

func blockedIP(ip net.IP) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	for _, prefix := range blockedNetworks {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// SanitizeFilename cleans a string of potentially dangerous characters
// to prevent path traversal or shell injection during file operations.
func SanitizeFilename(name string) string {
	badChars := []string{"..", "/", "\\", "$", "&", "|"}
	clean := name
	for _, char := range badChars {
		clean = strings.ReplaceAll(clean, char, "_")
	}
	return clean
}
