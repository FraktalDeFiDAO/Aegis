package validator

import (
	"context"
	"fmt"
	"io"
	"net"
	"time"
)

// MaxResponseBytes bounds decompressed HTTP bodies used by content acquisition.
const MaxResponseBytes = 8 * 1024 * 1024

// ReadBoundedBody rejects oversized or interrupted bodies instead of accepting
// a partial result as a successful acquisition.
func ReadBoundedBody(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, MaxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxResponseBytes {
		return nil, fmt.Errorf("response exceeds %d bytes", MaxResponseBytes)
	}
	return body, nil
}

// TargetDialContext validates the resolved addresses at connection time and
// dials only the checked IPs. This closes the separate lookup/dial DNS race.
func TargetDialContext(allowPrivate bool) func(context.Context, string, string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if allowPrivate {
		return dialer.DialContext
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("target has no addresses")
		}
		for _, ip := range ips {
			if ip.Zone != "" || blockedIP(ip.IP) || !ip.IP.IsGlobalUnicast() {
				return nil, fmt.Errorf("blocked target address")
			}
		}
		var lastErr error
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}
