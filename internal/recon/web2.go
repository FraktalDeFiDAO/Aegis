// Package recon provides utilities for reconnaissance across Web2 and Web3
// ecosystems.
package recon

import (
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/coppertone/bug-hunter/app/aegis/internal/logger"
)

// Web2Manager handles traditional DNS and network-based reconnaissance.
type Web2Manager struct {
	log *logger.Logger
}

// NewWeb2Manager initializes a new Web2 reconnaissance manager.
func NewWeb2Manager() *Web2Manager {
	return &Web2Manager{log: logger.New()}
}

// DiscoverSubdomains performs subdomain enumeration for a given root domain.
// Enumeration is unavailable until a verified, authorized resolver is implemented.
func (m *Web2Manager) DiscoverSubdomains(domain string) ([]string, error) {
	m.log.Info("Discovering subdomains", "domain", domain)
	return nil, fmt.Errorf("subdomain discovery is not implemented")
}

// PortScan checks for open ports. If ports are provided, it scans those;
// otherwise it scans a default list of common ports.
func (m *Web2Manager) PortScan(host string, ports ...int) []int {
	commonPorts := []int{80, 443, 8080, 8443}
	if len(ports) > 0 {
		commonPorts = ports
	}
	openPorts := []int{}

	for _, port := range commonPorts {
		address := net.JoinHostPort(host, strconv.Itoa(port))
		conn, err := net.DialTimeout("tcp", address, 1*time.Second)
		if err == nil {
			openPorts = append(openPorts, port)
			conn.Close()
		}
	}
	return openPorts
}
