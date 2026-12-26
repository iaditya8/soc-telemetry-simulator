package fleet

import (
	"fmt"
	"net"
	"sync/atomic"
	"time"
)

// Role defines the functional role of a logical endpoint.
type Role string

const (
	RoleWorkstation      Role = "Workstation"
	RoleDomainController Role = "DomainController"
	RoleLinuxServer      Role = "LinuxServer"
	RoleFirewall         Role = "Firewall"
	RoleDNSServer        Role = "DNSServer"
	RoleWebServer        Role = "WebServer"
	RoleCloudAccount     Role = "CloudAccount"
)

// ActiveUser represents a simulated user session currently authenticated on an endpoint.
type ActiveUser struct {
	Username  string    `json:"username"`
	Domain    string    `json:"domain"`
	UserSID   string    `json:"user_sid"`
	LogonID   string    `json:"logon_id"`
	LogonTime time.Time `json:"logon_time"`
}

// Endpoint represents a simulated enterprise node with full identity context.
type Endpoint struct {
	Ordinal        uint32           `json:"ordinal"`
	ID             string           `json:"id"`
	Hostname       string           `json:"hostname"`
	Domain         string           `json:"domain"`
	IP             net.IP           `json:"ip"`
	IPStr          string           `json:"ip_str"`
	MAC            net.HardwareAddr `json:"mac"`
	Role           Role             `json:"role"`
	OSFamily       string           `json:"os_family"`
	OSVersion      string           `json:"os_version"`
	Department     string           `json:"department"`
	ActiveUsers    []ActiveUser     `json:"active_users"`
	EnabledSources []string         `json:"enabled_sources"`
	Weight         float64          `json:"weight"`

	// Thread-safe state progression counters
	currentPID     uint32
	currentLogonID uint64
}

// NextPID returns a monotonically increasing process ID (PID) for this endpoint (>= 1024).
func (e *Endpoint) NextPID() uint32 {
	for {
		curr := atomic.LoadUint32(&e.currentPID)
		next := curr + 4
		if curr == 0 || next < 1024 {
			next = 1024
		}
		if atomic.CompareAndSwapUint32(&e.currentPID, curr, next) {
			return next
		}
	}
}

// NextLogonID returns a monotonically increasing raw logon ID.
func (e *Endpoint) NextLogonID() uint64 {
	return atomic.AddUint64(&e.currentLogonID, 1)
}

// NextLogonHex returns a realistic Windows hex logon ID (e.g., 0x1A2B3C).
func (e *Endpoint) NextLogonHex() string {
	return fmt.Sprintf("0x%X", e.NextLogonID())
}

// PrimaryUser returns the default active user on this endpoint or a synthetic fallback.
func (e *Endpoint) PrimaryUser() ActiveUser {
	if len(e.ActiveUsers) > 0 {
		return e.ActiveUsers[0]
	}
	return ActiveUser{
		Username:  "system",
		Domain:    e.Domain,
		UserSID:   "S-1-5-18",
		LogonID:   "0x3E7",
		LogonTime: time.Now().UTC().Add(-8 * time.Hour),
	}
}
