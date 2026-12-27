package web

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/iaditya8/soc-telemetry-simulator/pkg/buffer"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/config"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/fleet"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/formatter"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/ledger"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/pipeline"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/replay"
	"github.com/iaditya8/soc-telemetry-simulator/pkg/report"
)

//go:embed ui/*
var embeddedUI embed.FS

// RunState represents the operational lifecycle state of the simulator.
type RunState string

const (
	StateIdle      RunState = "IDLE"
	StateRunning   RunState = "RUNNING"
	StateStopping  RunState = "STOPPING"
	StateCompleted RunState = "COMPLETED"
	StateFailed    RunState = "FAILED"
)

// ServerConfig defines configuration parameters for the embedded HTTP server.
type ServerConfig struct {
	Defaults   *config.Config
	BindAddr   string // default "127.0.0.1:8080"
	ReportsDir string // default "./reports"
}

// DefaultServerConfig returns safe localhost-bound default server settings.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		BindAddr:   "127.0.0.1:8080",
		ReportsDir: "./reports",
	}
}

// Server provides the embedded management HTTP server and REST control API.
type Server struct {
	cfg              ServerConfig
	httpServer       *http.Server
	listener         net.Listener
	startTime        time.Time
	runStart, runEnd time.Time
	runErr           string
	current          *pipeline.Run
	shuttingDown     bool

	mu                sync.RWMutex
	state             RunState
	currentRunID      string
	activeConfig      config.Config
	replayDestination config.DestinationConfig
	fleetMgr          *fleet.FleetManager
	accounting        *ledger.AccountingEngine
	cancelSim         context.CancelFunc
	simDone           chan struct{}
	hub               *TelemetryHub
}

// NewServer initializes a new Server bound strictly to localhost.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.BindAddr == "" {
		cfg.BindAddr = "127.0.0.1:8080"
	}

	// Security guardrail: Enforce loopback binding (127.0.0.1 or localhost)
	host, _, err := net.SplitHostPort(cfg.BindAddr)
	if err != nil {
		host = cfg.BindAddr
	}
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return nil, fmt.Errorf("security violation: management server must bind strictly to loopback (127.0.0.1), got %q", host)
	}

	if cfg.ReportsDir == "" {
		cfg.ReportsDir = "./reports"
	}

	// Initialize default fleet
	defaultCfg := config.DefaultConfig()
	if cfg.Defaults != nil {
		copy := *cfg.Defaults
		defaultCfg = &copy
	} else {
		defaultCfg.Ledger.DatabasePath = filepath.Join(cfg.ReportsDir, "soc_simulator.db")
		defaultCfg.Destination.Transport = "mock"
	}
	defaultCfg.Ledger.ReportOutputDir = cfg.ReportsDir
	fm, err := fleet.NewFleetManager(defaultCfg.Simulation.RandomSeed)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize fleet manager: %w", err)
	}
	if err := fm.GenerateFleet(defaultCfg.Fleet); err != nil {
		return nil, fmt.Errorf("failed to generate default fleet: %w", err)
	}

	s := &Server{
		cfg:               cfg,
		startTime:         time.Now(),
		state:             StateIdle,
		activeConfig:      *defaultCfg,
		replayDestination: defaultCfg.Destination,
		fleetMgr:          fm,
		accounting:        ledger.NewAccountingEngine(),
	}
	s.hub = NewTelemetryHub(s)

	mux := http.NewServeMux()
	s.registerRoutes(mux)

	s.httpServer = &http.Server{
		Handler:      http.NewCrossOriginProtection().Handler(mux),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  30 * time.Second,
	}

	return s, nil
}

// registerRoutes sets up all REST API endpoints and the embedded static asset file server.
func (s *Server) registerRoutes(mux *http.ServeMux) {
	// API routes
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("GET /api/replay/catalog", func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		path := s.activeConfig.AttackData.Catalog
		s.mu.RUnlock()
		files, revision, err := replay.Catalog(path)
		if err != nil {
			writeError(w, 404, "Run dataset-index to build the local catalog")
			return
		}
		writeJSON(w, 200, map[string]any{"revision": revision, "files": files})
	})
	mux.HandleFunc("GET /api/config", func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		cfg := s.activeConfig
		s.mu.RUnlock()
		cfg.Destination.AuthToken = ""
		cfg.Spectra = config.SpectraConfig{}
		cfg.Sigma = config.SigmaConfig{}
		cfg.Normal.ImportPath = ""
		cfg.AttackData.RepoPath = ""
		cfg.AttackData.Catalog = ""
		writeJSON(w, 200, cfg)
	})
	mux.HandleFunc("GET /api/history", func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		cfg := s.activeConfig.Ledger
		s.mu.RUnlock()
		if !cfg.EnableSQLite {
			writeJSON(w, 200, []any{})
			return
		}
		runs, err := report.History(cfg.DatabasePath)
		if err != nil {
			writeError(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, runs)
	})
	mux.HandleFunc("/api/fleet", s.handleFleet)
	mux.HandleFunc("/api/fleet/bulk", s.handleFleetBulk)
	mux.HandleFunc("/api/catalog", s.handleCatalog)
	mux.HandleFunc("/api/run/start", s.handleRunStart)
	mux.HandleFunc("/api/run/stop", s.handleRunStop)
	mux.HandleFunc("/api/preflight", s.handlePreflight)
	mux.HandleFunc("/api/reports", s.handleReports)
	mux.HandleFunc("/api/reports/download", s.handleReportDownload)

	// Live streaming routes (WebSocket & SSE)
	mux.HandleFunc("/ws", s.hub.HandleWS)
	mux.HandleFunc("/api/live/ws", s.hub.HandleWS)
	mux.HandleFunc("/api/live/stream", s.hub.HandleSSE)

	// Embedded static UI file server
	uiFS, err := fs.Sub(embeddedUI, "ui")
	if err != nil {
		panic(fmt.Sprintf("failed to create ui sub-filesystem: %v", err))
	}
	fileServer := http.FileServer(http.FS(uiFS))
	mux.Handle("/", fileServer)
}

// Start begins listening and serving HTTP requests.
func (s *Server) Start() error {
	l, err := net.Listen("tcp", s.cfg.BindAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", s.cfg.BindAddr, err)
	}
	s.listener = l

	// Start telemetry hub broadcaster
	go s.hub.Start(context.Background())

	go func() {
		_ = s.httpServer.Serve(l)
	}()
	return nil
}

// Addr returns the network address the server is actively listening on.
func (s *Server) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return s.cfg.BindAddr
}

// URL returns the local HTTP base URL.
func (s *Server) URL() string {
	return "http://" + s.Addr()
}

// Shutdown gracefully terminates the HTTP server and stops any active run.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.shuttingDown = true
	done := s.simDone
	if s.cancelSim != nil {
		s.cancelSim()
	}
	s.mu.Unlock()

	if s.hub != nil {
		s.hub.Close()
	}

	err := s.httpServer.Shutdown(ctx)
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return err
}

// Helper to write JSON response
func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

// Helper to write error response
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// GET /api/health
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	s.mu.RLock()
	st := s.state
	msg := s.runErr
	runID := s.currentRunID
	s.mu.RUnlock()

	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"run_error":      msg,
		"version":        "1.0.0",
		"run_state":      st,
		"current_run_id": runID,
		"uptime_sec":     uint64(time.Since(s.startTime).Seconds()),
		"goroutines":     runtime.NumGoroutine(),
		"alloc_mb":       float64(m.Alloc) / (1024 * 1024),
	})
}

// GET /api/fleet
func (s *Server) handleFleet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	endpoints := s.fleetMgr.Endpoints()
	total := len(endpoints)

	limit := 50
	offset := 0

	q := r.URL.Query()
	if l := q.Get("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil {
			if parsed <= 0 {
				limit = total
			} else {
				limit = parsed
			}
		}
	}
	if o := q.Get("offset"); o != "" {
		if parsed, err := strconv.Atoi(o); err == nil && parsed >= 0 {
			offset = parsed
		}
	}

	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"total":     total,
		"limit":     limit,
		"offset":    offset,
		"endpoints": endpoints[offset:end],
	})
}

// BulkFleetRequest defines payload for bulk endpoint provisioning.
type BulkFleetRequest struct {
	Count        int                          `json:"count"`
	Distribution *config.EndpointDistribution `json:"distribution,omitempty"`
	Seed         int64                        `json:"seed"`
}

// POST /api/fleet/bulk
func (s *Server) handleFleetBulk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req BulkFleetRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	if req.Count <= 0 {
		writeError(w, http.StatusBadRequest, "endpoint count must be greater than 0")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.state == StateRunning || s.state == StateStopping || s.shuttingDown {
		writeError(w, http.StatusConflict, "cannot modify fleet while simulation is running")
		return
	}

	dist := s.activeConfig.Fleet.Distribution
	if req.Distribution != nil {
		dist = *req.Distribution
	}

	fleetCfg := config.FleetConfig{
		TotalEndpoints: req.Count,
		Distribution:   dist,
	}

	fm, err := fleet.NewFleetManager(req.Seed)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to initialize fleet manager: "+err.Error())
		return
	}

	if err := fm.GenerateFleet(fleetCfg); err != nil {
		writeError(w, http.StatusBadRequest, "failed to generate fleet: "+err.Error())
		return
	}

	s.fleetMgr = fm
	s.activeConfig.Fleet = fleetCfg
	s.activeConfig.Simulation.RandomSeed = req.Seed

	writeJSON(w, http.StatusOK, map[string]any{
		"message": "fleet generated successfully",
		"total":   len(fm.Endpoints()),
	})
}

// GET /api/catalog
func (s *Server) handleCatalog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	catalog := map[string]any{
		"sources": []map[string]any{
			{
				"family":      "windows",
				"format":      "XML (Native Event Viewer Channel Security)",
				"event_ids":   []int{4624, 4625, 4688, 4720},
				"description": "Logon Success/Failure, Process Creation, and Local Account Management",
				"sample_log":  `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/><EventID>4624</EventID><Version>2</Version><Level>0</Level><Task>12544</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime="2026-11-12T06:00:00.0000000Z"/><EventRecordID>1001</EventRecordID><Channel>Security</Channel><Computer>WKSTN-001.corp.internal</Computer><Security/></System><EventData><Data Name="TargetUserSid">S-1-5-21-3829472-1001</Data><Data Name="TargetUserName">aditya.raj</Data><Data Name="TargetDomainName">CORP</Data><Data Name="LogonType">2</Data><Data Name="LogonProcessName">User32</Data><Data Name="AuthenticationPackageName">Negotiate</Data><Data Name="WorkstationName">WKSTN-001</Data><Data Name="LogonGuid">{00000000-0000-0000-0000-000000000000}</Data><Data Name="IpAddress">127.0.0.1</Data><Data Name="IpPort">0</Data></EventData></Event>`,
			},
			{
				"family":      "linux",
				"format":      "RFC 3164 / RFC 5424 Syslog",
				"event_types": []string{"sshd_accept", "sshd_failed", "sudo", "systemd"},
				"description": "SSH Authentication, Sudo Privilege Escalation, and System Daemon State",
				"sample_log":  `<86>1 2026-11-12T06:00:00.000Z srv-linux-001 sshd 12450 - - Accepted publickey for secops from 10.100.1.5 port 54322 ssh2: RSA SHA256:m0+9...`,
			},
			{
				"family":      "paloalto",
				"format":      "PAN-OS 54-Column CSV",
				"log_types":   []string{"TRAFFIC", "THREAT"},
				"description": "Next-Gen Firewall Session Flows and Threat Signatures",
				"sample_log":  `1,2026/11/12 04:30:00,001801004215,TRAFFIC,allow,2304,2026/11/12 04:30:00,10.100.1.15,172.16.10.15,0.0.0.0,0.0.0.0,Allow-Web-Outbound,,secops,ssl,vsys1,trust,untrust,ethernet1/1,ethernet1/2,All-Traffic,2026/11/12 04:30:00,1082910,1,54120,443,0,0,0x0,tcp,allow,6000,1000,5000,20,2026/11/12 04:29:50,10,any,0,1082910,0x0,US,US,0,8,12,aged-out,0,0,0,0,,pa-perim-fw01,from-policy`,
			},
			{
				"family":      "bind9",
				"format":      "BIND9 Standard Query Log",
				"query_types": []string{"A", "AAAA", "TXT", "MX", "CNAME"},
				"description": "Recursive and Authoritative Enterprise DNS Resolution",
				"sample_log":  `12-Nov-2026 06:00:00.123 client @0x7fff4001 10.100.1.5#52134 (auth.corp.internal): query: auth.corp.internal IN A +E(0)K (10.200.10.1)`,
			},
			{
				"family":      "aws_cloudtrail",
				"format":      "AWS CloudTrail Event Schema 1.08 (JSON)",
				"event_types": []string{"DescribeInstances", "ListBuckets", "GetCallerIdentity", "ConsoleLogin", "AttachUserPolicy"},
				"description": "Amazon Web Services Management & Data Plane Audit Telemetry",
				"sample_log":  `{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","userName":"devops"},"eventTime":"2026-11-12T08:00:00Z","eventSource":"s3.amazonaws.com","eventName":"ListBuckets","awsRegion":"us-east-1","sourceIPAddress":"198.51.100.25"}`,
			},
			{
				"family":      "azure_entraid",
				"format":      "Microsoft Entra ID (Azure AD) Audit & Sign-In Log (JSON)",
				"event_types": []string{"InteractiveUser", "ServicePrincipal", "ConditionalAccessSuccess", "PasswordSprayFailure"},
				"description": "Microsoft 365 & Azure Cloud Identity Authentication Telemetry",
				"sample_log":  `{"id":"a1b2c3d4","createdDateTime":"2026-11-12T08:00:00Z","userPrincipalName":"jdoe@corp.onmicrosoft.com","appDisplayName":"Microsoft Teams","conditionalAccessStatus":"success","status":{"errorCode":0}}`,
			},
		},
		"scenarios": []map[string]string{
			{"id": "T1110.001", "name": "Password Guessing / Brute Force", "family": "windows,linux", "description": "Rapid credential guessing generating multiple failed authentications (4625 / sshd failure) followed by anomalous success."},
			{"id": "T1046", "name": "Network Service Discovery / Port Scan", "family": "paloalto", "description": "Horizontal and vertical TCP SYN port reconnaissance traversing the enterprise firewall border."},
			{"id": "T1071.004", "name": "Application Layer Protocol: DNS C2 Beaconing", "family": "bind9", "description": "Low-and-slow command-and-control beaconing encoded in high-entropy subdomains over recursive DNS queries."},
			{"id": "T1059.001", "name": "Command and Scripting: Obfuscated PowerShell", "family": "windows", "description": "Process execution (4688) spawning powershell.exe with base64 encoded payload flags (-enc/-EncodedCommand)."},
			{"id": "T1078.004", "name": "Valid Accounts: Cloud Accounts Compromise", "family": "aws_cloudtrail", "description": "AWS Console Login failure bursts followed by success and IAM administrator privilege escalation."},
			{"id": "T1110.003", "name": "Password Spraying: Cloud Identity", "family": "azure_entraid", "description": "Horizontal password spray across multiple corporate Microsoft Entra ID accounts from foreign anonymous IPs."},
		},
		"forwarders": []string{"tcp", "tls", "hec", "splunk_hec", "http", "fluentbit", "mock", "file"},
	}

	writeJSON(w, http.StatusOK, catalog)
}

// POST /api/run/start
func (s *Server) handleRunStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.state == StateRunning || s.state == StateStopping || s.shuttingDown {
		writeError(w, http.StatusConflict, "simulation is already running")
		return
	}

	reqConfig := s.activeConfig
	reqConfig.AttackData.Techniques = append([]string(nil), reqConfig.AttackData.Techniques...)
	reqConfig.AttackData.Files = append([]string(nil), reqConfig.AttackData.Files...)
	reqConfig.Simulation.ActiveScenarios = append([]string{}, reqConfig.Simulation.ActiveScenarios...)
	old := reqConfig.Destination
	reqConfig.Destination.AuthToken = ""
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&reqConfig); err != nil {
			writeError(w, 400, err.Error())
			return
		}
	}
	// Only the server operator chooses file paths and the persistence policy.
	reqConfig.Ledger = s.activeConfig.Ledger
	reqConfig.Server = s.activeConfig.Server
	base := s.activeConfig
	reqConfig.Sigma, reqConfig.Spectra, reqConfig.Validation = base.Sigma, base.Spectra, base.Validation
	reqConfig.AttackData.RepoPath, reqConfig.AttackData.Catalog, reqConfig.AttackData.Revision = base.AttackData.RepoPath, base.AttackData.Catalog, base.AttackData.Revision
	reqConfig.Normal.ImportPath = base.Normal.ImportPath
	d := &reqConfig.Destination
	trusted := s.replayDestination
	if reqConfig.AttackData.Enabled && d.Transport != "mock" && d.Transport != "file" && (trusted.Host != d.Host || trusted.Port != d.Port || trusted.Transport != d.Transport || trusted.Path != d.Path || trusted.TLSVerify != d.TLSVerify) {
		writeError(w, 400, "Replay to a remote destination requires a matching server profile")
		return
	}
	if d.AuthToken == "" && old.Host == d.Host && old.Port == d.Port && old.Transport == d.Transport && old.Path == d.Path && old.TLSVerify == d.TLSVerify {
		d.AuthToken = old.AuthToken
	}
	if reqConfig.Simulation.ActiveScenarios == nil {
		reqConfig.Simulation.ActiveScenarios = []string{}
	}
	run, err := pipeline.New(reqConfig)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	runID := run.ID
	s.currentRunID = runID
	s.current = run
	s.activeConfig = run.Config
	s.fleetMgr = run.Fleet
	s.accounting = run.Accounting
	s.runStart = time.Now()
	s.runEnd = time.Time{}
	s.runErr = ""
	s.state = StateRunning
	ctx, cancel := context.WithCancel(context.Background())
	s.cancelSim = cancel
	s.simDone = make(chan struct{})
	go s.runSimulationWorker(ctx, run, s.simDone)

	writeJSON(w, http.StatusOK, map[string]any{
		"message":    "simulation started",
		"run_id":     runID,
		"target_eps": reqConfig.Simulation.TargetEPS,
		"state":      string(StateRunning),
	})
}

func (s *Server) runSimulationWorker(ctx context.Context, run *pipeline.Run, done chan struct{}) {
	data, err := run.Execute(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	defer close(done)
	s.cancelSim()
	s.cancelSim = nil
	s.runStart, s.runEnd = data.StartTime, data.EndTime
	if err != nil {
		s.runErr = err.Error()
		s.state = StateFailed
		return
	}
	s.state = StateCompleted
}

func (s *Server) handleRunStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	s.mu.Lock()
	if s.state != StateRunning {
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, "no active simulation running")
		return
	}

	s.state = StateStopping
	cancel := s.cancelSim
	done := s.simDone
	runID := s.currentRunID
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	select {
	case <-done:
		s.mu.RLock()
		state, msg := s.state, s.runErr
		if s.currentRunID != runID {
			state, msg = StateCompleted, ""
		}
		s.mu.RUnlock()
		writeJSON(w, 200, map[string]any{"run_id": runID, "state": state, "error": msg})
	case <-time.After(3 * time.Second):
		writeJSON(w, 202, map[string]any{"run_id": runID, "state": StateStopping})
	}
}

// PreflightRequest defines parameters for connectivity testing.
type PreflightRequest struct {
	Attack        config.AttackConfig `json:"attack_data"`
	Replay        config.ReplayConfig `json:"replay"`
	Normal        config.NormalConfig `json:"normal_traffic"`
	Duration      int                 `json:"duration_seconds"`
	EPS           int                 `json:"target_eps"`
	RecordedRatio float64             `json:"recorded_ratio"`
	Type          string              `json:"type"`       // "tcp" or "splunk_hec"
	Address       string              `json:"address"`    // e.g. "127.0.0.1:9000" or "http://127.0.0.1:8088"
	TLS           bool                `json:"tls"`        // whether TLS is enabled
	TimeoutMS     int                 `json:"timeout_ms"` // timeout in milliseconds (default 2000)
}

// POST /api/preflight
func (s *Server) handlePreflight(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req PreflightRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	if req.Address == "" {
		writeError(w, http.StatusBadRequest, "destination address is required")
		return
	}

	var preview string
	if req.Attack.Enabled {
		s.mu.RLock()
		cfg := s.activeConfig
		s.mu.RUnlock()
		cfg.AttackData.Enabled = true
		cfg.AttackData.Mode = req.Attack.Mode
		cfg.AttackData.Techniques, cfg.AttackData.Files = req.Attack.Techniques, req.Attack.Files
		cfg.AttackData.Offset, cfg.AttackData.Delay = req.Attack.Offset, req.Attack.Delay
		cfg.Replay = req.Replay
		cfg.Normal.Mode, cfg.Normal.Synthetic, cfg.Normal.Imported = req.Normal.Mode, req.Normal.Synthetic, req.Normal.Imported
		cfg.Simulation.TargetEPS, cfg.Simulation.DurationSeconds = req.EPS, req.Duration
		cfg.Simulation.NormalRatio, cfg.Simulation.SuspiciousRatio = 1-req.RecordedRatio, req.RecordedRatio
		if err := cfg.Validate(); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		// Scanning large local captures can take longer than the HTTP write
		// timeout. Restore a bounded write deadline once the preview is ready.
		controller := http.NewResponseController(w)
		_ = controller.SetWriteDeadline(time.Time{})
		stream, err := replay.Prepare(r.Context(), cfg)
		_ = controller.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		preview = stream.Preview()
		stream.Close()
	}
	timeout := 2 * time.Second
	if req.TimeoutMS > 0 {
		timeout = time.Duration(req.TimeoutMS) * time.Millisecond
	}

	start := time.Now()
	var dialErr error

	if req.Type == "mock" { /* ephemeral local receiver opens on start */
	} else if req.Type == "file" {
		// File spooling readiness check
		spoolDir := filepath.Join(s.cfg.ReportsDir, "spool")
		if err := os.MkdirAll(spoolDir, 0755); err != nil {
			dialErr = fmt.Errorf("file spool output directory inaccessible: %w", err)
		}
	} else if req.Type == "http" || req.Type == "fluentbit" || req.Type == "splunk_hec" || req.Type == "hec" || strings.HasPrefix(req.Address, "http://") || strings.HasPrefix(req.Address, "https://") {
		url := req.Address
		if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
			if req.TLS {
				url = "https://" + url
			} else {
				url = "http://" + url
			}
		}

		client := &http.Client{Timeout: timeout}
		resp, err := client.Get(url)
		if err != nil {
			dialErr = err
		} else {
			_ = resp.Body.Close()
		}
	} else {
		// Default TCP dial
		conn, err := net.DialTimeout("tcp", req.Address, timeout)
		if err != nil {
			dialErr = err
		} else {
			_ = conn.Close()
		}
	}

	latency := float64(time.Since(start).Microseconds()) / 1000.0

	// Preflight validation 1: Fleet IP collision check
	s.mu.RLock()
	endpoints := s.fleetMgr.Endpoints()
	s.mu.RUnlock()

	ipMap := make(map[string]bool, len(endpoints))
	collisionFound := false
	for _, ep := range endpoints {
		ipStr := ep.IP.String()
		if ipMap[ipStr] {
			collisionFound = true
			break
		}
		ipMap[ipStr] = true
	}

	// Preflight validation 2: Real template and formatter integrity verification
	templatesVerified := true
	testBuf := buffer.GetBuffer()
	if len(endpoints) > 0 {
		sampleEP := endpoints[0]
		now := time.Now()
		rng := rand.New(rand.NewSource(42))

		winFmt := formatter.NewWindowsXMLFormatter()
		winFmt.FormatRandomEvent(testBuf, sampleEP, 1, now, rng)
		if testBuf.Len() == 0 {
			templatesVerified = false
		}
		testBuf.Reset()

		linuxFmt := formatter.NewLinuxSyslogFormatter()
		linuxFmt.FormatRandomLinuxEvent(testBuf, sampleEP, formatter.SyslogFormatRFC5424, now, rng)
		if testBuf.Len() == 0 {
			templatesVerified = false
		}
		testBuf.Reset()

		paloFmt := formatter.NewPaloAltoFormatter()
		paloFmt.FormatRandomFirewallEvent(testBuf, sampleEP, 1, now, rng)
		if testBuf.Len() == 0 {
			templatesVerified = false
		}
		testBuf.Reset()

		bindFmt := formatter.NewBIND9Formatter()
		bindFmt.FormatRandomDNSQuery(testBuf, sampleEP, now, rng)
		if testBuf.Len() == 0 {
			templatesVerified = false
		}
		testBuf.Reset()

		ctFmt := formatter.NewAWSCloudTrailFormatter()
		ctFmt.FormatRandomCloudTrailEvent(testBuf, sampleEP, now, rng)
		if testBuf.Len() == 0 {
			templatesVerified = false
		}
		testBuf.Reset()

		entraFmt := formatter.NewEntraIDFormatter()
		entraFmt.FormatRandomEntraIDEvent(testBuf, sampleEP, now, rng)
		if testBuf.Len() == 0 {
			templatesVerified = false
		}
		testBuf.Reset()
	}
	testBuf.Release()

	// Preflight validation 3: Real memory allocation guardrail check
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	memAllocMB := float64(memStats.Alloc) / (1024 * 1024)
	memGuardrailOK := memAllocMB < 500.0

	checks := map[string]any{
		"network_reachability": dialErr == nil,
		"fleet_collision_free": !collisionFound,
		"templates_verified":   templatesVerified,
		"memory_guardrail_ok":  memGuardrailOK,
		"memory_alloc_mb":      memAllocMB,
		"endpoint_count":       len(endpoints),
		"latency_ms":           latency,
	}

	if dialErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"success":    false,
			"latency_ms": latency,
			"checks":     checks,
			"error":      dialErr.Error(),
		})
		return
	}

	if collisionFound {
		writeJSON(w, http.StatusOK, map[string]any{
			"success":    false,
			"latency_ms": latency,
			"checks":     checks,
			"error":      "virtual fleet contains duplicate IP address collision",
		})
		return
	}

	if !templatesVerified {
		writeJSON(w, http.StatusOK, map[string]any{
			"success":    false,
			"latency_ms": latency,
			"checks":     checks,
			"error":      "event log templates failed formatter verification check",
		})
		return
	}

	if !memGuardrailOK {
		writeJSON(w, http.StatusOK, map[string]any{
			"success":    false,
			"latency_ms": latency,
			"checks":     checks,
			"error":      fmt.Sprintf("memory footprint (%.1f MB) exceeds 500 MB guardrail", memAllocMB),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"success":        true,
		"replay_preview": preview,
		"latency_ms":     latency,
		"checks":         checks,
		"error":          nil,
	})
}

// ReportMeta contains metadata for a historical report.
type ReportMeta struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	SizeBytes int64     `json:"size_bytes"`
	ModTime   time.Time `json:"mod_time"`
}

// GET /api/reports
func (s *Server) handleReports(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	files, err := os.ReadDir(s.cfg.ReportsDir)
	if errors.Is(err, os.ErrNotExist) {
		writeJSON(w, http.StatusOK, []ReportMeta{})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read reports directory: "+err.Error())
		return
	}

	var reportsList []ReportMeta
	for _, f := range files {
		if f.IsDir() || !isReport(f.Name()) {
			continue
		}
		info, err := f.Info()
		if err != nil {
			continue
		}
		reportsList = append(reportsList, ReportMeta{
			Name:      f.Name(),
			Path:      filepath.Join(s.cfg.ReportsDir, f.Name()),
			SizeBytes: info.Size(),
			ModTime:   info.ModTime(),
		})
	}

	writeJSON(w, http.StatusOK, reportsList)
}

// GET /api/reports/download?name=report.html
func (s *Server) handleReportDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	name := r.URL.Query().Get("name")
	if !isReport(name) || name == "" || strings.Contains(name, "..") || strings.Contains(name, "/") || strings.Contains(name, "\\") {
		writeError(w, http.StatusBadRequest, "invalid or empty report name")
		return
	}

	targetPath := filepath.Join(s.cfg.ReportsDir, name)
	data, err := os.ReadFile(targetPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "report not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to read report: "+err.Error())
		return
	}

	switch {
	case strings.HasSuffix(name, ".html"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	case strings.HasSuffix(name, ".json"):
		w.Header().Set("Content-Type", "application/json")
	case strings.HasSuffix(name, ".csv"):
		w.Header().Set("Content-Type", "text/csv")
	default:
		w.Header().Set("Content-Type", "application/octet-stream")
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func isReport(name string) bool {
	switch filepath.Ext(name) {
	case ".json", ".html", ".csv", ".md":
		return true
	}
	return false
}
