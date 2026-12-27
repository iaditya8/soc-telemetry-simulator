package config

import (
	"fmt"
	"math"
	"time"
)

type ReplayConfig struct {
	SpectraWindows bool   `yaml:"spectra_windows_json" json:"spectra_windows_json"`
	Mode           string `yaml:"mode" json:"mode"`
	TimestampMode  string `yaml:"timestamp_mode" json:"timestamp_mode"`
}
type AttackConfig struct {
	Enabled    bool     `yaml:"enabled" json:"enabled"`
	RepoPath   string   `yaml:"repo_path" json:"repo_path"`
	Catalog    string   `yaml:"catalog" json:"catalog"`
	Revision   string   `yaml:"revision" json:"revision"`
	Mode       string   `yaml:"mode" json:"mode"`
	Techniques []string `yaml:"techniques" json:"techniques"`
	Files      []string `yaml:"files" json:"files"`
	Offset     string   `yaml:"inject_at_offset" json:"inject_at_offset"`
	Delay      string   `yaml:"delay_between_techniques" json:"delay_between_techniques"`
}
type NormalConfig struct {
	Mode       string  `yaml:"mode" json:"mode"`
	ImportPath string  `yaml:"import_path" json:"import_path"`
	Imported   float64 `yaml:"imported_ratio" json:"imported_ratio"`
	Synthetic  float64 `yaml:"synthetic_ratio" json:"synthetic_ratio"`
	Year       int     `yaml:"syslog_year" json:"syslog_year"`
}
type SigmaConfig struct {
	Tester    string `yaml:"offline_tester" json:"-"`
	Discovery string `yaml:"discovery" json:"discovery"`
	RulesPath string `yaml:"rules_path" json:"rules_path"`
	Export    string `yaml:"export_path" json:"export_path"`
	Overrides string `yaml:"mapping_overrides" json:"mapping_overrides"`
	Expected  int    `yaml:"expected_rule_count" json:"expected_rule_count"`
}
type SpectraConfig struct {
	API      string `yaml:"api_url" json:"api_url"`
	TokenEnv string `yaml:"token_env" json:"token_env"`
}
type ValidationConfig struct {
	Enabled      bool   `yaml:"enabled" json:"enabled"`
	VerifyIndex  bool   `yaml:"verify_indexing" json:"verify_indexing"`
	VerifyAlerts bool   `yaml:"verify_alerts" json:"verify_alerts"`
	Timeout      string `yaml:"verification_timeout" json:"verification_timeout"`
}

func (c Config) ValidateReplay() error {
	a := c.AttackData
	if !a.Enabled {
		if c.Validation.Enabled {
			return fmt.Errorf("validation requires attack_data.enabled")
		}
		return nil
	}
	if a.Catalog == "" {
		return fmt.Errorf("missing attack_data.catalog")
	}
	switch a.Mode {
	case "single":
		if len(a.Techniques) != 1 || len(a.Files) > 0 {
			return fmt.Errorf("single requires one technique")
		}
	case "selected":
		if len(a.Techniques)+len(a.Files) == 0 {
			return fmt.Errorf("select techniques or files")
		}
	case "baseline", "all":
	default:
		return fmt.Errorf("unknown attack_data.mode %q", a.Mode)
	}
	if c.Replay.Mode != "load" && c.Replay.Mode != "detection" {
		return fmt.Errorf("invalid replay mode")
	}
	if c.Replay.Mode == "detection" && c.Simulation.DurationSeconds == 0 {
		return fmt.Errorf("detection replay requires a finite duration")
	}
	switch c.Replay.TimestampMode {
	case "original", "preserve_deltas", "fit_duration":
	default:
		return fmt.Errorf("invalid timestamp mode")
	}
	for _, s := range []string{a.Offset, a.Delay} {
		if s != "" {
			d, e := time.ParseDuration(s)
			if e != nil || d < 0 {
				return fmt.Errorf("invalid replay duration %q", s)
			}
			if d > 0 && c.Replay.Mode == "load" {
				return fmt.Errorf("load mode requires zero injection delays")
			}
		}
	}
	n := c.Normal
	switch n.Mode {
	case "synthetic":
	case "mixed", "imported":
		if n.ImportPath == "" {
			return fmt.Errorf("normal_traffic.import_path required")
		}
		if n.Mode == "mixed" && (math.IsNaN(n.Imported+n.Synthetic) || n.Imported <= 0 || n.Imported >= 1 || math.Abs(n.Imported+n.Synthetic-1) > 1e-8) {
			return fmt.Errorf("mixed normal ratios must be positive and sum to 1")
		}
	default:
		return fmt.Errorf("invalid normal_traffic.mode")
	}
	if c.Validation.Enabled {
		if c.Replay.Mode != "detection" || c.Replay.TimestampMode == "original" {
			return fmt.Errorf("verification needs a current-time detection replay")
		}
		t, e := time.ParseDuration(c.Validation.Timeout)
		if c.Spectra.API == "" || e != nil || t <= 0 || !c.Validation.VerifyIndex {
			return fmt.Errorf("verification requires spectra.api_url, verify_indexing and a positive timeout")
		}
		if c.Destination.Transport == "mock" || c.Destination.Transport == "file" {
			return fmt.Errorf("Spectra verification requires a dedicated SIEM destination")
		}
	}
	return nil
}
