package main

import (
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	appName    = "OChecksum"
	appVersion = "1.0.1"
	appAuthor  = "khaled.s.haddad"
	appWebsite = "owlsec.org"
	appTagline = "Bulk Hashing & Integrity Lab"
	appModules = "Hash │ Manifest │ Verify │ Compare │ Duplicates │ HMAC │ Identify"
	bannerWord = "OCHECKSUM"
)

type Config struct {
	Algo       string   `json:"default_algorithm"`
	Workers    int      `json:"workers"`
	Hidden     bool     `json:"include_hidden"`
	Upper      bool     `json:"uppercase_hex"`
	Exclude    []string `json:"exclude_globs"`
	SaveDir    string   `json:"save_dir"`
	Clipboard  bool     `json:"clipboard"`
	MaxHistory int      `json:"max_history"`
	UTC        bool     `json:"utc_timestamps"`
}

func defaultConfig() Config {
	return Config{Algo: "sha256", Workers: min(runtime.NumCPU(), 8), Hidden: true,
		Exclude: []string{".git", "node_modules", "__pycache__"},
		SaveDir: filepath.Join(homeDir, "Documents"), Clipboard: true, MaxHistory: 500}
}

func (c *Config) sanitize() {
	if findAlgo(c.Algo) == nil {
		c.Algo = "sha256"
	}
	c.Workers = max(1, min(c.Workers, 64))
}

func toolSettings() []setting {
	return []setting{
		{"Default algorithm", func() string { return CFG.Algo }, func() {
			if a := chooseAlgo("Default algorithm", false); a != nil {
				CFG.Algo = a.name
			}
		}},
		{"Parallel workers", func() string { return strconv.Itoa(CFG.Workers) }, func() {
			CFG.Workers = askInt("Parallel workers", CFG.Workers, 1, 64)
		}},
		{"Include hidden files", func() string { return onOff(CFG.Hidden) }, func() { CFG.Hidden = !CFG.Hidden }},
		{"Uppercase hex", func() string { return onOff(CFG.Upper) }, func() { CFG.Upper = !CFG.Upper }},
		{"Exclude patterns", func() string {
			if len(CFG.Exclude) == 0 {
				return "(none)"
			}
			return strings.Join(CFG.Exclude, ", ")
		}, func() {
			hintMsg("Names or globs matched against each file/dir name, e.g. .git, *.tmp. '-' clears.")
			s := askDefault("Exclude patterns", strings.Join(CFG.Exclude, ","))
			CFG.Exclude = nil
			if s != "-" {
				for _, p := range strings.Split(s, ",") {
					if p = strings.TrimSpace(p); p != "" {
						CFG.Exclude = append(CFG.Exclude, p)
					}
				}
			}
		}},
	}
}
