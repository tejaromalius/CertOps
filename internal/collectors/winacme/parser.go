// Package winacme parses win-acme renewal definitions and cache metadata.
package winacme

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cyberhub/certops/internal/domain"
)

type pluginOption struct {
	Plugin     string `json:"Plugin"`
	PluginName string `json:"PluginName"`
}

func (p pluginOption) name() string {
	if p.PluginName != "" {
		return p.PluginName
	}
	return p.Plugin
}

type rawRenewal struct {
	ID               string `json:"Id"`
	FriendlyName     string `json:"FriendlyName"`
	LastFriendlyName string `json:"LastFriendlyName"`
	Disabled         bool   `json:"Disabled"`
	TargetPluginOptions struct {
		Plugin          string   `json:"Plugin"`
		PluginName      string   `json:"PluginName"`
		CommonName      string   `json:"CommonName"`
		Host            string   `json:"Host"`
		Hosts           []string `json:"Hosts"`
		ManualHostNames []string `json:"ManualHostNames"`
		IncludePattern  string   `json:"IncludePattern"`
		IncludeHost     string   `json:"IncludeHosts"`
	} `json:"TargetPluginOptions"`
	ValidationPluginOptions pluginOption   `json:"ValidationPluginOptions"`
	StorePluginOptions      []pluginOption `json:"StorePluginOptions"`
	InstallationPluginOptions []pluginOption `json:"InstallationPluginOptions"`
	History                 []struct {
		Date    time.Time `json:"Date"`
		Success bool      `json:"Success"`
		Error   string    `json:"ErrorMessage"`
	} `json:"History"`
}

// ParseRenewalFile parses a single win-acme *.renewal.json definition.
func ParseRenewalFile(r io.Reader) (domain.Renewal, error) {
	var raw rawRenewal
	if err := json.NewDecoder(r).Decode(&raw); err != nil {
		return domain.Renewal{}, fmt.Errorf("decode win-acme renewal: %w", err)
	}

	name := raw.FriendlyName
	if name == "" {
		name = raw.LastFriendlyName
	}

	storePlugin := ""
	if len(raw.StorePluginOptions) > 0 {
		storePlugin = raw.StorePluginOptions[0].name()
	}
	installPlugin := ""
	if len(raw.InstallationPluginOptions) > 0 {
		installPlugin = raw.InstallationPluginOptions[0].name()
	}

	var hosts []string
	seen := make(map[string]struct{})
	addHost := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			hosts = append(hosts, h)
		}
	}
	addHost(raw.TargetPluginOptions.CommonName)
	addHost(raw.TargetPluginOptions.Host)
	for _, h := range raw.TargetPluginOptions.Hosts {
		addHost(h)
	}
	for _, h := range raw.TargetPluginOptions.ManualHostNames {
		addHost(h)
	}
	if len(hosts) == 0 {
		addHost(raw.TargetPluginOptions.IncludePattern)
		addHost(raw.TargetPluginOptions.IncludeHost)
	}
	if name == "" && len(hosts) > 0 {
		name = hosts[0]
	}

	var lastSuccess time.Time
	var lastErr string
	for _, h := range raw.History {
		if h.Success && h.Date.After(lastSuccess) {
			lastSuccess = h.Date.UTC()
		}
		if !h.Success && h.Error != "" {
			lastErr = h.Error
		}
	}

	sourcePlugin := raw.TargetPluginOptions.PluginName
	if sourcePlugin == "" {
		sourcePlugin = raw.TargetPluginOptions.Plugin
	}

	return domain.Renewal{
		ID:               raw.ID,
		Name:             name,
		Provider:         "win-acme",
		Enabled:          !raw.Disabled,
		SourcePlugin:     sourcePlugin,
		ValidationPlugin: raw.ValidationPluginOptions.name(),
		StorePlugin:      storePlugin,
		InstallPlugin:    installPlugin,
		Hostnames:        hosts,
		LastSuccess:      lastSuccess,
		LastError:        lastErr,
	}, nil
}

// Collector scans a win-acme configuration directory for *.renewal.json files.
type Collector struct {
	Directory string
}

func (c Collector) Name() string { return "winacme" }

func (c Collector) Collect(_ context.Context, snap *domain.Snapshot) domain.CollectorResult {
	dir := c.Directory
	if dir == "" {
		dir = `C:\ProgramData\win-acme`
	}

	var found []domain.Renewal
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".renewal.json") {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		ren, err := ParseRenewalFile(f)
		if err != nil {
			return err
		}
		found = append(found, ren)
		return nil
	})
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return domain.CollectorResult{Status: domain.CollectionAccessDenied, Error: err.Error()}
		}
		return domain.CollectorResult{Status: domain.CollectionError, Error: err.Error()}
	}
	snap.Renewals = append(snap.Renewals, found...)
	return domain.CollectorResult{Status: domain.CollectionSuccess}
}
