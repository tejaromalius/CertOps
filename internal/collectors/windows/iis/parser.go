// Package iis parses IIS applicationHost.config independently of HTTP.sys.
package iis

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cyberhub/certops/internal/domain"
)

type appHostConfig struct {
	SystemAppHost struct {
		Sites struct {
			Sites []struct {
				Name        string `xml:"name,attr"`
				ID          int    `xml:"id,attr"`
				ServerAuto  bool   `xml:"serverAutoStart,attr"`
				Application []struct {
					Path    string `xml:"path,attr"`
					AppPool string `xml:"applicationPool,attr"`
				} `xml:"application"`
				Bindings struct {
					Binding []struct {
						Protocol           string `xml:"protocol,attr"`
						BindingInformation string `xml:"bindingInformation,attr"`
						SSLFlags           uint32 `xml:"sslFlags,attr"`
						CertHash           string `xml:"certificateHash,attr"`
						CertStore          string `xml:"certificateStoreName,attr"`
					} `xml:"binding"`
				} `xml:"bindings"`
			} `xml:"site"`
		} `xml:"sites"`
	} `xml:"system.applicationHost"`
}

// ParseApplicationHostConfig parses IIS site bindings from applicationHost.config XML.
func ParseApplicationHostConfig(r io.Reader) ([]domain.Website, error) {
	var cfg appHostConfig
	if err := xml.NewDecoder(r).Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode applicationHost.config: %w", err)
	}

	var out []domain.Website
	for _, site := range cfg.SystemAppHost.Sites.Sites {
		appPool := ""
		for _, app := range site.Application {
			if app.Path == "/" && app.AppPool != "" {
				appPool = app.AppPool
				break
			}
		}
		state := "Stopped"
		if site.ServerAuto {
			state = "Started"
		}

		for _, b := range site.Bindings.Binding {
			addr, port, host := parseBindingInfo(b.BindingInformation)
			out = append(out, domain.Website{
				SiteID:    site.ID,
				Name:      site.Name,
				State:     state,
				Protocol:  strings.ToUpper(b.Protocol),
				Address:   addr,
				Port:      port,
				Hostname:  host,
				SSLFlags:  b.SSLFlags,
				CertSHA1:  strings.ToUpper(strings.TrimSpace(b.CertHash)),
				CertStore: b.CertStore,
				AppPool:   appPool,
			})
		}
	}
	return out, nil
}

func parseBindingInfo(info string) (addr string, port uint16, host string) {
	// IIS format: "IP:Port:Hostname" (IPv6 may be "[::]:443:host")
	parts := strings.Split(info, ":")
	if len(parts) < 3 {
		return info, 0, ""
	}
	host = parts[len(parts)-1]
	p, _ := strconv.ParseUint(parts[len(parts)-2], 10, 16)
	addr = strings.Join(parts[:len(parts)-2], ":")
	return addr, uint16(p), host
}

// Collector reads IIS configuration from ConfigPath (defaults to Windows applicationHost.config).
type Collector struct {
	ConfigPath string
}

func (c Collector) Name() string { return "iis" }

func (c Collector) Collect(_ context.Context, snap *domain.Snapshot) domain.CollectorResult {
	path := c.ConfigPath
	if path == "" {
		winDir := os.Getenv("WINDIR")
		if winDir == "" {
			winDir = `C:\Windows`
		}
		path = filepath.Join(winDir, "System32", "inetsrv", "config", "applicationHost.config")
	}

	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return domain.CollectorResult{Status: domain.CollectionAccessDenied, Error: err.Error()}
		}
		return domain.CollectorResult{Status: domain.CollectionError, Error: err.Error()}
	}
	defer func() { _ = f.Close() }()

	sites, err := ParseApplicationHostConfig(f)
	if err != nil {
		return domain.CollectorResult{Status: domain.CollectionError, Error: err.Error()}
	}
	snap.Websites = append(snap.Websites, sites...)
	return domain.CollectorResult{Status: domain.CollectionSuccess}
}
