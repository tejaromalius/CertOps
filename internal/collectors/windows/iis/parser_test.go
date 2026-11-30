package iis

import (
	"strings"
	"testing"
)

const sampleAppHost = `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <sites>
      <site name="AppSite" id="69" serverAutoStart="true">
        <application path="/" applicationPool="AppPool1" />
        <bindings>
          <binding protocol="https" bindingInformation="*:443:app.example.com" sslFlags="1" certificateHash="beef0001" certificateStoreName="WebHosting" />
          <binding protocol="http" bindingInformation="*:80:app.example.com" />
        </bindings>
      </site>
    </sites>
  </system.applicationHost>
</configuration>`

func TestParseApplicationHostConfig(t *testing.T) {
	sites, err := ParseApplicationHostConfig(strings.NewReader(sampleAppHost))
	if err != nil {
		t.Fatalf("ParseApplicationHostConfig failed: %v", err)
	}
	if len(sites) != 2 {
		t.Fatalf("expected 2 bindings, got %d", len(sites))
	}
	https := sites[0]
	if https.SiteID != 69 || https.Name != "AppSite" || https.Protocol != "HTTPS" {
		t.Fatalf("unexpected site metadata: %+v", https)
	}
	if https.Port != 443 || https.Hostname != "app.example.com" || https.CertSHA1 != "BEEF0001" || https.SSLFlags != 1 {
		t.Fatalf("unexpected HTTPS binding: %+v", https)
	}
	if https.AppPool != "AppPool1" {
		t.Fatalf("expected AppPool1, got %q", https.AppPool)
	}
}
