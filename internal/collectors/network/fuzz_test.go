package network

import (
	"bytes"
	"testing"
)

func FuzzParseNetshPortProxy(f *testing.F) {
	f.Add([]byte(sampleNetsh))
	f.Add([]byte("0.0.0.0 443 ::1 8443\n"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = ParseNetshPortProxy(bytes.NewReader(data))
	})
}
