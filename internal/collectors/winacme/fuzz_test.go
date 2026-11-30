package winacme

import (
	"bytes"
	"testing"
)

func FuzzParseRenewalFile(f *testing.F) {
	f.Add([]byte(sampleRenewal))
	f.Add([]byte("{}"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = ParseRenewalFile(bytes.NewReader(data))
	})
}
