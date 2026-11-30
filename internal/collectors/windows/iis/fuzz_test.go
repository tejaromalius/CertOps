package iis

import (
	"bytes"
	"testing"
)

func FuzzParseApplicationHostConfig(f *testing.F) {
	f.Add([]byte(sampleAppHost))
	f.Add([]byte("<configuration></configuration>"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = ParseApplicationHostConfig(bytes.NewReader(data))
	})
}
