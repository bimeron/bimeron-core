package config

import (
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestExternalProbeProfiles(t *testing.T) {
	for _, tc := range []struct {
		line string
		want []string
	}{
		{"", nil}, {"ExternalProbe = off", []string{}}, {"ExternalProbe = \"HTTPS://ONE.example/x https://two.example/p\"", []string{"HTTPS://ONE.example/x", "https://two.example/p"}},
	} {
		c, err := ParseData([]byte(staticConfig + "[Interface]\n" + tc.line + "\n"))
		if tc.want != nil && runtime.GOOS != "windows" && runtime.GOOS != "linux" {
			if err == nil {
				t.Fatal("unsupported platform")
			}
			continue
		}
		if err != nil || !slices.Equal(c.ExternalProbeURLs, tc.want) || (c.ExternalProbeURLs == nil) != (tc.want == nil) {
			t.Fatal(tc.line, err)
		}
	}
	for _, line := range []string{"ExternalProbe=off\nMode=proxy", "ExternalProbe=off\nExternalProbe=off", "ExternalProbe="} {
		if _, err := ParseData([]byte(staticConfig + "[Interface]\n" + line)); err == nil {
			t.Fatal(line)
		}
	}
	for _, v := range []string{"auto", "", "http://secret.example", "https://u@secret.example", "https://secret.example?", "https://secret.example#", "https:///a", "https://secret.example/a\tb", "https://secret.example/a\u00a0b", "https://secret.example/" + strings.Repeat("x", 2048), "https://secret.example/a HTTPS://SECRET.EXAMPLE/a", "https://a https://b https://c https://d https://e https://f https://g https://h https://i"} {
		if _, err := ParseExternalProbe(v); err == nil || strings.Contains(err.Error(), "secret.example") || !strings.Contains(err.Error(), "address") {
			t.Fatalf("invalid address diagnostic: %v", err)
		}
	}
}
