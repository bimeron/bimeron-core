package control

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"bimeron/internal/windowsnet"
)

func TestWindowsNetworkReadScript(t *testing.T) {
	for _, tc := range []struct {
		name, dns, local, expected string
	}{
		{"empty", "", "", `{"effective_dns":"other","local_dns_rule":"absent"}`},
		{"mixed facts", `[pscustomobject]@{Namespace=@('.');NameServers='198.18.0.2'}`, `throw 'denied'`,
			`{"effective_dns":"tunnel","local_dns_rule":"unknown"}`},
		{"local only", `throw 'denied'`, `[pscustomobject]@{Comment='BimeronCore:fixture'}`,
			`{"effective_dns":"unknown","local_dns_rule":"present"}`},
		{"multiple resolvers", `[pscustomobject]@{Namespace='.';NameServers='198.18.0.2,127.0.0.2'}`, "",
			`{"effective_dns":"ambiguous","local_dns_rule":"absent"}`},
		{"scoped", `[pscustomobject]@{Namespace='.example.invalid';NameServers='198.18.0.2'}`, "",
			`{"effective_dns":"ambiguous","local_dns_rule":"absent"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			fixture := "function Import-Module { }\n" +
				"function Get-DnsClientNrptPolicy { param([switch]$Effective) " + tc.dns + " }\n" +
				"function Get-DnsClientNrptRule { " + tc.local + " }\n"
			cmd, err := windowsnet.PowerShellCommand(ctx, fixture+windowsNetworkReadScript)
			if err != nil {
				t.Fatal(err)
			}
			out, err := cmd.Output()
			if err != nil {
				if ctx.Err() == context.DeadlineExceeded {
					t.Fatal(ctx.Err())
				}
				t.Fatal(err)
			}
			got := decodeWindowsNetworkFacts(append(out, []byte(`{"effective_dns":`)...))
			var expected windowsNetworkObservation
			expected.ProtectionFilters = "unknown"
			if err := json.Unmarshal([]byte(tc.expected), &expected); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, expected) {
				t.Fatalf("expected %s, got %s", tc.expected, out)
			}
		})
	}
}
