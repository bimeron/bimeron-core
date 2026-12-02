package xrayjson

import "testing"

func TestCheckSettingsAdmission(t *testing.T) {
	for _, tc := range []struct{ config, code, path string }{
		{`{"dns":{"queryStrategy":"UseIP","servers":["https://resolver.test/dns-query"]},"outbounds":[{"protocol":"freedom"}]}`, "", ""},
		{`{"dns":{"queryStrategy":"UseSystem","servers":["https://resolver.test/dns-query"]},"outbounds":[{"protocol":"freedom"}]}`, "unsupported_xray_feature", "/dns/queryStrategy"},
		{`{"dns":{"queryStrategy":"use_ipv4","servers":["https://resolver.test/dns-query"]},"outbounds":[{"protocol":"freedom"}]}`, "unsupported_xray_feature", "/dns/queryStrategy"},
		{`{"dns":{"queryStrategy":"unknown","servers":["https://resolver.test/dns-query"]},"outbounds":[{"protocol":"freedom"}]}`, "unsupported_xray_feature", "/dns/queryStrategy"},
		{`{"dns":{"queryStrategy":null,"servers":["https://resolver.test/dns-query"]},"outbounds":[{"protocol":"freedom"}]}`, "unsupported_xray_feature", "/dns/queryStrategy"},
		{`{"dns":{"servers":["localhost"]},"outbounds":[{"protocol":"freedom"}]}`, "unsupported_xray_feature", "/dns"},
		{`{"dns":{"servers":["https://resolver.test/"]},"outbounds":[{"protocol":"freedom","streamSettings":{"tlsSettings":{"certificates":[{"certificateFile":"private"}]}}}]}`, "unsupported_xray_feature", "/outbounds"},
		{`{"dns":{"servers":["https://resolver.test/"]},"outbounds":[{"protocol":"freedom","tag":"web"}],"routing":{"rules":[{"domain":["ext:private.txt:foo"],"outboundTag":"web"}]}}`, "unsupported_xray_feature", "/routing/rules"},
		{`{"dns":{"servers":["https://resolver.test/"]},"outbounds":[{"protocol":"freedom","tag":"web"}],"burstObservatory":{"subjectSelector":["web"],"pingConfig":{"connectivity":"https://outside.test/"}}}`, "unsupported_xray_feature", "/burstObservatory/pingConfig/connectivity"},
	} {
		got := CheckSettings([]byte(tc.config))
		if tc.code == "" {
			if got != nil {
				t.Fatalf("unexpected admission diagnostic: %+v", got)
			}
		} else if got == nil || got.Code != tc.code || got.Path != tc.path {
			t.Fatalf("got %+v, want %s %s", got, tc.code, tc.path)
		}
	}
}
