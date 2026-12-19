package xrayjson

import (
	"bytes"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

// The worker accepts the configuration surface required by the v1 fixtures.
// New features need a review of every network and filesystem path in the pin.
var configurationFields = map[string]string{
	"":                                      "burstObservatory dns inbounds log outbounds remarks routing",
	"/burstObservatory":                     "pingConfig subjectSelector",
	"/burstObservatory/pingConfig":          "connectivity destination interval sampling timeout",
	"/dns":                                  "queryStrategy servers",
	"/inbounds/*":                           "listen port protocol settings sniffing tag",
	"/inbounds/*/settings":                  "auth udp userLevel",
	"/inbounds/*/sniffing":                  "destOverride enabled routeOnly",
	"/log":                                  "loglevel",
	"/outbounds/*":                          "mux protocol settings streamSettings tag",
	"/outbounds/*/mux":                      "concurrency enabled xudpConcurrency xudpProxyUDP443",
	"/outbounds/*/settings":                 "address domainStrategy port response servers version vnext",
	"/outbounds/*/settings/response":        "type",
	"/outbounds/*/settings/servers/*":       "UoTVersion address method password port uot",
	"/outbounds/*/settings/vnext/*":         "address port users",
	"/outbounds/*/settings/vnext/*/users/*": "encryption flow id",
	"/outbounds/*/streamSettings":           "finalmask hysteriaSettings network realitySettings security tcpSettings tlsSettings wsSettings xhttpSettings",
	"/outbounds/*/streamSettings/finalmask": "quicParams",
	"/outbounds/*/streamSettings/finalmask/quicParams":     "congestion debug",
	"/outbounds/*/streamSettings/hysteriaSettings":         "auth version",
	"/outbounds/*/streamSettings/realitySettings":          "fingerprint publicKey serverName shortId",
	"/outbounds/*/streamSettings/tcpSettings":              "",
	"/outbounds/*/streamSettings/tlsSettings":              "alpn fingerprint serverName",
	"/outbounds/*/streamSettings/wsSettings":               "headers path",
	"/outbounds/*/streamSettings/wsSettings/headers":       "Host",
	"/outbounds/*/streamSettings/xhttpSettings":            "extra host mode path",
	"/outbounds/*/streamSettings/xhttpSettings/extra":      "noSSEHeader scMaxBufferedPosts scMaxEachPostBytes scStreamUpServerSecs seqKey seqPlacement sessionKey sessionPlacement uplinkChunkSize uplinkDataKey uplinkDataPlacement uplinkHTTPMethod xPaddingBytes xPaddingHeader xPaddingKey xPaddingMethod xPaddingObfsMode xPaddingPlacement xmux",
	"/outbounds/*/streamSettings/xhttpSettings/extra/xmux": "cMaxReuseTimes hKeepAlivePeriod hMaxReusableSecs maxConcurrency maxConnections",
	"/routing":                                       "balancers domainMatcher domainStrategy rules",
	"/routing/balancers/*":                           "fallbackTag selector strategy tag",
	"/routing/balancers/*/strategy":                  "settings type",
	"/routing/balancers/*/strategy/settings":         "baselines costs expected maxRTT tolerance",
	"/routing/balancers/*/strategy/settings/costs/*": "match regexp value",
	"/routing/rules/*":                               "balancerTag domain network outboundTag port protocol type",
}

// CheckSettings gates the config surface before it can be passed to the pinned
// compiler. The compiler is responsible for validating protocol-specific values.
func CheckSettings(raw json.RawMessage) *Diagnostic {
	if !utf8.Valid(raw) || len(raw) > MaxBytes || !json.Valid(raw) {
		return &Diagnostic{Code: "entry_invalid"}
	}
	scanner := json.NewDecoder(bytes.NewReader(raw))
	scanner.UseNumber()
	duplicate, invalidDepth := scan(scanner, 2)
	if invalidDepth {
		return &Diagnostic{Code: "entry_invalid"}
	}
	if duplicate {
		return &Diagnostic{Code: "duplicate_key"}
	}
	var top map[string]any
	if json.Unmarshal(raw, &top) != nil || top == nil {
		return &Diagnostic{Code: "entry_invalid"}
	}
	if path, invalid := unsupported(top, ""); invalid {
		return &Diagnostic{Code: "unsupported_xray_feature", Path: path}
	}
	dns, _ := top["dns"].(map[string]any)
	if strategy, present := dns["queryStrategy"]; present {
		value, ok := strategy.(string)
		if !ok || !slices.Contains([]string{"UseIP", "UseIPv4", "UseIPv6"}, value) {
			return &Diagnostic{Code: "unsupported_xray_feature", Path: "/dns/queryStrategy"}
		}
	}
	servers, _ := dns["servers"].([]any)
	if len(servers) == 0 {
		return &Diagnostic{Code: "unsupported_xray_feature", Path: "/dns/servers"}
	}
	for _, server := range servers {
		if _, ok := server.(string); !ok {
			return &Diagnostic{Code: "entry_invalid", Path: "/dns/servers"}
		}
	}
	return CheckGraph(raw)
}

func unsupported(value any, path string) (string, bool) {
	switch v := value.(type) {
	case map[string]any:
		words, known := configurationFields[path]
		if !known {
			return safeRoot(path), true
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if !slices.Contains(strings.Fields(words), k) {
				return safeRoot(path), true
			}
			if field, bad := unsupported(v[k], path+"/"+k); bad {
				return field, true
			}
		}
	case []any:
		for _, child := range v {
			if field, bad := unsupported(child, path+"/*"); bad {
				return field, true
			}
		}
	case string:
		switch path {
		case "/inbounds/*/protocol":
			if v != "socks" && v != "http" {
				return "/inbounds", true
			}
		case "/outbounds/*/streamSettings/network":
			if !slices.Contains([]string{"tcp", "raw", "ws", "xhttp", "hysteria"}, v) {
				return "/outbounds", true
			}
		case "/outbounds/*/streamSettings/security":
			if !slices.Contains([]string{"none", "tls", "reality"}, v) {
				return "/outbounds", true
			}
		case "/dns/servers/*", "/burstObservatory/pingConfig/destination":
			u, err := url.Parse(v)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
				return safeRoot(path), true
			}
		case "/burstObservatory/pingConfig/connectivity":
			if v != "" {
				return "/burstObservatory/pingConfig/connectivity", true
			}
		case "/routing/rules/*/domain/*":
			if strings.HasPrefix(strings.ToLower(v), "ext:") {
				return "/routing/rules", true
			}
		case "/routing/balancers/*/strategy/type":
			if v != "leastLoad" {
				return "/routing/balancers", true
			}
		}
	}
	return "", false
}

func safeRoot(path string) string {
	start, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if start == "" {
		return ""
	}
	return "/" + start
}
