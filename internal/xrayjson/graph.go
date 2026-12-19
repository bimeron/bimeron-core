package xrayjson

import (
	"encoding/json"
	"strings"
)

// CheckGraph checks the parts of the configuration that a runtime must retain
// when it replaces the source listeners. The pinned runtime must also validate
// every supported protocol and setting before this becomes a runnable record.
func CheckGraph(raw json.RawMessage) *Diagnostic {
	var config struct {
		Outbounds []struct {
			Protocol string `json:"protocol"`
			Tag      string `json:"tag"`
		} `json:"outbounds"`
		Routing struct {
			Rules []struct {
				OutboundTag string `json:"outboundTag"`
				BalancerTag string `json:"balancerTag"`
			} `json:"rules"`
			Balancers []struct {
				Tag         string   `json:"tag"`
				Selector    []string `json:"selector"`
				FallbackTag string   `json:"fallbackTag"`
			} `json:"balancers"`
		} `json:"routing"`
		BurstObservatory *struct {
			SubjectSelector []string `json:"subjectSelector"`
		} `json:"burstObservatory"`
	}
	if json.Unmarshal(raw, &config) != nil || len(config.Outbounds) == 0 {
		return &Diagnostic{Code: "entry_invalid", Path: "/outbounds"}
	}
	tags := make(map[string]bool, len(config.Outbounds))
	for _, outbound := range config.Outbounds {
		switch outbound.Protocol {
		case "vless", "hysteria", "shadowsocks", "freedom", "blackhole":
		default:
			return &Diagnostic{Code: "unsupported_xray_feature", Path: "/outbounds"}
		}
		if outbound.Tag == "" {
			continue
		}
		if tags[outbound.Tag] {
			return &Diagnostic{Code: "entry_invalid", Path: "/outbounds"}
		}
		tags[outbound.Tag] = true
	}
	matches := func(prefixes []string) bool {
		if len(prefixes) == 0 {
			return false
		}
		for _, prefix := range prefixes {
			if prefix == "" {
				return false
			}
			found := false
			for tag := range tags {
				if strings.HasPrefix(tag, prefix) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true
	}
	balancers := make(map[string]bool, len(config.Routing.Balancers))
	for _, balancer := range config.Routing.Balancers {
		if balancer.Tag == "" || balancers[balancer.Tag] {
			return &Diagnostic{Code: "entry_invalid", Path: "/routing/balancers"}
		}
		if !matches(balancer.Selector) || balancer.FallbackTag != "" && !tags[balancer.FallbackTag] {
			return &Diagnostic{Code: "unresolved_outbound_tag", Path: "/routing/balancers"}
		}
		balancers[balancer.Tag] = true
	}
	for _, rule := range config.Routing.Rules {
		if (rule.OutboundTag == "") == (rule.BalancerTag == "") {
			return &Diagnostic{Code: "entry_invalid", Path: "/routing/rules"}
		}
		if rule.OutboundTag != "" && !tags[rule.OutboundTag] || rule.BalancerTag != "" && !balancers[rule.BalancerTag] {
			return &Diagnostic{Code: "unresolved_outbound_tag", Path: "/routing/rules"}
		}
	}
	if config.BurstObservatory != nil && !matches(config.BurstObservatory.SubjectSelector) {
		return &Diagnostic{Code: "unresolved_outbound_tag", Path: "/burstObservatory/subjectSelector"}
	}
	return nil
}
