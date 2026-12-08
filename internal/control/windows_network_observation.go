package control

import (
	"context"
	"encoding/json"
	"time"

	"bimeron/internal/windowsnet"
)

type windowsNetworkObservation struct {
	EffectiveDNS      string `json:"effective_dns"`
	LocalDNSRule      string `json:"local_dns_rule"`
	Routes4           *int   `json:"routes4"`
	Routes6           *int   `json:"routes6"`
	ProtectionFilters string `json:"protection_filters"`

	RouteMatches4 *windowsnet.RouteMatches `json:"route_matches4,omitempty"`
	RouteMatches6 *windowsnet.RouteMatches `json:"route_matches6,omitempty"`
}

func unknownWindowsNetwork() windowsNetworkObservation {
	return windowsNetworkObservation{EffectiveDNS: "unknown", LocalDNSRule: "unknown", ProtectionFilters: "unknown"}
}

func (s *Server) windowsNetworkObservation(ctx context.Context, line []byte) Response {
	a := Response{Version: Version, Instance: s.instance, Error: "invalid_request"}
	var r Request
	if json.Unmarshal(line, &r) != nil || !strictRestoreKeys(line, "version", "id", "command", "instance") || len(r.ID) == 0 || len(r.ID) > 64 || r.Instance == "" {
		return a
	}
	a.ID = r.ID
	switch {
	case r.Version != Version:
		a.Error = "unsupported_protocol"
	case s.observeWindowsNetwork == nil:
		a.Error = "unknown_command"
	case r.Instance != s.instance:
		a.Error = "stale_instance"
	default:
		a.Error = ""
		result := unknownWindowsNetwork()
		if s.windowsNetworkObservationBusy.CompareAndSwap(false, true) {
			defer s.windowsNetworkObservationBusy.Store(false)
			observation, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			result = s.observeWindowsNetwork(observation)
		}
		if provider, ok := s.engine.(statsSnapshotProvider); ok {
			// Status() can clean up a stale update record while refreshing residual state.
			a.Status = provider.StatsSnapshot().Status
		}
		a.WindowsNetworkObservation = &result
	}
	return a
}
