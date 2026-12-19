package control

import (
	"slices"
	"strconv"
	"time"
)

// reportFacts is the shared export boundary for live snapshots and archives.
// Internal observations can gain fields independently of the public report.
func reportFacts(raw map[string]string) map[string]string {
	if raw == nil {
		return nil
	}
	out := make(map[string]string, len(raw))
	for key, value := range raw {
		var allowed bool
		switch key {
		case "udp_wildcard_count", "dynamic_first", "dynamic_count", "excluded_count", "msi_unique_ports", "msi_dynamic_ports", "released_ports", "service_pid", "child_pid":
			n, err := strconv.ParseUint(value, 10, 32)
			allowed = err == nil && strconv.FormatUint(n, 10) == value
		case "service_created_utc", "child_created_utc":
			_, err := time.Parse(time.RFC3339Nano, value)
			allowed = err == nil
		case "virtual_udp", "virtual_tcp", "upstream_udp", "upstream_tcp", "doh":
			allowed = slices.Contains([]string{"address", "nodata", "nxdomain", "timeout", "error", "incomplete", "unavailable"}, value)
		case "control_tls", "site_tls":
			allowed = slices.Contains([]string{"verified", "connect_failed", "tls_failed"}, value)
		case "udp_bind", "post_restart_bind":
			allowed = slices.Contains([]string{"bind_available", "bind_inconclusive", "bind_10055_confirmed"}, value)
		case "port_owner":
			allowed = value == "unconfirmed" || value == "msi_child_observed"
		case "dns_policy":
			allowed = value == "existing_profile_fallback"
		case "followup":
			allowed = value == "dns_series"
		case "pre_repair_catalogue_id":
			allowed = value == "dns-a-01" || value == "dns-a-17"
		case "system_action":
			allowed = slices.Contains([]string{"none", "msi_service_restart", "msi_service_restart_attempted"}, value)
		case "remaining_symptom":
			allowed = slices.Contains([]string{"bind_10055_confirmed", "check_incomplete", "udp_only_timeout", "dns_nodata", "dns_nxdomain", "dns_timeout", "dns_error", "site_tls_failure", "no_applicable_repair", "system_address_received"}, value)
		case "msi_restart":
			allowed = slices.Contains([]string{"skipped_bind_unconfirmed", "skipped_owner_unconfirmed", "skipped_hardware_recovery_unverified", "skipped_identity_changed", "skipped_checkpoint_failed", "skipped_preconditions_changed", "skipped_repair_busy", "service_access_denied", "service_stop_failed", "service_stop_unconfirmed", "service_start_failed", "service_recovery_unconfirmed", "service_running"}, value)
		}
		if allowed {
			out[key] = value
		}
	}
	return out
}
