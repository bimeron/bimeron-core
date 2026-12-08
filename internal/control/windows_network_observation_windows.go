package control

import (
	"bytes"
	"context"
	"encoding/json"
	"sync/atomic"

	"bimeron/internal/killswitch"
	"bimeron/internal/windowsnet"
	"golang.org/x/sys/windows"
)

const windowsNetworkReadScript = `
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$dnsModules = Join-Path $PSHOME 'Modules/DnsClient'
$facts = @{ effective_dns='unknown'; local_dns_rule='unknown' }
try {
    # Loading the full inbox DnsClient module can use the entire cold-read budget.
    Import-Module (Join-Path $dnsModules 'PS_DnsClientNrptPolicy_v1.0.0.cdxml') -ErrorAction SilentlyContinue
    $effective = @(Get-DnsClientNrptPolicy -Effective)
    if ($effective.Count -eq 0) {
        $facts.effective_dns = 'other'
    } else {
        $facts.effective_dns = 'ambiguous'
        if ($effective.Count -eq 1 -and @($effective[0].Namespace).Count -eq 1 -and $effective[0].Namespace -contains '.' -and -not $effective[0].DirectAccessEnabled) {
            $servers = @($effective[0].NameServers -split '[,;\s]+' | Where-Object { $_ })
            if ($servers.Count -eq 1 -and $servers[0] -eq '198.18.0.2') {
                $facts.effective_dns = 'tunnel'
            } elseif ($servers.Count -gt 0 -and '198.18.0.2' -notin $servers) {
                $facts.effective_dns = 'other'
            }
        }
    }
} catch { $facts.effective_dns = 'unknown' }
$facts | ConvertTo-Json -Compress
try {
    Import-Module (Join-Path $dnsModules 'PS_DnsClientNRPTRule_v1.0.0.cdxml') -ErrorAction SilentlyContinue
    $rules = @(Get-DnsClientNrptRule | Where-Object { $_.Comment -and ($_.Comment.StartsWith('BimeronCore:') -or $_.Comment -match '^BimeronIKEv2DNS:[a-f0-9]{32}$') })
    $facts.local_dns_rule = if ($rules.Count -gt 0) { 'present' } else { 'absent' }
} catch {}
$facts | ConvertTo-Json -Compress
`

// EnableWindowsNetworkObservation wires the read-only command on the Windows service pipe.
func (s *Server) EnableWindowsNetworkObservation() {
	var wfpBusy atomic.Bool
	s.observeWindowsNetwork = func(ctx context.Context) windowsNetworkObservation {
		filters := make(chan string, 1)
		// WFP enumeration has no context API. A timed-out call keeps its slot
		// until it returns to avoid accumulating workers behind a stuck OS call.
		if wfpBusy.CompareAndSwap(false, true) {
			go func() {
				defer wfpBusy.Store(false)
				present, err := killswitch.Pending()
				switch {
				case err != nil:
					filters <- "unknown"
				case present:
					filters <- "present"
				default:
					filters <- "absent"
				}
			}()
		} else {
			filters <- "unknown"
		}

		result := unknownWindowsNetwork()
		if cmd, err := windowsnet.PowerShellCommand(ctx, windowsNetworkReadScript); err == nil {
			out, _ := cmd.Output()
			result = decodeWindowsNetworkFacts(out)
		}
		result.Routes4, result.RouteMatches4 = windowsnet.ActiveSplitDefaults(windows.AF_INET)
		result.Routes6, result.RouteMatches6 = windowsnet.ActiveSplitDefaults(windows.AF_INET6)
		// Prefer a result already available when PowerShell used the time budget.
		select {
		case result.ProtectionFilters = <-filters:
		default:
			select {
			case result.ProtectionFilters = <-filters:
			case <-ctx.Done():
			}
		}
		return result
	}
}

// Keep completed observations when a later cmdlet times out.
func decodeWindowsNetworkFacts(out []byte) windowsNetworkObservation {
	result := unknownWindowsNetwork()
	for _, line := range bytes.Split(out, []byte{'\n'}) {
		defaults := unknownWindowsNetwork()
		facts := &defaults
		if json.Unmarshal(line, &facts) == nil && facts != nil {
			result = *facts
		}
	}
	return result
}
