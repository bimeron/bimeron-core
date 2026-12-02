//go:build windows

package windowsnet

import (
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/sys/windows"
	"net"
	"strconv"
	"time"
)

// ProbeTunnelUDPAllocation checks only local bind on the packet VPN adapter.
// Creating and closing a bound socket sends no packet.
func ProbeTunnelUDPAllocation() string {
	return probeTunnelUDPAllocation(func(port int) error {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: port})
		if err != nil {
			return err
		}
		return socket.Close()
	})
}

func probeTunnelUDPAllocation(bind func(int) error) string {
	for i := 0; i < 3; i++ {
		err := bind(0)
		if err == nil {
			return "bind_available"
		}
		if !errors.Is(err, windows.WSAENOBUFS) {
			return "bind_inconclusive"
		}
	}
	for port := 37900; port < 37912; port++ {
		err := bind(port)
		if err == nil {
			return "bind_10055_confirmed"
		}
		if !errors.Is(err, windows.WSAEADDRINUSE) {
			break
		}
	}
	return "bind_inconclusive"
}

// InspectDiagnosticPortOwner runs only after a confirmed local allocation
// failure. Aggregate data is advisory; a signed process alone never grants SCM rights.
func InspectDiagnosticPortOwner(ctx context.Context) map[string]string {
	const script = `
$rows=@(Get-NetUDPEndpoint -ErrorAction Stop | Where-Object LocalAddress -eq '0.0.0.0')
$svc=Get-CimInstance Win32_Service -Filter "Name='MSI_Center_Service'"
$evidence=@{udp_wildcard_count=$rows.Count;port_owner='unconfirmed'}
$netsh=Join-Path ([Environment]::SystemDirectory) 'netsh.exe'
$range=@(& $netsh interface ipv4 show dynamicport udp | ForEach-Object { if ($_ -match ':\s*(\d+)\s*$') {[int]$Matches[1]} })
if($LASTEXITCODE -eq 0 -and $range.Count -eq 2 -and $range[0] -ge 1 -and $range[1] -gt 0 -and $range[0]+$range[1] -le 65536){
 $evidence.dynamic_first=$range[0]
 $evidence.dynamic_count=$range[1]
 $excluded=@(& $netsh interface ipv4 show excludedportrange protocol=udp | ForEach-Object {
   if($_ -match '^\s*(\d+)\s+(\d+)\s*\*?\s*$'){
    $first=[Math]::Max($range[0],[int]$Matches[1]);$last=[Math]::Min($range[0]+$range[1]-1,[int]$Matches[2])
    if($last -ge $first){$last-$first+1}
   }
 })
 if($LASTEXITCODE -eq 0){$evidence.excluded_count=[int](($excluded|Measure-Object -Sum).Sum)}
}
if ($null -ne $svc -and $svc.State -eq 'Running') {
 $base=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'MSI\MSI Center'
 $serviceImage=Join-Path $base 'MSI_Central_Service.exe'
 $svcProcess=Get-CimInstance Win32_Process -Filter ("ProcessId="+[uint32]$svc.ProcessId)
 $children=@(Get-CimInstance Win32_Process -Filter ("ParentProcessId="+[uint32]$svc.ProcessId) | Where-Object Name -eq 'MSI.CentralServer.exe')
 if ($children.Count -eq 1 -and $svcProcess.ExecutablePath -eq $serviceImage -and $svc.PathName.Trim('"') -eq $serviceImage) {
  $child=$children[0]
  if ($child.ExecutablePath -eq (Join-Path $base 'MSI.CentralServer.exe') -and $child.CreationDate -ge $svcProcess.CreationDate) {
   $signed=$true
   foreach($image in @($serviceImage,$child.ExecutablePath)) {
    $sig=Get-AuthenticodeSignature -LiteralPath $image
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -ne 'MICRO-STAR INTERNATIONAL CO., LTD.') {$signed=$false}
   }
   $verify=Get-CimInstance Win32_Service -Filter "Name='MSI_Center_Service'"
   $verifyChild=Get-CimInstance Win32_Process -Filter ("ProcessId="+[uint32]$child.ProcessId)
   if($signed -and $verifyChild.CreationDate -eq $child.CreationDate -and $verify.State -eq 'Running' -and $verify.ProcessId -eq $svc.ProcessId){
    $evidence.port_owner='msi_child_observed'
    $evidence.service_pid=[uint32]$svc.ProcessId
    $evidence.service_created_utc=$svcProcess.CreationDate.ToUniversalTime().ToString('o')
    if($evidence.ContainsKey('dynamic_count')){
     $first=$evidence.dynamic_first;$end=$first+$evidence.dynamic_count
     $evidence.msi_dynamic_ports=@($rows|Where-Object {$_.OwningProcess -eq $child.ProcessId -and $_.LocalPort -ge $first -and $_.LocalPort -lt $end}|Select-Object -ExpandProperty LocalPort -Unique).Count
    }
    $evidence.child_pid=[uint32]$child.ProcessId
    $evidence.child_created_utc=$child.CreationDate.ToUniversalTime().ToString('o')
    $evidence.msi_unique_ports=@($rows|Where-Object OwningProcess -eq $child.ProcessId|Select-Object -ExpandProperty LocalPort -Unique).Count
   }
  }
 }
}
$evidence|ConvertTo-Json -Compress
`
	bytes, err := executeScript(ctx, Config{}, script)
	facts := map[string]string{"port_owner": "unconfirmed"}
	if err != nil {
		return facts
	}
	var observation struct {
		ServicePID     uint32    `json:"service_pid"`
		ServiceCreated time.Time `json:"service_created_utc"`
		DynamicPorts   *int      `json:"msi_dynamic_ports"`
		Total          int       `json:"udp_wildcard_count"`
		First          *int      `json:"dynamic_first"`
		Count          *int      `json:"dynamic_count"`
		Excluded       *int      `json:"excluded_count"`
		PID            uint32    `json:"child_pid"`
		Created        time.Time `json:"child_created_utc"`
		Owner          string    `json:"port_owner"`
		Ports          int       `json:"msi_unique_ports"`
	}
	if json.Unmarshal(bytes, &observation) != nil {
		return facts
	}
	facts["udp_wildcard_count"] = strconv.Itoa(observation.Total)
	if observation.First != nil && observation.Count != nil {
		facts["dynamic_first"] = strconv.Itoa(*observation.First)
		facts["dynamic_count"] = strconv.Itoa(*observation.Count)
		if observation.Excluded != nil {
			facts["excluded_count"] = strconv.Itoa(*observation.Excluded)
		}
	}
	if observation.Owner == "msi_child_observed" {
		facts["service_pid"] = strconv.FormatUint(uint64(observation.ServicePID), 10)
		facts["service_created_utc"] = observation.ServiceCreated.UTC().Format(time.RFC3339Nano)
		if observation.DynamicPorts != nil {
			facts["msi_dynamic_ports"] = strconv.Itoa(*observation.DynamicPorts)
		}
		facts["child_pid"] = strconv.FormatUint(uint64(observation.PID), 10)
		facts["child_created_utc"] = observation.Created.UTC().Format(time.RFC3339Nano)
		facts["port_owner"] = observation.Owner
		facts["msi_unique_ports"] = strconv.Itoa(observation.Ports)
	}
	return facts
}
