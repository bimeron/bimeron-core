//go:build windows

package windowsnet

import (
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/sys/windows"
	"net"
	"strconv"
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
   if($signed -and $verify.State -eq 'Running' -and $verify.ProcessId -eq $svc.ProcessId){
    $evidence.port_owner='msi_child_observed'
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
		Total int    `json:"udp_wildcard_count"`
		Owner string `json:"port_owner"`
		Ports int    `json:"msi_unique_ports"`
	}
	if json.Unmarshal(bytes, &observation) != nil {
		return facts
	}
	facts["udp_wildcard_count"] = strconv.Itoa(observation.Total)
	if observation.Owner == "msi_child_observed" {
		facts["port_owner"] = observation.Owner
		facts["msi_unique_ports"] = strconv.Itoa(observation.Ports)
	}
	return facts
}
