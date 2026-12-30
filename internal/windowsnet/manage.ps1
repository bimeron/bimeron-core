$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$ownerPrefix = 'BimeronCore:'
$journalName = 'BimeronCoreDnsOperation'
function Get-DnsKey($adapter) {
    $guid = ([guid]$adapter.InterfaceGuid).ToString('B')
    "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid"
}
function Test-DnsJournal {
    $pending = $false
    foreach ($adapter in @(Get-NetAdapter -IncludeHidden)) {
        if ($null -eq $adapter) { continue }
        $key = Get-DnsKey $adapter
        if (!(Test-Path -LiteralPath $key)) { continue }
        $journal = (Get-ItemProperty -LiteralPath $key).$journalName
        if ($null -eq $journal) { continue }
        $pending = $true
        if ($taskConfig.action -ne 'inspect') { return $true }
        try { $operation = $journal | ConvertFrom-Json } catch { continue }
        if ($operation.phase -ceq 'intent') { throw 'dns_restore_unconfirmed' }
    }
    return $pending
}
function Set-OwnedDns($adapter) {
    $key = Get-DnsKey $adapter
    $state = Get-ItemProperty -LiteralPath $key
    if ($null -ne $state.$journalName) {
        if (($state.$journalName | ConvertFrom-Json).phase -ceq 'intent') { throw 'dns_restore_unconfirmed' }
        throw 'DNS journal conflict: previous operation requires recovery.'
    }
    $dns = Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4
    $operation = @{tag=$taskConfig.tag; guid=[string]$adapter.InterfaceGuid; index=$adapter.ifIndex;
        before=[string]$state.NameServer; applied='198.18.0.2'; phase='intent'}
    New-ItemProperty -LiteralPath $key -Name $journalName -PropertyType String -Value ($operation | ConvertTo-Json -Compress) | Out-Null
    try {
        Set-DnsClientServerAddress -InputObject $dns -ServerAddresses $operation.applied
        $operation.phase = 'confirmed'
        Set-ItemProperty -LiteralPath $key -Name $journalName -Value ($operation | ConvertTo-Json -Compress)
    } catch { throw 'dns_restore_unconfirmed' }
}
function Restore-OwnedDns($tag) {
    $unconfirmed = $false
    foreach ($candidate in @(Get-NetAdapter -IncludeHidden)) {
        if ($tag -and $taskConfig.adapterGuid -and [guid]$candidate.InterfaceGuid -ne [guid]$taskConfig.adapterGuid) { continue }
        $key = Get-DnsKey $candidate
        if (!(Test-Path -LiteralPath $key)) { continue }
        $state = Get-ItemProperty -LiteralPath $key
        if ($null -eq $state.$journalName) { continue }
        $op = $state.$journalName | ConvertFrom-Json
        if ($tag -and $op.tag -cne $tag) { continue }
        if ($op.phase -ceq 'intent') {
            $unconfirmed = $true
            continue
        }
        if ($op.phase -cne 'confirmed') { throw 'DNS journal conflict: setup intent was never confirmed. DNS preserved.' }
        if ([guid]$op.guid -ne [guid]$candidate.InterfaceGuid -or $op.index -ne $candidate.ifIndex -or
            ($tag -and $taskConfig.index -and $taskConfig.index -ne $candidate.ifIndex)) { throw 'Tunnel adapter identity changed.' }
        $current = [string]$state.NameServer
        if ($current -eq $op.applied -and $current -ne $op.before) {
            $dns = Get-DnsClientServerAddress -InterfaceIndex $candidate.ifIndex -AddressFamily IPv4
            if ($op.before) { Set-DnsClientServerAddress -InputObject $dns -ServerAddresses ($op.before.Trim() -split '[,;\s]+') }
            else { Set-DnsClientServerAddress -InputObject $dns -ResetServerAddresses }
        }
        Remove-ItemProperty -LiteralPath $key -Name $journalName
    }
    if ($unconfirmed) { throw 'dns_restore_unconfirmed' }
}
function Remove-OwnedDns($tag) {
    $rules = @(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object { $_.Comment -eq $tag })
    foreach ($rule in $rules) { Remove-DnsClientNrptRule -Name $rule.Name -Force -ErrorAction Stop }
}
function Rename-OwnedAdapter {
    $adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
    $guid = [guid]$taskConfig.adapterGuid
    $adapter = @($adapters | Where-Object { [guid]$_.InterfaceGuid -eq $guid })
    if ($adapter.Count -ne 1) { throw 'Tunnel adapter identity changed.' }
    if ($taskConfig.initialAlias -and $adapter[0].Name -cne $taskConfig.initialAlias) { throw 'Tunnel adapter identity changed.' }
    if (@($adapters | Where-Object { $_.Name -eq $taskConfig.name -and [guid]$_.InterfaceGuid -ne $guid }).Count -gt 0) { throw 'Tunnel name is already in use.' }
    if ($adapter[0].Name -cne $taskConfig.name) {
        Rename-NetAdapter -InputObject $adapter[0] -NewName $taskConfig.name -Confirm:$false -ErrorAction Stop
    }
}
switch ($taskConfig.action) {
 { $_ -in 'pending','nrpt-pending' } {
    $rules = @(Get-DnsClientNrptRule | Where-Object { $_.Comment -and ($_.Comment.StartsWith($ownerPrefix) -or $_.Comment -match '^BimeronIKEv2DNS:[a-f0-9]{32}$') })
    if ($rules.Count -or ($taskConfig.action -eq 'pending' -and (Test-DnsJournal))) { 'pending'; return }
    'clear'
 }
 'inspect' {
    if (Test-DnsJournal) { throw 'dns_journal_pending_run_recover' }
    # Recover stale Bimeron DNS policy before checking for conflicting policies.
    try {
      $rules = @(Get-DnsClientNrptRule)
      $owned = @($rules | Where-Object { $_.Comment -and $_.Comment.StartsWith($ownerPrefix) })
      foreach ($rule in $owned) { Remove-DnsClientNrptRule -Name $rule.Name -Force }
      Clear-DnsClientCache
    } catch { throw 'DNS recovery failed.' }
    if ($taskConfig.renameAdapter) {
      Rename-OwnedAdapter
    } elseif (@(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $taskConfig.name -and (!$taskConfig.adapterGuid -or [guid]$_.InterfaceGuid -ne [guid]$taskConfig.adapterGuid) }).Count -gt 0) { throw 'Tunnel name is already in use.' }
    if (@($rules | Where-Object { -not ($_.Comment -and $_.Comment.StartsWith($ownerPrefix)) }).Count -gt 0) { throw 'Existing NRPT rules detected. Run bimeron recover for stale Bimeron rules; other NRPT policies are not supported yet.' }
    # While the Group Policy NRPT key exists, even empty, Windows ignores every
    # local rule, so the session's '.' rule would have no effect and names
    # would resolve outside the tunnel.
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig') { throw 'Existing NRPT rules detected from Group Policy; they override the session DNS rule and are not supported.' }
    $true | ConvertTo-Json -Compress
 }
 'rename' {
    Rename-OwnedAdapter
 }
 'setup' {
    if (-not $taskConfig.tag.StartsWith($ownerPrefix)) { throw 'Invalid session owner.' }
    if ($taskConfig.renameAdapter) { Rename-OwnedAdapter }
    # Select the created adapter by its verified index, never by name, and
    # check its name before changing anything.
    $adapter = @(Get-NetAdapter -InterfaceIndex $taskConfig.index -ErrorAction Stop)
    if ($adapter.Count -ne 1 -or $adapter[0].Name -cne $taskConfig.name -or [int]$adapter[0].ifIndex -ne [int]$taskConfig.index) { throw 'Tunnel adapter identity changed.' }
    if ($taskConfig.adapterGuid -and [guid]$adapter[0].InterfaceGuid -ne [guid]$taskConfig.adapterGuid) { throw 'Tunnel adapter identity changed.' }
    $index = [int]$adapter[0].ifIndex
    $dnsConfirmed = $false
    try {
      $clock = [Diagnostics.Stopwatch]::StartNew()
      Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Dhcp Disabled -NlMtuBytes $taskConfig.mtu -AutomaticMetric Disabled -InterfaceMetric 1 | Out-Null
      Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv6 -NlMtuBytes $taskConfig.mtu -AutomaticMetric Disabled -InterfaceMetric 1 | Out-Null
      $interfaceMs = $clock.ElapsedMilliseconds
      Set-DnsClient -InterfaceIndex $index -RegisterThisConnectionsAddress $false | Out-Null
      Set-OwnedDns $adapter[0]
      $dnsConfirmed = $true
      $dnsMs = $clock.ElapsedMilliseconds - $interfaceMs
      Add-DnsClientNrptRule -Namespace '.' -NameServers '198.18.0.2' -Comment $taskConfig.tag | Out-Null
      # The effective view can lag behind a successful local rule installation.
      for ($attempt = 0; $attempt -lt 21; $attempt++) {
        $effective = @(Get-DnsClientNrptPolicy -Effective -ErrorAction Stop)
        if ($effective.Count -eq 1 -and @($effective[0].Namespace).Count -eq 1 -and
            $effective[0].Namespace -contains '.' -and @($effective[0].NameServers).Count -eq 1 -and
            $effective[0].NameServers -contains '198.18.0.2') { break }
        if ($attempt -eq 20) { throw 'The effective NRPT policy does not direct DNS to the tunnel.' }
        Start-Sleep -Milliseconds 250
      }
      $nrptMs = $clock.ElapsedMilliseconds - $interfaceMs - $dnsMs
      Clear-DnsClientCache
      @{index=$index;interfaceMs=$interfaceMs;dnsMs=$dnsMs;nrptMs=$nrptMs;cacheMs=($clock.ElapsedMilliseconds - $interfaceMs - $dnsMs - $nrptMs)} | ConvertTo-Json -Compress
    } catch {
      $failure = $_
      try { Remove-OwnedDns $taskConfig.tag } catch {
          if ($failure.Exception.Message -ceq 'dns_restore_unconfirmed') { throw $failure }
          throw
      } finally { if ($dnsConfirmed) { Restore-OwnedDns $taskConfig.tag } }
      throw $failure
    }
 }
 'cleanup' {
    if (-not $taskConfig.tag.StartsWith($ownerPrefix)) { throw 'Invalid session owner.' }
    $failures = @()
    # Remove DNS first so no process keeps querying the soon-to-close tunnel.
    try { Remove-OwnedDns $taskConfig.tag } catch { $failures += $_ }
    try { Restore-OwnedDns $taskConfig.tag } catch { $failures += $_ }
    try { Clear-DnsClientCache } catch { $failures += $_ }
    if ($failures.Exception.Message -ccontains 'dns_restore_unconfirmed') { throw 'dns_restore_unconfirmed' }
    if ($failures.Count -gt 0) { throw "Could not restore all owned network settings. Run bimeron recover. $($failures -join ' ')" }
 }
 'recover' {
    # Only our explicitly tagged DNS rules; never touch other software's rules.
    $rules = @(Get-DnsClientNrptRule | Where-Object { $_.Comment -and $_.Comment.StartsWith($ownerPrefix) })
    foreach ($rule in $rules) { Remove-DnsClientNrptRule -Name $rule.Name -Force }
    Clear-DnsClientCache
    Restore-OwnedDns $null
 }
 default { throw 'Unknown network operation.' }
}
