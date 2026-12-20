param([string]$Manage = "$PSScriptRoot/manage.ps1")
$ErrorActionPreference = 'Stop'
function Get-NetAdapter { $order }
function Get-DnsClientNrptRule {}
function Remove-DnsClientNrptRule { throw 'unexpected rule' }
function Clear-DnsClientCache {}
function Test-Path { param($LiteralPath) $states.ContainsKey($LiteralPath) }
function Get-ItemProperty { param($LiteralPath) $states[$LiteralPath] }
function Remove-ItemProperty { param($LiteralPath,$Name) $states[$LiteralPath].Remove($Name) }
function Get-DnsClientServerAddress { param($InterfaceIndex) $InterfaceIndex }
function Set-DnsClientServerAddress {
    param($InputObject,$ServerAddresses)
    if ($InputObject -ne 2) { throw 'unexpected adapter write' }
    if ($failWrite) { throw 'mock write failure' }
    $writes.Add($InputObject)
    $confirmed.NameServer = $ServerAddresses -join ','
}
foreach ($reverse in $false,$true) {
    $a = [pscustomobject]@{ifIndex=1;InterfaceGuid=[guid]::NewGuid()}
    $b = [pscustomobject]@{ifIndex=2;InterfaceGuid=[guid]::NewGuid()}
    $order = if ($reverse) { $b,$a } else { $a,$b }
    $name = 'BimeronCoreDnsOperation'
    $intentJournal = @{phase='intent';tag='BimeronCore:a';guid=$a.InterfaceGuid;index=1} | ConvertTo-Json -Compress
    $intent = @{NameServer='192.0.2.1';$name=$intentJournal}
    $confirmedJournal = @{phase='confirmed';tag='BimeronCore:b';guid=$b.InterfaceGuid;index=2;before='192.0.2.2';applied='192.0.2.3'} | ConvertTo-Json -Compress
    $confirmed = @{NameServer='192.0.2.3';$name=$confirmedJournal}
    $states = @{}
    $prefix = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\'
    $states[$prefix+$a.InterfaceGuid.ToString('B')] = $intent
    $states[$prefix+$b.InterfaceGuid.ToString('B')] = $confirmed
    $writes = [Collections.Generic.List[int]]::new()
    $taskConfig = @{action='cleanup';tag='BimeronCore:a'}
    $failWrite = $false
    foreach ($step in 'tag','recover','retry','error') {
        $expected = 'dns_restore_unconfirmed'
        if ($step -ne 'tag') { $taskConfig.action='recover' }
        if ($step -eq 'error') {
            $confirmed[$name]=$confirmedJournal
            $confirmed.NameServer='192.0.2.3'
            $failWrite=$true
            $expected='mock write failure'
        }
        $errorText = ''
        try { & $Manage } catch { $errorText=$_.Exception.Message }
        if ($errorText -cne $expected -or $intent.NameServer -ne '192.0.2.1' -or $intent[$name] -cne $intentJournal) { throw "$step reverse=$reverse error=[$errorText] or intent changed" }
        if ($step -in 'recover','retry') {
            if ($writes.Count -ne 1 -or $confirmed.ContainsKey($name) -or $confirmed.NameServer -ne '192.0.2.2') { throw "$step reverse=$reverse confirmed record not restored exactly once" }
        } elseif ($confirmed[$name] -cne $confirmedJournal -or $confirmed.NameServer -ne '192.0.2.3') { throw "$step confirmed record changed" }
        "PASS $step reverse=$reverse error=$errorText writes=$($writes.Count)"
    }
    $secondIntent = $confirmedJournal.Replace('confirmed','intent')
    $confirmed[$name] = $secondIntent
    $failWrite = $false
    $taskConfig.action='recover'
    $errorText=''
    try { & $Manage } catch { $errorText=$_.Exception.Message }
    if ($errorText -cne 'dns_restore_unconfirmed' -or $writes.Count -ne 1 -or
        $intent[$name] -cne $intentJournal -or $confirmed[$name] -cne $secondIntent -or
        $intent.NameServer -ne '192.0.2.1' -or $confirmed.NameServer -ne '192.0.2.3') { throw 'two intents changed' }
    "PASS two intents reverse=$reverse"
    $confirmed[$name]=$confirmedJournal
    $taskConfig.action='cleanup'
    $taskConfig.tag='BimeronCore:b'
    & $Manage
    if ($writes.Count -ne 2 -or $confirmed.ContainsKey($name) -or $confirmed.NameServer -ne '192.0.2.2' -or
        $intent[$name] -cne $intentJournal -or $intent.NameServer -ne '192.0.2.1') { throw 'tag isolation failed' }
    "PASS confirmed tag skips foreign intent reverse=$reverse"
}
