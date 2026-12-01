#Requires -Version 7
[CmdletBinding()]
param(
    [string] $WinDivert = (Join-Path ($env:RUNNER_TEMP ?? [System.IO.Path]::GetTempPath()) 'windivert'),
    [string] $Output = (Join-Path ($env:RUNNER_TEMP ?? [System.IO.Path]::GetTempPath()) 'app-routing-results'),
    [int] $BudgetSeconds = 1900,
    [string] $Python = (Get-Command python -CommandType Application | Select-Object -First 1).Source
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version Latest

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'ci.ps1 must run elevated: it changes NRPT rules, policy registry keys and opens WinDivert'
}

$Name = 'www.example.com'
$Fake = '198.18.0.7'
$ResponderAddress = '127.53.0.1'
$Comment = 'Gateinto-application-routing'
$LocalNrpt = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig'
$GpoNrpt = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig'
$ProbeKey = '{0d6f3b8e-5a4c-4c1e-9a7b-617070726f01}'
$Deadline = [DateTime]::UtcNow.AddSeconds($BudgetSeconds)
$CleanAllowanceSeconds = 60
$script:Responders = [System.Collections.Generic.List[object]]::new()
$script:CreatedKeys = [System.Collections.Generic.List[string]]::new()
$script:SetValues = [System.Collections.Generic.List[object]]::new()
$script:NrptTemplate = $null
$script:Handoff = $null
$script:GpoTouched = $false
$script:BrowserProfiles = [System.Collections.Generic.List[string]]::new()

$null = New-Item -ItemType Directory -Path $Output -Force

function Read-Text([string] $Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    $stream = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
    try { [System.IO.StreamReader]::new($stream).ReadToEnd() } finally { $stream.Dispose() }
}

function Read-JsonLines([string] $Path) {
    foreach ($line in (Read-Text $Path) -split "`r?`n") {
        if (-not $line.Trim()) { continue }
        try { $line | ConvertFrom-Json -AsHashtable } catch { @{ event = 'unparsed'; line = $line } }
    }
}

function Invoke-Bounded([string] $File, [string[]] $Arguments, [int] $TimeoutSeconds) {
    $info = [System.Diagnostics.ProcessStartInfo]::new($File)
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($info)
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    $exited = $process.WaitForExit($TimeoutSeconds * 1000)
    if (-not $exited) {
        try { $process.Kill($true) } catch { }
        $null = $process.WaitForExit(5000)
    }
    $null = $stdout.Wait(5000)
    $null = $stderr.Wait(5000)
    [ordered] @{
        exit_code = if ($exited) { $process.ExitCode } else { $null }
        timed_out = -not $exited
        stdout = if ($stdout.IsCompleted) { $stdout.Result } else { $null }
        stderr = if ($stderr.IsCompleted) { $stderr.Result } else { $null }
    }
}

function Start-Responder {
    $log = Join-Path $Output "responder-$([guid]::NewGuid().ToString('N').Substring(0, 8)).log"
    $arguments = @((Join-Path $PSScriptRoot 'dns_responder.py'), '--bind', $ResponderAddress, '--port', '53', '--name', $Name, '--address', $Fake)
    $process = Start-Process -FilePath $Python -ArgumentList $arguments -RedirectStandardOutput $log -RedirectStandardError "$log.err" -NoNewWindow -PassThru
    $instance = [pscustomobject] @{ Process = $process; Log = $log }
    $script:Responders.Add($instance)
    $until = [DateTime]::UtcNow.AddSeconds(10)
    while ([DateTime]::UtcNow -lt $until) {
        if (@(Read-JsonLines $log | Where-Object { $_.event -eq 'ready' }).Count) { return $instance }
        if ($process.HasExited) { break }
        Start-Sleep -Milliseconds 200
    }
    throw "DNS responder did not start: $(Read-Text $log) $(Read-Text "$log.err")"
}

function Get-ResponderQueries($ResponderInstance) {
    @(Read-JsonLines $ResponderInstance.Log | Where-Object { $_.event -eq 'query' })
}

function Stop-Responders {
    foreach ($instance in $script:Responders) {
        if (-not $instance.Process.HasExited) {
            try { Stop-Process -Id $instance.Process.Id -Force } catch { }
        }
    }
    $script:Responders.Clear()
}

function Add-TrackedKey([string] $Path) {
    $missing = [System.Collections.Generic.List[string]]::new()
    while (-not (Test-Path -LiteralPath $Path)) { $missing.Insert(0, $Path); $Path = Split-Path -Path $Path -Parent }
    $script:CreatedKeys.AddRange($missing)
    foreach ($key in $missing) { $null = New-Item -Path $key }
    @($missing)
}

function Set-TrackedValue([string] $Path, [string] $ValueName, [string] $Data) {
    $key = Get-Item -LiteralPath $Path
    $previous = $key.GetValue($ValueName)
    $kind = if ($null -ne $previous) { "$($key.GetValueKind($ValueName))" } else { 'String' }
    $script:SetValues.Add([pscustomobject] @{ Path = $Path; Name = $ValueName; Previous = $previous; Kind = $kind })
    $null = New-ItemProperty -LiteralPath $Path -Name $ValueName -PropertyType String -Value $Data -Force
    [ordered] @{ name = $ValueName; previous = $previous; data = $Data }
}

function Add-ProbeRule {
    Add-DnsClientNrptRule -Namespace $Name -NameServers $ResponderAddress -Comment $Comment
}

function Set-BatchLogon([string] $Value, [string] $Dir, [string] $Tag) {
    $config = Join-Path $Dir "rights-$Tag.inf"
    Set-Content -LiteralPath $config -Encoding Unicode -Value @(
        '[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]', "SeBatchLogonRight = $Value"
    )
    Invoke-Bounded 'secedit.exe' @('/configure', '/db', (Join-Path $Dir "rights-$Tag.sdb"), '/cfg', $config, '/areas', 'USER_RIGHTS', '/quiet') 60
}

function Grant-BatchLogon([string] $User, [string] $Dir) {
    $sid = (Get-LocalUser -Name $User).SID.Value
    $export = Join-Path $Dir 'rights-export.inf'
    $result = [ordered] @{ export = Invoke-Bounded 'secedit.exe' @('/export', '/cfg', $export, '/areas', 'USER_RIGHTS') 60 }
    if (-not (Test-Path -LiteralPath $export)) { throw 'secedit export wrote no file' }
    $line = @(Get-Content -LiteralPath $export | Where-Object { $_ -match '^\s*SeBatchLogonRight\s*=' }) | Select-Object -First 1
    $original = if ($line) { ($line -split '=', 2)[1].Trim() } else { '' }
    $script:Handoff.BatchOriginal = $original
    $script:Handoff.BatchDir = $Dir
    $result.original = $original
    $result.configure = Set-BatchLogon ((@($original -split ',' | Where-Object { $_.Trim() }) + "*$sid") -join ',') $Dir 'grant'
    $result
}

function Remove-HandoffState {
    $state = $script:Handoff
    if (-not $state) { return }
    foreach ($task in @($state.Task, $state.ReceiverTask)) {
        if (-not $task) { continue }
        $null = Invoke-Bounded 'schtasks.exe' @('/end', '/tn', $task) 30
        $null = Invoke-Bounded 'schtasks.exe' @('/delete', '/tn', $task, '/f') 30
    }
    foreach ($process in $state.Processes) {
        if (-not $process.HasExited) { try { Stop-Process -Id $process.Id -Force } catch { } }
    }
    if ($state.Dir) {
        Get-CimInstance Win32_Process -Filter "Name = 'python.exe'" | Where-Object { "$($_.CommandLine)".Contains($state.Dir) } | ForEach-Object {
            try { Stop-Process -Id $_.ProcessId -Force } catch { }
        }
    }
    if ($state.Contains('BatchOriginal')) {
        $revert = Set-BatchLogon $state.BatchOriginal $state.BatchDir 'revert'
        if ($revert.exit_code -ne 0) { Write-Warning "revert SeBatchLogonRight: $($revert.stdout) $($revert.stderr)" }
    }
    if ($state.User) {
        $account = Get-LocalUser -Name $state.User -ErrorAction SilentlyContinue
        if ($account) {
            Remove-LocalUser -Name $state.User
            foreach ($userProfile in @(Get-CimInstance Win32_UserProfile | Where-Object { $_.SID -eq $account.SID.Value })) {
                try {
                    Remove-CimInstance -InputObject $userProfile
                } catch {
                    Start-Sleep -Seconds 2
                    try { Remove-CimInstance -InputObject $userProfile } catch { Write-Warning "remove profile $($userProfile.LocalPath): $_" }
                }
            }
        }
    }
    if ($state.Dir -and (Test-Path -LiteralPath $state.Dir)) { Remove-Item -LiteralPath $state.Dir -Recurse -Force }
    $script:Handoff = $null
}

function Format-ExitCode($Process) {
    try { if ($Process.HasExited) { '0x{0:X8}' -f $Process.ExitCode } else { 'running' } } catch { "unknown: $_" }
}

function Wait-LogEvent([string] $Path, [string] $EventName, [int] $Seconds) {
    $until = [DateTime]::UtcNow.AddSeconds($Seconds)
    do {
        $found = @(Read-JsonLines $Path | Where-Object { $_.event -eq $EventName })
        if ($found.Count) { return $found[-1] }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $until)
    $null
}

function Remove-BrowserProfile([string] $UserData) {
    $killed = @(Get-CimInstance Win32_Process -Filter "Name = 'chrome.exe' OR Name = 'msedge.exe'" | Where-Object { "$($_.CommandLine)".Contains($UserData) } | ForEach-Object {
        try { Stop-Process -Id $_.ProcessId -Force; $_.ProcessId } catch { }
    })
    if ($killed.Count) { Start-Sleep -Seconds 1 }
    $removed = $true
    if (Test-Path -LiteralPath $UserData) {
        try { Remove-Item -LiteralPath $UserData -Recurse -Force } catch { $removed = "$_" }
    }
    [ordered] @{ killed = $killed.Count; removed = $removed }
}

function Remove-ProbeState {
    try { Remove-HandoffState } catch { Write-Warning "hand-off cleanup: $_" }
    foreach ($profileDir in $script:BrowserProfiles) {
        try { $null = Remove-BrowserProfile $profileDir } catch { Write-Warning "browser cleanup: $_" }
    }
    $script:BrowserProfiles.Clear()
    Stop-Responders
    foreach ($rule in @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq $Comment })) {
        try { Remove-DnsClientNrptRule -Name $rule.Name -Force } catch { Write-Warning "remove NRPT rule $($rule.Name): $_" }
    }
    $ours = @(Get-RegistryKeys $LocalNrpt | Where-Object { $_.entries | Where-Object { $_.name -eq 'Comment' -and $_.data -eq $Comment } } | ForEach-Object { "$LocalNrpt\$($_.key)" })
    foreach ($path in @("$LocalNrpt\$ProbeKey", "$GpoNrpt\$ProbeKey") + $ours) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
    }
    for ($i = $script:SetValues.Count - 1; $i -ge 0; $i--) {
        $value = $script:SetValues[$i]
        if (-not (Test-Path -LiteralPath $value.Path)) { continue }
        if ($null -ne $value.Previous) {
            $null = New-ItemProperty -LiteralPath $value.Path -Name $value.Name -PropertyType $value.Kind -Value $value.Previous -Force
        } else {
            Remove-ItemProperty -LiteralPath $value.Path -Name $value.Name -ErrorAction SilentlyContinue
        }
    }
    $script:SetValues.Clear()
    for ($i = $script:CreatedKeys.Count - 1; $i -ge 0; $i--) {
        $path = $script:CreatedKeys[$i]
        if ((Test-Path -LiteralPath $path) -and -not (Get-ChildItem -LiteralPath $path) -and -not (Get-Item -LiteralPath $path).ValueCount) { Remove-Item -LiteralPath $path -Force }
    }
    $script:CreatedKeys.Clear()
    Clear-DnsClientCache
}

function Get-RegistryKeys([string] $Root) {
    if (-not (Test-Path -LiteralPath $Root)) { return @() }
    @(Get-ChildItem -LiteralPath $Root | ForEach-Object {
        $key = $_
        [ordered] @{
            key = $key.PSChildName
            entries = @($key.GetValueNames() | ForEach-Object {
                [ordered] @{ name = $_; kind = "$($key.GetValueKind($_))"; data = $key.GetValue($_) }
            })
        }
    })
}

function Set-RegistryRule([string] $Path, $Values) {
    $null = New-Item -Path $Path -Force
    foreach ($value in $Values) {
        $null = New-ItemProperty -LiteralPath $Path -Name $value.name -PropertyType $value.kind -Value $value.data -Force
    }
}

function Get-Class($Addresses) {
    $present = @($Addresses | Where-Object { $_ })
    if ($present -contains $Fake) { 'fake' } elseif ($present.Count) { 'real' } else { 'none' }
}

function Resolve-Bounded {
    param([string] $Type = 'A', [string] $Server, [switch] $DnsOnly, [int] $TimeoutSeconds = 10)
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $job = Start-ThreadJob -ThrottleLimit 64 -ArgumentList $Name, $Type, $Server, $DnsOnly.IsPresent -ScriptBlock {
        param($QueryName, $QueryType, $QueryServer, $QueryDnsOnly)
        $arguments = @{ Name = $QueryName; Type = $QueryType; ErrorAction = 'Stop' }
        if ($QueryServer) { $arguments.Server = $QueryServer }
        if ($QueryDnsOnly) { $arguments.DnsOnly = $true }
        foreach ($record in Resolve-DnsName @arguments) {
            $data = $null
            foreach ($property in 'IPAddress', 'NameHost', 'PrimaryServer') {
                if ($record.PSObject.Properties[$property]) { $data = "$($record.$property)"; break }
            }
            [ordered] @{ section = "$($record.Section)"; type = "$($record.Type)"; name = $record.Name; ttl = $record.TTL; data = $data }
        }
    }
    $result = [ordered] @{ type = $Type; server = $Server; dns_only = $DnsOnly.IsPresent; outcome = 'timeout'; addresses = @(); records = @(); error = $null; elapsed_ms = $null }
    if (Wait-Job -Job $job -Timeout $TimeoutSeconds) {
        try {
            $result.records = @(Receive-Job -Job $job -ErrorAction Stop)
            $result.outcome = 'answer'
            $result.addresses = @($result.records | Where-Object { $_.section -eq 'Answer' -and $_.type -in 'A', 'AAAA' } | ForEach-Object { $_.data })
        } catch {
            $result.outcome = 'error'
            $result.error = $_.Exception.Message
        }
        Remove-Job -Job $job -Force
    } else {
        try { $job.StopJobAsync() } catch { }
        $result.job_stop_requested = $true
    }
    $result.elapsed_ms = $watch.ElapsedMilliseconds
    $result.class = Get-Class $result.addresses
    $result
}

function Resolve-Dotnet([int] $TimeoutSeconds = 10) {
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $result = [ordered] @{ api = 'System.Net.Dns.GetHostAddresses'; outcome = 'timeout'; addresses = @(); error = $null; elapsed_ms = $null }
    try {
        $task = [System.Net.Dns]::GetHostAddressesAsync($Name)
        if ($task.Wait($TimeoutSeconds * 1000)) {
            $result.outcome = 'answer'
            $result.addresses = @($task.Result | ForEach-Object { $_.IPAddressToString })
        }
    } catch {
        $result.outcome = 'error'
        $result.error = $_.Exception.GetBaseException().Message
    }
    $result.elapsed_ms = $watch.ElapsedMilliseconds
    $result.class = Get-Class $result.addresses
    $result
}

function Wait-Resolution {
    param([scriptblock] $Resolver, [string] $Want, [int] $Seconds, [switch] $NoClear)
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $attempts = [System.Collections.Generic.List[object]]::new()
    $matched = $false
    do {
        if (-not $NoClear) { Clear-DnsClientCache }
        $attempt = & $Resolver
        $attempt.at_ms = $watch.ElapsedMilliseconds
        $attempts.Add($attempt)
        $matched = $attempt.class -eq $Want
        if ($matched) { break }
        Start-Sleep -Milliseconds 500
    } while ($watch.Elapsed.TotalSeconds -lt $Seconds)
    [ordered] @{
        want = $Want
        matched = $matched
        elapsed_ms = $watch.ElapsedMilliseconds
        cache_cleared_each_attempt = -not $NoClear
        attempt_count = $attempts.Count
        first = $attempts[0]
        last = $attempts[$attempts.Count - 1]
    }
}

function Select-Present($Object, [string[]] $Properties) {
    $item = [ordered] @{}
    foreach ($property in $Properties) {
        if ($Object.PSObject.Properties[$property]) { $item[$property] = "$($Object.$property)" }
    }
    $item
}

function Get-CacheEntries {
    @(Get-DnsClientCache -Entry $Name -ErrorAction SilentlyContinue | ForEach-Object {
        Select-Present $_ 'Entry', 'Name', 'Type', 'Status', 'Section', 'TimeToLive', 'Data'
    })
}

function Get-NrptPolicy {
    $policy = try { Get-DnsClientNrptPolicy -Effective -ErrorAction Stop } catch { Get-DnsClientNrptPolicy -ErrorAction SilentlyContinue }
    @($policy | ForEach-Object {
        $item = [ordered] @{}
        foreach ($property in $_.PSObject.Properties) {
            if ($property.Name -notlike 'Cim*' -and $property.Name -ne 'PSComputerName') { $item[$property.Name] = $property.Value }
        }
        $item
    })
}

function Get-InterfaceDnsServer {
    Get-DnsClientServerAddress -AddressFamily IPv4 |
        Where-Object { $_.ServerAddresses -and $_.InterfaceAlias -notlike 'Loopback*' } |
        Select-Object -First 1
}

function Wait-Clean([int] $Seconds = 30) {
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $attempts = 0
    $clean = $false
    do {
        $attempts++
        Clear-DnsClientCache
        $state = [ordered] @{
            rules = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq $Comment -or $_.Name -eq $ProbeKey } | ForEach-Object { "$($_.Name)" })
            policy = @(Get-NrptPolicy | ForEach-Object { "$($_['Namespace'])" } | Where-Object { $_ -match 'example\.com|gpo-probe' })
            resolution = Resolve-Bounded
        }
        $clean = -not $state.rules.Count -and -not $state.policy.Count -and $state.resolution.class -eq 'real'
        if ($clean) { break }
        Start-Sleep -Milliseconds 500
    } while ($watch.Elapsed.TotalSeconds -lt $Seconds)
    [ordered] @{
        clean = $clean
        elapsed_ms = $watch.ElapsedMilliseconds
        attempts = $attempts
        last = $state
        local_keys = @(Get-RegistryKeys $LocalNrpt | ForEach-Object { [ordered] @{ key = $_.key; comment = "$(@($_.entries | Where-Object { $_.name -eq 'Comment' } | ForEach-Object { $_.data }))" } })
        gpo_keys = @(Get-RegistryKeys $GpoNrpt | ForEach-Object { $_.key })
    }
}

function Restore-Clean {
    $steps = [ordered] @{ wait = Wait-Clean }
    $clean = $steps.wait.clean
    if (-not $clean) {
        $steps.paramchange = Invoke-Bounded 'sc.exe' @('control', 'dnscache', 'paramchange') 30
        $steps.after_paramchange = Wait-Clean
        $clean = $steps.after_paramchange.clean
    }
    if (-not $clean -and $script:GpoTouched) {
        $steps.gpupdate = Invoke-Bounded 'gpupdate.exe' @('/target:computer', '/force') 120
        $steps.after_gpupdate = Wait-Clean
        $clean = $steps.after_gpupdate.clean
    }
    [ordered] @{ clean = $clean; steps = $steps }
}

function Invoke-Case([string] $CaseName, [int] $Seconds, [scriptblock] $Body) {
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $details = [ordered] @{}
    if ([DateTime]::UtcNow.AddSeconds($Seconds + $CleanAllowanceSeconds) -gt $Deadline) {
        $verdict = 'SKIPPED_DEADLINE'
    } else {
        try {
            Remove-ProbeState
            $details.clean_start = Restore-Clean
            if ($details.clean_start.clean) {
                $out = @(& $Body $details)
                $verdict = if ($out.Count -and $out[-1] -is [string]) { $out[-1] } else { 'HARNESS_ERROR' }
                if ($out.Count -gt 1) { $details.harness_noise = @($out[0..($out.Count - 2)] | ForEach-Object { "$_" }) }
            } else {
                $verdict = 'INCONCLUSIVE_DIRTY_START'
            }
        } catch {
            $verdict = 'HARNESS_ERROR'
            $details.error = "$_"
            $details.at = $_.InvocationInfo.PositionMessage
        } finally {
            try {
                Remove-ProbeState
                $details.clean_end = Restore-Clean
            } catch {
                $details.cleanup_error = "$_"
            }
        }
    }
    $record = [ordered] @{ name = $CaseName; verdict = $verdict; elapsed_ms = $watch.ElapsedMilliseconds; details = $details }
    $script:Cases.Add($record)
    "=== APP-ROUTING CASE $CaseName BEGIN ==="
    $record | ConvertTo-Json -Depth 10 -Compress
    "=== APP-ROUTING CASE $CaseName END ==="
}

$script:Cases = [System.Collections.Generic.List[object]]::new()
$os = Get-CimInstance Win32_OperatingSystem
$Browsers = [ordered] @{
    chrome = [ordered] @{
        paths = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe")
        policy = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
        policy_page = 'chrome://policy'
    }
    edge = [ordered] @{
        paths = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe")
        policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
        policy_page = 'edge://policy'
    }
}
$DohTemplate = 'https://dns.google/dns-query'

$BrowserBody = {
    param($d)
    $browser = $Browsers[$BrowserName]
    $exe = @($browser.paths | Where-Object { Test-Path -LiteralPath $_ }) | Select-Object -First 1
    if (-not $exe) { return 'NOT_INSTALLED' }
    $d.executable = $exe
    $d.version = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion
    $d.policy_before = if (Test-Path -LiteralPath $browser.policy) {
        Select-Present (Get-ItemProperty -LiteralPath $browser.policy) 'DnsOverHttpsMode', 'DnsOverHttpsTemplates', 'BuiltInDnsClientEnabled'
    } else { $null }
    $dns = Start-Responder
    Add-ProbeRule
    $d.control = Wait-Resolution -Resolver { Resolve-Bounded } -Want 'fake' -Seconds 15
    if (-not $d.control.matched) { return 'INCONCLUSIVE_RULE_NOT_EFFECTIVE' }
    if ($DohMode -ne 'default') {
        $d.created_policy_keys = Add-TrackedKey $browser.policy
        $d.policy = @(
            Set-TrackedValue $browser.policy 'DnsOverHttpsMode' $DohMode
            Set-TrackedValue $browser.policy 'DnsOverHttpsTemplates' $DohTemplate
        )
    }
    $tag = "$BrowserName-$DohMode"
    $common = @('--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions')

    $policyData = Join-Path $Output "browser-policy-profile-$tag"
    $script:BrowserProfiles.Add($policyData)
    $policyPage = Invoke-Bounded $exe ($common + @("--user-data-dir=$policyData", '--virtual-time-budget=5000', '--dump-dom', $browser.policy_page)) 15
    $d.policy_page = [ordered] @{
        url = $browser.policy_page
        exit_code = $policyPage.exit_code
        timed_out = $policyPage.timed_out
        dom_length = "$($policyPage.stdout)".Length
        mentions_doh_mode = "$($policyPage.stdout)".Contains('DnsOverHttpsMode')
        mentions_doh_templates = "$($policyPage.stdout)".Contains('DnsOverHttpsTemplates')
        cleanup = Remove-BrowserProfile $policyData
    }

    $userData = Join-Path $Output "browser-profile-$tag"
    $netLog = Join-Path $Output "netlog-$tag.json"
    $script:BrowserProfiles.Add($userData)
    Remove-Item -LiteralPath $netLog -Force -ErrorAction SilentlyContinue
    Clear-DnsClientCache
    $before = @(Get-ResponderQueries $dns).Count
    $run = Invoke-Bounded $exe ($common + @("--user-data-dir=$userData", "--log-net-log=$netLog", '--timeout=10000', '--dump-dom', 'http://www.example.com/')) 30
    $d.browser_run = [ordered] @{
        outcome = if ($run.timed_out) { 'killed after 30 s' } else { "exited $($run.exit_code)" }
        exit_code = $run.exit_code
        timed_out = $run.timed_out
        stdout_length = "$($run.stdout)".Length
        stderr_tail = "$($run.stderr)".Substring([math]::Max(0, "$($run.stderr)".Length - 2000))
        cleanup = Remove-BrowserProfile $userData
    }
    $d.summary_note = "browser $($d.browser_run.outcome); policy page names DnsOverHttpsMode: $($d.policy_page.mentions_doh_mode)"
    $d.responder_queries = @(Get-ResponderQueries $dns | Select-Object -Skip $before | ForEach-Object { "$($_.name) type $($_.type) rcode $($_.rcode)" })
    $d.netlog_bytes = if (Test-Path -LiteralPath $netLog) { (Get-Item -LiteralPath $netLog).Length } else { 0 }
    $arguments = @((Join-Path $PSScriptRoot 'netlog.py'), $netLog, '--host', $Name, '--fake', $Fake)
    if ($DohMode -ne 'default') { $arguments += '--expect-doh' }
    $parse = Invoke-Bounded $Python $arguments 120
    $lines = @(("$($parse.stdout)") -split "`r?`n" | Where-Object { $_.Trim() })
    if (-not $lines.Count) {
        $d.netlog_error = $parse.stderr
        return 'INCONCLUSIVE_NETLOG_PARSE'
    }
    $d.netlog = $lines[-1] | ConvertFrom-Json -AsHashtable
    $d.netlog.verdict
}

$environment = [ordered] @{
    os = $os.Caption
    build = $os.BuildNumber
    version = [Environment]::OSVersion.VersionString
    python = (Invoke-Bounded $Python @('--version') 10).stdout
    interface_dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | ForEach-Object { [ordered] @{ interface = $_.InterfaceAlias; servers = @($_.ServerAddresses) } })
    gpo_nrpt_present_at_start = Test-Path -LiteralPath $GpoNrpt
    local_nrpt_at_start = Get-RegistryKeys $LocalNrpt
}

try {
    Remove-ProbeState

    Invoke-Case 'nrpt-loopback' 100 {
        param($d)
        $dns = Start-Responder
        Add-ProbeRule
        $d.registry = @(Get-RegistryKeys $LocalNrpt | Where-Object { $_.entries | Where-Object { $_.name -eq 'Comment' -and $_.data -eq $Comment } })
        if ($d.registry.Count -eq 1) { $script:NrptTemplate = $d.registry[0].entries }
        $d.resolve_dnsname = Wait-Resolution -Resolver { Resolve-Bounded } -Want 'fake' -Seconds 30
        $d.dotnet = Wait-Resolution -Resolver { Resolve-Dotnet } -Want 'fake' -Seconds 30
        $d.aaaa = Resolve-Bounded -Type AAAA
        $d.cache = Get-CacheEntries
        Remove-DnsClientNrptRule -Name (Get-DnsClientNrptRule | Where-Object { $_.Comment -eq $Comment }).Name -Force
        $d.after_removal = Wait-Resolution -Resolver { Resolve-Bounded } -Want 'real' -Seconds 15
        $d.responder_queries = @(Get-ResponderQueries $dns)
        if ($d.resolve_dnsname.matched -and $d.dotnet.matched) { 'RESOLVED_FAKE' }
        elseif ($d.resolve_dnsname.matched -or $d.dotnet.matched) { 'PARTIAL' }
        else { 'NOT_EFFECTIVE' }
    }

    Invoke-Case 'nrpt-registry' 80 {
        param($d)
        $dns = Start-Responder
        $d.template_source = if ($script:NrptTemplate) { 'nrpt-loopback' } else { 'default' }
        $values = $script:NrptTemplate ?? @(
            @{ name = 'Version'; kind = 'DWord'; data = 2 }
            @{ name = 'ConfigOptions'; kind = 'DWord'; data = 8 }
            @{ name = 'Name'; kind = 'MultiString'; data = [string[]] @($Name) }
            @{ name = 'GenericDNSServers'; kind = 'String'; data = $ResponderAddress }
            @{ name = 'IPSECCARestriction'; kind = 'String'; data = '' }
            @{ name = 'Comment'; kind = 'String'; data = $Comment }
            @{ name = 'DisplayName'; kind = 'String'; data = '' }
        )
        $d.rule_values = $values
        Clear-DnsClientCache
        Set-RegistryRule "$LocalNrpt\$ProbeKey" $values
        $d.listed_by_cmdlet = @(Get-DnsClientNrptRule | Where-Object { $_.Name -eq $ProbeKey }).Count -eq 1
        Start-Sleep -Seconds 10
        $d.step_none = Resolve-Bounded
        if ($d.step_none.class -eq 'fake') { return 'EFFECTIVE_WITHOUT_RELOAD' }
        $d.step_cache_clear = Wait-Resolution -Resolver { Resolve-Bounded } -Want 'fake' -Seconds 10
        if ($d.step_cache_clear.matched) { return 'EFFECTIVE_AFTER_CACHE_CLEAR' }
        $d.paramchange = Invoke-Bounded 'sc.exe' @('control', 'dnscache', 'paramchange') 30
        $d.step_paramchange = Wait-Resolution -Resolver { Resolve-Bounded } -Want 'fake' -Seconds 10
        $d.responder_queries = @(Get-ResponderQueries $dns)
        if ($d.step_paramchange.matched) { 'EFFECTIVE_AFTER_PARAMCHANGE' } else { 'NOT_EFFECTIVE' }
    }

    Invoke-Case 'explicit-server-bypass' 45 {
        param($d)
        $interface = Get-InterfaceDnsServer
        if (-not $interface) { return 'NO_INTERFACE_SERVER' }
        $d.interface = $interface.InterfaceAlias
        $d.server = @($interface.ServerAddresses)[0]
        $dns = Start-Responder
        Add-ProbeRule
        $d.control = Wait-Resolution -Resolver { Resolve-Bounded } -Want 'fake' -Seconds 15
        if (-not $d.control.matched) { return 'INCONCLUSIVE_RULE_NOT_EFFECTIVE' }
        $before = @(Get-ResponderQueries $dns).Count
        $d.explicit = Resolve-Bounded -Server $d.server -DnsOnly
        $d.responder_queries_during_explicit = @(Get-ResponderQueries $dns).Count - $before
        switch ($d.explicit.class) {
            'real' { 'BYPASSES_NRPT' }
            'fake' { 'FOLLOWS_NRPT' }
            default { 'NO_ANSWER' }
        }
    }

    Invoke-Case 'gpo-nrpt-precedence' 200 {
        param($d)
        $dns = Start-Responder
        Add-ProbeRule
        $d.control = Wait-Resolution -Resolver { Resolve-Bounded } -Want 'fake' -Seconds 15
        if (-not $d.control.matched) { return 'INCONCLUSIVE_RULE_NOT_EFFECTIVE' }
        $d.policy_before = Get-NrptPolicy
        $d.created_gpo_paths = Add-TrackedKey $GpoNrpt
        $script:GpoTouched = $true
        $gpoRule = @(
            @{ name = 'Version'; kind = 'DWord'; data = 2 }
            @{ name = 'ConfigOptions'; kind = 'DWord'; data = 8 }
            @{ name = 'Name'; kind = 'MultiString'; data = [string[]] @('.gpo-probe.invalid') }
            @{ name = 'GenericDNSServers'; kind = 'String'; data = '127.53.0.2' }
            @{ name = 'IPSECCARestriction'; kind = 'String'; data = '' }
            @{ name = 'Comment'; kind = 'String'; data = 'Gateinto-gpo-probe' }
        )
        Set-RegistryRule "$GpoNrpt\$ProbeKey" $gpoRule
        $measure = {
            $before = @(Get-ResponderQueries $dns).Count
            $wait = Wait-Resolution -Resolver { Resolve-Bounded } -Want 'real' -Seconds 15
            $wait.responder_alive = -not $dns.Process.HasExited
            $wait.responder_queries_before = $before
            $wait.responder_queries_after = @(Get-ResponderQueries $dns).Count
            $wait.gpo_key_present = Test-Path -LiteralPath "$GpoNrpt\$ProbeKey"
            $wait
        }
        $judge = {
            param($Wait, [string] $Ignored)
            if (-not $Wait.gpo_key_present) { 'INCONCLUSIVE_GPO_KEY_REMOVED' }
            elseif (-not $Wait.responder_alive) { 'INCONCLUSIVE_RESPONDER_DIED' }
            elseif ($Wait.matched) { $Ignored }
            else { $null }
        }
        $d.after_cache_clear = & $measure
        $verdict = & $judge $d.after_cache_clear 'LOCAL_IGNORED_ON_CACHE_CLEAR'
        if (-not $verdict) {
            $d.gpupdate = Invoke-Bounded 'gpupdate.exe' @('/target:computer', '/force') 120
            $d.gpo_key_after_gpupdate = Test-Path -LiteralPath "$GpoNrpt\$ProbeKey"
            if (-not $d.gpo_key_after_gpupdate) { Set-RegistryRule "$GpoNrpt\$ProbeKey" $gpoRule }
            $d.gpo_key_rewritten = -not $d.gpo_key_after_gpupdate
            $d.after_gpupdate = & $measure
            $verdict = (& $judge $d.after_gpupdate 'LOCAL_IGNORED_AFTER_GPUPDATE') ?? 'LOCAL_STILL_EFFECTIVE'
        }
        $d.policy_with_gpo = Get-NrptPolicy
        if (Test-Path -LiteralPath "$GpoNrpt\$ProbeKey") { Remove-Item -LiteralPath "$GpoNrpt\$ProbeKey" -Recurse -Force }
        $d.keys_after_gpo_removal = [ordered] @{
            gpo = @(Get-RegistryKeys $GpoNrpt | ForEach-Object { $_.key })
            local = @(Get-RegistryKeys $LocalNrpt | ForEach-Object { $_.key })
            rules = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | ForEach-Object { [ordered] @{ name = "$($_.Name)"; namespace = "$($_.Namespace)"; comment = "$($_.Comment)" } })
        }
        $d.restored_after_gpo_removal = Wait-Resolution -Resolver { Resolve-Bounded } -Want 'fake' -Seconds 15
        $verdict
    }

    foreach ($BrowserName in $Browsers.Keys) {
        foreach ($DohMode in 'default', 'automatic', 'secure') {
            Invoke-Case "browser-doh-$BrowserName-$DohMode" 70 $BrowserBody
        }
    }

    Invoke-Case 'nrpt-dead-server' 100 {
        param($d)
        Clear-DnsClientCache
        $d.baseline = Resolve-Bounded
        $null = Start-Responder
        Add-ProbeRule
        $d.control = Wait-Resolution -Resolver { Resolve-Bounded } -Want 'fake' -Seconds 15
        if (-not $d.control.matched) { return 'INCONCLUSIVE_RULE_NOT_EFFECTIVE' }
        Stop-Responders
        $until = [DateTime]::UtcNow.AddSeconds(10)
        do {
            $d.udp_listeners = @(Get-NetUDPEndpoint -LocalAddress $ResponderAddress -LocalPort 53 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) pid $($_.OwningProcess)" })
            if (-not $d.udp_listeners.Count) { break }
            Start-Sleep -Milliseconds 200
        } while ([DateTime]::UtcNow -lt $until)
        if ($d.udp_listeners.Count) { return 'INCONCLUSIVE_RESPONDER_STILL_LISTENING' }
        Clear-DnsClientCache
        $d.resolve_dnsname = Resolve-Bounded -TimeoutSeconds 30
        Clear-DnsClientCache
        $d.dotnet = Resolve-Dotnet -TimeoutSeconds 30
        $d.cache = Get-CacheEntries
        $classes = @($d.resolve_dnsname.class, $d.dotnet.class)
        $outcomes = @($d.resolve_dnsname.outcome, $d.dotnet.outcome)
        if ($d.baseline.class -ne 'real') { 'INCONCLUSIVE_NO_BASELINE' }
        elseif ($classes -contains 'real') { 'FAIL_OPEN' }
        elseif ($classes -contains 'fake') { 'UNEXPECTED_FAKE' }
        elseif ($outcomes -contains 'timeout') { 'FAIL_CLOSED_TIMEOUT' }
        else { 'FAIL_CLOSED' }
    }

    Invoke-Case 'socket-handoff' 150 {
        param($d)
        $suffix = [guid]::NewGuid().ToString('N').Substring(0, 8)
        $script:Handoff = [ordered] @{ Dir = $null; Task = $null; ReceiverTask = $null; User = $null; Processes = [System.Collections.Generic.List[object]]::new() }
        $d.runner_session_id = (Get-Process -Id $PID).SessionId
        $dir = Join-Path $env:SystemDrive "gateinto-handoff-$suffix"
        $null = New-Item -ItemType Directory -Path $dir
        $script:Handoff.Dir = $dir
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'handoff.py') -Destination $dir
        $probeScript = Join-Path $dir 'handoff.py'
        $senderLog = Join-Path $dir 'sender.log'
        $receiverLog = Join-Path $dir 'receiver.log'

        $user = "gtho$suffix"
        $password = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 24 | ForEach-Object { [char] $_ }) + 'aA1!'
        $secret = ConvertTo-SecureString $password -AsPlainText -Force
        try {
            $null = New-LocalUser -Name $user -Password $secret -AccountNeverExpires -PasswordNeverExpires -Description 'Gateinto socket hand-off probe'
            $script:Handoff.User = $user
            $isUser = try { [bool] @(Get-LocalGroupMember -SID 'S-1-5-32-545' -ErrorAction Stop | Where-Object { $_.Name -like "*\$user" }).Count } catch { $false }
            if ($isUser) {
                $d.users_membership = 'existing'
            } else {
                try {
                    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user
                    $d.users_membership = 'added'
                } catch {
                    if ("$_" -notmatch 'already a member') { throw }
                    $d.users_membership = 'existing'
                }
            }
        } catch {
            $d.user_error = "$_"
            return 'INCONCLUSIVE_USER'
        }
        $d.user = $user
        $d.user_in_administrators = try { [bool] @(Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.Name -like "*\$user" }).Count } catch { "unknown: $_" }
        $d.icacls = Invoke-Bounded 'icacls.exe' @($dir, '/grant', "${user}:(OI)(CI)M", '/grant', '*S-1-5-18:(OI)(CI)F') 30
        $d.seclogon = "$((Get-Service seclogon).Status)"

        $receiverArguments = @($probeScript, 'receiver', '--dir', $dir)
        $started = $null
        try {
            $credential = [pscredential]::new("$env:COMPUTERNAME\$user", $secret)
            $receiver = Start-Process -FilePath $Python -ArgumentList $receiverArguments -Credential $credential -WorkingDirectory $dir -WindowStyle Hidden -PassThru
            $script:Handoff.Processes.Add($receiver)
            $started = Wait-LogEvent $receiverLog 'started' 20
            if (-not $started) {
                $d.start_process_exit_code = Format-ExitCode $receiver
                if (-not $receiver.HasExited) { Stop-Process -Id $receiver.Id -Force }
            }
        } catch {
            $d.start_process_error = "$_"
        }
        if ($started) {
            $d.receiver_path = 'start-process'
        } else {
            try {
                $d.batch_logon = Grant-BatchLogon $user $dir
                $receiverTask = "GateintoHandoffReceiver-$suffix"
                $script:Handoff.ReceiverTask = $receiverTask
                $receiverCommand = "`"$Python`" `"$probeScript`" receiver --dir `"$dir`""
                $d.receiver_task_create = Invoke-Bounded 'schtasks.exe' @('/create', '/tn', $receiverTask, '/ru', "$env:COMPUTERNAME\$user", '/rp', $password, '/sc', 'once', '/st', '23:59', '/tr', $receiverCommand, '/f') 30
                if ($d.receiver_task_create.exit_code -eq 0) {
                    $d.receiver_task_run = Invoke-Bounded 'schtasks.exe' @('/run', '/tn', $receiverTask) 30
                    $started = Wait-LogEvent $receiverLog 'started' 20
                    if (-not $started) { $d.receiver_task_query = Invoke-Bounded 'schtasks.exe' @('/query', '/tn', $receiverTask, '/v', '/fo', 'list') 30 }
                }
            } catch {
                $d.receiver_task_error = "$_"
            }
            if (-not $started) {
                $d.receiver_log = @(Read-JsonLines $receiverLog)
                return 'INCONCLUSIVE_RECEIVER_START'
            }
            $d.receiver_path = 'scheduled-task'
        }
        $d.receiver_integrity = $started.integrity
        $d.receiver_whoami = $started.whoami

        $task = "GateintoHandoffProbe-$suffix"
        $script:Handoff.Task = $task
        $command = "`"$Python`" `"$probeScript`" sender --dir `"$dir`""
        $d.task_command_length = $command.Length
        $d.task_create = Invoke-Bounded 'schtasks.exe' @('/create', '/tn', $task, '/ru', 'SYSTEM', '/sc', 'once', '/st', '23:59', '/rl', 'HIGHEST', '/tr', $command, '/f') 30
        if ($d.task_create.exit_code -ne 0) { return 'INCONCLUSIVE_TASK' }
        $d.task_run = Invoke-Bounded 'schtasks.exe' @('/run', '/tn', $task) 30
        if ($d.task_run.exit_code -ne 0) { return 'INCONCLUSIVE_TASK' }
        $senderStarted = Wait-LogEvent $senderLog 'started' 30
        $listening = Wait-LogEvent $senderLog 'listening' 10
        if (-not $listening) {
            $d.task_query = Invoke-Bounded 'schtasks.exe' @('/query', '/tn', $task, '/v', '/fo', 'list') 30
            $d.sender_log = @(Read-JsonLines $senderLog)
            return 'INCONCLUSIVE_TASK'
        }
        $d.sender_integrity = $senderStarted.integrity
        $d.sender_whoami = $senderStarted.whoami
        $d.port = $listening.port

        $client = [System.Net.Sockets.TcpClient]::new()
        try {
            if (-not $client.ConnectAsync('127.0.0.1', [int] $listening.port).Wait(10000)) { throw 'connect timed out' }
            $stream = $client.GetStream()
            $stream.ReadTimeout = 60000
            $stream.Write([System.Text.Encoding]::ASCII.GetBytes('ping'), 0, 4)
            $buffer = [byte[]]::new(4)
            $read = 0
            while ($read -lt 4) {
                $count = $stream.Read($buffer, $read, 4 - $read)
                if ($count -le 0) { break }
                $read += $count
            }
            $d.client_received = [System.Text.Encoding]::ASCII.GetString($buffer, 0, $read)
        } catch {
            $d.client_error = $_.Exception.GetBaseException().Message
        } finally {
            $client.Dispose()
        }

        $result = Wait-LogEvent $receiverLog 'result' 30
        $null = Wait-LogEvent $senderLog 'finished' 10
        $d.receiver_log = @(Read-JsonLines $receiverLog | ForEach-Object { $_.Remove('whoami'); $_ })
        $d.sender_log = @(Read-JsonLines $senderLog | ForEach-Object { $_.Remove('whoami'); $_ })
        $mode = if ($result) { $result.mode } else { $null }
        $d.receiver_mode = $mode
        if ($d.receiver_path -eq 'start-process') { $d.receiver_exit_code = Format-ExitCode $receiver }
        if ($d.Contains('client_received') -and $d.client_received -eq 'pong' -and $mode -eq 'iocp') { 'HANDOFF_OK_IOCP' }
        elseif ($d.Contains('client_received') -and $d.client_received -eq 'pong' -and $mode -eq 'blocking') { 'HANDOFF_OK_NO_IOCP' }
        else { 'HANDOFF_FAILED' }
    }

    Invoke-Case 'divert-fake-range' 60 {
        param($d)
        $dll = Join-Path $WinDivert 'WinDivert.dll'
        if (-not (Test-Path -LiteralPath $dll)) { return 'NOT_RUN_NO_WINDIVERT' }
        $d.route = @(Find-NetRoute -RemoteIPAddress $Fake -ErrorAction SilentlyContinue | ForEach-Object {
            Select-Present $_ 'DestinationPrefix', 'NextHop', 'InterfaceAlias', 'IPAddress', 'RouteMetric'
        })
        $run = Invoke-Bounded $Python @((Join-Path $PSScriptRoot 'divert_probe.py'), '--dll', $dll, '--address', $Fake, '--port', '443', '--timeout', '5') 60
        $d.process = $run
        $lines = @(($run.stdout ?? '') -split "`r?`n" | Where-Object { $_.Trim() })
        if (-not $lines.Count) { return 'HARNESS_ERROR' }
        $probe = $lines[-1] | ConvertFrom-Json -AsHashtable
        $d.probe = $probe
        if (-not $probe.opened) { 'OPEN_FAILED' } elseif ($probe.syn_seen) { 'SYN_SEEN' } else { 'SYN_NOT_SEEN' }
    }
} finally {
    try { Remove-ProbeState } catch { Write-Warning "final cleanup: $_" }
    Get-Job | Remove-Job -Force -ErrorAction SilentlyContinue
}

$aggregate = [ordered] @{ environment = $environment; cases = $script:Cases }
$json = $aggregate | ConvertTo-Json -Depth 12
$aggregatePath = Join-Path $Output 'aggregate.json'
Set-Content -LiteralPath $aggregatePath -Value $json -Encoding utf8
'=== APP-ROUTING AGGREGATE BEGIN ==='
$json
'=== APP-ROUTING AGGREGATE END ==='

if ($env:GITHUB_STEP_SUMMARY) {
    $summary = @(
        "### App routing probe on $($environment.os) build $($environment.build)"
        ''
        'A green job means the probe ran, not that the design premises hold: each verdict is a finding to read against the design. Only `HARNESS_ERROR`, `SKIPPED_DEADLINE` and `INCONCLUSIVE_DIRTY_START` turn the job red.'
        ''
        '| Case | Verdict | Elapsed ms | Note |'
        '|---|---|---|---|'
    )
    $summary += $script:Cases | ForEach-Object {
        $note = if ($_.details.Contains('summary_note')) { $_.details.summary_note } else { '' }
        "| ``$($_.name)`` | ``$($_.verdict)`` | $($_.elapsed_ms) | $note |"
    }
    Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value ($summary + '')
}

if ($script:Cases | Where-Object { $_.verdict -in 'HARNESS_ERROR', 'SKIPPED_DEADLINE', 'INCONCLUSIVE_DIRTY_START' }) { exit 1 }
exit 0
