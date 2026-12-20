# End to end: the BUILT agent as a real Windows PowerShell process, against a loopback
# stand-in for the panel's agent hub (tests/hubpeer.py) over plain ws://.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-agent.ps1 [-X86] [-SkipBuild]
# The release flavor runs (the debug flavor blocks on its popups). Scenarios:
#   commands  the command battery (listings whole and page by page, CLOSE, malformed
#             requests; read, hash, shell; the displays and screenshots), then two
#             server-side closes: one re-dial - the
#             listing the first session left open died with it - then the agent ends on its
#             own with the one output line 'result: fail'
#   exit      an Exit command: acknowledged, then the process ends (no output at all)
#   refuse    the upgrade answered with a 404: the agent gives up at once ('result: fail')
#   handover  one UpgradeNative whose image is two bytes that loop forever: the agent must
#             answer status 0 and hand its thread to it - nothing answers afterwards, so
#             the test ends the process itself (it would never end on its own)
#   edge-accept   the dial order through the built agent, W_URL naming a NAME (panel.test):
#                 the first edge address takes the dial, the session runs through it and the
#                 resolver is never asked (no marker)
#   edge-refused  every edge address refuses: the resolver is asked (its marker) and,
#                 answering nothing, the agent ends at once ('result: fail')
#                 The two edge scenarios run a text lib.ps1 patches (New-EdgeAgentText): the
#                 edge list on tests/dialpeer.py's five loopback addresses, the resolver
#                 replaced by a marker. The plain build is patched here.
#   -Master <path>  run another agent text instead of dist/powershell-agent.ps1 (a file that
#                   already holds `function Invoke-Agent { ... }`) - the way to prove an
#                   OBFUSCATED build (the C2 panel's shipped form) still behaves. Such a
#                   master cannot be patched, so its edge scenarios are skipped unless
#                   -EdgeReady says it was BUILT from a patched text.
param([switch]$X86, [switch]$SkipBuild, [string]$Master = '', [switch]$EdgeReady)
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'lib.ps1')
# Names ignore case: the $master this script builds below IS the -Master parameter. Whether
# the run started from the plain build is read here, before that assignment.
$plainBuild = ($Master -eq '')

# The folder of the tests: PSScriptRoot is empty on 2.0 outside a module, the script's own
# path is not. Read once, here - inside a function $MyInvocation names the function.
$testsDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repo = Split-Path -Parent $testsDir
if ($Master -eq '' -and -not $SkipBuild) { $null = & (Join-Path $repo 'build.ps1') }
$psExe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
if ($X86) { $psExe = Join-Path $env:WINDIR 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe' }
# The hub peers (tests/hubpeer.py, tests/dialpeer.py) need Python on PATH - fail here, before anything is built or run.
if (-not (Get-Command python -ErrorAction SilentlyContinue)) { throw 'python is not on PATH (tests/hubpeer.py and tests/dialpeer.py need it)' }
$work = Join-Path ([IO.Path]::GetTempPath()) ('c2-ps-agent-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Force $work

function Assert-Eq($a, $b, [string]$what) { if ($a -ne $b) { throw "FAIL: $what ($a vs $b)" }; Write-Host "ok   $what" }
function Assert-True($cond, [string]$what) { if (-not $cond) { throw "FAIL: $what" }; Write-Host "ok   $what" }

# The master the way the panel's generator emits it: the agent text, then the call. An
# obfuscated text has renamed its entry function, so the call names whatever top-level
# function the text defines.
$agentText = Join-Path $repo 'dist/powershell-agent.ps1'
if ($Master -ne '') { $agentText = $Master }
$master = Join-Path $work 'master.ps1'
$agentSource = [IO.File]::ReadAllText($agentText)
$entry = 'Invoke-Agent'
$m = [regex]::Match($agentSource, '(?m)^function\s+([\w-]+)\s*\{')
if ($m.Success) { $entry = $m.Groups[1].Value }
if ($entry -notmatch '^[\w-]+$') { throw "the agent text's entry function name is not a plain name: '$entry'" }
$text = $agentSource + "`r`n" + ('Write-Output ("result: " + (' + $entry + '))') + "`r`n"
[IO.File]::WriteAllText($master, $text, (New-Object 'Text.UTF8Encoding' $true))
Assert-True ($text.Length -gt 100000) ('the master carries the agent (' + [Math]::Round($text.Length / 1024) + ' KiB)')
# the master must parse before anything runs (an obfuscated build that does not is a dead payload)
Assert-FileParses $master 'the master'
Write-Host 'ok   the master parses'

# The dial-order master: the agent text with its edge list on the peer's loopback addresses
# and its resolver replaced by a marker (lib.ps1: New-EdgeAgentText). Only the plain build
# can be patched here; an obfuscated master carries the patches from before its
# obfuscation or the scenarios are skipped.
$edgeMaster = ''
if ($plainBuild) {
    $edgeMaster = Join-Path $work 'master-edge.ps1'
    [IO.File]::WriteAllText($edgeMaster, (New-EdgeAgentText $agentSource) + "`r`n" + ('Write-Output ("result: " + (' + $entry + '))') + "`r`n", (New-Object 'Text.UTF8Encoding' $true))
    Write-Host 'ok   the dial-order master is built (the edge list on the loopback peer, the resolver replaced by a marker)'
} elseif ($EdgeReady) {
    $edgeMaster = $master
    Write-Host 'ok   the master was built with the dial-order patches (-EdgeReady)'
} else {
    Write-Host '       the dial-order scenarios are skipped: an obfuscated master cannot be patched (build it from New-EdgeAgentText and pass -EdgeReady)'
}

function Run-Scenario([string]$scenario) {
    $wd = Join-Path $work $scenario
    $null = New-Item -ItemType Directory -Force $wd
    $report = Join-Path $wd 'report.json'
    $hub = Start-LoopbackPeer (Join-Path $testsDir 'hubpeer.py') $report @((Join-Path $wd 'files'), $scenario, $report) 30 "[$scenario] "
    $port = $hub.port
    Write-Host "       hubpeer.py listens on port $port"
    $env:W_URL = "ws://127.0.0.1:$port/"
    $out = ''
    $code = -1
    $ErrorActionPreference = 'Continue'
    try {
        # 32-bit Windows PowerShell now and then fails to start ("error while creating
        # the pipeline"): an empty output with a non-zero code is retried
        for ($try = 0; $try -lt 3; $try++) {
            $out = (& $psExe -NoProfile -ExecutionPolicy Bypass -File $master 2>&1 | Out-String)
            $code = $LASTEXITCODE
            if ($out.Length -gt 0 -or $code -eq 0) { break }
        }
    } finally {
        Remove-Item Env:W_URL -ErrorAction SilentlyContinue
        $ErrorActionPreference = 'Stop'
    }
    if (-not $hub.proc.WaitForExit(150000)) { $hub.proc.Kill() }
    Assert-True ([IO.File]::Exists($report)) "[$scenario] the hub peer wrote its report"
    $rep = [IO.File]::ReadAllText($report) | ConvertFrom-Json
    Stop-LoopbackPeer $hub
    foreach ($l in $rep.log) { Write-Host "       $l" }
    $errs = (@($rep.errors) -join '; ')
    Write-Host "       hub: $($rep.connections) connection(s), first after $($rep.seconds_to_connect) s$(", re-dial after " + $rep.redial_after_s + " s")"
    Assert-Eq $errs '' "[$scenario] the hub saw what it expected"
    return @{ out = $out.Trim(); code = $code; rep = $rep }
}

# The hand-over scenario. The agent process is started directly instead of through the
# pipeline: after the upgrade its thread never comes back, so nothing would ever end it -
# the hub peer's report ends the scenario and the process is ended here. Only the process
# this test started is touched.
function Run-Handover {
    $wd = Join-Path $work 'handover'
    $null = New-Item -ItemType Directory -Force $wd
    $report = Join-Path $wd 'report.json'
    $hub = Start-LoopbackPeer (Join-Path $testsDir 'hubpeer.py') $report @((Join-Path $wd 'files'), 'handover', $report) 30 '[handover] '
    Write-Host "       hubpeer.py listens on port $($hub.port)"
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $psExe
    $psi.Arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $master + '"'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $env:W_URL = "ws://127.0.0.1:$($hub.port)/"
    $ErrorActionPreference = 'Continue'
    $started = $false
    try {
        $started = $proc.Start()
        # drained as they come: a full pipe would hold the agent back. ReadToEndAsync is
        # .NET 4.5+; on an older runtime the pipes are read once the process was ended -
        # they are asserted empty here, so nothing is ever there to fill them
        $hasAsync = [bool](@([System.IO.StreamReader].GetMethods() | Where-Object { $_.Name -eq 'ReadToEndAsync' }).Count)
        if ($hasAsync) { $stdout = $proc.StandardOutput.ReadToEndAsync(); $stderr = $proc.StandardError.ReadToEndAsync() }
        $finished = $hub.proc.WaitForExit(120000)
        $rep = $null
        if ($finished -and [IO.File]::Exists($report)) { $rep = [IO.File]::ReadAllText($report) | ConvertFrom-Json }
        if ($rep) { foreach ($l in $rep.log) { Write-Host "       $l" } }
        $alive = -not $proc.HasExited
        if ($alive) { $proc.Kill(); $null = $proc.WaitForExit(10000) }
        $outText = ''; $errText = ''
        if ($hasAsync) { $outText = $stdout.Result; $errText = $stderr.Result }
        else { $outText = $proc.StandardOutput.ReadToEnd(); $errText = $proc.StandardError.ReadToEnd() }
        if (-not $finished) { throw 'FAIL: [handover] the hub peer did not finish within 120 s' }
        Assert-True ([bool]$rep) '[handover] the hub peer wrote its report'
        Assert-True $alive '[handover] the agent process is still alive after the upgrade - the staged image holds its thread (it never returns)'
        Assert-Eq (@($rep.errors) -join '; ') '' '[handover] the hub saw what it expected'
        Assert-Eq $outText.Trim() '' '[handover] the release agent printed nothing on stdout'
        Assert-Eq $errText.Trim() '' '[handover] the release agent printed nothing on stderr'
        Write-Host "       hub: $($rep.connections) connection(s), first after $($rep.seconds_to_connect) s"
    } finally {
        if ($started -and -not $proc.HasExited) { try { $proc.Kill() } catch { }; try { $null = $proc.WaitForExit(10000) } catch { } }
        Remove-Item Env:W_URL -ErrorAction SilentlyContinue
        Stop-LoopbackPeer $hub
        $ErrorActionPreference = 'Stop'
    }
}

# The dial order through the built agent (the dial-order master). W_URL names a NAME no
# resolver knows, and tests/dialpeer.py plays a content network's edge on the five loopback
# addresses of the agent's list - in the `exit` scenario the first of them takes the dial
# and then plays the panel (one Exit command); in `refuse` every address refuses. Returns
# the agent's output, its exit code, the peer's port and event log, and the resolver
# marker's lines (empty: the resolver was never asked).
function Run-EdgeScenario([string]$scenario) {
    $wd = Join-Path $work ('edge-' + $scenario)
    $null = New-Item -ItemType Directory -Force $wd
    $report = Join-Path $wd 'report.jsonl'
    $peer = Start-LoopbackPeer (Join-Path $testsDir 'dialpeer.py') $report @($scenario, $report) 30 "[edge-$scenario] "
    $marker = Get-DialAskMarker
    Remove-Item $marker -ErrorAction SilentlyContinue
    Write-Host "       dialpeer.py listens on port $($peer.port)"
    $env:W_URL = "ws://panel.test:$($peer.port)/"
    $out = ''
    $code = -1
    $ErrorActionPreference = 'Continue'
    try {
        for ($try = 0; $try -lt 3; $try++) {
            $out = (& $psExe -NoProfile -ExecutionPolicy Bypass -File $edgeMaster 2>&1 | Out-String)
            $code = $LASTEXITCODE
            if ($out.Length -gt 0 -or $code -eq 0) { break }
        }
    } finally {
        Remove-Item Env:W_URL -ErrorAction SilentlyContinue
        $ErrorActionPreference = 'Stop'
    }
    # the peer logs a connection's end when it sees the socket go: a moment after the process
    Start-Sleep -Milliseconds 700
    $events = @()
    if ([IO.File]::Exists($report)) {
        foreach ($l in [IO.File]::ReadAllLines($report)) { if ($l.Trim() -ne '') { $events += ($l | ConvertFrom-Json) } }
    }
    $asked = @()
    if ([IO.File]::Exists($marker)) {
        foreach ($l in [IO.File]::ReadAllLines($marker)) { if ($l.Trim() -ne '') { $asked += $l.Trim() } }
    }
    Stop-LoopbackPeer $peer
    Remove-Item $marker -ErrorAction SilentlyContinue
    foreach ($e in $events) { Write-Host ('       ' + ($e | ConvertTo-Json -Compress)) }
    foreach ($l in $asked) { Write-Host ('       the resolver was asked: ' + $l) }
    return @{ out = $out.Trim(); code = $code; events = $events; asked = $asked; port = $peer.port }
}
function Get-EdgeDialOrder($r) { return (@($r.events | Where-Object { $_.event -eq 'connect' } | ForEach-Object { $_.addr }) -join ',') }

try {
    $r = Run-Scenario 'commands'
    Assert-Eq $r.rep.connections 2 "[commands] exactly one re-dial after the server closed the socket"
    Assert-Eq $r.out 'result: fail' "[commands] the agent ends with its one output line (exit code $($r.code))"
    $r = Run-Scenario 'exit'
    Assert-Eq $r.out '' "[exit] the process ended inside the agent - no output line (exit code $($r.code))"
    Assert-Eq $r.code 0 '[exit] exit code 0'
    $r = Run-Scenario 'refuse'
    Assert-Eq $r.rep.connections 1 '[refuse] a refused first dial is final: no second dial'
    Assert-Eq $r.out 'result: fail' "[refuse] the agent ends with 'result: fail'"
    Run-Handover
    if ($edgeMaster -ne '') {
        # ── the dial order: a NAME is dialled through the edge addresses first ──
        $r = Run-EdgeScenario 'exit'
        Assert-Eq (Get-EdgeDialOrder $r) '127.0.0.1' '[edge-accept] one dial: the first edge address took it'
        $req = @($r.events | Where-Object { $_.event -eq 'request' })
        Assert-True ($req.Count -eq 1 -and $req[0].first -eq 'GET / HTTP/1.1' -and $req[0].host -eq ('panel.test:' + $r.port) -and $req[0].upgrade -eq 'websocket') ('[edge-accept] the dial carried the name as Host and the path: ' + $req[0].first + ' Host ' + $req[0].host)
        Assert-Eq (@($r.events | Where-Object { $_.event -eq 'answer' -and $_.status -eq 101 }).Count) 1 '[edge-accept] the upgrade was answered 101'
        Assert-Eq (@($r.events | Where-Object { $_.event -eq 'exit-ack' }).Count) 1 '[edge-accept] the Exit was acknowledged'
        Assert-Eq $r.out '' '[edge-accept] the process ended inside the agent (Exit acknowledged - no output line)'
        Assert-Eq $r.code 0 '[edge-accept] exit code 0'
        Assert-Eq ($r.asked -join ',') '' '[edge-accept] the resolver was never asked'
        $r = Run-EdgeScenario 'refuse'
        Assert-Eq (Get-EdgeDialOrder $r) '127.0.0.1,127.0.0.2,127.0.0.3,127.0.0.4,127.0.0.5' '[edge-refused] every address was dialled, in order, once'
        Assert-Eq (@($r.events | Where-Object { $_.event -eq 'request' -and $_.host -ne ('panel.test:' + $r.port) }).Count) 0 '[edge-refused] every request the peer could read named the listener'
        Assert-Eq ($r.asked -join ',') 'panel.test|True,panel.test|False' '[edge-refused] the resolver was asked for the name (AAAA, then A) and answered nothing'
        Assert-Eq (@($r.events | Where-Object { $_.addr -eq '127.0.0.9' }).Count) 0 '[edge-refused] the listener address was never dialled'
        Assert-Eq $r.out 'result: fail' "[edge-refused] the agent ends with 'result: fail'"
    }
} finally {
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host 'ALL AGENT CHECKS PASSED'
