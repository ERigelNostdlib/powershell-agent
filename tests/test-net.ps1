# Network probe: AFD socket, TLS 1.3, DoH, WebSocket, the dial order (the edge addresses a
# name is dialed through, then the resolver).
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-net.ps1 [-NoNetwork] [-NoLoopback]
# (-NoNetwork skips the public endpoints; -NoLoopback skips the peers, which need python)
# The network section talks to public endpoints only (the Cloudflare / Google DoH resolvers,
# and the Cloudflare edge under two names that are no listener) and to loopback peers the
# test starts itself (tests/wspeer.py, tests/dialpeer.py, stdlib Python); the agent never
# touches any of it outside these calls.
param([switch]$NoNetwork, [switch]$NoLoopback)
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'lib.ps1')

$names = @('10-prelude.ps1', '20-kernel.ps1', '22-structs.ps1', '30-crypto.ps1', '31-crypto-hot.ps1', '32-ecc.ps1', '40-sock.ps1', '42-tls.ps1', '44-http.ps1', '46-ws.ps1')
Assert-PartsParse $names
foreach ($p in (Get-PartPaths $names)) { . $p }

Assert-True (Init-Ntdll) 'Init-Ntdll (seed, exports, RWX scan, TEB stub, PEB)'
Init-Ntbind

# ── URL and address parsing (no network) ──
$u = Parse-Url 'wss://2r5r.mom/abc?x=1'
Assert-True ($u.secure -and $u.host -eq '2r5r.mom' -and $u.port -eq 443 -and $u.path -eq '/abc?x=1') 'Parse-Url: wss default port'
$u = Parse-Url 'ws://127.0.0.1:5001'
Assert-True (-not $u.secure -and $u.host -eq '127.0.0.1' -and $u.port -eq 5001 -and $u.path -eq '/') 'Parse-Url: ws with a port, empty path'
$u = Parse-Url 'ws://[::1]:5001/x'
Assert-True ($u.host -eq '::1' -and $u.port -eq 5001 -and $u.path -eq '/x') 'Parse-Url: bracketed IPv6 literal'
$u = Parse-Url 'ftp://x/'
Assert-True ($u -eq $null) 'Parse-Url refuses an unknown scheme'
$u = Parse-Url 'ws://x:0/'
Assert-True ($u -eq $null) 'Parse-Url refuses port 0'
$a = Parse-Addr '1.2.3.4'
Assert-True (-not $a.v6 -and $a.b[0] -eq 1 -and $a.b[3] -eq 4 -and $a.b[15] -eq 0) 'Parse-Addr: IPv4'
$a = Parse-Addr '2001:db8::1'
Assert-True ($a.v6 -and $a.b[1] -eq 1 -and $a.b[2] -eq 13 -and $a.b[3] -eq 0xB8 -and $a.b[15] -eq 1 -and $a.b[4] -eq 0) 'Parse-Addr: IPv6 with ::'
$a = Parse-Addr '::ffff:1.2.3.4'
Assert-True ($a.v6 -and $a.b[10] -eq 255 -and $a.b[12] -eq 1 -and $a.b[15] -eq 4) 'Parse-Addr: IPv4-mapped IPv6'
$a = Parse-Addr '::1'
Assert-True ($a.v6 -and $a.b[15] -eq 1) 'Parse-Addr: loopback IPv6'
Assert-True ((Parse-Addr 'example.com') -eq $null) 'Parse-Addr: a name is not an address'
Assert-True ((Parse-Addr '1.2.3.999') -eq $null) 'Parse-Addr: out-of-range octet'
Assert-True ((Parse-Addr '1:2:3:4:5:6:7:8:9') -eq $null) 'Parse-Addr: nine groups'

# ── DNS wire format (no network) ──
$q = Dns-Query 'a.b.example' $true
$qhex = ($q | ForEach-Object { $_.ToString('X2') }) -join ''
Assert-True ($qhex -eq '24A10100000100000000000001610162076578616D706C6500001C0001') 'Dns-Query: AAAA wire format'
$q = Dns-Query 'a.b.example' $false
$qhex = ($q | ForEach-Object { $_.ToString('X2') }) -join ''
Assert-True ($qhex.EndsWith('0000010001')) 'Dns-Query: A wire format'
# a response built by hand: one question, CNAME skipped, an A record, then an AAAA record
$resp = [byte[]]@(0x24,0xA1, 0x81,0x80, 0,1, 0,3, 0,0, 0,0,
    2,0x61,0x62, 7,0x65,0x78,0x61,0x6D,0x70,0x6C,0x65, 0, 0,1, 0,1,
    0xC0,0x0C, 0,5, 0,1, 0,0,0,60, 0,2, 0xC0,0x0C,
    0xC0,0x0C, 0,1, 0,1, 0,0,0,60, 0,4, 203,0,113,9,
    0xC0,0x0C, 0,28, 0,1, 0,0,0,60, 0,16, 0x26,0x06,0x47,0x00,0,0,0,0,0,0,0,0,0,0,0x68,0x88)
$a = Dns-Answer $resp $false
Assert-True ($a -and -not $a.v6 -and $a.b[0] -eq 203 -and $a.b[1] -eq 0 -and $a.b[3] -eq 9) 'Dns-Answer: the A record behind a CNAME'
$a = Dns-Answer $resp $true
Assert-True ($a -and $a.v6 -and $a.b[0] -eq 0x26 -and $a.b[15] -eq 0x88) 'Dns-Answer: the AAAA record'
$resp[3] = 3
Assert-True ((Dns-Answer $resp $false) -eq $null) 'Dns-Answer refuses an error response'
$a = Resolve-Host '127.0.0.1' $false
Assert-True ($a -and $a.b[0] -eq 127) 'Resolve-Host answers a literal locally'
$a = Resolve-Host 'localhost' $true
Assert-True ($a -and $a.v6 -and $a.b[15] -eq 1) 'Resolve-Host answers localhost locally'
$a = Resolve-Host 'localhost' $false
Assert-True ($a -and -not $a.v6 -and $a.b[0] -eq 127 -and $a.b[3] -eq 1 -and $a.b[1] -eq 0 -and $a.b[2] -eq 0) 'Resolve-Host answers localhost with 127.0.0.1, byte for byte'
$a = Resolve-Host 'db.localhost' $false
Assert-True ($a -and -not $a.v6 -and $a.b[0] -eq 127 -and $a.b[3] -eq 1) 'Resolve-Host answers a .localhost name with 127.0.0.1'
Assert-True ((Resolve-Host '127.0.0.1' $true) -eq $null) 'an IPv4 literal has no AAAA'

if (-not $NoNetwork) {
    # ── plain HTTP/1.1 over the AFD socket ──
    $addr = @{ v6 = $false; b = [byte[]](1, 1, 1, 1) }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $s = Sock-Create $addr 80
    Assert-True ($s -ne $null) 'AFD endpoint connects to 1.1.1.1:80'
    $sw.Stop()
    Write-Host ("connect {0} ms" -f $sw.ElapsedMilliseconds)
    $req = U8 "GET / HTTP/1.1`r`nHost: one.one.one.one`r`nConnection: close`r`n`r`n"
    Assert-True (Sock-Send $s $req 0 $req.Length) 'send'
    $buf = New-Object 'byte[]' 65536
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $n = Sock-Recv $s $buf 0 $buf.Length (Timeout-Ticks 15)
    $sw.Stop()
    Assert-True ($n -gt 0) 'recv'
    Write-Host ("first read {0} bytes in {1} ms" -f $n, $sw.ElapsedMilliseconds)
    Write-Host ((S8 (Slice $buf 0 $n)).Substring(0, 60))
    $total = $n
    $n = 1
    while ($n -gt 0) { $n = Sock-Recv $s $buf 0 $buf.Length (Timeout-Ticks 15); $total += $n }
    Assert-True ($n -eq 0) 'orderly EOF reads as 0'
    Write-Host ("response {0} bytes" -f $total)
    Sock-Close $s

    # ── a receive that must time out leaves a dead socket, promptly ──
    # (a loopback listener that never answers: a public peer may just close)
    $lst = New-Object 'System.Net.Sockets.TcpListener' ([Net.IPAddress]::Loopback), 0
    $lst.Start()
    $lp = $lst.LocalEndpoint.Port
    $s = Sock-Create @{ v6 = $false; b = [byte[]](127, 0, 0, 1) } $lp
    Assert-True ($s -ne $null) 'AFD endpoint connects to the loopback listener'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $n = Sock-Recv $s $buf 0 $buf.Length (Timeout-Ticks 2)
    $sw.Stop()
    Sock-Close $s
    $lst.Stop()
    Assert-True ($n -eq -1) 'a 2 s receive on a silent peer returns -1'
    Assert-True ($sw.ElapsedMilliseconds -ge 1500 -and $sw.ElapsedMilliseconds -lt 8000) 'the timeout is honored'
    Write-Host ("timed out after {0} ms" -f $sw.ElapsedMilliseconds)

    # ── back-to-back requests on one socket (an inline completion must not leave a stale event) ──
    $s = Sock-Create $addr 80
    $req = U8 "GET / HTTP/1.1`r`nHost: one.one.one.one`r`n`r`n"
    $null = Sock-Send $s $req 0 20
    $null = Sock-Send $s $req 20 ($req.Length - 20)
    $n = Sock-Recv $s $buf 0 100 (Timeout-Ticks 15)
    # short reads while more data is queued: the driver completes them inline
    $n2 = Sock-Recv $s $buf 100 5 (Timeout-Ticks 15)
    $n3 = Sock-Recv $s $buf 105 10 (Timeout-Ticks 15)
    Sock-Close $s
    Assert-True ($n -gt 0 -and $n2 -eq 5 -and $n3 -eq 10) 'three receives in a row on one endpoint'

    # ── TLS 1.3 + DoH against the public resolvers ──
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $a6 = Resolve-Host 'www.microsoft.com' $true
    $t6 = $sw.ElapsedMilliseconds
    $a4 = Resolve-Host 'www.microsoft.com' $false
    Write-Host ("DoH: AAAA {0} ms, A {1} ms" -f $t6, ($sw.ElapsedMilliseconds - $t6))
    Assert-True ($a6 -and $a6.v6 -and $a6.b.Length -eq 16) 'DoH resolves an AAAA record'
    Assert-True ($a4 -and -not $a4.v6) 'DoH resolves an A record'
    Write-Host ('      AAAA ' + (($a6.b[0..15] | ForEach-Object { $_.ToString('X2') }) -join '') + '  A ' + ($a4.b[0..3] -join '.'))
    Assert-True ((Resolve-Host 'www.microsoft.com' $false) -eq $a4) 'a resolved name is remembered'
    $sw2 = [Diagnostics.Stopwatch]::StartNew()
    $null = Resolve-Host 'www.microsoft.com' $false
    Assert-True ($sw2.ElapsedMilliseconds -lt 50) 'the remembered answer costs nothing'

    # TLS 1.3 to a name with no AAAA: the fallback path to A
    $a4b = Resolve-Host 'one.one.one.one' $false
    Assert-True ($a4b -and -not $a4b.v6) 'DoH resolves one.one.one.one (the resolver itself, by name)'

    # ── TLS 1.3 + HTTP over it: a large body through many records ──
    $c = Conn-Open @{ v6 = $false; b = [byte[]](1, 1, 1, 1) } 443 $true 'one.one.one.one' (Timeout-Ticks 60)
    Assert-True ($c -ne $null) 'TLS 1.3 handshake with one.one.one.one'
    Write-Host ("      handshake {0} ms" -f $sw2.ElapsedMilliseconds)
    $rb = U8 "GET / HTTP/1.1`r`nHost: one.one.one.one`r`nConnection: close`r`n`r`n"
    Assert-True (Tls-Write $c $rb 0 $rb.Length) 'TLS write'
    $head = Http-ReadHead $c
    Assert-True ($head -ne $null) 'HTTP head over TLS'
    Write-Host ("      status {0}, content-length {1}" -f $head.status, $head.length)
    $body = New-Object 'byte[]' 1048576
    $bt = 0
    while ($true) {
        $n = Tls-Read $c $body $bt 1048576
        if ($n -le 0) { break }
        $bt += $n
    }
    Assert-True ($bt -gt 0) 'HTTP body over TLS'
    Write-Host ("      body {0} bytes" -f $bt)
    Conn-Close $c

    # ── the edge addresses over TLS: a name the edge serves, one it refuses ──
    # (the Cloudflare edge under two public names that are not the agent's listener: the edge
    # answers the handshake for the one it serves and aborts it for the other)
    $edge = Parse-Addr $script:edgeAddrText[0]
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $c = Conn-Open $edge 443 $true 'www.google.com' (Timeout-Ticks 20) $script:edgeConnectSec
    $sw.Stop()
    Assert-True ($c -eq $null) 'the edge aborts the handshake for a name it does not serve'
    Write-Host ("      a refused edge address: {0} ms ({1})" -f $sw.ElapsedMilliseconds, $script:dialErr)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $c = Conn-Open $edge 443 $true 'www.cloudflare.com' (Timeout-Ticks 20) $script:edgeConnectSec
    Assert-True ($c -ne $null) 'the edge takes the handshake for a name it serves'
    $u = Parse-Url 'wss://www.cloudflare.com/'
    $ok = Ws-Handshake $c $u ''
    $sw.Stop()
    Conn-Close $c
    Assert-True (-not $ok -and $script:dialErr -like 'HTTP *') ('a web page answers the upgrade with an error, not 101: ' + $script:dialErr)
    Write-Host ("      a served edge address, short of 101: {0} ms ({1})" -f $sw.ElapsedMilliseconds, $script:dialErr)

    # an address nobody answers (a documentation range nothing routes to): the connect limit
    # holds and the dial is a failure with no HTTP answer - nothing a name could be marked by
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $c = Conn-Open (Parse-Addr '192.0.2.1') 443 $true 'x' (Timeout-Ticks 20) 1
    $sw.Stop()
    Assert-True ($c -eq $null -and $script:dialStatus -lt 0 -and $script:dialErr -eq 'connect') ('an address nobody answers: no connection inside its limit (' + $sw.ElapsedMilliseconds + ' ms, ' + $script:dialErr + '), and no HTTP answer')
    Write-Host ("      an address nobody answers: {0} ms ({1})" -f $sw.ElapsedMilliseconds, $script:dialErr)

}

if (-not $NoLoopback) {
    # ── the key share is made before the connection ──
    # A server gives a silent client about ten seconds for its ClientHello and the share is
    # one curve multiplication, so Conn-Open makes it before it opens the socket. The order
    # is recorded by wrapping the two; the address has no listener, so nothing leaves the box.
    $realGenKey = ${function:Ec-GenKey}
    $realSockCreate = ${function:Sock-Create}
    $script:openOrder = @()
    function Ec-GenKey { $script:openOrder += 'key'; return (& $realGenKey) }
    function Sock-Create($addr, [int]$port, [int]$connectSec = 5) { $script:openOrder += 'socket'; return (& $realSockCreate $addr $port $connectSec) }
    try {
        $c = Conn-Open @{ v6 = $false; b = [byte[]](127, 0, 0, 6) } 443 $true 'x' (Timeout-Ticks 20) 1
        $seenSecure = ($script:openOrder -join ',')
        $script:openOrder = @()
        $c = Conn-Open @{ v6 = $false; b = [byte[]](127, 0, 0, 6) } 443 $false 'x' (Timeout-Ticks 20) 1
        $seenPlain = ($script:openOrder -join ',')
    } finally {
        Set-Item function:Ec-GenKey $realGenKey
        Set-Item function:Sock-Create $realSockCreate
    }
    Assert-True ($seenSecure -eq 'key,socket') ('a secure connection makes its key share BEFORE the socket is opened (' + $seenSecure + ')')
    Assert-True ($seenPlain -eq 'socket') ('a plain one makes none (' + $seenPlain + ')')
    $recorded = $script:openOrder.Count
    $c = Conn-Open @{ v6 = $false; b = [byte[]](127, 0, 0, 6) } 443 $true 'x' (Timeout-Ticks 20) 1
    Assert-True ($script:openOrder.Count -eq $recorded) 'the wrappers are removed again (nothing recorded by a later connection)'

    # ── WebSocket against the loopback peer the test starts (tests/wspeer.py) ──
    # The peer plays the server's side of a fixed conversation and reports what it saw.
    $dir = Split-Path -Parent $MyInvocation.MyCommand.Path
    $resFile = Join-Path ([IO.Path]::GetTempPath()) ('c2-ps-ws-' + [Guid]::NewGuid().ToString('N') + '.json')
    $peer = Start-LoopbackPeer (Join-Path $dir 'wspeer.py') $resFile @($resFile) 15
    $port = $peer.port
    Assert-True ($port -gt 0) "the loopback WebSocket peer is listening (port $port)"
    try {
        $w = Ws-Open "ws://127.0.0.1:$port/abc" "X-Device-Id: 11111111-2222-3333-4444-555555555555`r`n"
        Assert-True ($w -ne $null) 'WebSocket opening handshake'
        $c = $w.c
        $hello = U8 'hello'
        Assert-True (Ws-Send $c $hello 0 5 2) 'WebSocket send'
        $m = Ws-Read $c
        Assert-True ($m -ne $null -and (S8 $m) -eq 'hello!') 'fragmented message reassembled, the ping answered on the way'
        $m = Ws-Read $c
        Assert-True ($m -ne $null -and $m.Length -eq 70000 -and $m[69999] -eq [byte]((69999 * 7 + 3) % 251)) '70,000-byte message'
        Assert-True (Ws-Send $c $m 0 $m.Length 2) 'WebSocket send of a 64-bit-length frame'
        $m = Ws-Read $c
        Ws-Close $w
        Assert-True ($m -eq $null -and $c.err -eq 'closed') 'Close frame echoed, connection over'
        $null = $peer.proc.WaitForExit(15000)
        Assert-True ([IO.File]::Exists($resFile)) 'the peer wrote its report'
        $res = [IO.File]::ReadAllText($resFile) | ConvertFrom-Json
        $saw = @($res.errors) -join '; '
        Assert-True ($saw -eq '') ('the peer saw the conversation it expected: ' + $saw)
        $saw = 'method ' + $res.method + ' ' + $res.version + ', path ' + $res.path + ', device ' + $res.device + ', host ' + $res.host + ', origin ' + $res.origin + ', pong ' + $res.pong + ', echo ' + $res.m2len + ', close ' + $res.close
        Assert-True ($res.method -eq 'GET' -and $res.version -eq 'HTTP/1.1' -and $res.path -eq '/abc' -and $res.device -eq '11111111-2222-3333-4444-555555555555' -and $res.host -eq "127.0.0.1:$port" -and $res.origin -eq 'http://127.0.0.1') ('the upgrade carried the path, the identity header, Host and Origin: ' + $saw)
        Assert-True ($res.m1 -eq 'hello' -and $res.pong -eq '10:ping!' -and $res.m2same -and $res.close -eq '8:03e8') ('frames: ' + $saw)
    } finally {
        Stop-LoopbackPeer $peer
        Remove-Item $resFile -ErrorAction SilentlyContinue
    }

    # ── the dial order: a NAME goes through the edge addresses first, then the resolver ──
    # tests/dialpeer.py plays a content network's edge on five loopback addresses (the
    # agent's list, swapped for them here) and the listener behind it on 127.0.0.9. The
    # resolver is this test's stand-in: it records every ask and how many edge attempts the
    # peer had logged at that moment, then hands out the listener's address. And what marks a
    # name as not on the edge is checked here too: only a complete HTTP answer (anything but
    # 101) from EVERY address does; a dial that falls short of an answer - no connection, a
    # failed handshake, no reply - proves nothing and leaves the list to be tried again.
    # Everything runs on the loopback: plain ws:// throughout, except scenario 5.
    $script:dialLog = ''
    $script:askCount = 0
    $script:askEdge = -1
    $realResolve = ${function:Resolve-Host}
    function Read-DialLog {
        # the peer appends a line per event and holds the file only while it writes
        $text = ''
        for ($i = 0; $i -lt 50; $i++) {
            try { $text = [IO.File]::ReadAllText($script:dialLog); break } catch { Start-Sleep -Milliseconds 40 }
        }
        $out = @()
        foreach ($l in $text.Split([char]10)) {
            $l = $l.Trim()
            if ($l -eq '') { continue }
            try { $out += ($l | ConvertFrom-Json) } catch { }
        }
        # unwrapped: the callers pipe the events (a comma-wrapped array would arrive at
        # Where-Object as ONE object)
        return $out
    }
    # The addresses dialled so far, as the peer logged them (unwrapped - see Read-DialLog).
    function Get-EdgeDials { return @(Read-DialLog | Where-Object { $_.event -eq 'connect' -and $_.addr -ne '127.0.0.9' } | ForEach-Object { $_.addr }) }
    function Reset-DialState { $script:edgeHit = @{}; $script:edgeMiss = @{}; $script:askCount = 0; $script:askEdge = -1; $script:conLines = @(); $script:answerName = $true }
    $script:answerName = $true
    # The debug voice. 46-ws.ps1's dial lines are tagged (the built release flavor drops
    # them; the raw part dot-sourced here keeps them) - in this test the voice records.
    function Con([string]$line) { $script:conLines = $script:conLines + @($line) }
    # The stand-in for the agent's resolver - it replaces Resolve-Host from here on. An
    # address literal or a localhost name is still the agent's own local answer; a NAME is
    # an ask, answered with the listener's address.
    function Resolve-Host([string]$name, [bool]$aaaa) {
        if ((Parse-Addr $name) -or $name.ToLower() -eq 'localhost' -or $name.ToLower().EndsWith('.localhost')) { return (& $realResolve $name $aaaa) }
        $script:askCount = $script:askCount + 1
        $script:askEdge = @(Get-EdgeDials).Count
        # scenario 5 below turns this off: the resolver then answers nothing
        if (-not $script:answerName) { return $null }
        $b = New-Object 'byte[]' 16
        $b[0] = 127; $b[3] = 9
        return @{ v6 = $false; b = $b }
    }
    $ddir = Split-Path -Parent $MyInvocation.MyCommand.Path

    # 1. every address refuses, each in its own way - closed at once, a 404, closed after the
    #    request, a connection refused (127.0.0.6 has no listener), closed at once: the
    #    resolver is asked once, after the last of them, and the listener is dialled through
    #    it. Only one address gave a complete HTTP answer, so nothing is proved about the
    #    name: it is not marked, and the next dial tries every address again.
    $script:dialLog = Join-Path ([IO.Path]::GetTempPath()) ('c2-ps-dial-' + [Guid]::NewGuid().ToString('N') + '.jsonl')
    $peer = Start-LoopbackPeer (Join-Path $ddir 'dialpeer.py') $script:dialLog @('refuse', $script:dialLog) 15 '[dial: mixed refusals] '
    try {
        $port = $peer.port
        $script:edgeAddrText = @('127.0.0.1', '127.0.0.2', '127.0.0.3', '127.0.0.6', '127.0.0.5')
        Reset-DialState
        $w = Ws-Open "ws://Panel.Test:$port/edge?x=1" "X-Probe: a`r`n"
        Assert-True ($w -ne $null) 'five addresses refuse (one of them is not listening), then the resolver: the dial goes through'
        Ws-Close $w
        $dials = (Get-EdgeDials) -join ','
        Assert-True ($dials -eq '127.0.0.1,127.0.0.2,127.0.0.3,127.0.0.5') ('the addresses are dialled in order, each once (' + $dials + ')')
        Assert-True ($script:askCount -eq 1) 'the resolver is asked exactly once'
        Assert-True ($script:askEdge -eq 4) '... after every address had been tried (the peer had all four attempts logged when it was asked)'
        Assert-True (-not $script:edgeMiss.ContainsKey('panel.test')) 'a dial where an address fell short of an HTTP answer proves nothing about the name: it is not marked'
        # requests the peer read before answering or closing: the 404, the silent close
        # after the request, and the listener's (the two closed at once read nothing)
        $reqs = @(Read-DialLog | Where-Object { $_.event -eq 'request' })
        Assert-True ($reqs.Count -eq 3) ('every request the peer could read is logged (' + $reqs.Count + ')')
        foreach ($r in $reqs) {
            Assert-True ($r.first -eq 'GET /edge?x=1 HTTP/1.1' -and $r.host -eq "Panel.Test:$port" -and $r.upgrade -eq 'websocket' -and $r.version -eq '13' -and $r.probe -eq 'a') ('each dial carried the name, the path and the extra header line: ' + $r.addr + ' ' + $r.first + ' Host ' + $r.host)
        }
        Assert-True (@($reqs | Where-Object { $_.addr -eq '127.0.0.9' }).Count -eq 1) 'the listener address was dialled last - through the resolver'
        # the debug lines: one per address, in order, each with why it fell short
        $lines = $script:conLines
        $saw = $lines -join ' | '
        Assert-True ($lines.Count -eq 6 -and $lines[0].StartsWith('[dial] 127.0.0.1 refused: ') -and $lines[1] -eq '[dial] 127.0.0.2 refused: HTTP 404' -and $lines[2] -eq '[dial] 127.0.0.3 refused: no answer' -and $lines[3] -eq '[dial] 127.0.0.6 refused: connect' -and $lines[4].StartsWith('[dial] 127.0.0.5 refused: ') -and $lines[5] -eq '[dial] no edge address served the name - resolving it') ('the debug lines name every address and why it fell short: ' + $saw)
        # the same name again: every address is tried again
        $w = Ws-Open "ws://panel.test:$port/again" "X-Probe: b`r`n"
        Assert-True ($w -ne $null) 'the same name dials again'
        Ws-Close $w
        Assert-True (@(Get-EdgeDials).Count -eq 8) '... through every address again (nothing proved the edge does not serve the name)'
        Assert-True ($script:askCount -eq 2) '... and the resolver answers again'
    } finally {
        Stop-LoopbackPeer $peer
        Remove-Item $script:dialLog -ErrorAction SilentlyContinue
    }

    # 2. every address ANSWERS - a complete 404 from each: the edge was reached and does not
    #    serve the name. The name is marked, and the next dial goes straight to the resolver.
    $script:dialLog = Join-Path ([IO.Path]::GetTempPath()) ('c2-ps-dial-' + [Guid]::NewGuid().ToString('N') + '.jsonl')
    $peer = Start-LoopbackPeer (Join-Path $ddir 'dialpeer.py') $script:dialLog @('reject', $script:dialLog) 15 '[dial: every address answers] '
    try {
        $port = $peer.port
        $script:edgeAddrText = @('127.0.0.1', '127.0.0.2', '127.0.0.3', '127.0.0.4', '127.0.0.5')
        Reset-DialState
        $w = Ws-Open "ws://panel.test:$port/one" "X-Probe: c`r`n"
        Assert-True ($w -ne $null) 'five addresses answer 404, then the resolver: the dial goes through'
        Ws-Close $w
        $dials = (Get-EdgeDials) -join ','
        Assert-True ($dials -eq '127.0.0.1,127.0.0.2,127.0.0.3,127.0.0.4,127.0.0.5') ('the addresses are dialled in order, each once (' + $dials + ')')
        Assert-True ($script:askCount -eq 1 -and $script:askEdge -eq 5) 'the resolver is asked once, after every address'
        $answers = @(Read-DialLog | Where-Object { $_.event -eq 'answer' })
        Assert-True ($answers.Count -eq 6 -and @($answers | Where-Object { $_.status -eq 404 }).Count -eq 5 -and @($answers | Where-Object { $_.status -eq 101 }).Count -eq 1) ('five complete 404 answers, then the listener''s 101 (' + $answers.Count + ' answers)')
        $lines = $script:conLines
        Assert-True ($lines.Count -eq 6 -and @($lines | Where-Object { $_ -like '*refused: HTTP 404' }).Count -eq 5) ('the debug lines name five complete answers: ' + ($lines -join ' | '))
        Assert-True $script:edgeMiss.ContainsKey('panel.test') 'a complete answer other than 101 from EVERY address marks the name: the edge does not serve it'
        $w = Ws-Open "ws://panel.test:$port/two" "X-Probe: d`r`n"
        Assert-True ($w -ne $null) 'the same name dials again'
        Ws-Close $w
        Assert-True (@(Get-EdgeDials).Count -eq 5) '... without dialling the addresses again: every one of them answered for that name'
        Assert-True ($script:askCount -eq 2) '... straight through the resolver'
    } finally {
        Stop-LoopbackPeer $peer
        Remove-Item $script:dialLog -ErrorAction SilentlyContinue
    }

    # 3. four addresses answer, one falls short (a connection refused): not every address
    #    answered, so nothing is proved - the name is not marked and the next dial tries
    #    them all again.
    $script:dialLog = Join-Path ([IO.Path]::GetTempPath()) ('c2-ps-dial-' + [Guid]::NewGuid().ToString('N') + '.jsonl')
    $peer = Start-LoopbackPeer (Join-Path $ddir 'dialpeer.py') $script:dialLog @('reject', $script:dialLog) 15 '[dial: four answer, one falls short] '
    try {
        $port = $peer.port
        $script:edgeAddrText = @('127.0.0.1', '127.0.0.2', '127.0.0.3', '127.0.0.6', '127.0.0.4')
        Reset-DialState
        $w = Ws-Open "ws://panel.test:$port/one" "X-Probe: e`r`n"
        Assert-True ($w -ne $null) 'four addresses answer 404 and one connection is refused, then the resolver: the dial goes through'
        Ws-Close $w
        $dials = (Get-EdgeDials) -join ','
        Assert-True ($dials -eq '127.0.0.1,127.0.0.2,127.0.0.3,127.0.0.4') ('the four addresses that accept a connection were dialled in order (' + $dials + ')')
        Assert-True ($script:askCount -eq 1 -and $script:askEdge -eq 4) 'the resolver is asked once, after the last address'
        $lines = $script:conLines
        Assert-True ($lines.Count -eq 6 -and @($lines | Where-Object { $_ -eq '[dial] 127.0.0.6 refused: connect' }).Count -eq 1 -and @($lines | Where-Object { $_ -like '*refused: HTTP 404' }).Count -eq 4) ('the debug lines: four complete answers and one connection refused: ' + ($lines -join ' | '))
        Assert-True (-not $script:edgeMiss.ContainsKey('panel.test')) 'one address fell short of an answer: the name is not marked'
        $w = Ws-Open "ws://panel.test:$port/two" "X-Probe: f`r`n"
        Assert-True ($w -ne $null) 'the same name dials again'
        Ws-Close $w
        Assert-True (@(Get-EdgeDials).Count -eq 8) '... through every address again'
        Assert-True (-not $script:edgeMiss.ContainsKey('panel.test')) '... and is still not marked'
    } finally {
        Stop-LoopbackPeer $peer
        Remove-Item $script:dialLog -ErrorAction SilentlyContinue
    }

    # 4. no address can be reached at all (nothing listens on any of them): every dial falls
    #    short of an answer - the network may simply not be up yet. The name is not marked,
    #    and the next dial tries them all again. The peer cannot see a connection nobody
    #    accepts; the debug voice counts the attempts.
    $script:dialLog = Join-Path ([IO.Path]::GetTempPath()) ('c2-ps-dial-' + [Guid]::NewGuid().ToString('N') + '.jsonl')
    $peer = Start-LoopbackPeer (Join-Path $ddir 'dialpeer.py') $script:dialLog @('refuse', $script:dialLog) 15 '[dial: nothing reachable] '
    try {
        $port = $peer.port
        $script:edgeAddrText = @('127.0.0.6', '127.0.0.7', '127.0.0.8', '127.0.0.10', '127.0.0.11')
        Reset-DialState
        $w = Ws-Open "ws://panel.test:$port/one" "X-Probe: g`r`n"
        Assert-True ($w -ne $null) 'no address accepts a connection, then the resolver: the dial goes through'
        Ws-Close $w
        Assert-True ($script:askCount -eq 1 -and $script:askEdge -eq 0) 'the resolver is asked once'
        Assert-True (@($script:conLines | Where-Object { $_ -like '*refused: connect' }).Count -eq 5) 'five attempts, none reached an address'
        Assert-True (-not $script:edgeMiss.ContainsKey('panel.test')) 'no address answered: nothing is proved about the name, it is not marked'
        $w = Ws-Open "ws://panel.test:$port/two" "X-Probe: h`r`n"
        Assert-True ($w -ne $null) 'the same name dials again'
        Ws-Close $w
        Assert-True (@($script:conLines | Where-Object { $_ -like '*refused: connect' }).Count -eq 10) '... and every address is tried again (ten attempts in all)'
    } finally {
        Stop-LoopbackPeer $peer
        Remove-Item $script:dialLog -ErrorAction SilentlyContinue
    }

    # 5. the handshake fails: the agent speaks TLS to this plain peer, which is what an edge
    #    does to a wss:// name it does not serve. A failed handshake falls short of an HTTP
    #    answer like a refused connection does - the name is not marked, the addresses are
    #    tried again. (Each attempt costs the agent its ClientHello, so the list is short.)
    $script:dialLog = Join-Path ([IO.Path]::GetTempPath()) ('c2-ps-dial-' + [Guid]::NewGuid().ToString('N') + '.jsonl')
    $peer = Start-LoopbackPeer (Join-Path $ddir 'dialpeer.py') $script:dialLog @('reject', $script:dialLog) 15 '[dial: handshake fails] '
    try {
        $port = $peer.port
        $script:edgeAddrText = @('127.0.0.1', '127.0.0.2')
        Reset-DialState
        $script:answerName = $false                       # the stand-in resolver answers nothing
        $w = Ws-Open "wss://panel.test:$port/tls" "X-Probe: i`r`n"
        Assert-True ($w -eq $null) 'a failed handshake on every address, and a resolver with no answer: no dial'
        Assert-True (@(Read-DialLog | Where-Object { $_.event -eq 'not-http' }).Count -eq 2) 'each address saw a TLS record, not a request'
        Assert-True (@($script:conLines | Where-Object { $_ -like '*refused: eof' }).Count -eq 2) ('the debug lines name the failed handshake: ' + ($script:conLines -join ' | '))
        Assert-True (-not $script:edgeMiss.ContainsKey('panel.test')) 'a failed handshake is no answer: the name is not marked'
        $w = Ws-Open "wss://panel.test:$port/tls2" "X-Probe: j`r`n"
        Assert-True ($w -eq $null -and @(Read-DialLog | Where-Object { $_.event -eq 'not-http' }).Count -eq 4) 'the same name dials again: both addresses are tried again'
    } finally {
        Stop-LoopbackPeer $peer
        Remove-Item $script:dialLog -ErrorAction SilentlyContinue
    }

    # 6. the first address takes the dial: the resolver is never asked. The address is
    #    remembered: it leads the next dial wherever the list would put it, and when it
    #    stops taking dials the rest are tried and the resolver ends the ladder.
    $script:dialLog = Join-Path ([IO.Path]::GetTempPath()) ('c2-ps-dial-' + [Guid]::NewGuid().ToString('N') + '.jsonl')
    $peer = Start-LoopbackPeer (Join-Path $ddir 'dialpeer.py') $script:dialLog @('accept', $script:dialLog) 15 '[dial: accepted] '
    try {
        $port = $peer.port
        $script:edgeAddrText = @('127.0.0.1', '127.0.0.2', '127.0.0.3', '127.0.0.4', '127.0.0.5')
        Reset-DialState
        $w = Ws-Open "ws://panel.test:$port/first" "X-Probe: c`r`n"
        Assert-True ($w -ne $null) 'the first address takes the dial'
        Ws-Close $w
        $dials = (Get-EdgeDials) -join ','
        Assert-True ($dials -eq '127.0.0.1') ('one address was dialled (' + $dials + ')')
        Assert-True ($script:askCount -eq 0) 'the resolver is never asked when an address takes the dial'
        Assert-True ($script:edgeHit['panel.test'] -eq '127.0.0.1') 'the address that took the dial is remembered'
        Assert-True (-not $script:edgeMiss.ContainsKey('panel.test')) '... and the name is not one the edge answered for'
        $r = @(Read-DialLog | Where-Object { $_.event -eq 'request' })[0]
        Assert-True ($r.host -eq "panel.test:$port" -and $r.first -eq 'GET /first HTTP/1.1' -and $r.probe -eq 'c') ('the request carried the name, the path and the extra header line: ' + $r.first + ' Host ' + $r.host)
        Assert-True (($script:conLines -join ' | ') -eq '[dial] 127.0.0.1 took the dial') ('one debug line, the address that took the dial: ' + ($script:conLines -join ' | '))
        $script:edgeAddrText = @('127.0.0.2', '127.0.0.3', '127.0.0.1', '127.0.0.4', '127.0.0.5')
        $w = Ws-Open "ws://panel.test:$port/second" "X-Probe: d`r`n"
        Assert-True ($w -ne $null) 'the remembered address refuses this time: the rest are tried, then the resolver'
        Ws-Close $w
        $dials = (Get-EdgeDials) -join ','
        Assert-True ($dials -eq '127.0.0.1,127.0.0.1,127.0.0.2,127.0.0.3,127.0.0.4,127.0.0.5') ('the remembered address leads, then the list in order (' + $dials + ')')
        Assert-True ($script:askCount -eq 1 -and $script:askEdge -eq 6) 'the resolver is asked once, after the last address'
    } finally {
        Stop-LoopbackPeer $peer
        Remove-Item $script:dialLog -ErrorAction SilentlyContinue
    }

    # 7. an address literal and a localhost name: neither the addresses nor the resolver
    $script:dialLog = Join-Path ([IO.Path]::GetTempPath()) ('c2-ps-dial-' + [Guid]::NewGuid().ToString('N') + '.jsonl')
    $peer = Start-LoopbackPeer (Join-Path $ddir 'dialpeer.py') $script:dialLog @('accept', $script:dialLog) 15 '[dial: literal] '
    try {
        $port = $peer.port
        $script:edgeAddrText = @('127.0.0.1', '127.0.0.2', '127.0.0.3', '127.0.0.4', '127.0.0.5')
        Reset-DialState
        $w = Ws-Open "ws://127.0.0.9:$port/lit" "X-Probe: e`r`n"
        Assert-True ($w -ne $null) 'an address literal is dialled straight'
        Ws-Close $w
        $dials = @(Get-EdgeDials).Count
        Assert-True ($dials -eq 0 -and $script:askCount -eq 0) '... through neither the addresses nor the resolver'
        $w = Ws-Open "ws://localhost:$port/lh" "X-Probe: f`r`n"
        Assert-True ($w -ne $null) 'a localhost name is dialled straight to loopback'
        Ws-Close $w
        Assert-True ($script:askCount -eq 0 -and -not $script:edgeHit.ContainsKey('localhost')) '... through neither the addresses nor the resolver (nothing was remembered as an edge that took it)'
        $r = @(@(Read-DialLog | Where-Object { $_.event -eq 'request' }) | Where-Object { $_.host -eq "localhost:$port" })
        Assert-True ($r.Count -eq 1) ('the localhost dial carried its own Host line (localhost:' + $port + ')')
        foreach ($n in @('127.0.0.1', '::1', 'localhost', 'LOCALHOST', 'a.localhost')) {
            # Edge-Order returns its list comma-wrapped: assigned, it is the list itself
            $order = Edge-Order $n
            Assert-True ($order.Count -eq 0) ('Edge-Order names no address for ' + $n)
        }
        $order = Edge-Order 'panel.test'
        Assert-True (($order -join ',') -eq '127.0.0.1,127.0.0.2,127.0.0.3,127.0.0.4,127.0.0.5') ('Edge-Order names the list, in order, for a NAME (' + ($order -join ',') + ')')
    } finally {
        Stop-LoopbackPeer $peer
        Remove-Item $script:dialLog -ErrorAction SilentlyContinue
    }
}
Write-Host 'ALL NET CHECKS PASSED'
