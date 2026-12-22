# Screen probe: GetDisplays and GetScreenshot against what the operating system says
# through the managed APIs (the truth sources live in the TEST only), the wire format
# against a transliteration of the panel's own parsers, and the pieces a real screen cannot
# pin down on synthetic pixels: the JPEG encoder's layout (a rectangle read out of a
# top-down DIB at any offset) and the change detection (every rectangle the agent sends,
# drawn over the frame before it, must reproduce the frame it captured).
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-screen.ps1
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'lib.ps1')

$names = @('10-prelude.ps1', '20-kernel.ps1', '22-structs.ps1', '30-crypto.ps1', '50-identity.ps1', '60-fs.ps1', '65-screen.ps1', '80-dispatch.ps1')
Assert-PartsParse $names
# The dispatch's catch reports through the debug flavor's voice, a plain call in the source:
# give it one that prints, so a handler that throws says why.
function Dbg($step, $detail) { Write-Host ("     [dispatch] {0}: {1}" -f $step, $detail) }
foreach ($p in (Get-PartPaths $names)) { . $p }

function Assert-Eq($a, $b, [string]$what) { if ($a -ne $b) { throw "FAIL: $what ($a vs $b)" }; Write-Host "ok   $what"; $script:checks++ }
function Assert-True($cond, [string]$what) { if (-not $cond) { throw "FAIL: $what" }; Write-Host "ok   $what"; $script:checks++ }
$script:checks = 0

Assert-True (Init-Ntdll) 'Init-Ntdll (seed, exports, RWX scan, TEB stub, PEB)'
Init-Ntbind

# ── 0. the Win32 modules ──────────────────────────────────────────────────────────
# An export of a module the process already has, one of a module it has to load first, and
# a module no Windows has. A one-module list is written with the unary comma: a solo array
# inside @(...) unrolls.
Write-Host '== the Win32 modules'
$k32 = [Diagnostics.Process]::GetCurrentProcess().Modules | Where-Object { $_.ModuleName -ieq 'kernel32.dll' }
$fp = Scr-Find (,@('kernel32.dll', (Hash-Str 'kernel32.dll'))) (Hash-Str 'GlobalLock')
Assert-True ($fp -ne [IntPtr]::Zero) 'GlobalLock is found in kernel32'
$inside = ($fp.ToInt64() -ge $k32.BaseAddress.ToInt64() -and $fp.ToInt64() -lt ($k32.BaseAddress.ToInt64() + $k32.ModuleMemorySize))
Assert-True $inside 'at an address inside kernel32'
Assert-True ((Scr-Find (,@('kernel32.dll', (Hash-Str 'kernel32.dll'))) (Hash-Str 'NoSuchExportHere')) -eq [IntPtr]::Zero) 'an export a module does not have is zero'
$t = Scr-Table 'kernel32.dll' (Hash-Str 'kernel32.dll')
Assert-True ((Scr-Table 'kernel32.dll' (Hash-Str 'kernel32.dll')) -eq $t) 'a module''s table is built once'
# the imaging component itself is what the JPEG encoder brings in: until then it is a load
$wname = 'windowscodecs.dll'
$wasLoaded = ((Get-ModuleBaseFromPeb (Hash-Str $wname)) -ne [IntPtr]::Zero)
$t = Scr-Table $wname (Hash-Str $wname)
Assert-True ($null -ne $t -and $t.Count -gt 0) ('windowscodecs.dll has an export table of {0} names ({1})' -f $t.Count, $(if ($wasLoaded) { 'it was loaded already' } else { 'loaded by its DOS path' }))
if (-not $wasLoaded) { Assert-True ((Get-ModuleBaseFromPeb (Hash-Str $wname)) -ne [IntPtr]::Zero) 'the loader''s list names it now' }
$t = Scr-Table 'c2-no-such-module.dll' (Hash-Str 'c2-no-such-module.dll')
Assert-True ($null -eq $t) 'a module this Windows does not have: no table'
Assert-True ($script:scrTables.ContainsKey('c2-no-such-module.dll')) 'and that is remembered (it is not looked for again)'
Assert-True ((Scr-Find @(@('c2-no-such-module.dll', (Hash-Str 'c2-no-such-module.dll')), @('kernel32.dll', (Hash-Str 'kernel32.dll'))) (Hash-Str 'GlobalUnlock')) -ne [IntPtr]::Zero) 'the entry point comes from the next module of the list'

Assert-True (Init-Screen) 'Init-Screen (DPI awareness, COM, the Win32 and COM exports)'
Assert-True (Init-Screen) 'Init-Screen again is the same answer (bound once)'

# ── the wire, as the panel builds and reads it ─────────────────────────────────────
# GetScreenshot's payload (AgentWire.BuildGetScreenshot): [displayIndex u32][quality u32][full u32].
function ShotCommand([uint32]$index, [uint32]$quality, [uint32]$full, [uint32]$corrId) {
    $r = New-Object 'byte[]' 17
    $r[0] = 9
    CopyBytes ([BitConverter]::GetBytes([uint32]$corrId)) 0 $r 1 4
    CopyBytes ([BitConverter]::GetBytes([uint32]$index)) 0 $r 5 4
    CopyBytes ([BitConverter]::GetBytes([uint32]$quality)) 0 $r 9 4
    CopyBytes ([BitConverter]::GetBytes([uint32]$full)) 0 $r 13 4
    return ,$r
}
# A GetDisplays command with no payload.
function DisplaysCommand([uint32]$corrId) {
    $r = New-Object 'byte[]' 5
    $r[0] = 8
    CopyBytes ([BitConverter]::GetBytes([uint32]$corrId)) 0 $r 1 4
    return ,$r
}
# One command through the agent's own dispatch: the reply frame [status][corrId][body].
function Agent-Reply([byte[]]$command) { return ,(DispatchCommand $command) }
# The panel's view of a reply frame, its correlation id stripped: [status][body].
function Panel-View([byte[]]$frame) {
    $r = New-Object 'byte[]' ($frame.Length - 4)
    CopyBytes $frame 0 $r 0 4
    if ($frame.Length -gt 8) { CopyBytes $frame 8 $r 4 ($frame.Length - 8) }
    return ,$r
}
# The panel's display reader, transliterated from ScreenService.ParseDisplays: 17 bytes a
# display - left i32, top i32, width u32, height u32, primary u8.
function Parse-Displays([byte[]]$r) {
    $status = [BitConverter]::ToUInt32($r, 0)
    if ($status -ne 0) { return @() }
    $count = [BitConverter]::ToUInt32($r, 4)
    $list = New-Object 'System.Collections.ArrayList'
    $o = 8
    for ($i = 0; $i -lt $count; $i++) {
        $left = [int64][BitConverter]::ToUInt32($r, $o)
        if ($left -ge 2147483648) { $left = $left - 4294967296 }
        $top = [int64][BitConverter]::ToUInt32($r, ($o + 4))
        if ($top -ge 2147483648) { $top = $top - 4294967296 }
        $null = $list.Add(@{ Left = [int]$left; Top = [int]$top; Width = [BitConverter]::ToUInt32($r, ($o + 8)); Height = [BitConverter]::ToUInt32($r, ($o + 12)); Primary = ($r[($o + 16)] -ne 0) })
        $o += 17
    }
    return ,$list
}
# The panel's screenshot reader, transliterated from ScreenService.ParseScreenshot: the
# sections of a reply as @{ X; Y; Jpg }.
function Parse-Shot([byte[]]$r) {
    $list = New-Object 'System.Collections.ArrayList'
    if ($r.Length -lt 8) { throw 'a screenshot reply shorter than its head' }
    $count = [BitConverter]::ToUInt32($r, 4)
    $o = 8
    for ($i = 0; $i -lt $count; $i++) {
        if (($o + 12) -gt $r.Length) { throw 'a section header runs past the reply' }
        $x = [BitConverter]::ToUInt32($r, $o)
        $y = [BitConverter]::ToUInt32($r, ($o + 4))
        $len = [BitConverter]::ToUInt32($r, ($o + 8))
        $o += 12
        if (($o + $len) -gt $r.Length) { throw 'a section runs past the reply' }
        $jpg = New-Object 'byte[]' $len
        CopyBytes $r $o $jpg 0 $len
        $o += $len
        $null = $list.Add(@{ X = $x; Y = $y; Jpg = $jpg })
    }
    if ($o -ne $r.Length) { throw 'trailing bytes after the last section' }
    return ,$list
}

# ── truth and decoders (the test's own, none of it the agent's) ─────────────────────
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms
# A JPEG as a bitmap. The stream stays open for as long as the bitmap lives (GDI+ reads it lazily).
function Decode-Jpeg([byte[]]$jpg) {
    $ms = New-Object System.IO.MemoryStream (,[byte[]]$jpg)
    $bmp = New-Object System.Drawing.Bitmap $ms
    return @{ Bitmap = $bmp; Stream = $ms }
}
function Pixel-At($img, [int]$x, [int]$y) {
    $c = $img.Bitmap.GetPixel($x, $y)
    return @([int]$c.R, [int]$c.G, [int]$c.B)
}
# The mean absolute difference of two same-sized bitmaps, per channel, over a grid of samples.
function Mean-Diff($a, $b, [int]$steps) {
    $w = $a.Bitmap.Width
    $h = $a.Bitmap.Height
    if ($b.Bitmap.Width -ne $w -or $b.Bitmap.Height -ne $h) { return 999 }
    $sum = @(0, 0, 0)
    $n = 0
    for ($sy = 0; $sy -lt $steps; $sy++) {
        for ($sx = 0; $sx -lt $steps; $sx++) {
            $x = [int][Math]::Floor((($sx + 0.5) * $w) / $steps)
            $y = [int][Math]::Floor((($sy + 0.5) * $h) / $steps)
            $ca = $a.Bitmap.GetPixel($x, $y)
            $cb = $b.Bitmap.GetPixel($x, $y)
            $sum[0] += [Math]::Abs(([int]$ca.R) - ([int]$cb.R))
            $sum[1] += [Math]::Abs(([int]$ca.G) - ([int]$cb.G))
            $sum[2] += [Math]::Abs(([int]$ca.B) - ([int]$cb.B))
            $n++
        }
    }
    return @([Math]::Floor($sum[0] / $n), [Math]::Floor($sum[1] / $n), [Math]::Floor($sum[2] / $n))
}
function Close-Img($img) { $img.Bitmap.Dispose(); if ($img.Stream) { $img.Stream.Dispose() } }

# ── 1. the displays ────────────────────────────────────────────────────────────────
Write-Host '== the displays'
$truth = @([System.Windows.Forms.Screen]::AllScreens)
$frame = Agent-Reply (DisplaysCommand 11)
Assert-Eq ([BitConverter]::ToUInt32($frame, 4)) 11 '0x08 echoes the correlation id'
$reply = Panel-View $frame
$status = [BitConverter]::ToUInt32($reply, 0)
if ($truth.Count -eq 0) {
    Assert-Eq $status 1 'no active display: GetDisplays answers status 1'
}
else {
    Assert-Eq $status 0 'GetDisplays answers status 0'
    $mine = Parse-Displays $reply
    Assert-Eq $mine.Count $truth.Count 'as many displays as the operating system reports'
    Assert-Eq (($reply.Length - 8) % 17) 0 'every display is exactly 17 bytes'
    $primaries = 0
    foreach ($d in $mine) {
        $hit = $false
        foreach ($t in $truth) {
            if ($t.Bounds.Width -eq $d.Width -and $t.Bounds.Height -eq $d.Height -and $t.Bounds.Left -eq $d.Left -and $t.Bounds.Top -eq $d.Top) { $hit = $true }
        }
        Assert-True $hit ('display {0}x{1} @ {2},{3} is one of them' -f $d.Width, $d.Height, $d.Left, $d.Top)
        if ($d.Primary) { $primaries++ }
    }
    Assert-Eq $primaries 1 'exactly one display is primary'
}

# ── 2. the JPEG encoder on synthetic pixels ────────────────────────────────────────
# A top-down 24-bpp frame in unmanaged memory, $stride bytes a row, holding a pattern whose
# every block has a known place: the frame in quarters red / green / blue / white, a black
# cross one pixel wide down the middle, a dark column (1, 2, 3) two pixels wide at x = 7,
# and a dark square (4, 5, 6) at (75..76, 35..36) - so that neither a channel order, nor a
# row offset by one byte, nor a rectangle read at the wrong place can pass.
Write-Host '== the JPEG encoder'
function New-Pattern([int]$w, [int]$h, [int]$stride) {
    $p = MemAlloc ($stride * $h)
    for ($y = 0; $y -lt $h; $y++) {
        $row = New-Object 'byte[]' ($w * 3)
        $x = 0
        while ($x -lt $w) {
            $r = 0; $g = 0; $b = 0
            if ($y -lt [int][Math]::Floor($h / 2)) { if ($x -lt [int][Math]::Floor($w / 2)) { $r = 255 } else { $g = 255 } }
            else { if ($x -lt [int][Math]::Floor($w / 2)) { $b = 255 } else { $r = 255; $g = 255; $b = 255 } }
            if ($y -eq [int][Math]::Floor($h / 2) -or $x -eq [int][Math]::Floor($w / 2)) { $r = 0; $g = 0; $b = 0 }
            if ($x -eq 7 -or $x -eq 8) { $r = 1; $g = 2; $b = 3 }
            if (($x -eq 75 -or $x -eq 76) -and ($y -eq 35 -or $y -eq 36)) { $r = 4; $g = 5; $b = 6 }
            $row[($x * 3)] = [byte]$b
            $row[($x * 3 + 1)] = [byte]$g
            $row[($x * 3 + 2)] = [byte]$r
            $x++
        }
        MemWrBytes $p ($y * $stride) $row
    }
    return $p
}
function Assert-Color($img, [int]$x, [int]$y, [int[]]$want, [int]$tol, [string]$what) {
    $got = Pixel-At $img $x $y
    $ok = ([Math]::Abs($got[0] - $want[0]) -le $tol -and [Math]::Abs($got[1] - $want[1]) -le $tol -and [Math]::Abs($got[2] - $want[2]) -le $tol)
    if (-not $ok) { throw ("FAIL: {0} - at {1},{2} got {3},{4},{5}" -f $what, $x, $y, $got[0], $got[1], $got[2]) }
    Write-Host "ok   $what"
    $script:checks++
}
$w = 200; $h = 100; $stride = 600
$pat = New-Pattern $w $h $stride
$jpg = Screen-Jpeg $pat $stride 0 0 $w $h 90
Assert-True ($null -ne $jpg -and $jpg.Length -gt 100) ('a whole frame encodes ({0} bytes)' -f $jpg.Length)
Assert-Eq ('{0:x2}{1:x2}{2:x2}' -f $jpg[0], $jpg[1], $jpg[2]) 'ffd8ff' 'the JPEG starts with SOI and a marker'
Assert-Eq ('{0:x2}{1:x2}' -f $jpg[($jpg.Length - 2)], $jpg[($jpg.Length - 1)]) 'ffd9' 'the JPEG ends with EOI'
$img = Decode-Jpeg $jpg
Assert-Eq ($img.Bitmap.Width.ToString() + 'x' + $img.Bitmap.Height) '200x100' 'the decoded size is the frame''s'
Assert-Color $img 40 20 @(255, 0, 0) 6 'top left quarter is red (the channel order is BGR in memory)'
Assert-Color $img 160 20 @(0, 255, 0) 6 'top right quarter is green'
Assert-Color $img 40 80 @(0, 0, 255) 6 'bottom left quarter is blue'
Assert-Color $img 160 80 @(255, 255, 255) 6 'bottom right quarter is white'
# the cross is one pixel wide between saturated colors: JPEG's chroma is half resolution and
# bleeds across the line, so the line is asserted on its brightness (luma), and the pixels
# three rows or columns away on each color
function Luma-At($img, [int]$x, [int]$y) {
    $c = $img.Bitmap.GetPixel($x, $y)
    return [int][Math]::Floor(([double]$c.R * 0.3) + ([double]$c.G * 0.6) + ([double]$c.B * 0.1))
}
Assert-True ((Luma-At $img 100 20) -le 45) ('the cross''s vertical line is at x = 100 (luma {0})' -f (Luma-At $img 100 20))
Assert-True ((Luma-At $img 97 20) -ge 50 -and (Pixel-At $img 97 20)[0] -ge 200) 'three pixels left of it is red'
Assert-True ((Luma-At $img 103 20) -ge 120) 'three pixels right of it is green'
Assert-True ((Luma-At $img 40 50) -le 40) ('the cross''s horizontal line is at y = 50 (luma {0})' -f (Luma-At $img 40 50))
Assert-True ((Pixel-At $img 40 47)[0] -ge 200) 'three rows above it is red'
Assert-True ((Pixel-At $img 40 53)[2] -ge 200) 'three rows below it is blue'
$script:checks += 3
# two dark pixels in a row on a bright field are lifted by the encoder's ringing: what the
# column proves is where it is and that only the red field bleeds into it (a channel swapped
# in memory would light its green or its blue)
$col = Pixel-At $img 7 20
Assert-True ($col[1] -le 40 -and $col[2] -le 40 -and $col[0] -le 170) ('the dark column sits at x = 7 (no channel shifted: {0},{1},{2})' -f $col[0], $col[1], $col[2])
$col = Pixel-At $img 8 20
Assert-True ($col[1] -le 40 -and $col[2] -le 40 -and $col[0] -le 170) 'and covers x = 8'
$side = Pixel-At $img 10 20
Assert-True ($side[0] -ge 200 -and $side[1] -le 40) 'two pixels right of it is the red field again'
$side = Pixel-At $img 5 20
Assert-True ($side[0] -ge 200 -and $side[1] -le 40) 'and two pixels left of it'
Close-Img $img
# a rectangle out of the middle, at an odd offset, with the rows still $stride apart
$jpg = Screen-Jpeg $pat $stride 71 33 51 37 90
$img = Decode-Jpeg $jpg
Assert-Eq ($img.Bitmap.Width.ToString() + 'x' + $img.Bitmap.Height) '51x37' 'the rectangle encodes at its own size'
# the rectangle starts at (71, 33): its local (4, 2) is the dark square at (75, 35), in the
# red quarter; the red field is two rows above it and three columns left of it
$sq = Pixel-At $img 4 2
Assert-True ($sq[0] -le 170 -and $sq[1] -le 40 -and $sq[2] -le 40) ('the dark square is at the rectangle''s (4, 2) - it starts at x = 71, y = 33 ({0},{1},{2})' -f $sq[0], $sq[1], $sq[2])
$near = Pixel-At $img 4 0
Assert-True ($near[0] -ge 200 -and $near[1] -le 40) 'the rectangle''s (4, 0) is the red field'
$near = Pixel-At $img 1 2
Assert-True ($near[0] -ge 200 -and $near[1] -le 40) 'and so is its (1, 2)'
Assert-True ((Luma-At $img 29 0) -le 45) ('the cross runs through it at its own x (local 29: luma {0})' -f (Luma-At $img 29 0))
Assert-True ((Luma-At $img 50 17) -le 110) 'and at its own y (local 17)'
Assert-Color $img 50 14 @(0, 255, 0) 10 'above that line the rectangle holds the green quarter'
Assert-Color $img 50 20 @(255, 255, 255) 10 'and below it the white one'
Close-Img $img
# the quality is honored
$lo = (Screen-Jpeg $pat $stride 0 0 $w $h 15).Length
$hi = (Screen-Jpeg $pat $stride 0 0 $w $h 98).Length
Assert-True ($hi -gt $lo) ('quality is honored: q98 gives {0} bytes, q15 gives {1}' -f $hi, $lo)
# rows that are padded to four bytes (201 pixels are 603 bytes: a stride of 604)
$pad = New-Pattern 201 60 604
$jpg = Screen-Jpeg $pad 604 0 0 201 60 90
$img = Decode-Jpeg $jpg
Assert-Eq ($img.Bitmap.Width.ToString() + 'x' + $img.Bitmap.Height) '201x60' 'an odd width (padded rows) encodes at its own size'
$col = Pixel-At $img 7 10
Assert-True ($col[0] -le 170 -and $col[1] -le 40 -and $col[2] -le 40) 'the padded frame keeps its columns'
Assert-True ((Pixel-At $img 10 10)[0] -ge 200) 'and its red field beside them'
Assert-Color $img 190 50 @(255, 255, 255) 8 'and its lower right corner'
Close-Img $img
MemFree $pad
MemFree $pat

# ── 3. what changed ────────────────────────────────────────────────────────────────
# Two frames of the same pattern; $dirty marks tiles (column, band) whose pixels then
# differ. The test of a diff is the one that matters to the panel: every rectangle drawn
# over the frame before must leave exactly the frame captured - byte for byte, padding
# included - and nothing may be sent that holds no changed pixel.
Write-Host '== what changed'
$g = New-Object 'System.Random' 20261212
$sha = [System.Security.Cryptography.SHA256]::Create()
function Hash-Of([byte[]]$b) { return [BitConverter]::ToString($sha.ComputeHash($b)) }
# The frame before a diff: a row's colors out of its row index and each pixel's place, one
# row pattern per residue of the row index modulo 16 (so nothing has to be built pixel by
# pixel for a display-sized frame).
function Base-Row([int]$w, [int]$t) {
    $row = New-Object 'byte[]' ($w * 3)
    $x = 0
    while ($x -lt $w) {
        $c = (($t * 17) + ($x * 3)) % 251
        $row[($x * 3)] = [byte]$c
        $row[($x * 3 + 1)] = [byte](250 - $c)
        $row[($x * 3 + 2)] = [byte](($c + 100) % 251)
        $x++
    }
    return ,$row
}
# Two frames off that base, $tiles (column * 100 + band) of the second overwritten, through
# Screen-Diff. The test of the rectangles is the one that matters to the panel: every one of
# them drawn over the frame before must leave exactly the frame captured - byte for byte,
# padding included - and none may hold nothing that changed. With $quick the frames are only
# diffed and timed (the pixel walk would take minutes on a display-sized frame).
function Test-Diff([int]$w, [int]$h, [int[]]$tiles, [string]$what, [switch]$Quick, $extra = @(), [switch]$Pad) {
    $stride = (($w * 3) + 3) -band -4
    $rowBytes = $w * 3
    $size = $stride * $h
    $patterns = New-Object 'System.Collections.ArrayList'
    for ($t = 0; $t -lt 16; $t++) { $null = $patterns.Add((Base-Row $w $t)) }
    # The managed twins are filled by copies made IN PLACE: on 2.0 a function call
    # costs by the size of the array handed to it - a display-sized frame is close to
    # a second a call, twice a row.
    $prev = MemAlloc $size
    $cur = MemAlloc $size
    $mPrev = New-Object 'byte[]' $size
    $mCur = New-Object 'byte[]' $size
    for ($y = 0; $y -lt $h; $y++) {
        $row = $patterns[($y % 16)]
        MemWrBytes $prev ($y * $stride) $row
        MemWrBytes $cur ($y * $stride) $row
        [Array]::Copy($row, 0, $mPrev, ($y * $stride), $rowBytes)
        [Array]::Copy($row, 0, $mCur, ($y * $stride), $rowBytes)
    }
    foreach ($t in $tiles) {
        $c0 = [int][Math]::Floor($t / 100)
        $b0 = $t % 100
        $x0 = $c0 * 64
        $y0 = $b0 * 64
        $tw = 64
        if (($x0 + $tw) -gt $w) { $tw = $w - $x0 }
        $th = 64
        if (($y0 + $th) -gt $h) { $th = $h - $y0 }
        # the tile's rows in another color - every row but its last, so that a run may be
        # shorter than its rectangle, never longer
        $patch = New-Object 'byte[]' ($tw * 3)
        for ($px = 0; $px -lt $tw; $px++) { $patch[($px * 3)] = [byte](($t * 13) % 200); $patch[($px * 3 + 1)] = [byte](200 - $px); $patch[($px * 3 + 2)] = [byte](($c0 + $px) % 251) }
        for ($py = $y0; $py -lt ($y0 + $th); $py++) {
            if ((($py - $y0) % 64) -eq 63) { continue }
            MemWrBytes $cur (($py * $stride) + ($x0 * 3)) $patch
            [Array]::Copy($patch, 0, $mCur, (($py * $stride) + ($x0 * 3)), ($tw * 3))
        }
    }
    foreach ($e in $extra) {
        $x0 = [int]$e.c * 64
        $tw = 64
        if (($x0 + $tw) -gt $w) { $tw = $w - $x0 }
        $patch = New-Object 'byte[]' ($tw * 3)
        for ($px = 0; $px -lt $tw; $px++) { $patch[($px * 3)] = [byte](7 + $px); $patch[($px * 3 + 1)] = [byte](150 - $px); $patch[($px * 3 + 2)] = [byte](($px + 60) % 251) }
        for ($py = ([int]$e.b * 64) + [int]$e.from; $py -le (([int]$e.b * 64) + [int]$e.to); $py++) {
            MemWrBytes $cur (($py * $stride) + ($x0 * 3)) $patch
            [Array]::Copy($patch, 0, $mCur, (($py * $stride) + ($x0 * 3)), ($tw * 3))
        }
    }
    if ($Pad) {
        # bytes between a row's end and its stride: not pixels, so no tile however they differ
        MemWr8 $cur ([int]((5 * $stride) + $rowBytes)) 255
        MemWr8 $cur ([int]((5 * $stride) + $rowBytes + 1)) 255
        MemWr8 $cur ([int]((40 * $stride) + $rowBytes + 2)) 255
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $rects = Screen-Diff $cur $prev $w $stride $h
    $ms = $sw.ElapsedMilliseconds
    if ($Quick) {
        Write-Host ("ok   {0}: {1} rectangle(s), {2} ms" -f $what, $rects.Count, $ms)
        $script:checks++
        MemFree $prev
        MemFree $cur
        return $ms
    }
    # draw: the rectangles over the frame before, in a managed copy - then it must be $cur
    $canvas = [byte[]]$mPrev.Clone()
    $sent = 0
    foreach ($r in $rects) {
        if ($r.x -lt 0 -or $r.y -lt 0 -or $r.w -le 0 -or $r.h -le 0 -or ($r.x + $r.w) -gt $w -or ($r.y + $r.h) -gt $h) { throw ("FAIL: {0} - a rectangle outside the display: {1}" -f $what, ($r | Out-String)) }
        $changed = 0
        for ($py = $r.y; $py -lt ($r.y + $r.h); $py++) {
            $o = ($py * $stride) + ($r.x * 3)
            $n = $r.w * 3
            [Array]::Copy($mCur, $o, $canvas, $o, $n)
            $cx = 0
            while ($cx -lt $n) { if ($mCur[($o + $cx)] -ne $mPrev[($o + $cx)]) { $changed++ }; $cx++ }
            $sent += $n
        }
        if ($changed -eq 0) { throw ("FAIL: {0} - a rectangle holds no changed pixel: {1}" -f $what, ($r | Out-String)) }
    }
    $same = ((Hash-Of $canvas) -ceq (Hash-Of $mCur))
    $all = ((Hash-Of $mCur) -cne (Hash-Of $mPrev))
    MemFree $prev
    MemFree $cur
    if ($tiles.Length -eq 0 -and $extra.Count -eq 0) {
        Assert-Eq $rects.Count 0 ($what + ': nothing that is a pixel changed, nothing is sent')
    }
    else {
        Assert-True $all ($what + ': the frames differ')
        Assert-True $same ($what + ': the rectangles drawn over the old frame reproduce the new one')
        Write-Host ("     {0}: {1} rectangle(s) for {2} tile(s), {3} of {4} bytes sent, {5} ms" -f $what, $rects.Count, $tiles.Length, $sent, $size, $ms)
    }
    return $ms
}
Test-Diff 300 150 @() 'a still frame' | Out-Null
Test-Diff 300 150 @(101) 'one tile' | Out-Null
Test-Diff 300 150 @(101, 201, 301) 'one tile in each band, same column' | Out-Null
Test-Diff 520 200 @(0, 100, 200, 300) 'the first tile column of every band' | Out-Null
# a tile is column * 100 + band. A window of tiles: columns 2..5, bands 0..2 (4 of the 9
# columns, three of the four bands)
$win = @()
for ($b = 0; $b -lt 3; $b++) { for ($c = 2; $c -le 5; $c++) { $win += ($c * 100 + $b) } }
$ms = Test-Diff 520 200 $win 'a window of tiles'
Assert-True ($ms -lt 4000) ('a window of tiles is diffed in bounded time ({0} ms)' -f $ms)
Test-Diff 520 200 @(0, 100, 800, 801) 'a run at each edge' | Out-Null
Test-Diff 520 200 @(800, 803) 'the last tile column, in a full band and in the short one' | Out-Null
# runs that change shape down a band (the guess of the row above is wrong every band)
$tri = @()
for ($b = 0; $b -lt 2; $b++) { for ($c = 0; $c -lt 9; $c++) { if ($c -le ($b + 3)) { $tri += ($c * 100 + $b) } } }
Test-Diff 520 200 $tri 'a staircase of runs' | Out-Null
# a run that splits and rejoins: two tiles with a clean one between them, then one
Test-Diff 520 200 @(300, 500, 401, 401) 'a run that splits' | Out-Null
# $extra marks rows of one tile column (from..to, counted inside the tile's band). Runs that
# change shape INSIDE a band - the guess of the row above fails and the row is scanned again
# from its first byte: in band 0 column 5 holds rows 0..29 and column 2 rows 20..62, so the
# change at row 20 lies left of where the band's first row differs
Test-Diff 520 200 @() 'runs that change shape inside a band' -extra @(@{ c = 5; b = 0; from = 0; to = 29 }, @{ c = 2; b = 0; from = 20; to = 62 }) | Out-Null
# three shapes in a band: a run that starts left of the first one, one that ends before it does
Test-Diff 520 200 @() 'a second run left of the first' -extra @(@{ c = 7; b = 1; from = 0; to = 62 }, @{ c = 1; b = 1; from = 10; to = 50 }, @{ c = 4; b = 1; from = 30; to = 62 }) | Out-Null
# single pixel rows a few rows apart, down one column of tiles
$flecks = @()
for ($r = 0; $r -lt 8; $r++) { $flecks += @{ c = 6; b = 2; from = ($r * 7) + 1; to = ($r * 7) + 1 } }
Test-Diff 520 200 @() 'flecks a few rows apart' -extra $flecks | Out-Null
# 519 pixels are 1557 bytes: three bytes of padding a row
Test-Diff 519 64 @() 'a difference in the row padding alone is no tile' -Pad | Out-Null
# scattered tiles, a seeded draw (the frame holds 36)
$scat = @()
while ($scat.Length -lt 30) { $t = ($g.Next(0, 9) * 100) + $g.Next(0, 4); if ($scat -notcontains $t) { $scat += $t } }
$ms = Test-Diff 520 200 $scat 'thirty scattered tiles'
Assert-True ($ms -lt 8000) ('thirty scattered tiles are diffed in bounded time ({0} ms)' -f $ms)
$allt = @()
for ($b = 0; $b -lt 4; $b++) { for ($c = 0; $c -lt 9; $c++) { $allt += ($c * 100 + $b) } }
Test-Diff 520 200 $allt 'every tile' | Out-Null
# a frame with no padding-free rows and a single differing byte in one tile
Test-Diff 521 137 @(802) 'an odd width and height' | Out-Null
# display-sized frames: the two cases a stream lives on, timed only
$msStill = Test-Diff 2560 1440 @() 'a still 2560x1440 frame' -Quick
Assert-True ($msStill -lt 3000) ('a still display-sized frame costs one compare ({0} ms)' -f $msStill)
$big = @()
for ($b = 3; $b -le 13; $b++) { for ($c = 10; $c -le 29; $c++) { $big += ($c * 100 + $b) } }
$msWin = Test-Diff 2560 1440 $big 'a 1280-wide window on a 2560x1440 frame' -Quick
Assert-True ($msWin -lt 6000) ('a window on a display-sized frame is diffed in bounded time ({0} ms)' -f $msWin)

# ── 4. the screen through the dispatch ─────────────────────────────────────────────
Write-Host '== the screen'
$short = New-Object 'byte[]' 14
$short[0] = 9
CopyBytes ([BitConverter]::GetBytes([uint32]5)) 0 $short 1 4
CopyBytes ([BitConverter]::GetBytes([uint32]0)) 0 $short 5 4
CopyBytes ([BitConverter]::GetBytes([uint32]75)) 0 $short 9 4
$r = Panel-View (Agent-Reply $short)
Assert-Eq ([BitConverter]::ToUInt32($r, 0)) 1 'a request without its three words is refused'
Assert-Eq ([BitConverter]::ToUInt32($r, 4)) 66 'with cause 66 (PIA''s Command_Invalid)'
$r = Panel-View (Agent-Reply (ShotCommand 4000000000 75 1 3))
Assert-Eq ([BitConverter]::ToUInt32($r, 0)) 1 'a display index past the list is refused'
Assert-Eq ([BitConverter]::ToUInt32($r, 4)) 66 'with cause 66'
if ($truth.Count -eq 0) {
    $r = Panel-View (Agent-Reply (ShotCommand 0 75 1 3))
    Assert-Eq ([BitConverter]::ToUInt32($r, 0)) 1 'no active display: GetScreenshot answers status 1'
}
else {
    # asked before any display list exists: the list is taken on the spot (PIA keeps its list
    # the same way), and the capture states survive the list being taken again
    $script:scrDevices = $null
    $r = Panel-View (Agent-Reply (ShotCommand 0 75 1 0))
    Assert-Eq ([BitConverter]::ToUInt32($r, 0)) 0 'a screenshot asked for before any display list answers status 0 (the list is taken on the spot)'
    $frame = Agent-Reply (ShotCommand 0 75 1 77)
    Assert-Eq ([BitConverter]::ToUInt32($frame, 4)) 77 '0x09 echoes the correlation id'
    $r = Panel-View $frame
    Assert-Eq ([BitConverter]::ToUInt32($r, 0)) 0 'a full capture of the primary display answers status 0'
    $secs = Parse-Shot $r
    Assert-Eq $secs.Count 1 'as one section'
    $disp = @((Parse-Displays (Panel-View (Agent-Reply (DisplaysCommand 12)))) | Where-Object { $_.Primary })[0]
    Assert-Eq $secs[0].X 0 'at x = 0'
    Assert-Eq $secs[0].Y 0 'at y = 0'
    $img = Decode-Jpeg $secs[0].Jpg
    Assert-Eq $img.Bitmap.Width $disp.Width 'the picture is as wide as the display'
    Assert-Eq $img.Bitmap.Height $disp.Height 'and as high'
    $bytes = $secs[0].Jpg
    Assert-True ($bytes[0] -eq 255 -and $bytes[1] -eq 216 -and $bytes[($bytes.Length - 1)] -eq 217) 'the section is a whole JPEG'
    Close-Img $img
    # against the operating system's own capture of the same display, unless the screen
    # moved meanwhile (two managed grabs around the agent's: they differ - nothing to compare)
    function Managed-Grab($d) {
        $bmp = New-Object System.Drawing.Bitmap -ArgumentList ([int]$d.Width), ([int]$d.Height)
        $g2 = [System.Drawing.Graphics]::FromImage($bmp)
        $g2.CopyFromScreen($d.Left, $d.Top, 0, 0, $bmp.Size)
        $g2.Dispose()
        return @{ Bitmap = $bmp; Stream = $null }
    }
    # Every display, each asked for a full capture at quality 75: the picture must be the
    # operating system's own, channel by channel, at the display's size.
    $list = Parse-Displays (Panel-View (Agent-Reply (DisplaysCommand 12)))
    for ($i = 0; $i -lt $list.Count; $i++) {
        $d = $list[$i]
        $before = Managed-Grab $d
        $frame = Agent-Reply (ShotCommand ([uint32]$i) 75 1 0)
        $after = Managed-Grab $d
        Assert-Eq ([BitConverter]::ToUInt32($frame, 0)) 0 ('display {0}: a full capture answers status 0' -f $i)
        $secs = Parse-Shot (Panel-View $frame)
        $pic = Decode-Jpeg $secs[0].Jpg
        $moved = Mean-Diff $before $after 24
        $diff = Mean-Diff $pic $before 24
        $size = '' + $pic.Bitmap.Width + 'x' + $pic.Bitmap.Height
        Close-Img $pic
        Close-Img $before
        Close-Img $after
        Assert-Eq $size ('' + $d.Width + 'x' + $d.Height) ('display {0}: the picture is as large as the display' -f $i)
        if (($moved[0] + $moved[1] + $moved[2]) -gt 6) {
            Write-Host ("     skipped display {0}'s pixel comparison: the screen changed during it ({1},{2},{3})" -f $i, $moved[0], $moved[1], $moved[2])
        }
        else {
            Assert-True (($diff[0] -le 12) -and ($diff[1] -le 12) -and ($diff[2] -le 12)) ('display {0}: the capture matches the operating system''s own, channel by channel (mean difference {1},{2},{3}; {4} bytes)' -f $i, $diff[0], $diff[1], $diff[2], $secs[0].Jpg.Length)
        }
    }
    # the incremental chain: a full frame leads it (the loop above just took one of each
    # display), the next request asks for what changed
    $r = Panel-View (Agent-Reply (ShotCommand 0 75 0 0))
    Assert-Eq ([BitConverter]::ToUInt32($r, 0)) 0 'an incremental request answers status 0'
    $incs = Parse-Shot $r
    foreach ($s in $incs) {
        Assert-True ($s.X + $s.Jpg.Length -ge 0 -and $s.X -lt $disp.Width -and $s.Y -lt $disp.Height) ('section at {0},{1} lies on the display' -f $s.X, $s.Y)
        $im = Decode-Jpeg $s.Jpg
        Assert-True (($im.Bitmap.Width + $s.X) -le $disp.Width -and ($im.Bitmap.Height + $s.Y) -le $disp.Height) ('section at {0},{1} ({2}x{3}) stays inside it' -f $s.X, $s.Y, $im.Bitmap.Width, $im.Bitmap.Height)
        Close-Img $im
    }
    Write-Host ("     incremental: {0} section(s), {1} bytes" -f $incs.Count, $r.Length)
}

Write-Host ("ALL SCREEN CHECKS PASSED ({0} checks)" -f $script:checks)
