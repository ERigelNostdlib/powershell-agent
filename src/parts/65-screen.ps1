    # ── 65-screen.ps1 ─ the screen: the displays and a JPEG of one ───────────────
    # PIA's screen commands on the bare Win32 surface. EnumDisplayDevicesW and
    # EnumDisplaySettingsW name the active displays, BitBlt copies one into a top-down
    # 24-bpp DIB section, and the Windows Imaging Component turns a rectangle of that into a
    # JPEG. Nothing here is a DllImport or a compiler: the exports are bound like ntdll's
    # (Scr-Table) and the imaging factory's methods are called on its COM vtables through the
    # same emitted delegates. The pixel work - the compare that finds what changed and the
    # encode - is the operating system's; the script only steers.
    #
    # A screenshot reply is [status 0][count u32], then count times [x u32][y u32][jpegLen
    # u32][JPEG]: one section covering the display for a full request, the rectangles that
    # changed for an incremental one, and count 0 when nothing changed since the reply before
    # it. Every display holds two frames that alternate: one is the comparison base - the
    # picture the panel has - and the next capture lands in the other.

    # The modules the layer binds from, each a list of (name, name hash) pairs: the entry
    # point is taken from the first module that carries it.
    $modUser = ,@('user32.dll', 2274547935)
    $modGdi = ,@('gdi32.dll', 1281099540)
    $modK32 = ,@('kernel32.dll', 1578058273)
    $modShcore = ,@('shcore.dll', 140130463)
    $modCom = @(@('combase.dll', 1833090165), @('ole32.dll', 509952800))
    $script:scrOk = $false
    $script:scrTried = $false
    $script:scrDevices = $null
    $script:scrStates = @{}
    $script:scrFactory = [IntPtr]::Zero
    # One screenshot reply stays under the hub's own frame limit (4 MiB): past this the
    # quality is halved until it fits.
    $scrReplyCap = 3 * 1048576
    # The side of the tile the change detection works in, in pixels.
    $scrTile = 64

    # ── the Win32 modules ─────────────────────────────────────────────────────
    # The layer's exports are ntdll's only in RtlCompareMemory; the rest live in user32,
    # gdi32, kernel32 and the COM library. A module already in the loader's list is used
    # where it is; one the process has not loaded yet is loaded from the system directory by
    # its DOS path - LdrLoadDll searches a bare name and refuses an NT path
    # (STATUS_DLL_NOT_FOUND), a full DOS path it takes as it is, so nothing is searched. A
    # module this Windows does not have (combase before Windows 8) stays without a table and
    # the entry point is taken from the next module of the list - ole32 forwards most of its
    # COM entry points to combase, and a forwarded export is in no table.
    $script:scrTables = @{}
    # A module's exports by name hash (20-kernel's builder over a table of its own), $null
    # when the module cannot be had.
    function Scr-Table([string]$dll, [uint32]$dllHash) {
        if ($script:scrTables.ContainsKey($dll)) { return $script:scrTables[$dll] }
        $base = Get-ModuleBaseFromPeb $dllHash
        if ($base -eq [IntPtr]::Zero) {
            $us = New-UnicodeString ((Peb-Env 'SystemRoot') + '\System32\' + $dll)
            $h = New-Object 'byte[]' $ptrSize
            $st = [int](Nc $K.ldl @([IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]$us, [byte[]]$h))
            MemFree $us
            if ($st -lt 0) { $script:scrTables[$dll] = $null; return $null }
            $base = RdPtr $h 0
        }
        $t = @{}
        Build-ExportTable $base $t
        $script:scrTables[$dll] = $t
        return $t
    }
    # The address of an export, out of the first module of $mods - pairs of name and name
    # hash - that carries it; zero when none does.
    function Scr-Find($mods, [uint32]$nameHash) {
        foreach ($m in $mods) {
            $t = Scr-Table $m[0] $m[1]
            if ($t) { $fp = $t[$nameHash]; if ($fp) { return $fp } }
        }
        return [IntPtr]::Zero
    }
    function Scr-I32([uint32]$v) { if ($v -ge 2147483648) { return [int]([int64]$v - 4294967296) }; return [int]$v }
    # The delegate of an export (by name hash), or $null when no module of $mods carries it.
    function Scr-Bind([uint32]$nameHash, $sig, $mods) {
        $fp = Scr-Find $mods $nameHash
        if ($fp -eq [IntPtr]::Zero) { return $null }
        return (BindPtr $fp $sig)
    }
    # 16 bytes of a GUID in memory, in the layout COM reads them.
    function Guid-Ptr([string]$g) {
        $p = MemAlloc 16
        MemWrBytes $p 0 ([byte[]](@(CallInst (New-Object 'System.Guid' $g) 'ToByteArray' $null)[0]))
        return $p
    }
    # One method of a COM object: slot $slot of its interface's vtable (IUnknown is 0..2),
    # bound to $sig and called with $a - the interface pointer first.
    function Com-Call([IntPtr]$obj, [int]$slot, $sig, [object[]]$a) {
        $vt = MemRdPtr $obj 0
        $d = BindPtr (MemRdPtr $vt ([int]($slot * $ptrSize))) $sig
        return (Nc $d $a)
    }

    # ── binding ──────────────────────────────────────────────────────────────────
    # Binds what the screen commands need, once per process; $false when this Windows
    # cannot serve them (the commands then answer status 1 without trying again).
    # The process is made DPI-aware first - per monitor v2 where Windows has it (1703), per
    # monitor (8.1), else system-wide (Vista) - because a PowerShell host is none of these
    # by default, and an unaware process is shown a display scaled to 96 dots an inch: its
    # screenshot of a scaled display would come back smaller than the display says it is. A
    # Windows that refuses every form keeps that scaled view, and a capture then reports the
    # size it really yields.
    function Init-Screen {
        if ($script:scrTried) { return $script:scrOk }
        $script:scrTried = $true
        $script:scrOk = $false
        try {
            $ctx = [IntPtr](-4)                                      # PER_MONITOR_AWARE_V2
            $d = Scr-Bind 3808004967 'i|p' $modUser                   # SetProcessDpiAwarenessContext
            $aware = $false
            if ($d) { $aware = [bool](Nc $d @([IntPtr]$ctx)) }
            if (-not $aware) {
                $d = Scr-Bind 4005149986 'i|p,i' $modShcore           # SetProcessDpiAwareness
                if ($d) { $aware = ([int](Nc $d @([IntPtr]::Zero, [int]2)) -ge 0) }
            }
            if (-not $aware) {
                $d = Scr-Bind 2082056841 'i|' $modUser                # SetProcessDPIAware
                if ($d) { $null = Nc $d @() }
            }
            # COM on this thread (the imaging factory is an in-process COM object). A thread
            # that already initialized it under the other apartment model is left as it is.
            $d = Scr-Bind 1892357458 'i|p,u' $modCom                  # CoInitializeEx
            if ($d) { $null = Nc $d @([IntPtr]::Zero, [uint32]2) }
            $K.sEnumDev = Scr-Bind 1749702838 'i|p,u,b,u' $modUser    # EnumDisplayDevicesW
            $K.sEnumSet = Scr-Bind 3305480996 'i|p,u,b' $modUser      # EnumDisplaySettingsW
            $K.sGetDC = Scr-Bind 3083389624 'p|p' $modUser            # GetDC
            $K.sRelDC = Scr-Bind 1275463001 'i|p,p' $modUser          # ReleaseDC
            $K.gCreateDC = Scr-Bind 1429670371 'p|p,p,p,p' $modGdi    # CreateDCW
            $K.gCompatDC = Scr-Bind 1398759148 'p|p' $modGdi          # CreateCompatibleDC
            $K.gDIB = Scr-Bind 884489385 'p|p,p,u,p,p,u' $modGdi      # CreateDIBSection
            $K.gSelect = Scr-Bind 2262458632 'p|p,p' $modGdi          # SelectObject
            $K.gBlt = Scr-Bind 2776674706 'i|p,i,i,i,i,p,i,i,u' $modGdi   # BitBlt
            $K.gFlush = Scr-Bind 192481543 'i|' $modGdi               # GdiFlush
            $K.gDelObj = Scr-Bind 3595402235 'i|p' $modGdi            # DeleteObject
            $K.gDelDC = Scr-Bind 2594129291 'i|p' $modGdi             # DeleteDC
            $K.gCaps = Scr-Bind 3324368072 'i|p,i' $modGdi            # GetDeviceCaps
            $K.kLock = Scr-Bind 2903879083 'p|p' $modK32              # GlobalLock
            $K.kUnlock = Scr-Bind 1579754222 'i|p' $modK32            # GlobalUnlock
            $K.cCreate = Scr-Bind 2876130892 'i|p,p,u,p,p' $modCom    # CoCreateInstance
            $K.cStream = Scr-Bind 289059047 'i|p,i,p' $modCom         # CreateStreamOnHGlobal
            $K.cHGlobal = Scr-Bind 553741834 'i|p,p' $modCom          # GetHGlobalFromStream
            foreach ($n in @('sEnumDev', 'sEnumSet', 'sGetDC', 'sRelDC', 'gCreateDC', 'gCompatDC', 'gDIB', 'gSelect', 'gBlt', 'gFlush', 'gDelObj', 'gDelDC', 'gCaps', 'kLock', 'kUnlock', 'cCreate', 'cStream', 'cHGlobal')) {
                if (-not $K[$n]) { return $false }
            }
            $script:scrOk = $true
        } catch { $script:scrOk = $false }
        return $script:scrOk
    }

    # ── displays ─────────────────────────────────────────────────────────────────
    # A display's current mode, or $null when it has none: PIA's query. A mode with no
    # size, or an absurd one (a phantom adapter's), is no mode.
    function Screen-Mode([string]$name) {
        $dm = New-Object 'byte[]' 220
        CopyBytes ([BitConverter]::GetBytes([uint16]220)) 0 $dm 68 2
        $us = New-UnicodeString $name
        $ok = [bool](Nc $K.sEnumSet @([IntPtr](PtrAdd $us 16), [uint32]4294967295, [byte[]]$dm))
        MemFree $us
        if (-not $ok) { return $null }
        $w = [int](RdU32 $dm 172)
        $h = [int](RdU32 $dm 176)
        if ($w -le 0 -or $h -le 0 -or $w -gt 32768 -or $h -gt 32768) { return $null }
        return @{ name = $name; left = (Scr-I32 (RdU32 $dm 76)); top = (Scr-I32 (RdU32 $dm 80)); w = $w; h = $h; primary = $false }
    }
    # The active displays, in the order EnumDisplayDevicesW numbers them (the most this
    # walks is 16): position on the virtual desktop, size, and which one is primary.
    function Screen-Devices {
        $list = New-Object 'System.Collections.ArrayList'
        $dd = New-Object 'byte[]' 840
        CopyBytes ([BitConverter]::GetBytes([uint32]840)) 0 $dd 0 4
        $i = 0
        while ($i -lt 16) {
            if (-not [bool](Nc $K.sEnumDev @([IntPtr]::Zero, [uint32]$i, [byte[]]$dd, [uint32]0))) { break }
            $flags = RdU32 $dd 324
            if (($flags -band 1) -ne 0) {
                $dev = Screen-Mode ((S16 $dd 4 64).TrimEnd([char[]]@([char]0)))
                if ($dev) {
                    $dev.primary = (($flags -band 4) -ne 0)
                    $null = $list.Add($dev)
                }
            }
            $i++
        }
        return ,$list
    }
    # A DC that is exactly one display (CreateDCW on its \\.\DISPLAYn name), or zero where
    # the driver gives none.
    function Screen-OpenDc([string]$name) {
        $us = New-UnicodeString $name
        $drv = New-UnicodeString 'DISPLAY'
        $dc = [IntPtr](Nc $K.gCreateDC @([IntPtr](PtrAdd $drv 16), [IntPtr](PtrAdd $us 16), [IntPtr]::Zero, [IntPtr]::Zero))
        MemFree $drv
        MemFree $us
        return $dc
    }
    # Drop a state's objects: both frames, the source DC and the header. Whatever it held
    # is gone, so nothing of it is a comparison base afterwards.
    function Screen-Release($st) {
        $fi = 0
        while ($fi -lt 2) {
            $f = $st.frames[$fi]
            if ($f) {
                if ($f.old -ne [IntPtr]::Zero) { $null = Nc $K.gSelect @([IntPtr]$f.dc, [IntPtr]$f.old) }
                if ($f.bm -ne [IntPtr]::Zero) { $null = Nc $K.gDelObj @([IntPtr]$f.bm) }
                if ($f.dc -ne [IntPtr]::Zero) { $null = Nc $K.gDelDC @([IntPtr]$f.dc) }
            }
            $st.frames[$fi] = $null
            $fi++
        }
        if ($st.src -ne [IntPtr]::Zero) {
            if ($st.shared) { $null = Nc $K.sRelDC @([IntPtr]::Zero, [IntPtr]$st.src) }
            else { $null = Nc $K.gDelDC @([IntPtr]$st.src) }
        }
        if ($st.bi -ne [IntPtr]::Zero) { MemFree $st.bi }
        $st.src = [IntPtr]::Zero
        $st.bi = [IntPtr]::Zero
        $st.have = $false
    }
    # One frame of a state: a memory DC holding a top-down 24-bpp DIB section of the
    # capture's size, whose pixels the blt lands in directly.
    function Screen-Frame($st, [IntPtr]$src, [int]$fi) {
        $dc = [IntPtr](Nc $K.gCompatDC @([IntPtr]$src))
        if ($dc -eq [IntPtr]::Zero) { return $false }
        $slot = MemAlloc $ptrSize
        $bm = [IntPtr](Nc $K.gDIB @([IntPtr]$src, [IntPtr]$st.bi, [uint32]0, [IntPtr]$slot, [IntPtr]::Zero, [uint32]0))
        $bits = [IntPtr]::Zero
        if ($bm -ne [IntPtr]::Zero) { $bits = MemRdPtr $slot 0 }
        $old = [IntPtr]::Zero
        if ($bits -ne [IntPtr]::Zero) { $old = [IntPtr](Nc $K.gSelect @([IntPtr]$dc, [IntPtr]$bm)) }
        MemFree $slot
        if ($old -eq [IntPtr]::Zero) {
            if ($bm -ne [IntPtr]::Zero) { $null = Nc $K.gDelObj @([IntPtr]$bm) }
            $null = Nc $K.gDelDC @([IntPtr]$dc)
            return $false
        }
        $st.frames[$fi] = @{ dc = $dc; bm = $bm; old = $old; bits = $bits }
        return $true
    }
    # What a capture of the state's display needs: the source DC and the two frames. The
    # per-monitor DC is the source where there is one (its surface is exactly that display,
    # and some drivers let the shared desktop DC source only the primary one); else the
    # shared desktop DC, at the display's position. The per-monitor DC's own size is the
    # capture's - the display's size wherever the process is DPI-aware.
    function Screen-Build($st) {
        Screen-Release $st
        $src = Screen-OpenDc $st.dev.name
        $st.shared = ($src -eq [IntPtr]::Zero)
        if ($st.shared) { $src = [IntPtr](Nc $K.sGetDC @([IntPtr]::Zero)) }
        if ($src -eq [IntPtr]::Zero) { return $false }
        $st.src = $src
        $st.x = 0
        $st.y = 0
        $cw = [int]$st.dev.w
        $ch = [int]$st.dev.h
        if (-not $st.shared) {
            $cw = [int](Nc $K.gCaps @([IntPtr]$src, [int]8))
            $ch = [int](Nc $K.gCaps @([IntPtr]$src, [int]10))
            if ($cw -le 0 -or $ch -le 0 -or $cw -gt 32768 -or $ch -gt 32768) { $cw = [int]$st.dev.w; $ch = [int]$st.dev.h }
        }
        else { $st.x = [int]$st.dev.left; $st.y = [int]$st.dev.top }
        $st.cw = $cw
        $st.ch = $ch
        $st.stride = ((($cw * 3) + 3) -band -4)
        $bi = MemAlloc 40
        MemWr32 $bi 0 40
        MemWr32 $bi 4 $cw
        MemWr32 $bi 8 (-$ch)
        MemWr16 $bi 12 1
        MemWr16 $bi 14 24
        $st.bi = $bi
        if (-not (Screen-Frame $st $src 0)) { Screen-Release $st; return $false }
        if (-not (Screen-Frame $st $src 1)) { Screen-Release $st; return $false }
        return $true
    }
    # The capture state of display $idx: built on first use, rebuilt when the display behind
    # that index is another one now or changed its mode or place. $null when it cannot be
    # built (no desktop, a driver that gives no DC) - the command answers status 1.
    function Screen-State([int]$idx) {
        $dev = $script:scrDevices[$idx]
        $st = $script:scrStates[$idx]
        if (-not $st) {
            $st = @{ dev = $dev; frames = @($null, $null); cur = 0; src = [IntPtr]::Zero; bi = [IntPtr]::Zero; shared = $false; have = $false; x = 0; y = 0; cw = 0; ch = 0; stride = 0 }
            $script:scrStates[$idx] = $st
            if (-not (Screen-Build $st)) { return $null }
        }
        elseif ($st.dev.name -ne $dev.name) {
            $st.dev = $dev
            if (-not (Screen-Build $st)) { return $null }
        }
        else {
            # the mode as it is now, not as the last display list saw it
            $now = Screen-Mode $dev.name
            if (-not $now) { return $null }
            if ($now.w -ne $st.dev.w -or $now.h -ne $st.dev.h -or $now.left -ne $st.dev.left -or $now.top -ne $st.dev.top) {
                $st.dev = $now
                $now.primary = $dev.primary
                if (-not (Screen-Build $st)) { return $null }
            }
        }
        return $st
    }
    # Every capture state whose display the last display list no longer names (unplugged,
    # or moved to another index) is released.
    function Screen-Prune {
        foreach ($idx in @($script:scrStates.Keys)) {
            $st = $script:scrStates[$idx]
            $keep = $false
            foreach ($dev in $script:scrDevices) { if ($dev.name -eq $st.dev.name) { $keep = $true } }
            if (-not $keep) {
                Screen-Release $st
                $script:scrStates.Remove($idx)
            }
        }
    }
    # One display's pixels into the frame that is not the comparison base. $true when the
    # blt ran; a blt the display refuses (a DC gone stale: a mode change, a desktop switch)
    # rebuilds everything and is tried once more.
    function Screen-Capture($st) {
        $attempt = 0
        while ($attempt -lt 2) {
            $f = $st.frames[(1 - $st.cur)]
            $ok = [bool](Nc $K.gBlt @([IntPtr]$f.dc, [int]0, [int]0, [int]$st.cw, [int]$st.ch, [IntPtr]$st.src, [int]$st.x, [int]$st.y, [uint32](Hx '00CC0022')))
            # the pixels are read as memory below: drain the batch first
            $null = Nc $K.gFlush @()
            if ($ok) { $st.cur = (1 - $st.cur); return $true }
            $attempt++
            if ($attempt -lt 2) { if (-not (Screen-Build $st)) { return $false } }
        }
        return $false
    }

    # ── what changed ─────────────────────────────────────────────────────────────
    # How many of the $len bytes at $off of $a and $b are the same, up to the first that is
    # not (RtlCompareMemory).
    function Scr-Match([IntPtr]$a, [IntPtr]$b, [int]$off, [int]$len) {
        $n = [IntPtr](Nc $K.rcm @([IntPtr](PtrAdd $a $off), [IntPtr](PtrAdd $b $off), [IntPtr]$len))
        return $n.ToInt64()
    }
    function Scr-Same([IntPtr]$a, [IntPtr]$b, [int]$off, [int]$len) { return ((Scr-Match $a $b $off $len) -eq [int64]$len) }
    # The row at $rowOff, from byte $off on, scanned for its runs of differing tiles: each
    # compare stops at the first differing byte, names its tile, and the next one starts at
    # the tile's end. The runs land in $c0s / $c1s (first and last tile column of each).
    function Scr-Scan([IntPtr]$a, [IntPtr]$b, [int]$rowOff, [int]$off, [int]$rowBytes, [int]$tw, [int]$cols, $c0s, $c1s) {
        $null = $c0s.Clear()
        $null = $c1s.Clear()
        $r0 = -1
        $r1 = -1
        while ($off -lt $rowBytes) {
            $off = $off + [int](Scr-Match $a $b ($rowOff + $off) ($rowBytes - $off))
            if ($off -ge $rowBytes) { break }
            $tc = [int][Math]::Floor($off / $tw)
            if ($tc -ge $cols) { $tc = $cols - 1 }
            if ($r0 -lt 0) { $r0 = $tc; $r1 = $tc }
            elseif ($tc -eq ($r1 + 1)) { $r1 = $tc }
            else { $null = $c0s.Add($r0); $null = $c1s.Add($r1); $r0 = $tc; $r1 = $tc }
            $off = ($tc + 1) * $tw
        }
        if ($r0 -ge 0) { $null = $c0s.Add($r0); $null = $c1s.Add($r1) }
    }
    # Whether the row at $rowOff differs from the one before it in exactly the runs $c0s /
    # $c1s and nowhere else: 1 when it does, -1 when the row is the same, 0 when it differs
    # somewhere else (the row is then scanned). One compare across the row says where it
    # first differs - inside the first run, so nothing left of it changed - and one from the
    # run's end says the rest of the row did not; a second run costs two more.
    function Scr-Guess([IntPtr]$a, [IntPtr]$b, [int]$rowOff, $c0s, $c1s, [int]$rowBytes, [int]$tw) {
        $pa = PtrAdd $a $rowOff
        $pb = PtrAdd $b $rowOff
        $n = [IntPtr](Nc $K.rcm @([IntPtr]$pa, [IntPtr]$pb, [IntPtr]$rowBytes))
        $first = $n.ToInt64()
        if ($first -eq $rowBytes) { return -1 }
        $end = 0
        $i = 0
        while ($i -lt $c0s.Count) {
            $from = [int]$c0s[$i] * $tw
            $to = ([int]$c1s[$i] + 1) * $tw
            if ($to -gt $rowBytes) { $to = $rowBytes }
            if ($i -eq 0) {
                if ($first -lt $from -or $first -ge $to) { return 0 }
            }
            else {
                # the stretch before the run is as it was ...
                $n = [IntPtr](Nc $K.rcm @([IntPtr](PtrAdd $pa $end), [IntPtr](PtrAdd $pb $end), [IntPtr]($from - $end)))
                if ($n.ToInt64() -ne ($from - $end)) { return 0 }
                # ... and the run itself is not
                $n = [IntPtr](Nc $K.rcm @([IntPtr](PtrAdd $pa $from), [IntPtr](PtrAdd $pb $from), [IntPtr]($to - $from)))
                if ($n.ToInt64() -eq ($to - $from)) { return 0 }
            }
            $end = $to
            $i++
        }
        if ($end -lt $rowBytes) {
            $n = [IntPtr](Nc $K.rcm @([IntPtr](PtrAdd $pa $end), [IntPtr](PtrAdd $pb $end), [IntPtr]($rowBytes - $end)))
            if ($n.ToInt64() -ne ($rowBytes - $end)) { return 0 }
        }
        return 1
    }
    # The rectangles of $cur that differ from $prev - two top-down 24-bpp frames $stride
    # bytes a row - as @{ x; y; w; h } in pixels. Every pixel that differs lies inside one of
    # them, so a receiver that draws them all over the picture it has holds $cur; nothing
    # else is in them but whole tiles.
    #
    # The screen is walked one band of tile rows at a time: one compare clears a band that
    # did not change (a static screen is one compare for the whole frame), and inside a band
    # the rows are walked from the first one that differs. The first row is scanned for its
    # runs of tiles; each row after it is asked - in two compares - whether it differs in
    # exactly those runs, which a scrolling window or a playing video makes true for every
    # row of its band, and is scanned only where that is not so. A row's runs that lie
    # inside a rectangle still open from the row above it extend that rectangle; the others
    # open their own. A rectangle closes when a row goes by without it.
    function Screen-Diff([IntPtr]$cur, [IntPtr]$prev, [int]$width, [int]$stride, [int]$height) {
        $rects = New-Object 'System.Collections.ArrayList'
        $rowBytes = [int]($width * 3)
        if (Scr-Same $cur $prev 0 ([int]($stride * $height))) { return ,$rects }
        $tw = [int]($scrTile * 3)
        $cols = [int][Math]::Floor(($rowBytes + $tw - 1) / $tw)
        $c0s = New-Object 'System.Collections.ArrayList'
        $c1s = New-Object 'System.Collections.ArrayList'
        $o0 = New-Object 'System.Collections.ArrayList'
        $o1 = New-Object 'System.Collections.ArrayList'
        $oy0 = New-Object 'System.Collections.ArrayList'
        $oy1 = New-Object 'System.Collections.ArrayList'
        # per run of the last row: the open rectangle it lies in
        $ext = New-Object 'System.Collections.ArrayList'
        $band = 0
        while (($band * $scrTile) -lt $height) {
            $bandY = $band * $scrTile
            $rows = ($height - $bandY)
            if ($rows -gt $scrTile) { $rows = $scrTile }
            $bandOff = [int]($bandY * $stride)
            $bandLen = [int]($rows * $stride)
            $m = Scr-Match $cur $prev $bandOff $bandLen
            if ($m -lt $bandLen) {
                $row = [int][Math]::Floor($m / $stride)
                # whether a row's runs are guessed from the row above it or scanned for
                $guess = $false
                while ($row -lt $rows) {
                    $rowOff = [int]($bandOff + ($row * $stride))
                    $verdict = 0
                    if ($guess) { $verdict = Scr-Guess $cur $prev $rowOff $c0s $c1s $rowBytes $tw }
                    if ($verdict -eq 0) { Scr-Scan $cur $prev $rowOff 0 $rowBytes $tw $cols $c0s $c1s }
                    if ($verdict -eq -1 -or ($verdict -eq 0 -and $c0s.Count -eq 0)) {
                        # this row is as it was: the rows up to the next one that is not are
                        # skipped whole, and what the rows before it held is closed with them
                        $restLen = [int](($rows - $row - 1) * $stride)
                        if ($restLen -le 0) { break }
                        $m = Scr-Match $cur $prev ([int]($bandOff + (($row + 1) * $stride))) $restLen
                        if ($m -eq $restLen) { break }
                        $ri = 0
                        while ($ri -lt $o0.Count) {
                            $null = $rects.Add(@{ x = ([int]$o0[$ri] * $scrTile); y = ($bandY + [int]$oy0[$ri]); w = (([int]$o1[$ri] - [int]$o0[$ri] + 1) * $scrTile); h = ([int]$oy1[$ri] - [int]$oy0[$ri] + 1) })
                            $ri++
                        }
                        $null = $o0.Clear(); $null = $o1.Clear(); $null = $oy0.Clear(); $null = $oy1.Clear()
                        $row = $row + 1 + [int][Math]::Floor($m / $stride)
                        $guess = $false
                        continue
                    }
                    if ($verdict -eq 1) {
                        # the same runs as the row above: the same rectangles grow by a row
                        foreach ($ri in $ext) { $oy1[$ri] = $row }
                    }
                    else {
                        $null = $ext.Clear()
                        $i = 0
                        while ($i -lt $c0s.Count) {
                            $a = [int]$c0s[$i]
                            $b = [int]$c1s[$i]
                            $hit = -1
                            $j = 0
                            while ($j -lt $o0.Count) {
                                if (([int]$oy1[$j]) -eq ($row - 1) -and ([int]$o0[$j]) -le $a -and $b -le ([int]$o1[$j])) { $hit = $j; break }
                                $j++
                            }
                            if ($hit -lt 0) {
                                $hit = $o0.Count
                                $null = $o0.Add($a); $null = $o1.Add($b); $null = $oy0.Add($row); $null = $oy1.Add($row)
                            }
                            else { $oy1[$hit] = $row }
                            $null = $ext.Add($hit)
                            $i++
                        }
                    }
                    $guess = $true
                    $row++
                }
            }
            # what a band leaves open is closed with it
            $ri = 0
            while ($ri -lt $o0.Count) {
                $null = $rects.Add(@{ x = ([int]$o0[$ri] * $scrTile); y = ($bandY + [int]$oy0[$ri]); w = (([int]$o1[$ri] - [int]$o0[$ri] + 1) * $scrTile); h = ([int]$oy1[$ri] - [int]$oy0[$ri] + 1) })
                $ri++
            }
            $null = $o0.Clear(); $null = $o1.Clear(); $null = $oy0.Clear(); $null = $oy1.Clear()
            $band++
        }
        # the last tile column and band row are cut to the display
        foreach ($r in $rects) {
            if (($r.x + $r.w) -gt $width) { $r.w = ($width - $r.x) }
            if (($r.y + $r.h) -gt $height) { $r.h = ($height - $r.y) }
        }
        return ,$rects
    }

    # ── JPEG ─────────────────────────────────────────────────────────────────────
    # The Windows Imaging Component's factory, or zero when COM will not give it.
    function Screen-Factory {
        if ($script:scrFactory -ne [IntPtr]::Zero) { return $script:scrFactory }
        $clsid = Guid-Ptr 'cacaf262-9370-4615-a13b-9f5539da4c0a'      # CLSID_WICImagingFactory
        $iid = Guid-Ptr 'ec5ec8a9-c395-4314-9c77-54d7a935ff70'       # IID_IWICImagingFactory
        $slot = MemAlloc $ptrSize
        $hr = [int](Nc $K.cCreate @([IntPtr]$clsid, [IntPtr]::Zero, [uint32]1, [IntPtr]$iid, [IntPtr]$slot))
        $fac = MemRdPtr $slot 0
        MemFree $clsid
        MemFree $iid
        MemFree $slot
        if ($hr -lt 0 -or $fac -eq [IntPtr]::Zero) { return [IntPtr]::Zero }
        $script:scrFactory = $fac
        return $fac
    }
    # A JPEG of quality 1..100 for the $w x $h rectangle at ($x, $y) of a top-down 24-bpp
    # frame whose rows are $stride bytes apart, encoded straight out of that memory (the
    # rows are handed over where they lie - no copy into a packed buffer). $null when any
    # step fails, and nothing is left allocated on the way out.
    #
    # The calls are the documented sequence, on the vtables: the factory makes a JPEG
    # encoder; a stream on a memory block (one the encoder can write and seek in) takes its
    # output; the encoder's new frame is told the quality (ImageQuality is a VT_R4 from 0
    # to 1) before it is initialized, then its size and pixel format, and is handed the
    # pixels; frame and encoder commit, and the bytes are read back off the memory block.
    function Screen-Jpeg([IntPtr]$bits, [int]$stride, [int]$x, [int]$y, [int]$w, [int]$h, [int]$quality) {
        $fac = Screen-Factory
        if ($fac -eq [IntPtr]::Zero) { return $null }
        $st = MemAlloc $ptrSize
        $enc = MemAlloc $ptrSize
        $frame = MemAlloc $ptrSize
        $props = MemAlloc $ptrSize
        $res = $null
        try {
            if ([int](Nc $K.cStream @([IntPtr]::Zero, [int]1, [IntPtr]$st)) -lt 0) { throw 'no stream' }
            $pSt = MemRdPtr $st 0
            $g = Guid-Ptr '19e4a5aa-5662-4fc5-a0c0-1758028e1057'      # GUID_ContainerFormatJpeg
            $hr = [int](Com-Call $fac 8 'i|p,p,p,p' @([IntPtr]$fac, [IntPtr]$g, [IntPtr]::Zero, [IntPtr]$enc))
            MemFree $g
            $pEnc = MemRdPtr $enc 0
            if ($hr -lt 0 -or $pEnc -eq [IntPtr]::Zero) { throw 'no encoder' }
            # WICBitmapEncoderNoCache (the option is 2: InMemory 0, TempFile 1, NoCache 2)
            $hr = [int](Com-Call $pEnc 3 'i|p,p,i' @([IntPtr]$pEnc, [IntPtr]$pSt, [int]2))
            if ($hr -lt 0) { throw 'encoder initialize' }
            $hr = [int](Com-Call $pEnc 10 'i|p,p,p' @([IntPtr]$pEnc, [IntPtr]$frame, [IntPtr]$props))
            $pFrame = MemRdPtr $frame 0
            $pProps = MemRdPtr $props 0
            if ($hr -lt 0 -or $pFrame -eq [IntPtr]::Zero) { throw 'no frame' }
            if ($pProps -ne [IntPtr]::Zero) {
                # PROPBAG2: dwType, vt, cfType, dwHint, pstrName (at 16 on x64, 12 on x86),
                # clsid - only the name is set. The VARIANT: vt, then the value at 8.
                $nm = New-UnicodeString 'ImageQuality'
                $pb = MemAlloc 40
                if ($is64) { MemWrPtr $pb 16 (PtrAdd $nm 16) } else { MemWrPtr $pb 12 (PtrAdd $nm 16) }
                $var = MemAlloc 16
                $fb = [BitConverter]::GetBytes([System.Single]($quality / 100.0))
                MemWr16 $var 0 4                                     # VT_R4
                MemWrBytes $var 8 $fb
                $hr = [int](Com-Call $pProps 4 'i|p,u,p,p' @([IntPtr]$pProps, [uint32]1, [IntPtr]$pb, [IntPtr]$var))
                MemFree $var
                MemFree $pb
                MemFree $nm
                if ($hr -lt 0) { throw 'quality' }
            }
            $hr = [int](Com-Call $pFrame 3 'i|p,p' @([IntPtr]$pFrame, [IntPtr]$pProps))
            if ($hr -lt 0) { throw 'frame initialize' }
            $hr = [int](Com-Call $pFrame 4 'i|p,u,u' @([IntPtr]$pFrame, [uint32]$w, [uint32]$h))
            if ($hr -lt 0) { throw 'size' }
            $pf = Guid-Ptr '6fddc324-4e03-4bfe-b185-3d77768dc90c'  # GUID_WICPixelFormat24bppBGR
            $hr = [int](Com-Call $pFrame 6 'i|p,p' @([IntPtr]$pFrame, [IntPtr]$pf))
            if ($hr -lt 0) { throw 'pixel format' }
            $want = New-Object 'byte[]' 16
            MemRdBytes $pf $want 16
            MemFree $pf
            # the encoder answers with the format it will use: 24bppBGR is the JPEG encoder's own
            if ((Scr-Guid $want) -ne '6fddc324-4e03-4bfe-b185-3d77768dc90c') { throw 'pixel format changed' }
            $src = PtrAdd $bits ([int](($y * $stride) + ($x * 3)))
            $hr = [int](Com-Call $pFrame 10 'i|p,u,u,u,p' @([IntPtr]$pFrame, [uint32]$h, [uint32]$stride, [uint32]($stride * $h), [IntPtr]$src))
            if ($hr -lt 0) { throw 'pixels' }
            $hr = [int](Com-Call $pFrame 12 'i|p' @([IntPtr]$pFrame))
            if ($hr -lt 0) { throw 'frame commit' }
            $hr = [int](Com-Call $pEnc 11 'i|p' @([IntPtr]$pEnc))
            if ($hr -lt 0) { throw 'encoder commit' }
            # how much was written: seek to the end of the stream
            $pos = MemAlloc 8
            $hr = [int](Com-Call $pSt 5 'i|p,l,u,p' @([IntPtr]$pSt, [int64]0, [uint32]2, [IntPtr]$pos))
            $n = [int](MemRdU64 $pos 0)
            MemFree $pos
            if ($hr -lt 0 -or $n -le 0) { throw 'size' }
            $hg = MemAlloc $ptrSize
            $hr = [int](Nc $K.cHGlobal @([IntPtr]$pSt, [IntPtr]$hg))
            $block = MemRdPtr $hg 0
            MemFree $hg
            if ($hr -lt 0 -or $block -eq [IntPtr]::Zero) { throw 'memory block' }
            $p = [IntPtr](Nc $K.kLock @([IntPtr]$block))
            if ($p -eq [IntPtr]::Zero) { throw 'lock' }
            $res = New-Object 'byte[]' $n
            MemRdBytes $p $res $n
            $null = Nc $K.kUnlock @([IntPtr]$block)
        } catch { $res = $null }
        finally {
            # Release is slot 2 of every interface
            foreach ($slotPtr in @($props, $frame, $enc, $st)) {
                $p = MemRdPtr $slotPtr 0
                if ($p -ne [IntPtr]::Zero) { $null = Com-Call $p 2 'u|p' @([IntPtr]$p) }
                MemFree $slotPtr
            }
        }
        return ,$res
    }
    # A GUID's 16 memory bytes in registry order.
    function Scr-Guid([byte[]]$b) { return ('' + @(CallInst (New-Object 'System.Guid' (,[byte[]]$b)) 'ToString' $null)[0]) }

    # ── the commands ────────────────────────────────────────────────────────────
    # 0x08 GetDisplays → [status 0][count u32], then per display its 17 bytes: left i32,
    # top i32, width u32, height u32, primary u8 (PIA's packed ScreenDevice). The list is
    # what later screenshots are indexed by. Status 1 when no display is active.
    function Screen-ListDisplays {
        if (-not (Init-Screen)) { return ,(Bare 1) }
        try { $script:scrDevices = Screen-Devices } catch {
            Dbg '[0x08] displays failed' $_.Exception.Message #dbg
            return ,(Bare 1)
        }
        Screen-Prune
        if ($script:scrDevices.Count -eq 0) { return ,(Bare 1) }
        $parts = New-Object 'System.Collections.ArrayList'
        $null = $parts.Add((U32Bytes 0))
        $null = $parts.Add((U32Bytes ([uint32]$script:scrDevices.Count)))
        foreach ($dev in $script:scrDevices) {
            $null = $parts.Add((U32Bytes ([uint32]([int64]$dev.left -band 4294967295))))
            $null = $parts.Add((U32Bytes ([uint32]([int64]$dev.top -band 4294967295))))
            $null = $parts.Add((U32Bytes ([uint32]$dev.w)))
            $null = $parts.Add((U32Bytes ([uint32]$dev.h)))
            if ($dev.primary) { $null = $parts.Add([byte[]]@(1)) } else { $null = $parts.Add([byte[]]@(0)) }
        }
        return ,(Join-Bytes $parts)
    }
    # 0x09 GetScreenshot: [displayIndex u32][quality u32][full u32] → [status 0][count u32]
    # and count sections [x u32][y u32][jpegLen u32][JPEG]. A full request is answered with
    # the whole display; an incremental one with what changed since the reply before it -
    # nothing (count 0) on a screen that stands still. The display list is the one GetDisplays
    # last named; asked before there is one, or since every display went away, it is taken
    # here (PIA keeps its list the same way). A request too short to hold its three words, or
    # one for a display that is not in the list, is refused with cause 66 (PIA's
    # Command_Invalid); no display at all, or one that cannot be captured, answers status 1.
    function Screen-Shot([byte[]]$p) {
        if ($p.Length -lt 12) { return ,(Join-Bytes @((U32Bytes 1), (U32Bytes 66))) }
        if (-not (Init-Screen)) { return ,(Bare 1) }
        if ($null -eq $script:scrDevices -or $script:scrDevices.Count -eq 0) {
            $script:scrDevices = $null
            try { $script:scrDevices = Screen-Devices } catch {
                Dbg '[0x09] displays failed' $_.Exception.Message #dbg
            }
        }
        if ($null -eq $script:scrDevices -or $script:scrDevices.Count -eq 0) { return ,(Bare 1) }
        $idx = Scr-I32 (RdU32 $p 0)
        $quality = Scr-I32 (RdU32 $p 4)
        $full = ((RdU32 $p 8) -ne 0)
        if ($idx -lt 0 -or $idx -ge $script:scrDevices.Count) { return ,(Join-Bytes @((U32Bytes 1), (U32Bytes 66))) }
        if ($quality -lt 1) { $quality = 1 }
        if ($quality -gt 100) { $quality = 100 }
        try {
            $st = Screen-State $idx
            if (-not $st -or -not (Screen-Capture $st)) { return ,(Bare 1) }
            $had = $st.have
            # until this reply is on its way nothing is a base: a failure below must not
            # leave the next request diffing against a frame the panel never saw
            $st.have = $false
            $cur = $st.frames[$st.cur]
            $rects = New-Object 'System.Collections.ArrayList'
            if ($full -or -not $had) { $null = $rects.Add(@{ x = 0; y = 0; w = $st.cw; h = $st.ch }) }
            else {
                $rects = Screen-Diff $cur.bits $st.frames[(1 - $st.cur)].bits $st.cw $st.stride $st.ch
                if ($rects.Count -eq 0) { $st.have = $true; return ,(Join-Bytes @((U32Bytes 0), (U32Bytes 0))) }
            }
            # the quality halves while the reply would not fit what one frame may carry
            $parts = $null
            while ($true) {
                $parts = New-Object 'System.Collections.ArrayList'
                $total = 0
                foreach ($r in $rects) {
                    $jpg = Screen-Jpeg $cur.bits $st.stride $r.x $r.y $r.w $r.h $quality
                    if ($null -eq $jpg) { return ,(Bare 1) }
                    $total = $total + $jpg.Length
                    $null = $parts.Add($jpg)
                }
                if ($total -le $scrReplyCap -or $quality -le 1) { break }
                $quality = [int][Math]::Floor($quality / 2)
            }
            $st.have = $true
        } catch {
            Dbg '[0x09] screenshot failed' $_.Exception.Message #dbg
            return ,(Bare 1)
        }
        $reply = New-Object 'System.Collections.ArrayList'
        $null = $reply.Add((U32Bytes 0))
        $null = $reply.Add((U32Bytes ([uint32]$rects.Count)))
        $i = 0
        while ($i -lt $rects.Count) {
            $jpg = $parts[$i]
            $null = $reply.Add((U32Bytes ([uint32]$rects[$i].x)))
            $null = $reply.Add((U32Bytes ([uint32]$rects[$i].y)))
            $null = $reply.Add((U32Bytes ([uint32]$jpg.Length)))
            $null = $reply.Add($jpg)
            $i++
        }
        return ,(Join-Bytes $reply)
    }
