# Kernel probe: the C# agent's PEB chain from PowerShell, on the real host.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-kernel.ps1
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'lib.ps1')

$names = @('10-prelude.ps1', '20-kernel.ps1')
Assert-PartsParse $names

function Read-WStr([IntPtr]$p, [int]$max) {
    $b = New-Object 'byte[]' $max
    MemRdBytes $p $b $max
    $n = 0
    while ($n -lt $max -and ($b[$n] -ne 0 -or $b[$n + 1] -ne 0)) { $n = $n + 2 }
    return (S16 $b 0 $n)
}
# Test-side stand-ins for helpers a flavor does not ship (a function nothing in the agent calls
# is refused by the build): a NUL-terminated UTF-16LE string in unmanaged memory, a
# committed+reserved block through NtAllocateVirtualMemory - the shape the 0x0C arm stages
# its image with, which Nt-Free then releases - and a 16-bit read out of a byte array (the
# export table reads its buffer inline, for 2.0's sake).
function Test-RdU16([byte[]]$b, [int]$o) { return [uint32]([BitConverter]::ToUInt16($b, $o)) }
function Test-WStr([string]$s) {
    $b = U16 $s
    $p = MemAlloc ($b.Length + 2)
    MemWrBytes $p 0 $b
    MemWr16 $p $b.Length 0
    return $p
}
function Test-VirtualAlloc([uint64]$size, [uint32]$prot) {
    $base = New-Object 'byte[]' $ptrSize
    $sz = New-Object 'byte[]' $ptrSize
    CopyBytes (U64Bytes $size) 0 $sz 0 $ptrSize
    $st = [int](Nc $K.avm @([IntPtr](-1), [byte[]]$base, [IntPtr]::Zero, [byte[]]$sz, [uint32]12288, [uint32]$prot))
    if ($st -lt 0) { return [IntPtr]::Zero }
    return (RdPtr $base 0)
}
# One NtFreeVirtualMemory call in one shape - the raw syscall, not the agent's Nt-Free:
# without the ZeroBits slot ($noZero), or with it.
function Test-FreeShape([IntPtr]$p, [bool]$noZero) {
    $base = New-Object 'byte[]' $ptrSize
    $sz = New-Object 'byte[]' $ptrSize
    CopyBytes (U64Bytes (PtrToU64 $p)) 0 $base 0 $ptrSize
    if ($noZero) { return [int](Nc $K.fvm4 @([IntPtr](-1), [byte[]]$base, [byte[]]$sz, [uint32]32768)) }
    return [int](Nc $K.fvm5 @([IntPtr](-1), [byte[]]$base, [IntPtr]::Zero, [byte[]]$sz, [uint32]32768))
}
# The State word NtQueryVirtualMemory reports for an address (MEM_COMMIT = 0x1000, MEM_FREE = 0x10000).
function Test-MemState([IntPtr]$p) {
    $mbi = New-Object 'byte[]' 64
    $oRegion = 24; $oState = 32; $oProtect = 36; $oType = 40
    if (-not $is64) {
        $oRegion = 12; $oState = 16; $oProtect = 20; $oType = 24
        $st0 = [int](Nc $K.qvm @([IntPtr](-1), [IntPtr]65536, 0, [byte[]]$mbi, [uint32]64, [IntPtr]::Zero))
        if ($st0 -ge 0) {
            $sb = RdU32 $mbi 20
            if ($sb -eq [uint32]4096 -or $sb -eq [uint32]8192 -or $sb -eq [uint32]65536) { $oRegion = 16; $oState = 20; $oProtect = 24; $oType = 28 }
        }
    }
    $st = [int](Nc $K.qvm @([IntPtr](-1), [IntPtr]$p, 0, [byte[]]$mbi, [uint32]64, [IntPtr]::Zero))
    if ($st -lt 0) { return 0 }
    return (RdU32 $mbi $oState)
}
foreach ($p in (Get-PartPaths $names)) { . $p }

$sw = [Diagnostics.Stopwatch]::StartNew()
Assert-True (Init-Ntdll) 'Init-Ntdll (seed, exports, RWX scan, TEB stub, PEB)'
$tInit = $sw.ElapsedMilliseconds
Init-Ntbind
Write-Host ("init {0} ms, bind {1} ms; exports hashed: {2}" -f $tInit, ($sw.ElapsedMilliseconds - $tInit), $exports.Count)

# ── the module list the honest way, for cross-checks ──
$mods = [Diagnostics.Process]::GetCurrentProcess().Modules
$nt = $null; $k32 = $null
foreach ($m in $mods) {
    if ($m.ModuleName -ieq 'ntdll.dll') { $nt = $m }
    if ($m.ModuleName -ieq 'kernel32.dll') { $k32 = $m }
}
Write-Host ("ntdll 0x{0:X} (Process.Modules 0x{1:X})  rwx 0x{2:X}  teb 0x{3:X}  peb 0x{4:X}" -f $script:ntdll.ToInt64(), $nt.BaseAddress.ToInt64(), $script:rwx.ToInt64(), $script:teb.ToInt64(), $script:peb.ToInt64())
Assert-True ($script:ntdll -eq $nt.BaseAddress) 'ntdll base from the PEB walk equals Process.Modules'
$k32b = Get-ModuleBaseFromPeb (Hash-Str 'kernel32.dll')
Assert-True ($k32b -eq $k32.BaseAddress) 'loader walk finds kernel32.dll by name hash'

# ── the TEB stub against NtQueryInformationProcess(ProcessBasicInformation) ──
$pbi = New-Object 'byte[]' (6 * $ptrSize)
$st = [int](Nc $K.qip @([IntPtr](-1), 0, [byte[]]$pbi, [uint32]$pbi.Length, [IntPtr]::Zero))
Assert-True ($st -ge 0) 'NtQueryInformationProcess(ProcessBasicInformation) succeeds'
$peb2 = RdPtr $pbi $ptrSize
Assert-True ($peb2 -eq $script:peb) 'PEB from the TEB stub equals PebBaseAddress'
Write-Host ("PEB OS version {0}.{1} build {2}" -f (MemRd32 $script:peb (Off-Peb 280 164)), (MemRd32 $script:peb (Off-Peb 284 168)), (MemRd16 $script:peb (Off-Peb 288 172)))

# ── a real syscall through an emitted delegate ──
$spi = New-Object 'byte[]' 16
$st = [int](Nc $K.qsi @(1, [byte[]]$spi, [uint32]16, [IntPtr]::Zero))
Assert-True ($st -ge 0) 'NtQuerySystemInformation(SystemProcessorInformation) through a delegate'
Write-Host ("SystemProcessorInformation: arch {0} (9 x64, 0 x86, 12 arm64), level {1}" -f (Test-RdU16 $spi 0), (Test-RdU16 $spi 2))
$imgBase = MemRdPtr $script:peb (Off-Peb 16 8)
$lfOff = MemRd32 $imgBase 60
Write-Host ("host image 0x{0:X}: machine 0x{1:X4}" -f $imgBase.ToInt64(), (MemRdU16 (PtrAdd $imgBase ($lfOff + 4)) 0))

# ── an Rtl routine through an emitted delegate ──
# An export every supported Windows carries, bound here for this probe alone (the agent binds
# nothing it does not call): RtlGetNtSystemRoot is not one such export (Windows 7's ntdll has
# no such export), which is one reason nothing binds it.
$rtlGetVersion = BindNt (Hash-Str 'RtlGetVersion') 'i|b'
$osvi = New-Object 'byte[]' 284
$osvi[0] = [byte]28; $osvi[1] = [byte]1                # dwOSVersionInfoSize = 284 (RTL_OSVERSIONINFOEXW)
$st = [int](Nc $rtlGetVersion (,[byte[]]$osvi))
Assert-True ($st -eq 0) 'RtlGetVersion through a delegate'
Write-Host ("RtlGetVersion -> {0}.{1} build {2}" -f (RdU32 $osvi 4), (RdU32 $osvi 8), (RdU32 $osvi 12))
$pebMajor = MemRd32 $script:peb (Off-Peb 280 164)
Assert-True ((RdU32 $osvi 4) -eq [uint32]$pebMajor) 'RtlGetVersion major version equals the PEB OS version'

# ── registry through ntdll: the console code page (OBJECT_ATTRIBUTES/UNICODE_STRING in
#    one unmanaged block; the registry probe lives in the identity part, this is the raw path)
$oaSize = 48; $usSize = 16
if (-not $is64) { $oaSize = 24; $usSize = 8 }
$oRoot = 8; $oName = 16; $oAttrs = 24
if (-not $is64) { $oRoot = 4; $oName = 8; $oAttrs = 12 }
$blk = MemAlloc ($oaSize + $usSize + $usSize + 8)
try {
    $oa = $blk
    $name = PtrAdd $blk $oaSize
    $keyPath = '\Registry\Machine\SYSTEM\CurrentControlSet\Control\Nls\CodePage'
    $np = Test-WStr $keyPath
    $vp = [IntPtr]::Zero
    try {
        $nl = (U16 $keyPath).Length
        MemWr16 $name 0 $nl
        MemWr16 $name 2 ($nl + 2)
        MemWrPtr $name $ptrSize $np
        MemWr32 $oa 0 $oaSize
        MemWrPtr $oa $oName $name
        MemWr32 $oa $oAttrs 64
        $hk = New-Object 'byte[]' $ptrSize
        $st = [int](Nc $K.okey @([byte[]]$hk, [uint32]131097, [IntPtr]$oa))
        Assert-True ($st -ge 0) ('NtOpenKey(CodePage) succeeds (status 0x{0:X8})' -f $st)
        $key = RdPtr $hk 0
        $vname = PtrAdd $blk ($oaSize + $usSize)
        $vp = Test-WStr 'OEMCP'
        MemWr16 $vname 0 10
        MemWr16 $vname 2 12
        MemWrPtr $vname $ptrSize $vp
        $kvi = New-Object 'byte[]' 128
        $rl = PtrAdd $blk ($oaSize + $usSize + $usSize)   # ResultLength is probed - never NULL
        $st = [int](Nc $K.qvkey @([IntPtr]$key, [IntPtr]$vname, 2, [byte[]]$kvi, [uint32]$kvi.Length, [IntPtr]$rl))
        Assert-True ($st -ge 0) ('NtQueryValueKey(OEMCP) succeeds (status 0x{0:X8})' -f $st)
        # class 2 = KeyValuePartialInformation: TitleIndex, Type, DataLength, then the data
        $dLen = [int](RdU32 $kvi 8)
        Assert-True ($dLen -ge 4 -and $dLen -le 16) 'OEMCP value is a short UTF-16 string'
        Write-Host ("OEMCP = '{0}'" -f (S16 $kvi 12 ($dLen - 2)))
        Nt-Close $key
    } finally { MemFree $np; if ($vp -ne [IntPtr]::Zero) { MemFree $vp } }
} finally { MemFree $blk }

# ── RWX + unmanaged alloc round trip ──
$blk2 = Test-VirtualAlloc 4096 64
Assert-True ($blk2 -ne [IntPtr]::Zero) 'NtAllocateVirtualMemory (commit + reserve, PAGE_EXECUTE_READWRITE)'
Assert-True ((Test-MemState $blk2) -eq 4096) 'the block is committed before the release'
MemWrBytes $blk2 0 ([byte[]](1, 2, 3, 4))
$rb = New-Object 'byte[]' 4
MemRdBytes $blk2 $rb 4
Assert-True ($rb[0] -eq 1 -and $rb[3] -eq 4) 'write/read through Marshal on allocated memory'
# NtFreeVirtualMemory takes two shapes by build - (handle, &base, &size, MEM_RELEASE) and, with
# a ZeroBits slot before the size, (handle, &base, 0, &size, MEM_RELEASE). Which one a build
# takes is observed here, never assumed from its number: on a fresh block the shape the agent
# tries first is called, and when the build does not take it, it must answer an error and leave
# the block committed - which is what lets Nt-Free go on to the other one. (64-bit tries the
# shape without ZeroBits first; 32-bit the one with it unless the build is known to take the
# other - on 32-bit only that wrong call is known to be harmless, so it is the only one made.)
$build = MemRdU16 $script:peb (Off-Peb 288 172)
$probe = Test-VirtualAlloc 4096 64
$noZeroFirst = $is64
if (-not $is64) { $noZeroFirst = $build -ge 20348 }
$usedNoZero = $noZeroFirst
$st = Test-FreeShape $probe $noZeroFirst
if ($st -lt 0) {
    Assert-True ((Test-MemState $probe) -eq 4096) ('the shape this build does not take answers an error and leaves the block committed (0x{0:X8})' -f $st)
    $usedNoZero = -not $noZeroFirst
    $st = Test-FreeShape $probe $usedNoZero
}
Assert-True ($st -ge 0) ('NtFreeVirtualMemory releases the block (0x{0:X8})' -f $st)
Assert-True ((Test-MemState $probe) -eq 65536) 'the address reads MEM_FREE afterwards'
$bits = '32'; if ($is64) { $bits = '64' }
$shape = 'with'; if ($usedNoZero) { $shape = 'without' }
Write-Host ("NtFreeVirtualMemory on build {0} ({1}-bit): the shape {2} ZeroBits" -f $build, $bits, $shape)
if ($is64) {
    # A wrong shape is harmless on both sides on 64-bit: the shape this build does not take,
    # on a fresh block - an error, nothing released.
    $other = Test-VirtualAlloc 4096 64
    $stOther = Test-FreeShape $other (-not $usedNoZero)
    Assert-True ($stOther -lt 0 -and (Test-MemState $other) -eq 4096) ('the other shape answers an error and leaves the block committed (0x{0:X8})' -f $stOther)
}
$stFree = Nt-Free $blk2
Assert-True ($stFree -ge 0) ('Nt-Free answers a success status (0x{0:X8})' -f $stFree)
Assert-True ((Test-MemState $blk2) -eq 65536) 'Nt-Free releases the block (the address reads MEM_FREE afterwards)'

# ── the export table ──
# Hashed once out of ntdll's export directory, keyed by the agent's own name hash. The buffer
# is read inline (on 2.0 a helper call costs by the size of the array handed to it: a helper
# per name made this half a minute), so the table is cross-checked against the hash function.
Assert-True ($exports.Count -gt 1000) 'ntdll exports are hashed into the table'
Assert-True ($exports.ContainsKey((Hash-Str 'NtClose'))) 'the table is keyed by the name hash (NtClose is in it)'
Assert-True ($exports.ContainsKey((Hash-Str 'RtlGetVersion'))) 'the table is keyed by the name hash (RtlGetVersion is in it)'
Assert-True (($exports[(Hash-Str 'NtClose')].ToInt64() - $script:ntdll.ToInt64()) -gt 0) 'an entry is an address inside ntdll'

# ── every bound export is a called one ──
# A binding nothing calls is not free: a missing export throws and ends the agent before its
# first dial, and Windows 7's ntdll lacks at least one (RtlGetNtSystemRoot). So each alias
# Init-Ntbind binds must be read somewhere outside that function.
$kernelText = [IO.File]::ReadAllText((Join-Path $script:PartsDir '20-kernel.ps1'))
$bindBlock = [regex]::Match($kernelText, '(?s)function Init-Ntbind \{.*?\n    \}').Value
Assert-True ($bindBlock.Length -gt 0) 'Init-Ntbind is found in the kernel part'
$kernelUse = $kernelText.Replace($bindBlock, '')
$partsUse = $kernelUse
foreach ($f in (Get-PartPaths)) { if ((Split-Path -Leaf $f) -ne '20-kernel.ps1') { $partsUse = $partsUse + [IO.File]::ReadAllText($f) } }
$bound = @([regex]::Matches($bindBlock, '\$K\.(\w+) = BindNt ') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
Assert-True ($bound.Count -ge 30) ('Init-Ntbind binds the native surface (' + $bound.Count + ' aliases)')
foreach ($alias in $bound) {
    Assert-True ([regex]::IsMatch($partsUse, ('\$K\.' + $alias + '\b'))) ('$K.' + $alias + ' is bound and called somewhere')
}

# ── the PowerShell 2.0 argument path ──
# 2.0 wraps every function result in a PSObject and the binder behind a native call refuses a
# wrapped argument; Bare-Args strips the wrappers inside the three reflection helpers, and
# only when the engine is 2.0. The refusal is reproduced here with a hand-wrapped value on
# every engine: the switch is forced off for the refusal and on for the pass, and put back to
# what this engine made of it.
$ps2Own = $script:ps2
$mbi3 = New-Object 'byte[]' 64
$mbiP = New-Object 'byte[]' 64
# a low address, asked about (not read), and ntdll's mapped header for the read
$wrapped = New-Object 'System.Management.Automation.PSObject' -ArgumentList ([IntPtr]65536)
$wrappedBase = New-Object 'System.Management.Automation.PSObject' -ArgumentList ([IntPtr]$script:ntdll)
$oStateW = 32; if (-not $is64) { $oStateW = 16 }           # MEMORY_BASIC_INFORMATION's State, by process width
# the same query with a plain argument: what the wrapped call must answer. No state is assumed
# for the address - whether it is free or committed is the system's business.
$stP = [int](Nc $K.qvm @([IntPtr](-1), [IntPtr]65536, 0, [byte[]]$mbiP, [uint32]64, [IntPtr]::Zero))
Assert-True ($stP -eq 0) 'the memory query with a plain argument answers'
$refused = $false
$script:ps2 = $false
try { $null = Nc $K.qvm @([IntPtr](-1), $wrapped, 0, [byte[]]$mbi3, [uint32]64, [IntPtr]::Zero) } catch { $refused = $true }
Assert-True $refused 'with the 2.0 switch off a wrapped argument is refused, as 2.0 itself refuses it'
$stW = -1
$vW = -1
try {
    $script:ps2 = $true
    $stW = [int](Nc $K.qvm @([IntPtr](-1), $wrapped, 0, [byte[]]$mbi3, [uint32]64, [IntPtr]::Zero))
    $vW = [int](@(CallStatic $marshal 'ReadInt32' @($wrappedBase, [int]0))[0])
} finally { $script:ps2 = $ps2Own }
$stateW = RdU32 $mbi3 $oStateW
Assert-True ($stW -eq 0 -and $stateW -eq (RdU32 $mbiP $oStateW)) 'with the 2.0 switch on the same wrapped argument goes through the native call and answers like the plain one'
Assert-True ($vW -eq (MemRd32 $script:ntdll 0)) 'with the 2.0 switch on a wrapped argument goes through InvokeMember too'
Assert-True ($script:ps2 -eq $ps2Own) 'the switch is back to what this engine made of it'
Write-Host ('the engine is 2.0: ' + $ps2Own)
Write-Host 'ALL KERNEL CHECKS PASSED'
