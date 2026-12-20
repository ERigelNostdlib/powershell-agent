# Crypto vectors for the agent's script crypto (runs under powershell.exe 5.1, both bitnesses):
#   RFC 8439 ChaCha20 / Poly1305 / ChaCha20-Poly1305, SHA-256 (FIPS 180-4), HMAC-SHA256 and
#   HKDF (RFC 4231 / RFC 5869), secp256r1 field arithmetic and scalar multiplication
#   (reference values from a plain-Python EC), and a round of timing.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/test-crypto.ps1
param([switch]$NoTiming)
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'lib.ps1')

# 22-structs and 42-tls come in for the key schedule's Tls-Phase / Tls-Verify (functions only)
$names = @('10-prelude.ps1', '22-structs.ps1', '30-crypto.ps1', '31-crypto-hot.ps1', '32-ecc.ps1', '42-tls.ps1')
Assert-PartsParse $names
foreach ($p in (Get-PartPaths $names)) { . $p }

function Hex2Bytes([string]$h) {
    $b = New-Object 'byte[]' ($h.Length / 2)
    for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = [byte][Convert]::ToInt32($h.Substring($i * 2, 2), 16) }
    return ,$b
}
function Bytes2Hex([byte[]]$b) {
    $s = ''
    foreach ($x in $b) { $s = $s + $x.ToString('x2') }
    return $s
}
function Assert-Hex([byte[]]$got, [string]$want, [string]$what) {
    $g = Bytes2Hex $got
    if ($g -ne $want) { throw ("FAIL: {0}`n  got  {1}`n  want {2}" -f $what, $g, $want) }
    Write-Host "ok   $what"
}
function Assert-Eq($a, $b, [string]$what) { if ($a -ne $b) { throw "FAIL: $what ($a vs $b)" }; Write-Host "ok   $what" }

# The generated multiply takes its product words by remainder, never by mask: a partial sum
# there is a full 64-bit value, and PowerShell 2.0's -band is signed 64-bit only - it throws on
# 2^63 or more, which is where the agent's first dial on a stock Windows 7 died. The file is
# generated (tools/gen_crypto_hot.py); this holds it to the remainder.
$hotText = [IO.File]::ReadAllText((Join-Path $script:PartsDir '31-crypto-hot.ps1'))
$productMasks = [regex]::Matches($hotText, '\$t = [^\r\n]*\* \$b\d[^\r\n]*-band')
Assert-Eq $productMasks.Count 0 'no product line of the generated multiply masks its sum (2.0''s -band throws on 2^63 or more)'
$productLines = [regex]::Matches($hotText, '\$t = [^\r\n]*\* \$b\d[^\r\n]*% \$p')
Assert-Eq $productLines.Count 64 'the generated multiply takes its 64 product words by remainder'

# ── ChaCha20 block (RFC 8439 2.3.2) ──
$key = New-Object 'byte[]' 32
for ($i = 0; $i -lt 32; $i++) { $key[$i] = [byte]$i }
$nonce = Hex2Bytes '000000090000004a00000000'
$s = ChaCha-State $key $nonce 0
$s[12] = [uint64]1
$out = New-Object 'byte[]' 64
ChaCha20-Xor $s $out 0 64
Assert-Hex $out '10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e' 'ChaCha20 block (RFC 8439 2.3.2)'

# -- ChaCha20 encryption (RFC 8439 2.4.2; its nonce differs from 2.3.2's) --
$pt = (New-Object 'Text.UTF8Encoding' $false).GetBytes("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
$nonce24 = Hex2Bytes '000000000000004a00000000'
$s = ChaCha-State $key $nonce24 0
$s[12] = [uint64]1
ChaCha20-Stream $s $pt 0 $pt.Length
Assert-Hex $pt '6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d' 'ChaCha20 encryption (RFC 8439 2.4.2)'

# ── Poly1305 (RFC 8439 2.5.2) ──
$pkey = Hex2Bytes '85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b'
$msg = (New-Object 'Text.UTF8Encoding' $false).GetBytes('Cryptographic Forum Research Group')
$tag = New-Object 'byte[]' 16
Poly1305 $pkey 0 $msg 0 $msg.Length $tag 0
Assert-Hex $tag 'a8061dc1305136c6c22b8baf0c0127a9' 'Poly1305 (RFC 8439 2.5.2)'
# an empty message and a 16-byte message (the padding paths)
Poly1305 $pkey 0 $msg 0 0 $tag 0
Assert-Hex $tag '0103808afb0db2fd4abff6af4149f51b' 'Poly1305 of the empty message is the pad (key[16..32])'
Poly1305 $pkey 0 $msg 0 16 $tag 0
Poly1305 $pkey 0 $msg 16 16 $tag 0
Poly1305 $pkey 0 $msg 31 3 $tag 0
Assert-Hex $tag '8c4088ecbe07e61acc0b34f1d59c7642' 'Poly1305 of a 3-byte final partial block (reference: big-int Poly1305)'

# ── ChaCha20-Poly1305 AEAD (RFC 8439 2.8.2) ──
$aeadKey = Hex2Bytes '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f'
$aeadNonce = Hex2Bytes '070000004041424344454647'
$aad = Hex2Bytes '50515253c0c1c2c3c4c5c6c7'
$plain = (New-Object 'Text.UTF8Encoding' $false).GetBytes("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
$ct = [byte[]]$plain.Clone()
$s = ChaCha-State $aeadKey $aeadNonce 0
Aead-Seal $s $ct 0 $ct.Length $aad $aad.Length $tag 0
Assert-Hex $tag '1ae10b594f09e26a7e902ecbd0600691' 'ChaCha20-Poly1305 tag (RFC 8439 2.8.2)'
$ctHead = New-Object 'byte[]' 32
CopyBytes $ct 0 $ctHead 0 32
Assert-Hex $ctHead 'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6' 'ChaCha20-Poly1305 ciphertext head (RFC 8439 2.8.2; the tag covers the rest)'
$bad = [byte[]]$tag.Clone()
$bad[15] = $bad[15] -bxor 1
$ctKeep = [byte[]]$ct.Clone()
Assert-Eq (Aead-Open $s $ct 0 $ct.Length $aad $aad.Length $bad 0) $false 'Aead-Open rejects a flipped tag bit'
Assert-Hex $ct (Bytes2Hex $ctKeep) 'Aead-Open decrypts nothing on a bad tag'
$ad2 = [byte[]]$aad.Clone()
$ad2[0] = $ad2[0] -bxor 1
Assert-Eq (Aead-Open $s $ct 0 $ct.Length $ad2 $ad2.Length $tag 0) $false 'Aead-Open rejects a changed AAD'
Assert-Eq (Aead-Open $s $ct 0 $ct.Length $aad $aad.Length $tag 0) $true 'Aead-Open accepts the right tag and AAD'
# The sequence number reaches the nonce in BYTE order - only the first record of a
# connection is sequence 0. The same message under other sequence numbers, against an
# independent reference implementation (big-integer Poly1305 in Python).
$aeadCases = @(
    @(1, '84859675b7804707f0d11f0d280655d7', '8e8adf3d1731d168d665acfcc599a1f4'),
    @(2, '564d1d3d67ddd56214f563cd6cb2b714', '82cba52a749bb1ab96ff34dc9bed2c57'),
    @(16909060, '10858f335aa2d9dad6a3a956bbb27a47', 'cb4a47cae4fd962e1e7c6fc56d98e36d'),
    @(4294967295, '01d6073871eb737b9d20cdef7298b76a', '89152abd03fb6a3c11d59ff7cc6fd20b'))
foreach ($case in $aeadCases) {
    $ct = [byte[]]$plain.Clone()
    $sq = [uint64]$case[0]
    $s = ChaCha-State $aeadKey $aeadNonce $sq
    Aead-Seal $s $ct 0 $ct.Length $aad $aad.Length $tag 0
    Assert-Hex $tag $case[2] ('ChaCha20-Poly1305 tag, sequence ' + $case[0])
    $ctHead16 = New-Object 'byte[]' 16
    CopyBytes $ct 0 $ctHead16 0 16
    Assert-Hex $ctHead16 $case[1] ('ChaCha20-Poly1305 ciphertext head, sequence ' + $case[0])
    $s = ChaCha-State $aeadKey $aeadNonce $sq
    Assert-Eq (Aead-Open $s $ct 0 $ct.Length $aad $aad.Length $tag 0) $true ('Aead-Open, sequence ' + $case[0])
}
$pt2 = ''
foreach ($x in $ct) { $pt2 = $pt2 + [char]$x }
Assert-Eq $pt2 "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it." 'AEAD plaintext restored'

# ── SHA-256 / HMAC / HKDF ──
Assert-Hex (Sha256 (Hex2Bytes '616263')) 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' 'SHA-256("abc")'
Assert-Hex (Sha256 (New-Object 'byte[]' 0)) 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' 'SHA-256("")'
Assert-Hex (Sha256 ((New-Object 'Text.UTF8Encoding' $false).GetBytes('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'))) '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1' 'SHA-256 of a 448-bit message (two compression blocks)'
Assert-Hex (Sha256 ((New-Object 'Text.UTF8Encoding' $false).GetBytes(('a' * 1000)))) '41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3' 'SHA-256 of 1000 x a (multi-block streaming)'
Assert-Hex (Hmac (Hex2Bytes '4a656665') (Hex2Bytes '7768617420646f2079612077616e7420666f72206e6f7468696e673f')) '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843' 'HMAC-SHA256 (RFC 4231 case 2)'
$k131 = New-Object 'byte[]' 131
for ($i = 0; $i -lt 131; $i++) { $k131[$i] = 0xaa }
Assert-Hex (Hmac $k131 ((New-Object 'Text.UTF8Encoding' $false).GetBytes('Test Using Larger Than Block-Size Key - Hash Key First'))) '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54' 'HMAC-SHA256 (RFC 4231 case 6, key > block size)'
Assert-Hex (Hmac (New-Object 'byte[]' 0) (New-Object 'byte[]' 0)) 'b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad' 'HMAC-SHA256 with an empty key and message'
# HKDF-Expand: T(1) = HMAC(secret, info | 1)
$okm = HkdfExpand (Hex2Bytes '077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5') (Hex2Bytes 'f0f1f2f3f4f5f6f7f8f9') 42
Assert-Hex $okm '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865' 'HKDF-Expand (RFC 5869 test vector 1)'
$lab = HkdfLabel (Hex2Bytes '33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a') 'expanded secret' (New-Object 'byte[]' 32) 32
# HKDF-Expand-Label: a known TLS 1.3 derivation, cross-checked by the structure of the label
Assert-Eq $lab.Length 32 'HKDF-Expand-Label yields the requested length'

# ── secp256r1 field arithmetic ──
function Lims([string]$hex) { $f = F-FromBE (Hex2Bytes $hex.PadLeft(64, '0')) 0; return ,$f }
function FLim([uint32[]]$a) {
    $b = New-Object 'byte[]' 32
    for ($i = 0; $i -lt 8; $i++) {
        $v = [uint64]$a[7 - $i]
        $q = $v % 16777216; $b[4 * $i] = [byte](($v - $q) / 16777216); $v = $q
        $q = $v % 65536; $b[1 + 4 * $i] = [byte](($v - $q) / 65536); $v = $q
        $q = $v % 256; $b[2 + 4 * $i] = [byte](($v - $q) / 256); $b[3 + 4 * $i] = [byte]$q
    }
    return (Bytes2Hex $b)
}
$fails = 0
foreach ($line in @(
    '0000000000000000000000000000000000000000000000000000000000000001 0000000000000000000000000000000000000000000000000000000000000001 0000000000000000000000000000000000000000000000000000000000000001',
    '0000000000000000000000000000000000000000000000000000000000000002 0000000000000000000000000000000000000000000000000000000000000003 0000000000000000000000000000000000000000000000000000000000000006',
    'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE 0000000000000000000000000000000000000000000000000000000000000001',
    'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFD 0000000000000000000000000000000000000000000000000000000000000003 FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFF9',
    'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE 0000000000000000000000000000000000000000000000000000000000000002 FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFD',
    '00000000000000000000000000000000000000000000000000000000FFFFFFFF 00000000000000000000000000000000000000000000000000000000FFFFFFFF 000000000000000000000000000000000000000000000000FFFFFFFE00000001',
    '0000000000000000000000000000000100000000000000000000000000000000 0000000000000000000000000000000100000000000000000000000000000000 00000000FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001',
    '8000000000000000000000000000000000000000000000000000000000000000 0000000000000000000000000000000000000000000000000000000000000002 00000000FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001',
    '0000000100000000000000000000000000000000000000000000000000000000 0000000000000000000000000000000000000001000000000000000000000000 FFFFFFFE00000000FFFFFFFEFFFFFFFF000000010000000100000000FFFFFFFF',
    'D23F0824128B2F330C5C7FD0A6A3A4506513270E269E0D37F2A74DE452E6B438 36F675CC81E74EF5E8E25D940ED904759531985D5D9DC9F81818E811892F902B 8A0738A0A9CC1A6BDC2EC5CAD956023880C2FAFB38567705E3A79EA958BE0737',
    '8D116ECE1738F7D93D9C172411E20B8F6B0D549B6F03675A1600A35A099950D8 A170B33839263059F28C105D1FB17C2390C192CFD3AC94AF0F21DDB66CAD4A26 B885DA50D1E04695E4053C5C68703ECC40618F4687DADEAAB26A8B8AAA2077F2',
    '0CB1E29C658CDA1495E60AF593BD04CF0FD630F1F29D0DA9953F48F1A09F76B5 6B4CB2424A23D5962217BEADDBC496CB8E81973E0BECD7B03898D190F9EBDACC 9630D5166A7920B1FB250868F444ED5C73B02BE0B55E7C40E9E317EA81165192',
    'AE97BA94D0EDA82F8F6D05584EF8AA38922766581E27A1C08A6A63EC24EDE6A4 18F135D25F557203301850C5A38FD547923A736994E3BF911A61DBE22E44158B CFB0C7B1E0E5F7C93D79C92CE4E7B179E29EF49D079EBBBC178174DFCC17C846',
    '7F15052434B9B5DF9E7769B10F4205B4907A70C31012F037B64CE4228C38FB29 EC66A78795E761D17731AF10506BF2EFC6F877186D76B07E881ED162AE2EB154 F0584BE2A02D36A9EB8C8EFDD78C295F6A15769BC0D827D1933282EC7CC441F3',
    'C7A2EA20B2F14C942E05319ACB5C74273F98E2774CBD87AD5C90A9587403E430 57EE05CDE00902C77EBFF206867347214CDD2055930D6EAF14F4733F3E7D1BFB 3DEE71D8EA997C4B109B83C7B5E47A561D902CF8BC085B14F1D92841E4E220E9')) {
    $p3 = $line.Split(' ')
    $r = New-F
    F-Mul (Lims $p3[0]) (Lims $p3[1]) $r
    $g = FLim $r
    if ($g -ne $p3[2].ToLower()) { $null = $fails++; Write-Host ("FAIL F-Mul {0} * {1}`n  got  {2}`n  want {3}" -f $p3[0], $p3[1], $g, $p3[2].ToLower()) }
}
Assert-Eq $fails 0 'F-Mul over 15 vectors (edges and random)'
foreach ($line in @(
    '0000000000000000000000000000000000000000000000000000000000000002 7FFFFFFF80000000800000000000000000000000800000000000000000000000',
    'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE',
    'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFD 7FFFFFFF800000008000000000000000000000007FFFFFFFFFFFFFFFFFFFFFFF',
    '0000000000000000000000000000000000000000000000001234567890ABCDEF EE0C667596921ED4C4BE911A45005B555A3E6C1E0018EAD4F735CDB2B56B01B6',
    '0000000000000100000000000000000000000000000000000000000000003039 EA27C099574502BE69C87E6A82AC5AE83796979055491DFDE00187DDFE5913CE')) {
    $p2 = $line.Split(' ')
    $r = New-F
    F-Inv (Lims $p2[0]) $r
    $g = FLim $r
    if ($g -ne $p2[1].ToLower()) { throw ("FAIL F-Inv {0}: got {1} want {2}" -f $p2[0], $g, $p2[1].ToLower()) }
}
Write-Host 'ok   F-Inv over 5 vectors'
# addition / subtraction wrap
$r = New-F
F-Add (Lims ('FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE')) (Lims '0000000000000000000000000000000000000000000000000000000000000002') $r
Assert-Eq (FLim $r) '0000000000000000000000000000000000000000000000000000000000000001' 'F-Add wraps through p'
F-Sub (Lims '0000000000000000000000000000000000000000000000000000000000000001') (Lims '0000000000000000000000000000000000000000000000000000000000000002') $r
Assert-Eq (FLim $r) 'ffffffff00000001000000000000000000000000fffffffffffffffffffffffe' 'F-Sub borrows p (1 - 2 = p - 1)'

# ── F-Add / F-Sub against a loop-based reference, in every aliasing ──
# The reference is the same two operations written over F-AddArr / F-SubArr / F-Cmp - the
# helpers F-Mul's own tail rests on - so it shares nothing with the unrolled pair. The
# destination is tried as a fresh array, as the first operand and as the second: the two
# functions promise to read each limb before they write it.
$refTmp = New-F
function Ref-Add($a, $b, $r) {
    F-Copy $a $refTmp
    $c = F-AddArr $refTmp $b
    if ($c -ne 0 -or (F-Cmp $refTmp $fP)) { $null = F-SubArr $refTmp $fP }
    F-Copy $refTmp $r
}
function Ref-Sub($a, $b, $r) {
    F-Copy $a $refTmp
    $br = F-SubArr $refTmp $b
    if ($br -ne 0) { $null = F-AddArr $refTmp $fP }
    F-Copy $refTmp $r
}
function Same-F($a, $b) { for ($i = 0; $i -lt 8; $i++) { if ($a[$i] -ne $b[$i]) { return $false } }; return $true }
function Snap-P($P) { return ,@((F-Clone $P[0]), (F-Clone $P[1]), (F-Clone $P[2])) }
function Same-P($A, $B) { for ($c = 0; $c -lt 3; $c++) { if (-not (Same-F $A[$c] $B[$c])) { return $false } }; return $true }
# a list object, not @() + += : on 2.0 that append flattens what it is given
$pairs = New-Object 'System.Collections.ArrayList'
for ($pi = 0; $pi -lt 1200; $pi++) {
    $x = F-FromBE (Rand-Bytes 32) 0
    $y = F-FromBE (Rand-Bytes 32) 0
    $null = $pairs.Add(@($x, $y))
}
# at the carries: the modulus and its neighbours, zero, and limbs full enough to make K's
# carry (or borrow) ripple through the whole number
foreach ($line in @(
    '0000000000000000000000000000000000000000000000000000000000000000 0000000000000000000000000000000000000000000000000000000000000000',
    '0000000000000000000000000000000000000000000000000000000000000000 0000000000000000000000000000000000000000000000000000000000000001',
    '0000000000000000000000000000000000000000000000000000000000000001 0000000000000000000000000000000000000000000000000000000000000001',
    'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE 0000000000000000000000000000000000000000000000000000000000000001',
    'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE 0000000000000000000000000000000000000000000000000000000000000002',
    'FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFD FFFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE',
    '00000000FFFFFFFFFFFFFFFF0000000000000000000000000000000000000000 0000000000000000000000000000000100000000000000000000000000000000',
    '00000000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001 0000000000000000000000000000000000000000000000000000000000000001',
    'FFFFFFFEFFFFFFFFFFFFFFFF0000000000000000000000000000000000000001 0000000000000000000000000000000000000000000000000000000000000001',
    'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF 0000000000000000000000000000000000000000000000000000000000000001')) {
    $p2 = $line.Split(' ')
    # the operands through variables: a function result inside an array literal
    # arrives as a plain object array on 2.0
    $ca = Lims $p2[0]; $cb = Lims $p2[1]
    $null = $pairs.Add(@($ca, $cb))
    $null = $pairs.Add(@($cb, $ca))
}
$bad = 0
foreach ($pr in $pairs) {
    $x = $pr[0]; $y = $pr[1]
    $got = New-F; $want = New-F
    F-Add $x $y $got; Ref-Add $x $y $want
    if (-not (Same-F $got $want)) { $bad++ }
    F-Sub $x $y $got; Ref-Sub $x $y $want
    if (-not (Same-F $got $want)) { $bad++ }
    $got = F-Clone $x; Ref-Add $x $y $want; F-Add $got $y $got
    if (-not (Same-F $got $want)) { $bad++ }
    $got = F-Clone $x; Ref-Sub $x $y $want; F-Sub $got $y $got
    if (-not (Same-F $got $want)) { $bad++ }
    $got = F-Clone $y; Ref-Add $x $y $want; F-Add $x $got $got
    if (-not (Same-F $got $want)) { $bad++ }
    $got = F-Clone $y; Ref-Sub $x $y $want; F-Sub $x $got $got
    if (-not (Same-F $got $want)) { $bad++ }
}
Assert-Eq $bad 0 ('F-Add / F-Sub: a fresh destination, the destination as the first operand and as the second, over ' + $pairs.Count + ' pairs (random, and at the carries) agree with the loop-based reference')

# ── secp256r1 group (reference values from a plain-Python EC) ──
$G = @($eGx, $eGy, (New-F))
$G[2][0] = [uint32]1
$pub = New-Object 'byte[]' 65
$two = Lims '0000000000000000000000000000000000000000000000000000000000000002'
$R = Ec-Mul $two $G
Ec-Affine $R $pub 0
Assert-Hex $pub ('04' + '7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978' + '07775510DB8ED040293D9AC69F7430DBBA7DADE63CE982299E04B79D227873D1').ToLower() '2G (Jacobian doubling + affine)'
$k1 = Lims 'DEADBEEFCAFEBABE0123456789ABCDEF00112233445566778899AABBCCDDEEFF'
$R = Ec-Mul $k1 $G
Ec-Affine $R $pub 0
Assert-Hex $pub ('04' + '43632A255A62C143642DC3889DEF4C5BBE5AE86C28BE31B8A6294880D2BB8274' + 'D1BDDCE7B77F255047910B199CF4A0F67120CB14206603AAECA86025A917723C').ToLower() 'k*G, k = deadbeef... (sliding windows)'
$nm1 = New-F
F-Copy $eN $nm1
$null = F-SubArr $nm1 ([uint32[]]@(1, 0, 0, 0, 0, 0, 0, 0))
$R = Ec-Mul $nm1 $G
Ec-Affine $R $pub 0
Assert-Hex $pub ('04' + '6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296' + 'B01CBD1C01E58065711814B583F061E9D431CCA994CEA1313449BF97C840AE0A').ToLower() '(n-1)*G = -G'
$nb = New-F; F-Copy $eN $nb; $null = F-SubArr $nb ([uint32[]]@(2, 0, 0, 0, 0, 0, 0, 0))
$pb2 = New-Object 'byte[]' 65; $R = Ec-Mul $nb $G; Ec-Affine $R $pb2 0
Assert-Hex $pb2 ('04' + '7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978' + 'F888AAEE24712FC0D6C26539608BCF244582521AC3167DD661FB4862DD878C2E').ToLower() '(n-2)*G = -2G'
$nb = New-F; F-Copy $eN $nb; $null = F-SubArr $nb ([uint32[]]@(3, 0, 0, 0, 0, 0, 0, 0))
$pb2 = New-Object 'byte[]' 65; $R = Ec-Mul $nb $G; Ec-Affine $R $pb2 0
Assert-Hex $pb2 ('04' + '5ECBE4D1A6330A44C8F7EF951D4BF165E6C6B721EFADA985FB41661BC6E7FD6C' + '78CB9BF2B6670082C8B4F931E59B5D1327D54FCAC7B047C265864ED85D82AFCD').ToLower() '(n-3)*G'
$nb = New-F; F-Copy $eN $nb; $null = F-SubArr $nb ([uint32[]]@(5, 0, 0, 0, 0, 0, 0, 0))
$pb2 = New-Object 'byte[]' 65; $R = Ec-Mul $nb $G; Ec-Affine $R $pb2 0
Assert-Hex $pb2 ('04' + '51590B7A515140D2D784C85608668FDFEF8C82FD1F5BE52421554A0DC3D033ED' + '1F3E82566FB58D83751E40C9407586D9F2FED1002B27F7772E2F44BB025E925B').ToLower() '(n-5)*G'
$small = Lims '0000000000000000000000000000000000000000000000000000000000000005'
$R = Ec-Mul $small $G
Ec-Affine $R $pub 0
Assert-Eq $pub[0] 4 '5*G has the uncompressed prefix'
$da = Lims '18a24d1c1c2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c'
$db = Lims '2b7e151628aed2a6abf7158809cf4f3c6a1f0d2e3b4c5a6978869507e1c2d3a'
$A = Ec-Mul $da $G
$B = Ec-Mul $db $G
$pubA = New-Object 'byte[]' 65; $pubB = New-Object 'byte[]' 65
Ec-Affine $A $pubA 0
Ec-Affine $B $pubB 0
Assert-Hex $pubA ('04' + '3A45BACE0223F90CD15C8DA5562A47E31FB4D1995B13435366BF5B6C6F5A8784' + '137D0EF940086DEFF2AB122B19373B26799D058AA7FF12C1374203E4140BB5C5').ToLower() 'dA*G'
$secA = New-Object 'byte[]' 32; $secB = New-Object 'byte[]' 32
$null = Ec-Shared $da $pubB 0 $secA 0
$null = Ec-Shared $db $pubA 0 $secB 0
Assert-Hex $secA '2514a87d97c0dd87c98f61810eb3d4146b46d37838b4f9b1a4de42dbc11f099a' 'ECDH shared secret dA*(dB*G)'
Assert-Hex $secB '2514a87d97c0dd87c98f61810eb3d4146b46d37838b4f9b1a4de42dbc11f099a' 'ECDH shared secret dB*(dA*G) (symmetry)'
Assert-Eq (Ec-Shared $da $pubA 0 $secB 0) $true 'Ec-Shared accepts an uncompressed point'
$pubA[0] = 3
Assert-Eq (Ec-Shared $da $pubA 0 $secB 0) $false 'Ec-Shared rejects a compressed/unknown point form'

# ── key generation round trip (random) ──
$kp = Ec-GenKey
Assert-Eq $kp[1].Length 65 'Ec-GenKey: 65-byte public key'
$one = Lims '0000000000000000000000000000000000000000000000000000000000000001'
$pubIn = Ec-FromPublic $kp[1] 0
$Chk = Ec-Mul $one $pubIn
$chkPub = New-Object 'byte[]' 65
Ec-Affine $Chk $chkPub 0
Assert-Hex $chkPub (Bytes2Hex $kp[1]) 'Ec-GenKey: the public key decodes back to a curve point'
$rb = Rand-Bytes 64
Assert-Eq ($rb.Length -and ($rb[0] -ne $rb[32] -or $rb[1] -ne $rb[33])) $true 'Rand-Bytes fills the buffer'

# ── the multiplication on its own: the scalar modulo n, the point at infinity ──
$R = Ec-Mul $eN $G
Assert-Eq (F-IsZero $R[2]) $true 'n*G is the point at infinity (Z = 0)'
$zero = New-F
$R = Ec-Mul $zero $G
Assert-Eq (F-IsZero $R[2]) $true '0*G is the point at infinity (Z = 0)'
$np1 = F-Clone $eN
$null = F-AddArr $np1 ([uint32[]]@(1, 0, 0, 0, 0, 0, 0, 0))
$np1Keep = F-Clone $np1
$R = Ec-Mul $np1 $G
Ec-Affine $R $pb2 0
Assert-Hex $pb2 ('04' + '6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296' + '4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5').ToLower() '(n+1)*G = G: the scalar is taken modulo n'
Assert-Eq (Same-F $np1 $np1Keep) $true '...and the array the caller passed is left as it was'
$np2 = F-Clone $eN
$null = F-AddArr $np2 ([uint32[]]@(2, 0, 0, 0, 0, 0, 0, 0))
$R = Ec-Mul $np2 $G
Ec-Affine $R $pb2 0
Assert-Hex $pb2 ('04' + '7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978' + '07775510DB8ED040293D9AC69F7430DBBA7DADE63CE982299E04B79D227873D1').ToLower() '(n+2)*G = 2G'
# the largest scalar there is: 2^256 - 1, which is 2^256 - n - 1 below the order twice over
$R = Ec-Mul ([uint32[]]@(4294967295, 4294967295, 4294967295, 4294967295, 4294967295, 4294967295, 4294967295, 4294967295)) $G
Ec-Affine $R $pb2 0
Assert-Hex $pb2 ('04' + 'F72CBD240E26C0D21B1023179586EB532C6102C49C3677CC1A3D132B9DB9D31A' + '43E4CA77E2A36621DC0DBD91BFE7A5D223250EF0CDCA831EE453D93FA83408A7').ToLower() '(2^256-1)*G: the scalar is taken modulo n'

# ── k*G over scalars that exercise every window shape ──
# Reference values from a plain-Python EC: each width at the top of the scalar, windows
# back to back and across runs of zeros, across a limb boundary, a set bit every other
# position (the most windows there can be), the neighbourhood of 2^255, just below the
# group order, and fixed random ones.
$bad = 0; $vec = 0
foreach ($line in @(
    '0000000000000000000000000000000000000000000000000000000000000003 5ECBE4D1A6330A44C8F7EF951D4BF165E6C6B721EFADA985FB41661BC6E7FD6C 8734640C4998FF7E374B06CE1A64A2ECD82AB036384FB83D9A79B127A27D5032',
    '0000000000000000000000000000000000000000000000000000000000000005 51590B7A515140D2D784C85608668FDFEF8C82FD1F5BE52421554A0DC3D033ED E0C17DA8904A727D8AE1BF36BF8A79260D012F00D4D80888D1D0BB44FDA16DA4',
    '0000000000000000000000000000000000000000000000000000000000000007 8E533B6FA0BF7B4625BB30667C01FB607EF9F8B8A80FEF5B300628703187B2A3 73EB1DBDE03318366D069F83A6F5900053C73633CB041B21C55E1A86C1F400B4',
    '000000000000000000000000000000000000000000000000000000000000000F F0454DC6971ABAE7ADFB378999888265AE03AF92DE3A0EF163668C63E59B9D5F B5B93EE3592E2D1F4E6594E51F9643E62A3B21CE75B5FA3F47E59CDE0D034F36',
    '0000000000000000000000000000000000000000000000000000000000000010 76A94D138A6B41858B821C629836315FCD28392EFF6CA038A5EB4787E1277C6E A985FE61341F260E6CB0A1B5E11E87208599A0040FC78BAA0E9DDD724B8C5110',
    '0000000000000000000000000000000000000000000000000000000000000011 47776904C0F1CC3A9C0984B66F75301A5FA68678F0D64AF8BA1ABCE34738A73E AA005EE6B5B957286231856577648E8381B2804428D5733F32F787FF71F1FCDC',
    '0000000000000000000000000000000000000000000000000000000000000013 CB6D2861102C0C25CE39B7C17108C507782C452257884895C1FC7B74AB03ED83 58D7614B24D9EF515C35E7100D6D6CE4A496716E30FA3E03E39150752BCECDAA',
    '0000000000000000000000000000000000000000000000000000000000000055 84D067191CAFFC0E3FBEA9CF65BDD242A942F1F95DAB91751F97FEA1C9F64E8B D8C9D818F5B6EA38C68BFD91CAF3F8B361304A7C351EF683C46FBCD4B30900D9',
    '00000000000000000000000000000000000000000000000000000000000000F0 99299BAA8B91BCF5076CBF03F2482B08576B2B057CD50E962767456E87E030EF 5CC2E3D3333F8E18BF338101A6CEAA7957C12C499F4008444D8E6B7DD8D9AA9A',
    '00000000000000000000000000000000000000000000000000000000000000F1 559A141238DD6A51CE41C8A692430AF4B81D78A04B90290AFB173B97EEB6BAD1 CAA72FD43D0D3092D6E08724E3843AF19ABC985351A20B3F055CD7B495BC96B0',
    '000000000000000000000000000000000000000000000000000000000000FFFF F249104D0E6F8F29E6016277780CDA84DC84B83BC3D899DFB736CA0831FBE8CF B57E12FCDB031F59CAB81B1C6B1E1C07E4512E52CE832F1A0CEDEFFF8B4340E9',
    '0000000000000000000000000000000000000000000000000000000000010001 1A32B7207DFACE203FDEE0CE2A4C7E1D33D4003D227B23A5404751A0106A9BB7 5B09ABF820D0206B43E965BFC80EAED843F80E06C545A705F400133A6C55BCE4',
    '00000000000000000000000000000000F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0 68ED2FBF02D9AF19F5C20932C37EE2E83401249D4B7B1CCB7CFFD3D760D1867A 3AEA0215234B5DFD60484330C15658EC7105247C76E890134F4E981CD891EDCD',
    '0000000000000000000000000000000000000000000000000000000100000001 E35798220CEDC02A608548C24AA7358F830895E4FCCC3AC216FC51FF8101E6E4 700F948E1F433A2DF3E4B396768A3299F0570BEDC523E6EFAAD2B99852C392C3',
    '00000000000000000000000000000000000000000000000000000001FFFFFFFF 5A9207A6FE12403EA7F472220DE90CF631880EE5384DA9001AA947EA5E9F3DA7 4A352D1B24F06E4B0146789AAF4FF2CB46FBDB530E82E9ADC92FE33126748F8E',
    '7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF C1D17269E46E387ACBE299EC2CC9CC2DADA3F05E4CF412F2AD946B700AA2613A EDB7744F370C13A4F49957D54FF798119D111F69129C24DB5F5FB84162909DBB',
    '8000000000000000000000000000000000000000000000000000000000000001 F808033C1C060C40DB4B76F8C62DC8F16AA316952DA3D54CFAC436F9F815161A 4CF4E7923C8FCC355EBBAEDDAF2661D1A83CBF836A675A3FE979CC8646A8BF72',
    'F000000000000000000000000000000000000000000000000000000000000001 D7F0A34CE916C18219056EF7695E1660281910559FE81775B620F81D76B31EC6 61EFB86FD50F58CFF94064F1A706429C99283C4050D4226F824E6F7DBDB1C956',
    'F555555555555555555555555555555555555555555555555555555555555555 550BAE60DBD34A62CF0FE58663F35BBB07E5F71F1341D5589EE5F091FE4B63A9 62BDAB454DBB5B8B31B18FEB29D3991112C8E83020DEC1D5886C1A5E5A5F9A85',
    'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA 38014C603C89DA9712426320EE53A94C795DDA3B90BB5B0791AE8F5DB486B7DB 25E3AA368EDE37B96566F66590F89EA2AC834BCD61541B90738CBC8294706C96',
    '5555555555555555555555555555555555555555555555555555555555555555 57E977F6DB7E33C3FE7ACF2842ED987009CAF56D458682FCA447B7D3D762AB34 C5AB3770BA573BDFF5414065640FFB5B346DFA84DEC4DB4D68E5F59CC471C2EC',
    'FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632550 6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296 B01CBD1C01E58065711814B583F061E9D431CCA994CEA1313449BF97C840AE0A',
    'FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC63254F 7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978 F888AAEE24712FC0D6C26539608BCF244582521AC3167DD661FB4862DD878C2E',
    'FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632540 47776904C0F1CC3A9C0984B66F75301A5FA68678F0D64AF8BA1ABCE34738A73E 55FFA1184A46A8D89DCE7A9A889B717C7E4D7FBCD72A8CC0CD0878008E0E0323',
    'FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632452 F44B39759A2E6DB723A6F90249972DFD08E95380F1FCA470EACD1D03E5EDF214 4105032FDDC35F9B0F5F24B1156C00F95DEE90367E085B56BC95726E85FD2121',
    'FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC622552 F249104D0E6F8F29E6016277780CDA84DC84B83BC3D899DFB736CA0831FBE8CF 4A81ED0224FCE0A73547E4E394E1E3F81BAED1AE317CD0E5F312100074BCBF16',
    'CFBF22AE6300E8365A32B44E2707161494D566F01134F1B19A439881D09CBB52 725B2A372AFEC38381F2FF7DAC8A339B6D795C4474C664E1D1DE2EE636ADF0A0 760D6D17E8A0BA55206D1FF000A5E96A06CDEECFAC236376BE241F40FF944FDF',
    '7183D120E6F307A2C9A629A3BCFCDF646FF39440D3A1D9A1BD7650F540724E73 DCC8DCDE2D7008421FDE3F8F71930DFD8B914AFB6A967266BEAE3C675A8FA311 572B2F3946615D7FF6813AD5D9683BE21EC0E551484F51E664302974FC235406',
    '1B89495CA2D2B11C24A097385FE4B8D668C22A25FDDF4F916E35AE748B9B6503 7787F6C66C71AEF089C4F64E98B17DCD517673B24D38DD33BAE0F5B7D93AE654 35DA64F29A6452C73786F32CAF823461AC9374ABB3E26C08DCB9515C2F5BB610',
    '9110CAF3A129E9A9C710C9D41FDBE8EA6AD9E6D7ADF3CBA32B11BA0DA1DAD6EE 1180BD4C04B8328D997BFD3399F8CADD5A2FA080C56C80B03D8FE6C1EBB00D31 47E197A518DBBDACF58000208F2311BCB759C6DCEECBBE63F1711595BAA3B24E',
    'CE9F9D2A2598F4C9EE7ED52F8FCD4FEEA51BB62F1A73FE2D8C3CF7AA37D36FFD 6602D5498541E43260320D91F6E517DE7D8B624896AA227DFFC3F4227A01791B C9356AD3250A75D41F840FC92A81DB766221E19CDAC22ECBE6854E66FCDC8752',
    'E520084136700DCC366234F5168255CCFA3D536A46554B5E77ECDA6D5A5BD94D ECEA3C5B763F49DD3DCC50B8F75F96FBCAF7103AEEFA915D341F4D88C4D9D215 4B67067DE41E3CC61757084E1820B1907F73374EF3FF8DD40BB1F32F61A5E834',
    '3831B41EEE3430AD71400D032AAEAF36755005C2B6E3929D66DBB30BC2452015 DF7BCE767518BC01475D44CE0B5A0EBD1001F6CC8365D6A87F76D61551190AC8 0FAFC09062B44136DF3B3FD7193D1E018CB4753E7FFC0A28A7C95F0A8E075B8E',
    '57C996E3179569BFF431035AB2E5513336D8C58AEEBCCE73EEF853C8786DC14C B27295A3FE756B0FEA5A2A6FC02E247CA4E3F93ADD21DF5E405BEC21CCDEE912 0A5134792C92AED78731E95977CBB1CF3AF4614B18911F7BD8A0956B0F322506')) {
    $p3 = $line.Split(' ')
    $vec++
    $R = Ec-Mul (Lims $p3[0]) $G
    Ec-Affine $R $pub 0
    if ((Bytes2Hex $pub) -ne ('04' + $p3[1] + $p3[2]).ToLower()) { $bad++; Write-Host ("FAIL k*G, k = {0}: got {1}" -f $p3[0], (Bytes2Hex $pub)) }
}
Assert-Eq $bad 0 ('k*G over ' + $vec + ' reference scalars (every window shape)')

# ── the reference: a Montgomery ladder with a masked conditional swap ──
# on its own loop-based add / subtract (Ref-Add / Ref-Sub above). It shares nothing with
# Ec-Mul, Ec-Double and Ec-Add but F-Mul, so its agreement pins the windows and the
# unrolled add / subtract together, and the reference values above pin F-Mul.
$refC0 = [uint32[]]@(60611247, 205927741, 1491624315, 1125713234, 0, 0, 4294967295, 0)
function Ref-Cswap($A, $B, [uint32]$msk) {
    for ($c = 0; $c -lt 3; $c++) {
        $x = $A[$c]; $y = $B[$c]
        for ($i = 0; $i -lt 8; $i++) {
            $t = $msk -band ($x[$i] -bxor $y[$i])
            $x[$i] = $x[$i] -bxor $t
            $y[$i] = $y[$i] -bxor $t
        }
    }
}
function Ref-Double($P) {
    $X = $P[0]; $Y = $P[1]; $Z = $P[2]
    $delta = New-F; F-Sqr $Z $delta
    $gamma = New-F; F-Sqr $Y $gamma
    $beta = New-F; F-Mul $X $gamma $beta
    $t1 = New-F; Ref-Sub $X $delta $t1
    $t2 = New-F; Ref-Add $X $delta $t2
    $alpha = New-F; F-Mul $t1 $t2 $alpha
    Ref-Add $alpha $alpha $t1
    Ref-Add $t1 $alpha $alpha
    $beta4 = New-F; Ref-Add $beta $beta $beta4; Ref-Add $beta4 $beta4 $beta4
    $beta8 = New-F; Ref-Add $beta4 $beta4 $beta8
    $X3 = New-F; F-Sqr $alpha $X3; Ref-Sub $X3 $beta8 $X3
    $Z3 = New-F; Ref-Add $Y $Z $Z3; F-Sqr $Z3 $Z3; Ref-Sub $Z3 $gamma $Z3; Ref-Sub $Z3 $delta $Z3
    $t1 = New-F; Ref-Sub $beta4 $X3 $t1
    $t3 = New-F; F-Mul $alpha $t1 $t3
    $t2 = New-F; F-Sqr $gamma $t2; Ref-Add $t2 $t2 $t2; Ref-Add $t2 $t2 $t2; Ref-Add $t2 $t2 $t2
    $Y3 = New-F; Ref-Sub $t3 $t2 $Y3
    return ,@($X3, $Y3, $Z3)
}
function Ref-AddPt($P, $Q) {
    $X1 = $P[0]; $Y1 = $P[1]; $Z1 = $P[2]
    $X2 = $Q[0]; $Y2 = $Q[1]; $Z2 = $Q[2]
    $Z1Z1 = New-F; F-Sqr $Z1 $Z1Z1
    $Z2Z2 = New-F; F-Sqr $Z2 $Z2Z2
    $U1 = New-F; F-Mul $X1 $Z2Z2 $U1
    $U2 = New-F; F-Mul $X2 $Z1Z1 $U2
    $S1 = New-F; F-Mul $Y1 $Z2 $S1; F-Mul $S1 $Z2Z2 $S1
    $S2 = New-F; F-Mul $Y2 $Z1 $S2; F-Mul $S2 $Z1Z1 $S2
    $H = New-F; Ref-Sub $U2 $U1 $H
    $t = New-F; Ref-Add $H $H $t
    $I = New-F; F-Sqr $t $I
    $J = New-F; F-Mul $H $I $J
    $t = New-F; Ref-Sub $S2 $S1 $t
    $r = New-F; Ref-Add $t $t $r
    $V = New-F; F-Mul $U1 $I $V
    $X3 = New-F; F-Sqr $r $X3
    $t = New-F; Ref-Add $V $V $t; Ref-Add $t $J $t
    Ref-Sub $X3 $t $X3
    $Z3 = New-F; Ref-Add $Z1 $Z2 $Z3; F-Sqr $Z3 $Z3; Ref-Sub $Z3 $Z1Z1 $Z3; Ref-Sub $Z3 $Z2Z2 $Z3; F-Mul $Z3 $H $Z3
    $Y3 = New-F; Ref-Sub $V $X3 $Y3; F-Mul $r $Y3 $Y3
    $t = New-F; F-Mul $S1 $J $t; Ref-Add $t $t $t
    Ref-Sub $Y3 $t $Y3
    return ,@($X3, $Y3, $Z3)
}
# k any 8-limb value: the ladder starts at (P, 2P) - the implicit leading 1 of a 256-bit
# scalar - so what it computes is ((2^256 + k) mod n) * P.
function Ref-Ladder([uint32[]]$k, $P) {
    $R0 = @((F-Clone $P[0]), (F-Clone $P[1]), (F-Clone $P[2]))
    $R1 = Ref-Double $R0
    for ($li = 7; $li -ge 0; $li--) {
        $w = [uint64]$k[$li]
        for ($bi = 31; $bi -ge 0; $bi--) {
            $pw = $pow2[$bi]
            $q = $w % $pw
            $msk = [uint32]0
            if (((($w - $q) / $pw) % 2) -ne 0) { $msk = [uint32]4294967295 }
            Ref-Cswap $R0 $R1 $msk
            $t = Ref-AddPt $R0 $R1
            $R0 = Ref-Double $R0
            $R1 = $t
            Ref-Cswap $R0 $R1 $msk
        }
    }
    return ,@($R0, $R1)
}
# d*P for 1 <= d < n: an exact d rides the ladder as k = (d - c0) mod n with
# c0 = 2^256 mod n. d in {n-2, n-1} would pass through the point at infinity on the way,
# which the addition cannot handle, so it goes in three lower and 3P is added back.
function Ref-Mul([uint32[]]$d, $P) {
    $one = [uint32[]]@(1, 0, 0, 0, 0, 0, 0, 0)
    if ((F-Cmp $d $one) -and (F-Cmp $one $d)) { return ,$P }
    $n3 = F-Clone $eN
    $null = F-SubArr $n3 ([uint32[]]@(3, 0, 0, 0, 0, 0, 0, 0))
    $shift = $false
    if (-not (F-Cmp $n3 $d)) { $d = F-Clone $d; $null = F-SubArr $d ([uint32[]]@(3, 0, 0, 0, 0, 0, 0, 0)); $shift = $true }
    $k = New-F
    if (F-Cmp $d $refC0) { F-Copy $d $k; $null = F-SubArr $k $refC0 }
    else {
        F-Copy $d $k
        $null = F-AddArr $k $eN
        $null = F-SubArr $k $refC0
    }
    $r = Ref-Ladder $k $P
    if ($shift) { $r[0] = Ref-AddPt $r[0] (Ref-AddPt (Ref-Double $P) $P) }
    return ,$r[0]
}
# the point operations against the reference formulas, limb for limb
$PtA = Ref-Mul $da $G
$PtB = Ref-Mul $db $G
$bad = 0
for ($pi = 0; $pi -lt 40; $pi++) {
    $D1 = Ec-Double $PtA; $D2 = Ref-Double $PtA
    if (-not (Same-P $D1 $D2)) { $bad++ }
    $S1 = Ec-Add $PtA $PtB; $S2 = Ref-AddPt $PtA $PtB
    if (-not (Same-P $S1 $S2)) { $bad++ }
    $PtA = $S1
    $PtB = Ec-Double $PtB
}
Assert-Eq $bad 0 'Ec-Double and Ec-Add agree with the reference formulas, limb for limb, over 40 Jacobian pairs'
# what comes back is the caller's alone: later operations leave it as it was
$keep = Ec-Mul $da $G
$keepSnap = Snap-P $keep
$keepD = Ec-Double $keep
$keepDSnap = Snap-P $keepD
$null = Ec-Mul $db $G
$null = Ec-Add $keep $keepD
$null = Ec-Double $keepD
$null = Ec-Double $PtB
Assert-Eq ((Same-P $keep $keepSnap) -and (Same-P $keepD $keepDSnap)) $true 'a returned point is not disturbed by the operations that follow it'
# the multiplication against the ladder
$bad = 0
$cases = @($k1, $nm1, (Lims '5555555555555555555555555555555555555555555555555555555555555555'))
for ($pi = 0; $pi -lt 3; $pi++) {
    $d = F-FromBE (Rand-Bytes 32) 0
    $d[7] = $d[7] -band [uint32]2147483647
    $d[0] = $d[0] -bor [uint32]1
    $cases += ,$d
}
$w1 = New-Object 'byte[]' 65; $w2 = New-Object 'byte[]' 65
foreach ($d in $cases) {
    $R = Ec-Mul $d $G
    Ec-Affine $R $w1 0
    $R = Ref-Mul $d $G
    Ec-Affine $R $w2 0
    if ((Bytes2Hex $w1) -ne (Bytes2Hex $w2)) { $bad++; Write-Host ('FAIL k*G against the reference ladder, k = ' + (FLim $d)) }
}
Assert-Eq $bad 0 'k*G agrees with the reference ladder over 3 chosen and 3 random scalars'

# ── what one multiplication costs: field multiplications, counted ──
# F-Mul is a counting wrapper for this check. The walk that gives the expected count is
# the window rule itself - one doubling per bit below the top, one addition per window,
# the table of eight; 8 multiplications per doubling (five squarings, three products) and
# 16 per addition (four and twelve) - so the assertion pins the work the rule implies.
# Every window accounts for at least four bits of the walk, so no scalar costs more than 64
# windows: 3168. A doubling and an addition per bit, as a ladder does, would need 6144.
$agentFmul = ${function:F-Mul}
function F-Mul([uint32[]]$a, [uint32[]]$b, [uint32[]]$r) { $script:fmulCount = $script:fmulCount + 1; & $agentFmul $a $b $r }
$most = 0
foreach ($hex in @('DEADBEEFCAFEBABE0123456789ABCDEF00112233445566778899AABBCCDDEEFF', '5555555555555555555555555555555555555555555555555555555555555555', 'F5555555555555555555555555555555555555555555555555555555555555555', '8000000000000000000000000000000000000000000000000000000000000001', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    '8888888888888888888888888888888888888888888888888888888888888888')) {
    # the bits, top first
    $bit = New-Object 'int[]' 256
    # no shift operators on 2.0: the nibble's index and the bit's place are divisions by powers of two
    for ($i = 0; $i -lt 256; $i++) { $bit[$i] = [int][Math]::Floor([Convert]::ToInt32($hex[[int][Math]::Floor($i / 4)], 16) / [Math]::Pow(2, (3 - ($i -band 3)))) -band 1 }
    $ix = 0
    while ($ix -lt 256 -and $bit[$ix] -eq 0) { $ix++ }
    $dbls = 1; $adds = 7; $live = $false
    while ($ix -lt 256) {
        if ($bit[$ix] -eq 0) { $dbls++; $ix++; continue }
        $win = 4
        if ($win -gt (256 - $ix)) { $win = (256 - $ix) }
        while ($bit[($ix + $win - 1)] -eq 0) { $win-- }
        if ($live) { $dbls += $win; $adds++ }
        $live = $true
        $ix += $win
    }
    $want = 8 * $dbls + 16 * $adds
    if ($want -gt $most) { $most = $want }
    $script:fmulCount = 0
    $null = Ec-Mul (Lims $hex) $G
    Assert-Eq $script:fmulCount $want ('k*G costs ' + $want + ' field multiplications for k = 0x' + $hex.Substring(48) + ' (' + $dbls + ' doublings, ' + $adds + ' additions)')
}
Set-Item function:F-Mul $agentFmul
$script:fmulCount = 0
$r = New-F
F-Mul $two $two $r
Assert-Eq ((FLim $r) + '/' + $script:fmulCount) ('0000000000000000000000000000000000000000000000000000000000000004/0') 'the counting wrapper is removed again (2 * 2 = 4, nothing counted)'
Assert-Eq $most 3168 'the densest of them, a window every four bits, costs 3168 - the most any scalar can (64 windows at most); a ladder would need 6144'

# ── two fresh key pairs agree on their shared secret ──
$ka = Ec-GenKey
$kb = Ec-GenKey
$sa = New-Object 'byte[]' 32; $sb = New-Object 'byte[]' 32
$okA = Ec-Shared $ka[0] $kb[1] 0 $sa 0
$okB = Ec-Shared $kb[0] $ka[1] 0 $sb 0
Assert-Eq ($okA -and $okB) $true 'Ec-Shared accepts both fresh public keys'
Assert-Hex $sa (Bytes2Hex $sb) 'two fresh key pairs agree on the shared secret'

# ── TLS 1.3 key schedule (RFC 8448 §3, the simple 1-RTT handshake) ──
# Inputs are the RFC's: the ECDH output and the transcript hashes. The two transcript
# hashes the RFC does not print (after ServerHello, after CertificateVerify) are SHA-256
# over the handshake messages it does print; every expectation below is the RFC's own
# value, cross-checked against a plain-Python HKDF. The RFC's cipher is AES-128-GCM, so
# its keys are 16 bytes: "key" is checked at that length here (the record layer asks the
# same expansion for 32).
$e0 = New-Object 'byte[]' 0
$z32 = New-Object 'byte[]' 32
$ks = @{ raw = $null; hsSecret = $null; svSecret = $null }
Assert-Hex (Hmac $z32 $z32) '33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a' 'RFC 8448: early secret = Extract(0, 0)'
Assert-Hex (HkdfLabel (Hmac $z32 $z32) 'derived' (Sha256 $e0) 32) '6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba' 'RFC 8448: Derive-Secret(early, "derived", "")'
Tls-Phase $ks (Hex2Bytes '8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d') (Hex2Bytes '860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8') 'hs' $true
Assert-Hex $ks.raw '1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac' 'RFC 8448: handshake secret'
Assert-Hex $ks.hsSecret 'b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21' 'RFC 8448: client handshake traffic secret'
Assert-Hex $ks.svSecret 'b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38' 'RFC 8448: server handshake traffic secret'
Assert-Hex (HkdfLabel $ks.hsSecret 'key' $e0 16) 'dbfaa693d1762c5b666af5d950258d01' 'RFC 8448: client handshake key (16 bytes)'
Assert-Hex (HkdfLabel $ks.hsSecret 'iv' $e0 12) '5bd3c71b836e0b76bb73265f' 'RFC 8448: client handshake iv'
Assert-Hex (HkdfLabel $ks.svSecret 'key' $e0 16) '3fce516009c21727d0f2e4e86ee403bc' 'RFC 8448: server handshake key (16 bytes)'
Assert-Hex (HkdfLabel $ks.svSecret 'iv' $e0 12) '5d313eb2671276ee13000b30' 'RFC 8448: server handshake iv'
Assert-Hex (HkdfLabel $ks.svSecret 'finished' $e0 32) '008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8' 'RFC 8448: server finished_key'
Assert-Hex (Tls-Verify $ks.svSecret (Hex2Bytes 'edb7725fa7a3473b031ec8ef65a2485493900138a2b91291407d7951a06110ed')) '9b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718' 'RFC 8448: server Finished verify_data'
$cHsSecret = [byte[]]$ks.hsSecret.Clone()
Tls-Phase $ks $z32 (Hex2Bytes '9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13') 'ap' $false
Assert-Hex $ks.raw '18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919' 'RFC 8448: master secret (from the HANDSHAKE secret, ikm 0)'
Assert-Hex $ks.hsSecret '9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5' 'RFC 8448: client application traffic secret 0'
Assert-Hex $ks.svSecret 'a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643' 'RFC 8448: server application traffic secret 0'
Assert-Hex (HkdfLabel $ks.hsSecret 'key' $e0 16) '17422dda596ed5d9acd890e3c63f5051' 'RFC 8448: client application key (16 bytes)'
Assert-Hex (HkdfLabel $ks.hsSecret 'iv' $e0 12) '5b78923dee08579033e523d9' 'RFC 8448: client application iv'
Assert-Hex (HkdfLabel $ks.svSecret 'key' $e0 16) '9f02283b6c9c07efc26bb9f2ac92e356' 'RFC 8448: server application key (16 bytes)'
Assert-Hex (HkdfLabel $ks.svSecret 'iv' $e0 12) 'cf782b88dd83549aadf1e984' 'RFC 8448: server application iv'
Assert-Hex (Tls-Verify $cHsSecret (Hex2Bytes '9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13')) 'a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61' 'RFC 8448: client Finished verify_data'

if (-not $NoTiming) {
    Write-Host '--- timing ---'
    $buf = New-Object 'byte[]' 65536
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $s = ChaCha-State $aeadKey $aeadNonce 0
    Aead-Seal $s $buf 0 $buf.Length $aad $aad.Length $tag 0
    $null = Aead-Open $s $buf 0 $buf.Length $aad $aad.Length $tag 0
    $sw.Stop()
    Write-Host ("AEAD 64 KiB (seal + open): {0:N0} ms  => {1:N0} KB/s" -f $sw.ElapsedMilliseconds, (131072.0 / $sw.Elapsed.TotalSeconds / 1024))
    $a1 = Lims 'D23F0824128B2F330C5C7FD0A6A3A4506513270E269E0D37F2A74DE452E6B438'
    $r = New-F
    $sw = [Diagnostics.Stopwatch]::StartNew()
    for ($i = 0; $i -lt 200; $i++) { F-Mul $a1 $a1 $r }
    $sw.Stop()
    Write-Host ("F-Mul: {0:N0} us/op" -f ($sw.Elapsed.TotalMilliseconds * 1000 / 200))
    $sw = [Diagnostics.Stopwatch]::StartNew()
    F-Inv $a1 $r
    $sw.Stop()
    Write-Host ("F-Inv: {0:N0} ms" -f $sw.Elapsed.TotalMilliseconds)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $kp2 = Ec-GenKey
    $sw.Stop()
    Write-Host ("Ec-GenKey (one scalar mult + inversion): {0:N1} s" -f $sw.Elapsed.TotalSeconds)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $null = Ec-Shared $kp2[0] $kp[1] 0 $secA 0
    $sw.Stop()
    Write-Host ("Ec-Shared (one scalar mult + inversion): {0:N1} s" -f $sw.Elapsed.TotalSeconds)
    $secB2 = New-Object 'byte[]' 32
    $null = Ec-Shared $kp[0] $kp2[1] 0 $secB2 0
    Assert-Hex $secB2 (Bytes2Hex $secA) 'fresh key pairs agree on the shared secret'
}
Write-Host 'ALL CRYPTO CHECKS PASSED'
