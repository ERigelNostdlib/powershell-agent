    # ── 32-ecc.ps1 ─ secp256r1 ECDH (TLS 1.3 key_share / shared secret) ──────────
    # Field elements are 8 little-endian 32-bit limbs (uint32[]), below p. Points are
    # Jacobian (X, Y, Z) as an object[] of three elements; Z = 0 is the point at infinity.
    # The scalar multiplication reads the binary form of the scalar in windows of up to four
    # bits: one doubling per bit and about one addition per four, against a table of the odd
    # multiples P, 3P, .., 15P. It is NOT constant-time - the windows follow the bits of the
    # scalar - and does not claim to be: nothing in an interpreter is. What it has to be is
    # SHORT. A server does not wait for a silent client: Cloudflare's edge gives it about
    # fifteen seconds per handshake message and then drops the connection (a measured figure,
    # not a rule - re-measure it before trusting a margin), and each curve step here is
    # seconds of script on a slow target, so the key share is made before the connection
    # (42-tls.ps1) and only the shared secret runs with the server waiting.
    # Group order n, curve coefficient b, generator G, p - 2 (the inversion exponent).
    $eN = [uint32[]]@(4234356049, 4089039554, 2803342980, 3169254061, 4294967295, 4294967295, 0, 4294967295)
    $eB = [uint32[]]@(668098635, 1003371582, 3428036854, 1696401072, 1989707452, 3018571093, 2855965671, 1522939352)
    $eGx = [uint32[]]@(3633889942, 4104206661, 770388896, 1996717441, 1671708914, 4173129445, 3777774151, 1796723186)
    $eGy = [uint32[]]@(935285237, 3417718888, 1798397646, 734933847, 2081398294, 2397563722, 4263149467, 1340293858)
    $ePm2 = [uint32[]]@(4294967293, 4294967295, 4294967295, 0, 0, 0, 1, 4294967295)

    # A zero field element. New-Object costs tens of microseconds per call and the point
    # functions allocate a few per step, so the array comes from Clone of a template.
    $fZero = New-Object 'uint32[]' 8
    function New-F { return ,([uint32[]]$fZero.Clone()) }
    function F-Copy($a, $r) { [Array]::Copy($a, $r, 8) }
    function F-Clone($a) { $r = New-F; [Array]::Copy($a, $r, 8); return ,$r }
    function F-Zero([uint32[]]$r) { for ($i = 0; $i -lt 8; $i++) { $r[$i] = [uint32]0 } }
    # r += a (mod 2^256), returns the carry. Sums are < 2^33 in uint64.
    function F-AddArr([uint32[]]$r, [uint32[]]$a) {
        $c = [uint64]0
        for ($i = 0; $i -lt 8; $i++) {
            $t = [uint64]$r[$i] + [uint64]$a[$i] + $c
            $lo = $t -band [uint64]4294967295
            $r[$i] = [uint32]$lo
            $c = ($t - $lo) / [uint64]4294967296
        }
        return [int]$c
    }
    # r -= a (mod 2^256), returns the borrow.
    function F-SubArr([uint32[]]$r, [uint32[]]$a) {
        $br = [int64]0
        for ($i = 0; $i -lt 8; $i++) {
            $t = [int64]$r[$i] - [int64]$a[$i] - $br
            if ($t -lt 0) { $t = $t + 4294967296; $br = [int64]1 } else { $br = [int64]0 }
            $r[$i] = [uint32]$t
        }
        return [int]$br
    }
    # a >= b ?
    function F-Cmp($a, $b) {
        for ($i = 7; $i -ge 0; $i--) {
            if ($a[$i] -gt $b[$i]) { return $true }
            if ($a[$i] -lt $b[$i]) { return $false }
        }
        return $true
    }
    function F-CmpP([uint32[]]$r) { return (F-Cmp $r $fP) }
    function F-IsZero($a) {
        for ($i = 0; $i -lt 8; $i++) { if ($a[$i] -ne 0) { return $false } }
        return $true
    }
    # F-Add and F-Sub (r = a +/- b mod p, a and b below p) are the unrolled ones in
    # 31-crypto-hot.ps1; r may be the same array as a or b.
    function F-Sqr($a, $r) { F-Mul $a $a $r }
    # r = a^(p-2) mod a: Fermat inversion, fixed 256 square-and-multiply steps.
    function F-Inv($a, $r) {
        F-Zero $r
        $r[0] = [uint32]1
        $t = New-F
        for ($li = 7; $li -ge 0; $li--) {
            $w = [uint64]$ePm2[$li]
            for ($bi = 31; $bi -ge 0; $bi--) {
                F-Sqr $r $r
                $pw = $pow2[$bi]
                $q = $w % $pw
                if (((($w - $q) / $pw) % 2) -ne 0) { F-Mul $r $a $t; F-Copy $t $r }
            }
        }
    }
    # ── Jacobian point arithmetic ──
    # Scratch field elements: a point operation writes its intermediates into these instead
    # of allocating each one (an allocation is a call, and there are a dozen per doubling).
    # Ec-Double uses 0..10 and Ec-Add 16..30; neither calls the other, and what either
    # RETURNS is always a fresh array - nothing handed out aliases the scratch.
    $eTmp = @()
    for ($ei = 0; $ei -lt 32; $ei++) { $eTmp += ,(New-F) }

    # Doubling for a = -3 (GECC algorithm 3.21):
    #   delta = Z^2, gamma = Y^2, beta = X*gamma, alpha = 3*(X - delta)*(X + delta)
    #   X3 = alpha^2 - 8*beta, Z3 = (Y + Z)^2 - gamma - delta, Y3 = alpha*(4*beta - X3) - 8*gamma^2
    function Ec-Double($P) {
        $X = $P[0]; $Y = $P[1]; $Z = $P[2]
        $delta = $eTmp[0]; F-Mul $Z $Z $delta
        $gamma = $eTmp[1]; F-Mul $Y $Y $gamma
        $beta = $eTmp[2]; F-Mul $X $gamma $beta
        $t1 = $eTmp[3]; F-Sub $X $delta $t1
        $t2 = $eTmp[4]; F-Add $X $delta $t2
        $alpha = $eTmp[5]; F-Mul $t1 $t2 $alpha
        F-Add $alpha $alpha $t1
        F-Add $t1 $alpha $alpha
        $beta4 = $eTmp[6]; F-Add $beta $beta $beta4; F-Add $beta4 $beta4 $beta4
        $beta8 = $eTmp[7]; F-Add $beta4 $beta4 $beta8
        $X3 = New-F; F-Mul $alpha $alpha $X3; F-Sub $X3 $beta8 $X3
        $Z3 = New-F; F-Add $Y $Z $Z3; F-Mul $Z3 $Z3 $Z3; F-Sub $Z3 $gamma $Z3; F-Sub $Z3 $delta $Z3
        $t1 = $eTmp[8]; F-Sub $beta4 $X3 $t1
        $t3 = $eTmp[9]; F-Mul $alpha $t1 $t3
        $t2 = $eTmp[10]; F-Mul $gamma $gamma $t2; F-Add $t2 $t2 $t2; F-Add $t2 $t2 $t2; F-Add $t2 $t2 $t2
        $Y3 = New-F; F-Sub $t3 $t2 $Y3
        return ,@($X3, $Y3, $Z3)
    }
    # General Jacobian addition (GECC algorithm 3.22 / add-2007-bl). P and Q must both be
    # finite and distinct, and neither the negative of the other.
    function Ec-Add($P, $Q) {
        $X1 = $P[0]; $Y1 = $P[1]; $Z1 = $P[2]
        $X2 = $Q[0]; $Y2 = $Q[1]; $Z2 = $Q[2]
        $Z1Z1 = $eTmp[16]; F-Mul $Z1 $Z1 $Z1Z1
        $Z2Z2 = $eTmp[17]; F-Mul $Z2 $Z2 $Z2Z2
        $U1 = $eTmp[18]; F-Mul $X1 $Z2Z2 $U1
        $U2 = $eTmp[19]; F-Mul $X2 $Z1Z1 $U2
        $S1 = $eTmp[20]; F-Mul $Y1 $Z2 $S1; F-Mul $S1 $Z2Z2 $S1
        $S2 = $eTmp[21]; F-Mul $Y2 $Z1 $S2; F-Mul $S2 $Z1Z1 $S2
        $H = $eTmp[22]; F-Sub $U2 $U1 $H
        $t = $eTmp[23]; F-Add $H $H $t
        $I = $eTmp[24]; F-Mul $t $t $I
        $J = $eTmp[25]; F-Mul $H $I $J
        $t = $eTmp[26]; F-Sub $S2 $S1 $t
        $r = $eTmp[27]; F-Add $t $t $r
        $V = $eTmp[28]; F-Mul $U1 $I $V
        $X3 = New-F; F-Mul $r $r $X3
        $t = $eTmp[29]; F-Add $V $V $t; F-Add $t $J $t
        F-Sub $X3 $t $X3
        $Z3 = New-F; F-Add $Z1 $Z2 $Z3; F-Mul $Z3 $Z3 $Z3; F-Sub $Z3 $Z1Z1 $Z3; F-Sub $Z3 $Z2Z2 $Z3; F-Mul $Z3 $H $Z3
        $Y3 = New-F; F-Sub $V $X3 $Y3; F-Mul $r $Y3 $Y3
        $t = $eTmp[30]; F-Mul $S1 $J $t; F-Add $t $t $t
        F-Sub $Y3 $t $Y3
        return ,@($X3, $Y3, $Z3)
    }
    # d*P for any 8-limb d, as a Jacobian point (Z = 0: the point at infinity - d a multiple
    # of n). d is taken modulo n, and its binary form is read from its top set bit down in
    # windows of up to four bits: a window runs from a set bit down to the lowest set bit
    # within the four, so its value is odd and is one of the table P, 3P, .., 15P built at
    # the top of the call. Each window costs one doubling per bit it covers and one addition;
    # each zero bit one doubling. A random 256-bit scalar takes about 253 doublings and
    # about 61 additions, the table's eight point operations among them; no scalar more than
    # 256 and 70. The scalar's own array is never written.
    # NOT constant-time: the windows follow the bits of d.
    function Ec-Mul([uint32[]]$d, $P) {
        $sc = $d
        if (F-Cmp $sc $eN) { $sc = F-Clone $sc; $null = F-SubArr $sc $eN }
        $bits = New-Object 'int[]' 256
        $top = -1
        for ($li = 0; $li -lt 8; $li++) {
            $w = [uint64]$sc[$li]
            for ($bi = 0; $bi -lt 32; $bi++) {
                $pw = $pow2[$bi]
                $q = $w % $pw
                if (((($w - $q) / $pw) % 2) -ne 0) { $bits[($li * 32 + $bi)] = 1; $top = ($li * 32 + $bi) }
            }
        }
        if ($top -lt 0) {
            $zX = New-F; $zY = New-F; $zZ = New-F
            return ,@($zX, $zY, $zZ)
        }
        $twice = Ec-Double $P
        $tbl = @()
        $tbl += ,$P
        for ($j = 1; $j -lt 8; $j++) { $odd = Ec-Add $tbl[($j - 1)] $twice; $tbl += ,$odd }
        $cur = $null
        $live = $false
        $ix = $top
        while ($ix -ge 0) {
            if ($bits[$ix] -eq 0) { $cur = Ec-Double $cur; $ix = $ix - 1; continue }
            $win = 4
            if ($win -gt ($ix + 1)) { $win = ($ix + 1) }
            while ($bits[($ix - $win + 1)] -eq 0) { $win = $win - 1 }
            # the table index: the window's bits above its lowest one, top first
            $idx = 0
            for ($b = $ix; $b -gt ($ix - $win + 1); $b--) { $idx = $idx * 2 + $bits[$b] }
            if ($live) {
                for ($j = 0; $j -lt $win; $j++) { $cur = Ec-Double $cur }
                $cur = Ec-Add $cur $tbl[$idx]
            } else { $cur = $tbl[$idx]; $live = $true }
            $ix = $ix - $win
        }
        return ,$cur
    }
    # Jacobian -> affine: writes 04 || X || Y (65 bytes) at $off.
    function Ec-Affine($P, [byte[]]$out, [int]$off) {
        $zi = New-F; F-Inv $P[2] $zi
        $zi2 = New-F; F-Sqr $zi $zi2
        $x = New-F; F-Mul $P[0] $zi2 $x
        $zi3 = New-F; F-Mul $zi2 $zi $zi3
        $y = New-F; F-Mul $P[1] $zi3 $y
        $out[$off] = [byte]4
        for ($i = 0; $i -lt 8; $i++) {
            $v = [uint64]$x[7 - $i]
            $q = $v % 16777216; $out[($off + 1 + 4 * $i)] = [byte](($v - $q) / 16777216); $v = $q
            $q = $v % 65536; $out[($off + 2 + 4 * $i)] = [byte](($v - $q) / 65536); $v = $q
            $q = $v % 256; $out[($off + 3 + 4 * $i)] = [byte](($v - $q) / 256)
            $out[($off + 4 + 4 * $i)] = [byte]$q
        }
        for ($i = 0; $i -lt 8; $i++) {
            $v = [uint64]$y[7 - $i]
            $q = $v % 16777216; $out[($off + 33 + 4 * $i)] = [byte](($v - $q) / 16777216); $v = $q
            $q = $v % 65536; $out[($off + 34 + 4 * $i)] = [byte](($v - $q) / 65536); $v = $q
            $q = $v % 256; $out[($off + 35 + 4 * $i)] = [byte](($v - $q) / 256)
            $out[($off + 36 + 4 * $i)] = [byte]$q
        }
    }
    # The x-coordinate of a Jacobian point, 32 big-endian bytes.
    function Ec-AffineX($P, [byte[]]$out, [int]$off) {
        $zi = New-F; F-Inv $P[2] $zi
        $zi2 = New-F; F-Sqr $zi $zi2
        $x = New-F; F-Mul $P[0] $zi2 $x
        for ($i = 0; $i -lt 8; $i++) {
            $v = [uint64]$x[7 - $i]
            $q = $v % 16777216; $out[($off + 4 * $i)] = [byte](($v - $q) / 16777216); $v = $q
            $q = $v % 65536; $out[($off + 1 + 4 * $i)] = [byte](($v - $q) / 65536); $v = $q
            $q = $v % 256; $out[($off + 2 + 4 * $i)] = [byte](($v - $q) / 256)
            $out[($off + 3 + 4 * $i)] = [byte]$q
        }
    }
    # 32 big-endian bytes -> limbs.
    function F-FromBE([byte[]]$b, [int]$o) {
        $r = New-F
        for ($i = 0; $i -lt 8; $i++) {
            $v = ([uint64]$b[($o + 4 * $i)] * [uint64]16777216) + ([uint64]$b[($o + 1 + 4 * $i)] * [uint64]65536) + ([uint64]$b[($o + 2 + 4 * $i)] * [uint64]256) + [uint64]$b[($o + 3 + 4 * $i)]
            $r[7 - $i] = [uint32]$v
        }
        return ,$r
    }
    # An uncompressed public key (65 bytes) -> a Jacobian point with Z = 1. The point is NOT
    # validated against the curve (PIA's posture); only the uncompressed form is accepted.
    function Ec-FromPublic([byte[]]$pub, [int]$off) {
        if ($pub[$off] -ne 4) { return $null }
        $x = F-FromBE $pub ($off + 1)
        $y = F-FromBE $pub ($off + 33)
        $z = New-F
        $z[0] = [uint32]1
        return ,@($x, $y, $z)
    }
    # Key pair: @(d = uint32[8], pub = byte[65]). d is uniform in [1, n-1].
    function Ec-GenKey {
        while ($true) {
            $d = F-FromBE (Rand-Bytes 32) 0
            if (-not (F-IsZero $d) -and -not (F-Cmp $d $eN)) { break }
        }
        $pub = New-Object 'byte[]' 65
        $G = @($eGx, $eGy, (New-F))
        $G[2][0] = [uint32]1
        $Q = Ec-Mul $d $G
        Ec-Affine $Q $pub 0
        return ,@($d, $pub)
    }
    # x-coordinate of d*P as 32 bytes: the TLS 1.3 shared secret.
    function Ec-Shared([uint32[]]$d, [byte[]]$pub, [int]$off, [byte[]]$out, [int]$ooff) {
        $P = Ec-FromPublic $pub $off
        if (-not $P) { return $false }
        $R = Ec-Mul $d $P
        if (F-IsZero $R[2]) { return $false }
        $null = Ec-AffineX $R $out $ooff
        return $true
    }
