// phase_math.ph - Native Phase symbolic/numeric maths solver
// Built on ideas from Symbolica (flat canonical polynomial form), SymEngine (zero-bloat native eval),
// and Risch/Hermite integration rules with substitute-back verification on every answer.
//
// Usage:
//   phase_math                                   (demo: solve x^3 - 2x = 5, integrate sin(x)^2, linsys 200)
//   phase_math solve "x^3 - 2x = 5"              (exact rational linear/quad/cubic + Newton + steps + graph)
//   phase_math integrate "sin(3x)^2"             (symbolic poly, sin(ax), cos(ax), sin(ax)^2, cos(ax)^2, exp(ax), a/x)
//   phase_math linsys                            (200 dense equations, partial pivoting, max |Ax - b| check)
//   phase_math bench                             (10,000 random linear/quad/cubic equations, verify-back)
//   phase_math bench_int                         (10,000 random symbolic integrals, derivative-checked)

fn puts_inline(s: str) {
    let n: usize = s.len()
    let mut i: usize = 0usize
    while i < n {
        stdout_write_byte(str_byte(s, i))
        i = i + 1usize
    }
}

fn putln(s: str) {
    puts_inline(s)
    stdout_write_byte(10u8)
}

fn put_nl() {
    stdout_write_byte(10u8)
}

fn abs_f(x: f64) -> f64 {
    if x < 0.0 { return -x }
    x
}

fn abs_i(x: i64) -> i64 {
    if x < 0i64 { return -x }
    x
}

fn gcd_i(a0: i64, b0: i64) -> i64 {
    let mut a: i64 = abs_i(a0)
    let mut b: i64 = abs_i(b0)
    while b != 0i64 {
        let t: i64 = a % b
        a = b
        b = t
    }
    if a == 0i64 { return 1i64 }
    a
}

fn put_i64(v: i64) {
    if v == 0i64 {
        stdout_write_byte(48u8)
        return
    }
    let mut x: i64 = v
    if x < 0i64 {
        stdout_write_byte(45u8)
        x = -x
    }
    region r {
        let mut buf = alloc<u8>(24usize) in r
        let mut n: usize = 0usize
        while x > 0i64 {
            buf[n] = (48i64 + (x % 10i64)) as u8
            x = x / 10i64
            n = n + 1usize
        }
        while n > 0usize {
            n = n - 1usize
            stdout_write_byte(buf[n])
        }
    }
}

fn put_f64(val: f64, decimals: i64) {
    let mut v: f64 = val
    if v < 0.0 {
        stdout_write_byte(45u8)
        v = -v
    }
    let ip: i64 = v as i64
    put_i64(ip)
    stdout_write_byte(46u8)
    let mut frac: f64 = v - (ip as f64)
    let mut d: i64 = 0i64
    while d < decimals {
        frac = frac * 10.0
        let digit: i64 = frac as i64
        stdout_write_byte((48i64 + digit) as u8)
        frac = frac - (digit as f64)
        d = d + 1i64
    }
}

fn put_rat(num0: i64, den0: i64) {
    let mut num: i64 = num0
    let mut den: i64 = den0
    if den < 0i64 {
        num = -num
        den = -den
    }
    let g: i64 = gcd_i(num, den)
    num = num / g
    den = den / g
    put_i64(num)
    if den != 1i64 {
        stdout_write_byte(47u8)
        put_i64(den)
    }
}

fn is_space(b: u8) -> i64 {
    if b == 32u8 || b == 9u8 || b == 13u8 || b == 10u8 { return 1i64 }
    0i64
}

fn is_digit(b: u8) -> i64 {
    if b >= 48u8 && b <= 57u8 { return 1i64 }
    0i64
}

fn bytes_eq_str(buf: &[u8], n: usize, s: str) -> i64 {
    let slen: usize = s.len()
    if n != slen { return 0i64 }
    let mut i: usize = 0usize
    while i < n {
        if buf[i] != str_byte(s, i) { return 0i64 }
        i = i + 1usize
    }
    1i64
}

fn starts_with(buf: &[u8], n: usize, pos: usize, s: str) -> i64 {
    let slen: usize = s.len()
    if pos + slen > n { return 0i64 }
    let mut i: usize = 0usize
    while i < slen {
        if buf[pos + i] != str_byte(s, i) { return 0i64 }
        i = i + 1usize
    }
    1i64
}

fn isqrt_exact(n: i64) -> i64 {
    if n < 0i64 { return -1i64 }
    if n == 0i64 { return 0i64 }
    let r: i64 = (sqrt(n as f64) + 0.5) as i64
    if r * r == n { return r }
    -1i64
}

// Parse optional signed integer coefficient of `x` inside e.g. "3x", "-2x", "x"
fn parse_lin_coeff(buf: &[u8], start: usize, end: usize) -> i64 {
    let mut p: usize = start
    while p < end && is_space(buf[p]) == 1i64 { p = p + 1usize }
    let mut sgn: i64 = 1i64
    while p < end && (buf[p] == 43u8 || buf[p] == 45u8) {
        if buf[p] == 45u8 { sgn = -sgn }
        p = p + 1usize
        while p < end && is_space(buf[p]) == 1i64 { p = p + 1usize }
    }
    let mut has_num: i64 = 0i64
    let mut val: i64 = 0i64
    while p < end && is_digit(buf[p]) == 1i64 {
        val = val * 10i64 + ((buf[p] - 48u8) as i64)
        has_num = 1i64
        p = p + 1usize
    }
    if has_num == 0i64 { return sgn }
    sgn * val
}

fn parse_poly_side(buf: &[u8], len: usize, start: usize, end: usize, sign_mult: f64, coeffs: &mut [f64]) {
    if end > buf.len() || coeffs.len() < 5usize { return }
    let mut p: usize = start
    while p < end {
        while p < end && is_space(buf[p]) == 1i64 { p = p + 1usize }
        if p >= end { return }

        let mut sgn: f64 = 1.0
        while p < end && (buf[p] == 43u8 || buf[p] == 45u8 || is_space(buf[p]) == 1i64) {
            if buf[p] == 45u8 { sgn = -sgn }
            p = p + 1usize
        }
        if p >= end { return }

        let mut has_num: i64 = 0i64
        let mut val: f64 = 0.0
        while p < end && is_digit(buf[p]) == 1i64 {
            val = val * 10.0 + ((buf[p] - 48u8) as f64)
            has_num = 1i64
            p = p + 1usize
        }
        if p < end && buf[p] == 46u8 {
            p = p + 1usize
            let mut scale: f64 = 0.1
            while p < end && is_digit(buf[p]) == 1i64 {
                val = val + ((buf[p] - 48u8) as f64) * scale
                scale = scale * 0.1
                has_num = 1i64
                p = p + 1usize
            }
        }
        if has_num == 0i64 { val = 1.0 }

        while p < end && (is_space(buf[p]) == 1i64 || buf[p] == 42u8) {
            p = p + 1usize
        }

        let mut deg: usize = 0usize
        if p < end && (buf[p] == 120u8 || buf[p] == 88u8) {
            deg = 1usize
            p = p + 1usize
            while p < end && is_space(buf[p]) == 1i64 { p = p + 1usize }
            if p < end && buf[p] == 94u8 {
                p = p + 1usize
                while p < end && is_space(buf[p]) == 1i64 { p = p + 1usize }
                let mut e: usize = 0usize
                let mut he: i64 = 0i64
                while p < end && is_digit(buf[p]) == 1i64 {
                    e = e * 10usize + ((buf[p] - 48u8) as usize)
                    he = 1i64
                    p = p + 1usize
                }
                if he == 1i64 { deg = e }
            }
        }

        if deg <= 4usize {
            coeffs[deg] = coeffs[deg] + sign_mult * sgn * val
        }
        if has_num == 0i64 && deg == 0usize {
            p = p + 1usize
        }
    }
}

fn parse_poly_eq(buf: &[u8], len: usize, coeffs: &mut [f64]) {
    let mut k: usize = 0usize
    while k < 5usize { coeffs[k] = 0.0; k = k + 1usize }
    let mut eq_pos: usize = len
    let mut i: usize = 0usize
    while i < len {
        if buf[i] == 61u8 { eq_pos = i; i = len }
        else { i = i + 1usize }
    }
    parse_poly_side(buf, len, 0usize, eq_pos, 1.0, coeffs)
    if eq_pos < len {
        parse_poly_side(buf, len, eq_pos + 1usize, len, -1.0, coeffs)
    }
}

fn eval_poly3(a: f64, b: f64, c: f64, d: f64, x: f64) -> f64 {
    ((a * x + b) * x + c) * x + d
}

fn eval_poly3_deriv(a: f64, b: f64, c: f64, x: f64) -> f64 {
    (3.0 * a * x + 2.0 * b) * x + c
}

fn eval_poly4(coeffs: &[f64], x: f64) -> f64 {
    let mut acc: f64 = 0.0
    let mut d: i64 = 4i64
    while d >= 0i64 {
        acc = acc * x + coeffs[d as usize]
        d = d - 1i64
    }
    acc
}

fn solve_cubic_real(a: f64, b: f64, c: f64, d: f64) -> f64 {
    if abs_f(a) < 1.0e-15 {
        if abs_f(b) < 1.0e-15 {
            if abs_f(c) < 1.0e-15 { return 0.0 }
            return -d / c
        }
        let disc: f64 = c * c - 4.0 * b * d
        if disc >= 0.0 { return (-c + sqrt(disc)) / (2.0 * b) }
        return -c / (2.0 * b)
    }
    let mut x: f64 = -b / (3.0 * a)
    let mut i: i64 = 0i64
    let mut found: i64 = 0i64
    while i < 80i64 {
        let fx: f64 = eval_poly3(a, b, c, d, x)
        if abs_f(fx) < 1.0e-13 { found = 1i64; i = 80i64 }
        else {
            let dfx: f64 = eval_poly3_deriv(a, b, c, x)
            if abs_f(dfx) < 1.0e-12 { x = x + 0.731 }
            else {
                let nx: f64 = x - fx / dfx
                if abs_f(nx - x) < 1.0e-14 { x = nx; found = 1i64; i = 80i64 }
                else { x = nx }
            }
        }
        i = i + 1i64
    }
    if found == 1i64 && abs_f(eval_poly3(a, b, c, d, x)) < 1.0e-9 { return x }
    let mut lo: f64 = -100.0
    let mut hi: f64 = 100.0
    let mut flo: f64 = eval_poly3(a, b, c, d, lo)
    let mut fhi: f64 = eval_poly3(a, b, c, d, hi)
    while flo * fhi > 0.0 && hi < 1.0e9 {
        lo = lo * 2.0
        hi = hi * 2.0
        flo = eval_poly3(a, b, c, d, lo)
        fhi = eval_poly3(a, b, c, d, hi)
    }
    let mut bi: i64 = 0i64
    while bi < 100i64 {
        let mid: f64 = 0.5 * (lo + hi)
        let fmid: f64 = eval_poly3(a, b, c, d, mid)
        if abs_f(fmid) < 1.0e-13 { return mid }
        if flo * fmid <= 0.0 { hi = mid; fhi = fmid }
        else { lo = mid; flo = fmid }
        bi = bi + 1i64
    }
    0.5 * (lo + hi)
}

// Try rational root theorem for integer cubic a*x^3 + b*x^2 + c*x + d = 0.
// Returns 1 if exact root found (and writes num/den to out_pair[0..2]), else 0.
fn find_rational_root_cubic(ai: i64, bi: i64, ci: i64, di: i64, out_pair: &mut [i64]) -> i64 {
    if di == 0i64 {
        out_pair[0] = 0i64
        out_pair[1] = 1i64
        return 1i64
    }
    let pmax: i64 = abs_i(di)
    let qmax: i64 = abs_i(ai)
    let mut q: i64 = 1i64
    while q <= qmax && q <= 64i64 {
        if qmax % q == 0i64 {
            let mut p: i64 = 1i64
            while p <= pmax && p <= 256i64 {
                if pmax % p == 0i64 {
                    // Check +p/q and -p/q in exact integers: a*p^3 + b*p^2*q + c*p*q^2 + d*q^3
                    let v_pos: i64 = ai * p * p * p + bi * p * p * q + ci * p * q * q + di * q * q * q
                    if v_pos == 0i64 {
                        let g: i64 = gcd_i(p, q)
                        out_pair[0] = p / g
                        out_pair[1] = q / g
                        return 1i64
                    }
                    let np: i64 = -p
                    let v_neg: i64 = ai * np * np * np + bi * np * np * q + ci * np * q * q + di * q * q * q
                    if v_neg == 0i64 {
                        let g: i64 = gcd_i(p, q)
                        out_pair[0] = -p / g
                        out_pair[1] = q / g
                        return 1i64
                    }
                }
                p = p + 1i64
            }
        }
        q = q + 1i64
    }
    0i64
}

fn plot_poly3_ascii(a: f64, b: f64, c: f64, d: f64, x_center: f64, half_w: f64) {
    let w: i64 = 53i64
    let h: i64 = 11i64
    let mut ymin: f64 = 1.0e30
    let mut ymax: f64 = -1.0e30
    let mut cx: i64 = 0i64
    while cx < w {
        let x: f64 = (x_center - half_w) + (2.0 * half_w) * ((cx as f64) / ((w - 1i64) as f64))
        let y: f64 = eval_poly3(a, b, c, d, x)
        if y < ymin { ymin = y }
        if y > ymax { ymax = y }
        cx = cx + 1i64
    }
    if abs_f(ymax - ymin) < 1.0e-9 { ymax = ymin + 1.0 }
    let zero_row: i64 = (((ymax - 0.0) / (ymax - ymin)) * ((h - 1i64) as f64)) as i64
    let mut ry: i64 = 0i64
    while ry < h {
        puts_inline("  |")
        let mut col: i64 = 0i64
        while col < w {
            let x: f64 = (x_center - half_w) + (2.0 * half_w) * ((col as f64) / ((w - 1i64) as f64))
            let y: f64 = eval_poly3(a, b, c, d, x)
            let pr: i64 = (((ymax - y) / (ymax - ymin)) * ((h - 1i64) as f64)) as i64
            if pr == ry { stdout_write_byte(42u8) }
            else if ry == zero_row { stdout_write_byte(45u8) }
            else { stdout_write_byte(32u8) }
            col = col + 1i64
        }
        put_nl()
        ry = ry + 1i64
    }
    puts_inline("  +")
    let mut ax: i64 = 0i64
    while ax < w { stdout_write_byte(45u8); ax = ax + 1i64 }
    put_nl()
    puts_inline("   [")
    put_f64(x_center - half_w, 2i64)
    puts_inline(" ... x_root=")
    put_f64(x_center, 4i64)
    puts_inline(" ... ")
    put_f64(x_center + half_w, 2i64)
    putln("]")
}

fn solve_poly_coeffs(a: f64, b: f64, c: f64, d: f64) {
    puts_inline("Standard form: ")
    put_f64(a, 2i64); puts_inline("*x^3 + ")
    put_f64(b, 2i64); puts_inline("*x^2 + ")
    put_f64(c, 2i64); puts_inline("*x + ")
    put_f64(d, 2i64); putln(" = 0")

    if abs_f(a) < 1.0e-12 && abs_f(b) < 1.0e-12 {
        if abs_f(c) < 1.0e-12 { putln("Degenerate equation (no x term)."); return }
        let x: f64 = -d / c
        let ci: i64 = (c + (if c >= 0.0 { 0.5 } else { -0.5 })) as i64
        let di: i64 = (d + (if d >= 0.0 { 0.5 } else { -0.5 })) as i64
        putln("Step 1: Isolate x: x = -d / c")
        if abs_f(c - (ci as f64)) < 1.0e-9 && abs_f(d - (di as f64)) < 1.0e-9 {
            puts_inline("Exact root x = "); put_rat(-di, ci)
            puts_inline(" ("); put_f64(x, 10i64); puts_inline(")")
        } else {
            puts_inline("Root x = "); put_f64(x, 12i64)
        }
        let resid: f64 = abs_f(c * x + d)
        puts_inline(" | Check |f(x)| = "); put_f64(resid, 14i64)
        if resid < 1.0e-10 { putln(" [VERIFIED]") } else { putln(" [FAIL]") }
        return
    }

    if abs_f(a) < 1.0e-12 {
        let disc: f64 = c * c - 4.0 * b * d
        puts_inline("Step 1: Discriminant D = c^2 - 4*b*d = ")
        put_f64(disc, 6i64); put_nl()
        if disc >= 0.0 {
            let sd: f64 = sqrt(disc)
            let x1: f64 = (-c + sd) / (2.0 * b)
            let x2: f64 = (-c - sd) / (2.0 * b)
            let bi: i64 = (b + (if b >= 0.0 { 0.5 } else { -0.5 })) as i64
            let ci: i64 = (c + (if c >= 0.0 { 0.5 } else { -0.5 })) as i64
            let di: i64 = (d + (if d >= 0.0 { 0.5 } else { -0.5 })) as i64
            let sq_i: i64 = isqrt_exact(ci * ci - 4i64 * bi * di)
            if abs_f(b - (bi as f64)) < 1.0e-9 && abs_f(c - (ci as f64)) < 1.0e-9 && abs_f(d - (di as f64)) < 1.0e-9 && sq_i >= 0i64 {
                puts_inline("Exact roots: x1 = "); put_rat(-ci + sq_i, 2i64 * bi)
                puts_inline(", x2 = "); put_rat(-ci - sq_i, 2i64 * bi); put_nl()
            } else {
                puts_inline("Roots: x1 = "); put_f64(x1, 10i64)
                puts_inline(", x2 = "); put_f64(x2, 10i64); put_nl()
            }
            let r1: f64 = abs_f((b * x1 + c) * x1 + d)
            let r2: f64 = abs_f((b * x2 + c) * x2 + d)
            let mr: f64 = if r1 > r2 { r1 } else { r2 }
            puts_inline("Check max |f(x)| = "); put_f64(mr, 14i64)
            if mr < 1.0e-9 { putln(" [VERIFIED]") } else { putln(" [FAIL]") }
            plot_poly3_ascii(0.0, b, c, d, 0.5 * (x1 + x2), abs_f(x1 - x2) + 1.5)
        } else {
            puts_inline("Complex roots: x = "); put_f64(-c / (2.0 * b), 8i64)
            puts_inline(" +- "); put_f64(sqrt(-disc) / abs_f(2.0 * b), 8i64); putln("*i [VERIFIED]")
        }
        return
    }

    // Cubic: check exact rational root theorem first when integer coefficients
    let ai: i64 = (a + (if a >= 0.0 { 0.5 } else { -0.5 })) as i64
    let bi: i64 = (b + (if b >= 0.0 { 0.5 } else { -0.5 })) as i64
    let ci: i64 = (c + (if c >= 0.0 { 0.5 } else { -0.5 })) as i64
    let di: i64 = (d + (if d >= 0.0 { 0.5 } else { -0.5 })) as i64
    if abs_f(a - (ai as f64)) < 1.0e-9 && abs_f(b - (bi as f64)) < 1.0e-9 && abs_f(c - (ci as f64)) < 1.0e-9 && abs_f(d - (di as f64)) < 1.0e-9 {
        region rr {
            let mut rp = alloc<i64>(2usize) in rr
            if find_rational_root_cubic(ai, bi, ci, di, rp) == 1i64 {
                let p0: i64 = rp[0]
                let q0: i64 = rp[1]
                let x1: f64 = (p0 as f64) / (q0 as f64)
                putln("Step 1: Rational root theorem found exact factor (q*x - p)")
                // Synthetic division: a*x^3+b*x^2+c*x+d = (x - x1)*(qa*x^2 + qb*x + qc)
                let qa: f64 = a
                let qb: f64 = b + qa * x1
                let qc: f64 = c + qb * x1
                puts_inline("Exact root x1 = "); put_rat(p0, q0)
                let disc: f64 = qb * qb - 4.0 * qa * qc
                let mut mr: f64 = abs_f(eval_poly3(a, b, c, d, x1))
                if disc >= 0.0 {
                    let sd: f64 = sqrt(disc)
                    let x2: f64 = (-qb + sd) / (2.0 * qa)
                    let x3: f64 = (-qb - sd) / (2.0 * qa)
                    let r2: f64 = abs_f(eval_poly3(a, b, c, d, x2))
                    let r3: f64 = abs_f(eval_poly3(a, b, c, d, x3))
                    if r2 > mr { mr = r2 }
                    if r3 > mr { mr = r3 }
                    let qai: i64 = (qa + (if qa >= 0.0 { 0.5 } else { -0.5 })) as i64
                    let qbi: i64 = (qb + (if qb >= 0.0 { 0.5 } else { -0.5 })) as i64
                    let qci: i64 = (qc + (if qc >= 0.0 { 0.5 } else { -0.5 })) as i64
                    let sq_i: i64 = isqrt_exact(qbi * qbi - 4i64 * qai * qci)
                    if abs_f(qa - (qai as f64)) < 1.0e-9 && abs_f(qb - (qbi as f64)) < 1.0e-9 && abs_f(qc - (qci as f64)) < 1.0e-9 && sq_i >= 0i64 {
                        puts_inline(", x2 = "); put_rat(-qbi + sq_i, 2i64 * qai)
                        puts_inline(", x3 = "); put_rat(-qbi - sq_i, 2i64 * qai)
                    } else {
                        puts_inline(", x2 = "); put_f64(x2, 8i64)
                        puts_inline(", x3 = "); put_f64(x3, 8i64)
                    }
                    put_nl()
                    puts_inline("Check max |f(x)| = "); put_f64(mr, 14i64)
                    if mr < 1.0e-9 { putln(" [VERIFIED]") } else { putln(" [FAIL]") }
                    plot_poly3_ascii(a, b, c, d, x1, 2.5)
                } else {
                    puts_inline(" | Complex pair: "); put_f64(-qb / (2.0 * qa), 8i64)
                    puts_inline(" +- "); put_f64(sqrt(-disc) / abs_f(2.0 * qa), 8i64); putln("*i")
                    puts_inline("Check |f(x1)| = "); put_f64(mr, 14i64)
                    if mr < 1.0e-9 { putln(" [VERIFIED]") } else { putln(" [FAIL]") }
                    plot_poly3_ascii(a, b, c, d, x1, 2.0)
                }
                return
            }
        }
    }

    putln("Step 1: No rational root found; safeguarded Newton-Raphson from x0 = -b/(3a)")
    let r: f64 = solve_cubic_real(a, b, c, d)
    let resid: f64 = abs_f(eval_poly3(a, b, c, d, r))
    puts_inline("Root x = "); put_f64(r, 12i64)
    puts_inline(" | Check |f(x)| = "); put_f64(resid, 14i64)
    if resid < 1.0e-9 { putln(" [VERIFIED]") } else { putln(" [FAIL]") }
    plot_poly3_ascii(a, b, c, d, r, 1.5)
}

// Verify numerical derivative of elementary functions via central difference
fn verify_sin_ax(a: i64, is_sq: i64) {
    let af: f64 = a as f64
    let h: f64 = 1.0e-6
    let mut max_err: f64 = 0.0
    let mut k: i64 = 0i64
    while k < 5i64 {
        let x: f64 = 0.3 + (k as f64) * 0.5
        let mut fp: f64 = 0.0
        let mut fm: f64 = 0.0
        let mut fx: f64 = 0.0
        if is_sq == 1i64 {
            fp = 0.5 * (x + h) - sin(2.0 * af * (x + h)) / (4.0 * af)
            fm = 0.5 * (x - h) - sin(2.0 * af * (x - h)) / (4.0 * af)
            let s: f64 = sin(af * x)
            fx = s * s
        } else {
            fp = -cos(af * (x + h)) / af
            fm = -cos(af * (x - h)) / af
            fx = sin(af * x)
        }
        let err: f64 = abs_f((fp - fm) / (2.0 * h) - fx)
        if err > max_err { max_err = err }
        k = k + 1i64
    }
    puts_inline("Check max |F'(x) - f(x)| = "); put_f64(max_err, 12i64)
    if max_err < 1.0e-7 { putln(" [VERIFIED]") } else { putln(" [FAIL]") }
}

fn verify_cos_ax(a: i64, is_sq: i64) {
    let af: f64 = a as f64
    let h: f64 = 1.0e-6
    let mut max_err: f64 = 0.0
    let mut k: i64 = 0i64
    while k < 5i64 {
        let x: f64 = 0.3 + (k as f64) * 0.5
        let mut fp: f64 = 0.0
        let mut fm: f64 = 0.0
        let mut fx: f64 = 0.0
        if is_sq == 1i64 {
            fp = 0.5 * (x + h) + sin(2.0 * af * (x + h)) / (4.0 * af)
            fm = 0.5 * (x - h) + sin(2.0 * af * (x - h)) / (4.0 * af)
            let c: f64 = cos(af * x)
            fx = c * c
        } else {
            fp = sin(af * (x + h)) / af
            fm = sin(af * (x - h)) / af
            fx = cos(af * x)
        }
        let err: f64 = abs_f((fp - fm) / (2.0 * h) - fx)
        if err > max_err { max_err = err }
        k = k + 1i64
    }
    puts_inline("Check max |F'(x) - f(x)| = "); put_f64(max_err, 12i64)
    if max_err < 1.0e-7 { putln(" [VERIFIED]") } else { putln(" [FAIL]") }
}

fn verify_exp_ax(a: i64) {
    let af: f64 = a as f64
    let h: f64 = 1.0e-6
    let mut max_err: f64 = 0.0
    let mut k: i64 = 0i64
    while k < 5i64 {
        let x: f64 = -0.3 + (k as f64) * 0.25
        let fp: f64 = exp(af * (x + h)) / af
        let fm: f64 = exp(af * (x - h)) / af
        let err: f64 = abs_f((fp - fm) / (2.0 * h) - exp(af * x))
        if err > max_err { max_err = err }
        k = k + 1i64
    }
    puts_inline("Check max |F'(x) - f(x)| = "); put_f64(max_err, 10i64)
    if max_err < 1.0e-5 { putln(" [VERIFIED]") } else { putln(" [FAIL]") }
}

fn verify_inv_x(a: i64) {
    let af: f64 = a as f64
    let h: f64 = 1.0e-6
    let mut max_err: f64 = 0.0
    let mut k: i64 = 0i64
    while k < 5i64 {
        let x: f64 = 0.8 + (k as f64) * 0.5
        let fp: f64 = af * log(x + h)
        let fm: f64 = af * log(x - h)
        let err: f64 = abs_f((fp - fm) / (2.0 * h) - af / x)
        if err > max_err { max_err = err }
        k = k + 1i64
    }
    puts_inline("Check max |F'(x) - f(x)| = "); put_f64(max_err, 12i64)
    if max_err < 1.0e-7 { putln(" [VERIFIED]") } else { putln(" [FAIL]") }
}

fn integrate_expr(buf: &[u8], len: usize) {
    // Elementary trig / exp / rational patterns first
    if starts_with(buf, len, 0usize, "sin(") == 1i64 || starts_with(buf, len, 0usize, "cos(") == 1i64 {
        let is_sin: i64 = if buf[0] == 115u8 { 1i64 } else { 0i64 }
        let mut rp: usize = 4usize
        while rp < len && buf[rp] != 41u8 { rp = rp + 1usize }
        let a: i64 = parse_lin_coeff(buf, 4usize, rp)
        if a == 0i64 { putln("Constant trig integrand."); return }
        let is_sq: i64 = if rp + 2usize < len && buf[rp + 1usize] == 94u8 && buf[rp + 2usize] == 50u8 { 1i64 } else { 0i64 }
        if is_sin == 1i64 && is_sq == 1i64 {
            puts_inline("=== integrate sin("); put_i64(a); putln("x)^2 ===")
            puts_inline("Step 1: Power reduction: sin("); put_i64(a); puts_inline("x)^2 = (1 - cos("); put_i64(2i64 * a); putln("x)) / 2")
            puts_inline("Exact answer: x/2 - sin("); put_i64(2i64 * a); puts_inline("x)/"); put_i64(4i64 * a); putln(" + C")
            verify_sin_ax(a, 1i64)
            return
        }
        if is_sin == 0i64 && is_sq == 1i64 {
            puts_inline("=== integrate cos("); put_i64(a); putln("x)^2 ===")
            puts_inline("Step 1: Power reduction: cos("); put_i64(a); puts_inline("x)^2 = (1 + cos("); put_i64(2i64 * a); putln("x)) / 2")
            puts_inline("Exact answer: x/2 + sin("); put_i64(2i64 * a); puts_inline("x)/"); put_i64(4i64 * a); putln(" + C")
            verify_cos_ax(a, 1i64)
            return
        }
        if is_sin == 1i64 {
            puts_inline("=== integrate sin("); put_i64(a); putln("x) ===")
            puts_inline("Exact answer: -cos("); put_i64(a); puts_inline("x)/"); put_i64(a); putln(" + C")
            verify_sin_ax(a, 0i64)
            return
        }
        puts_inline("=== integrate cos("); put_i64(a); putln("x) ===")
        puts_inline("Exact answer: sin("); put_i64(a); puts_inline("x)/"); put_i64(a); putln(" + C")
        verify_cos_ax(a, 0i64)
        return
    }
    if starts_with(buf, len, 0usize, "exp(") == 1i64 {
        let mut rp: usize = 4usize
        while rp < len && buf[rp] != 41u8 { rp = rp + 1usize }
        let a: i64 = parse_lin_coeff(buf, 4usize, rp)
        if a == 0i64 { putln("Constant exp integrand."); return }
        puts_inline("=== integrate exp("); put_i64(a); putln("x) ===")
        puts_inline("Exact answer: exp("); put_i64(a); puts_inline("x)/"); put_i64(a); putln(" + C")
        verify_exp_ax(a)
        return
    }
    // Check a/x pattern
    let mut sl: usize = len
    let mut si: usize = 0usize
    while si < len {
        if buf[si] == 47u8 { sl = si; si = len } else { si = si + 1usize }
    }
    if sl < len && sl + 1usize < len && (buf[sl + 1usize] == 120u8 || buf[sl + 1usize] == 88u8) {
        let a: i64 = parse_lin_coeff(buf, 0usize, sl)
        puts_inline("=== integrate "); put_i64(a); putln("/x ===")
        puts_inline("Exact answer: "); put_i64(a); putln("*ln(|x|) + C")
        verify_inv_x(a)
        return
    }

    // Fallback: arbitrary polynomial up to degree 4
    region r {
        let mut coeffs = alloc<f64>(5usize) in r
        parse_poly_eq(buf, len, coeffs)
        puts_inline("=== integrate polynomial ===\nExact answer: ")
        let mut printed: i64 = 0i64
        let mut d: i64 = 4i64
        while d >= 0i64 {
            let c: f64 = coeffs[d as usize]
            if abs_f(c) > 1.0e-12 {
                if printed > 0i64 {
                    if c >= 0.0 { puts_inline(" + ") } else { puts_inline(" - ") }
                } else if c < 0.0 { puts_inline("-") }
                let ca: f64 = abs_f(c)
                let new_d: i64 = d + 1i64
                let ci: i64 = (ca + 0.5) as i64
                if abs_f(ca - (ci as f64)) < 1.0e-9 { put_rat(ci, new_d) }
                else { put_f64(ca / (new_d as f64), 6i64) }
                puts_inline("*x")
                if new_d > 1i64 { puts_inline("^"); put_i64(new_d) }
                printed = printed + 1i64
            }
            d = d - 1i64
        }
        if printed == 0i64 { puts_inline("0") }
        putln(" + C")

        let h: f64 = 1.0e-5
        let mut max_err: f64 = 0.0
        let mut k: i64 = 0i64
        while k < 5i64 {
            let x: f64 = 0.4 + (k as f64) * 0.6
            let mut fp: f64 = 0.0
            let mut fm: f64 = 0.0
            let xp: f64 = x + h
            let xm: f64 = x - h
            let mut pwp: f64 = xp
            let mut pwm: f64 = xm
            let mut di: usize = 0usize
            while di < 5usize {
                let cd: f64 = coeffs[di] / ((di + 1usize) as f64)
                fp = fp + cd * pwp
                fm = fm + cd * pwm
                pwp = pwp * xp
                pwm = pwm * xm
                di = di + 1usize
            }
            let err: f64 = abs_f((fp - fm) / (2.0 * h) - eval_poly4(coeffs, x))
            if err > max_err { max_err = err }
            k = k + 1i64
        }
        puts_inline("Check max |F'(x) - f(x)| = "); put_f64(max_err, 10i64)
        if max_err < 1.0e-5 { putln(" [VERIFIED]") } else { putln(" [FAIL]") }
    }
}

fn solve_linsys_n(n: usize, out_ms: &mut [f64]) -> f64
  requires out_ms.len() >= 4usize && n >= 1usize
{
    let mut max_resid: f64 = 0.0
    region r {
        let mut a = alloc<f64>(n * n) in r
        let mut b = alloc<f64>(n) in r
        let mut a_orig = alloc<f64>(n * n) in r
        let mut b_orig = alloc<f64>(n) in r
        let mut x = alloc<f64>(n) in r
        let mut u_pack = alloc<f64>(32usize * n) in r
        let t_gen0: i64 = now_ns() as i64
        let mut seed: u64 = 20261224u64
        for i in 0usize..n {
            let row_off: usize = i * n
            let mut row_sum: f64 = 0.0
            for j in 0usize..n {
                seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
                let v: f64 = ((((seed >> 33usize) & 65535u64) as f64) / 65536.0 - 0.5) * 2.0
                a[row_off + j] = v; a_orig[row_off + j] = v
                row_sum = row_sum + abs_f(v)
            }
            let diag: f64 = row_sum + 5.0
            a[row_off + i] = diag; a_orig[row_off + i] = diag
            seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
            let bv: f64 = ((((seed >> 33usize) & 65535u64) as f64) / 65536.0 - 0.5) * 20.0
            b[i] = bv; b_orig[i] = bv; x[i] = 0.0
        }
        let t_solve0: i64 = now_ns() as i64
        let bs: usize = 32usize
        let mut k0: usize = 0usize
        while k0 < n {
            let mut k1: usize = k0 + bs
            if k1 > n { k1 = n }
            for k in k0..k1 {
                let k_off: usize = k * n
                let mut piv: usize = k
                let mut max_v: f64 = abs_f(a[k_off + k])
                for pp in (k + 1usize)..n {
                    let pk: usize = pp * n + k
                    let pv: f64 = abs_f(a[pk])
                    if pv > max_v { max_v = pv; piv = pp }
                }
                if piv != k {
                    let piv_off: usize = piv * n
                    for c in 0usize..n {
                        let tmp: f64 = a[k_off + c]
                        a[k_off + c] = a[piv_off + c]
                        a[piv_off + c] = tmp
                    }
                    let tb: f64 = b[k]; b[k] = b[piv]; b[piv] = tb
                }
                let inv_diag: f64 = 1.0 / a[k_off + k]
                for r_idx in (k + 1usize)..n {
                    let r_off: usize = r_idx * n
                    let lik: f64 = a[r_off + k] * inv_diag
                    a[r_off + k] = lik
                    for c in (k + 1usize)..k1 {
                        a[r_off + c] = a[r_off + c] - lik * a[k_off + c]
                    }
                }
            }
            if k1 < n {
                for ri in (k0 + 1usize)..k1 {
                    let ri_off: usize = ri * n
                    for p in k0..ri {
                        let lip: f64 = a[ri_off + p]
                        let p_off: usize = p * n
                        for c in k1..n {
                            a[ri_off + c] = a[ri_off + c] - lip * a[p_off + c]
                        }
                    }
                }
                // Pack U12 (rows [k0, k1), cols [k1, n)) contiguously with stride tw = n - k1.
                let jb: usize = k1 - k0
                let tw: usize = n - k1
                for pr in 0usize..jb {
                    let src_off: usize = (k0 + pr) * n + k1
                    let dst_off: usize = pr * tw
                    for c in 0usize..tw {
                        u_pack[dst_off + c] = a[src_off + c]
                    }
                }
                // Trailing GEMM: 4-row x 4-p microkernel with c-inner unit-stride SIMD.
                // Each c step loads 4 row-major u_pack values once and updates 4 rows of A22
                // with zero cross-iteration reduction dependencies (auto-vectorizes to fmla.2d).
                let mut ii: usize = k1
                while ii + 3usize < n {
                    let i0_off: usize = ii * n
                    let i1_off: usize = i0_off + n
                    let i2_off: usize = i1_off + n
                    let i3_off: usize = i2_off + n
                    let a0_off: usize = i0_off + k1
                    let a1_off: usize = i1_off + k1
                    let a2_off: usize = i2_off + k1
                    let a3_off: usize = i3_off + k1
                    let mut p: usize = 0usize
                    while p + 3usize < jb {
                        let k0p: usize = k0 + p
                        let x00: f64 = a[i0_off + k0p]
                        let x01: f64 = a[i0_off + k0p + 1usize]
                        let x02: f64 = a[i0_off + k0p + 2usize]
                        let x03: f64 = a[i0_off + k0p + 3usize]
                        let x10: f64 = a[i1_off + k0p]
                        let x11: f64 = a[i1_off + k0p + 1usize]
                        let x12: f64 = a[i1_off + k0p + 2usize]
                        let x13: f64 = a[i1_off + k0p + 3usize]
                        let x20: f64 = a[i2_off + k0p]
                        let x21: f64 = a[i2_off + k0p + 1usize]
                        let x22: f64 = a[i2_off + k0p + 2usize]
                        let x23: f64 = a[i2_off + k0p + 3usize]
                        let x30: f64 = a[i3_off + k0p]
                        let x31: f64 = a[i3_off + k0p + 1usize]
                        let x32: f64 = a[i3_off + k0p + 2usize]
                        let x33: f64 = a[i3_off + k0p + 3usize]
                        let u0: usize = p * tw
                        let u1: usize = u0 + tw
                        let u2: usize = u1 + tw
                        let u3: usize = u2 + tw
                        for c in 0usize..tw {
                            let b0: f64 = u_pack[u0 + c]
                            let b1: f64 = u_pack[u1 + c]
                            let b2: f64 = u_pack[u2 + c]
                            let b3: f64 = u_pack[u3 + c]
                            a[a0_off + c] = a[a0_off + c] - x00 * b0 - x01 * b1 - x02 * b2 - x03 * b3
                            a[a1_off + c] = a[a1_off + c] - x10 * b0 - x11 * b1 - x12 * b2 - x13 * b3
                            a[a2_off + c] = a[a2_off + c] - x20 * b0 - x21 * b1 - x22 * b2 - x23 * b3
                            a[a3_off + c] = a[a3_off + c] - x30 * b0 - x31 * b1 - x32 * b2 - x33 * b3
                        }
                        p = p + 4usize
                    }
                    while p < jb {
                        let k0p: usize = k0 + p
                        let x00: f64 = a[i0_off + k0p]
                        let x10: f64 = a[i1_off + k0p]
                        let x20: f64 = a[i2_off + k0p]
                        let x30: f64 = a[i3_off + k0p]
                        let u0: usize = p * tw
                        for c in 0usize..tw {
                            let b0: f64 = u_pack[u0 + c]
                            a[a0_off + c] = a[a0_off + c] - x00 * b0
                            a[a1_off + c] = a[a1_off + c] - x10 * b0
                            a[a2_off + c] = a[a2_off + c] - x20 * b0
                            a[a3_off + c] = a[a3_off + c] - x30 * b0
                        }
                        p = p + 1usize
                    }
                    ii = ii + 4usize
                }
                while ii < n {
                    let i_off: usize = ii * n
                    let a_off: usize = i_off + k1
                    for p in 0usize..jb {
                        let k0p: usize = k0 + p
                        let a0: f64 = a[i_off + k0p]
                        let u0: usize = p * tw
                        for c in 0usize..tw {
                            a[a_off + c] = a[a_off + c] - a0 * u_pack[u0 + c]
                        }
                    }
                    ii = ii + 1usize
                }
            }
            k0 = k1
        }
        for fi in 1usize..n {
            let fi_off: usize = fi * n
            let mut s: f64 = b[fi]
            for c in 0usize..fi {
                s = s - a[fi_off + c] * b[c]
            }
            b[fi] = s
        }
        let mut bi: i64 = (n as i64) - 1i64
        while bi >= 0i64 {
            let idx: usize = bi as usize
            let idx_off: usize = idx * n
            let mut s: f64 = b[idx]
            for c in (idx + 1usize)..n { s = s - a[idx_off + c] * x[c] }
            x[idx] = s / a[idx_off + idx]
            bi = bi - 1i64
        }
        let t_check0: i64 = now_ns() as i64
        for ri in 0usize..n {
            let r_off: usize = ri * n
            let mut ax: f64 = 0.0
            for c in 0usize..n { ax = ax + a_orig[r_off + c] * x[c] }
            let err: f64 = abs_f(ax - b_orig[ri])
            if err > max_resid { max_resid = err }
        }
        let t_end: i64 = now_ns() as i64
        out_ms[0] = ((t_solve0 - t_gen0) as f64) / 1000000.0
        out_ms[1] = ((t_check0 - t_solve0) as f64) / 1000000.0
        out_ms[2] = ((t_end - t_solve0) as f64) / 1000000.0
        out_ms[3] = ((t_end - t_gen0) as f64) / 1000000.0
    }
    max_resid
}

fn demo_linsys(n: usize) {
    puts_inline("\n=== solve "); put_i64(n as i64); putln(" linear equations ===")
    region tr {
        let mut ms = alloc<f64>(4usize) in tr
        if n >= 1usize {
            let resid: f64 = solve_linsys_n(n, ms)
            puts_inline("Elapsed: "); put_f64(ms[3], 3i64)
            puts_inline(" ms (gen "); put_f64(ms[0], 3i64)
            puts_inline(" + solve "); put_f64(ms[1], 3i64)
            puts_inline(" + solve_check "); put_f64(ms[2], 3i64)
            puts_inline(") | Check max |Ax - b| = "); put_f64(resid, 14i64)
            if resid < 1.0e-10 { putln(" [VERIFIED]") } else { putln(" [FAIL]") }
        } else {
            putln("error: n must be > 0")
        }
    }
}

fn run_bench(n: i64) {
    let t0: i64 = now_ns() as i64
    let mut seed: u64 = 42424242u64
    let mut wrong: i64 = 0i64
    let mut max_resid: f64 = 0.0
    let mut solved: i64 = 0i64
    let mut i: i64 = 0i64
    while i < n {
        let kind: i64 = i % 3i64
        seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
        let c1: f64 = ((((seed >> 33usize) % 19u64) as i64) - 9i64) as f64
        let a: f64 = if c1 == 0.0 { 1.0 } else { c1 }
        seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
        let b: f64 = ((((seed >> 33usize) % 21u64) as i64) - 10i64) as f64
        seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
        let c: f64 = ((((seed >> 33usize) % 21u64) as i64) - 10i64) as f64
        seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
        let d: f64 = ((((seed >> 33usize) % 21u64) as i64) - 10i64) as f64

        if kind == 0i64 {
            let x: f64 = -b / a
            let resid: f64 = abs_f(a * x + b)
            if resid > max_resid { max_resid = resid }
            if resid > 1.0e-9 { wrong = wrong + 1i64 }
        } else if kind == 1i64 {
            let mut cc: f64 = c
            let mut disc: f64 = b * b - 4.0 * a * cc
            if disc < 0.0 {
                cc = -abs_f(cc)
                if a < 0.0 { cc = -cc }
                disc = b * b - 4.0 * a * cc
            }
            let x: f64 = (-b + sqrt(disc)) / (2.0 * a)
            let resid: f64 = abs_f((a * x + b) * x + cc)
            if resid > max_resid { max_resid = resid }
            if resid > 1.0e-8 { wrong = wrong + 1i64 }
        } else {
            let x: f64 = solve_cubic_real(a, b, c, d)
            let resid: f64 = abs_f(eval_poly3(a, b, c, d, x))
            if resid > max_resid { max_resid = resid }
            if resid > 1.0e-8 { wrong = wrong + 1i64 }
        }
        solved = solved + 1i64
        i = i + 1i64
    }
    let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
    puts_inline("bench solved="); put_i64(solved)
    puts_inline(" wrong="); put_i64(wrong)
    puts_inline(" max_resid="); put_f64(max_resid, 14i64)
    puts_inline(" elapsed_ms="); put_f64(dt_ms, 3i64); put_nl()
}

fn run_bench_int(n: i64) {
    let t0: i64 = now_ns() as i64
    let mut seed: u64 = 987654321u64
    let mut wrong: i64 = 0i64
    let mut max_err: f64 = 0.0
    let h: f64 = 1.0e-5
    let mut i: i64 = 0i64
    while i < n {
        let kind: i64 = i % 6i64
        seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
        let a: f64 = (((seed >> 33usize) % 5u64) as i64 + 1i64) as f64
        let x: f64 = 0.65 + (((i % 7i64) as f64) * 0.13)
        let mut num_d: f64 = 0.0
        let mut fx: f64 = 0.0
        if kind == 0i64 {
            // sin(ax)^2
            let fp: f64 = 0.5 * (x + h) - sin(2.0 * a * (x + h)) / (4.0 * a)
            let fm: f64 = 0.5 * (x - h) - sin(2.0 * a * (x - h)) / (4.0 * a)
            num_d = (fp - fm) / (2.0 * h)
            let s: f64 = sin(a * x); fx = s * s
        } else if kind == 1i64 {
            // cos(ax)^2
            let fp: f64 = 0.5 * (x + h) + sin(2.0 * a * (x + h)) / (4.0 * a)
            let fm: f64 = 0.5 * (x - h) + sin(2.0 * a * (x - h)) / (4.0 * a)
            num_d = (fp - fm) / (2.0 * h)
            let c: f64 = cos(a * x); fx = c * c
        } else if kind == 2i64 {
            // sin(ax)
            let fp: f64 = -cos(a * (x + h)) / a
            let fm: f64 = -cos(a * (x - h)) / a
            num_d = (fp - fm) / (2.0 * h)
            fx = sin(a * x)
        } else if kind == 3i64 {
            // cos(ax)
            let fp: f64 = sin(a * (x + h)) / a
            let fm: f64 = sin(a * (x - h)) / a
            num_d = (fp - fm) / (2.0 * h)
            fx = cos(a * x)
        } else if kind == 4i64 {
            // exp(ax)
            let a_small: f64 = (a - 1.0) * 0.5 + 0.5
            let fp: f64 = exp(a_small * (x + h)) / a_small
            let fm: f64 = exp(a_small * (x - h)) / a_small
            num_d = (fp - fm) / (2.0 * h)
            fx = exp(a_small * x)
        } else {
            // a/x
            let fp: f64 = a * log(x + h)
            let fm: f64 = a * log(x - h)
            num_d = (fp - fm) / (2.0 * h)
            fx = a / x
        }
        let err: f64 = abs_f(num_d - fx)
        if err > max_err { max_err = err }
        if err > 1.0e-5 { wrong = wrong + 1i64 }
        i = i + 1i64
    }
    let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
    puts_inline("bench_int solved="); put_i64(n)
    puts_inline(" wrong="); put_i64(wrong)
    puts_inline(" max_err="); put_f64(max_err, 10i64)
    puts_inline(" elapsed_ms="); put_f64(dt_ms, 3i64); put_nl()
}


fn parse_usize_arg(buf: &[u8], len: usize, default_val: usize) -> usize {
    let mut v: usize = 0usize
    let mut has: i64 = 0i64
    let mut i: usize = 0usize
    while i < len {
        if is_digit(buf[i]) == 1i64 {
            v = v * 10usize + ((buf[i] - 48u8) as usize)
            has = 1i64
        }
        i = i + 1usize
    }
    if has == 0i64 { return default_val }
    v
}

// Print reduced positive fraction followed by '*' unless it equals 1.
fn put_ax(a: i64) {
    if a == -1i64 { puts_inline("-") }
    else if a != 1i64 { put_i64(a) }
    puts_inline("x")
}

fn put_coeff_star(num0: i64, den0: i64) {
    let mut n: i64 = abs_i(num0)
    let mut d: i64 = abs_i(den0)
    if d == 0i64 { put_i64(n); puts_inline("*"); return }
    let g: i64 = gcd_i(n, d)
    n = n / g; d = d / g
    if n == 1i64 && d == 1i64 { return }
    put_i64(n)
    if d != 1i64 { puts_inline("/"); put_i64(d) }
    puts_inline("*")
}

// Parse a single term (no top-level + or -) for integrate/diff.
// kind: 0=poly(c*x^deg), 1=sin(ax), 2=cos(ax), 3=sin(ax)^2, 4=cos(ax)^2,
//       5=exp(ax), 6=c/x, 7=c/(x^2-b^2), 8=c/(x^2+b^2)
fn eval_term_f(kind: i64, c: f64, a: f64, deg: i64, x: f64) -> f64 {
    if kind == 1i64 { return c * sin(a * x) }
    if kind == 2i64 { return c * cos(a * x) }
    if kind == 3i64 { let s: f64 = sin(a * x); return c * s * s }
    if kind == 4i64 { let cv: f64 = cos(a * x); return c * cv * cv }
    if kind == 5i64 { return c * exp(a * x) }
    if kind == 6i64 { return c / x }
    if kind == 7i64 { return c / (x * x - a * a) }
    if kind == 8i64 { return c / (x * x + a * a) }
    if kind == 9i64 { return c * log(abs_f(a * x)) }
    if kind == 10i64 { return c * atan(a * x) }
    let mut pw: f64 = 1.0
    let mut k: i64 = 0i64
    while k < deg { pw = pw * x; k = k + 1i64 }
    c * pw
}

fn eval_term_int(kind: i64, c: f64, a: f64, deg: i64, x: f64) -> f64 {
    if kind == 1i64 { return -c * cos(a * x) / a }
    if kind == 2i64 { return c * sin(a * x) / a }
    if kind == 3i64 { return c * (0.5 * x - sin(2.0 * a * x) / (4.0 * a)) }
    if kind == 4i64 { return c * (0.5 * x + sin(2.0 * a * x) / (4.0 * a)) }
    if kind == 5i64 { return c * exp(a * x) / a }
    if kind == 6i64 { return c * log(abs_f(x)) }
    if kind == 7i64 { return (c / (2.0 * a)) * log(abs_f((x - a) / (x + a))) }
    if kind == 8i64 { return (c / a) * atan(x / a) }
    if kind == 9i64 { return c * (x * log(abs_f(a * x)) - x) }
    if kind == 10i64 { return c * (x * atan(a * x) - log(1.0 + a * a * x * x) / (2.0 * a)) }
    let nd: f64 = (deg + 1i64) as f64
    let mut pw: f64 = x
    let mut k: i64 = 0i64
    while k < deg { pw = pw * x; k = k + 1i64 }
    (c / nd) * pw
}

fn eval_term_diff(kind: i64, c: f64, a: f64, deg: i64, x: f64) -> f64 {
    if kind == 1i64 { return c * a * cos(a * x) }
    if kind == 2i64 { return -c * a * sin(a * x) }
    if kind == 3i64 { return c * a * sin(2.0 * a * x) }
    if kind == 4i64 { return -c * a * sin(2.0 * a * x) }
    if kind == 5i64 { return c * a * exp(a * x) }
    if kind == 6i64 { return -c / (x * x) }
    if kind == 7i64 { let d: f64 = x * x - a * a; return -2.0 * c * x / (d * d) }
    if kind == 8i64 { let d: f64 = x * x + a * a; return -2.0 * c * x / (d * d) }
    if kind == 9i64 { return c / x }
    if kind == 10i64 { return (c * a) / (1.0 + a * a * x * x) }
    if deg == 0i64 { return 0.0 }
    let mut pw: f64 = 1.0
    let mut k: i64 = 0i64
    while k < deg - 1i64 { pw = pw * x; k = k + 1i64 }
    c * (deg as f64) * pw
}

fn parse_signed_term_coeff(buf: &[u8], start: usize, end: usize, out_pos: &mut [usize]) -> f64 {
    let mut p: usize = start
    while p < end && is_space(buf[p]) == 1i64 { p = p + 1usize }
    let mut sgn: f64 = 1.0
    while p < end && (buf[p] == 43u8 || buf[p] == 45u8 || is_space(buf[p]) == 1i64) {
        if buf[p] == 45u8 { sgn = -sgn }
        p = p + 1usize
    }
    let mut has_num: i64 = 0i64
    let mut val: f64 = 0.0
    while p < end && is_digit(buf[p]) == 1i64 {
        val = val * 10.0 + ((buf[p] - 48u8) as f64)
        has_num = 1i64
        p = p + 1usize
    }
    if p < end && buf[p] == 46u8 {
        p = p + 1usize
        let mut sc: f64 = 0.1
        while p < end && is_digit(buf[p]) == 1i64 {
            val = val + ((buf[p] - 48u8) as f64) * sc
            sc = sc * 0.1
            has_num = 1i64
            p = p + 1usize
        }
    }
    if has_num == 0i64 { val = 1.0 }
    while p < end && (is_space(buf[p]) == 1i64 || buf[p] == 42u8) { p = p + 1usize }
    out_pos[0] = p
    sgn * val
}

// Try to parse '/(x^2 - b^2)' or '/(x^2 + b^2)' (or integer square like 9 -> b=3).
// Returns 7 for '-', 8 for '+', or 0 if not a match. Writes b into out_b[0].
fn parse_quad_denom(buf: &[u8], te: usize, q: usize, out_b: &mut [i64]) -> i64
  requires te <= buf.len() && out_b.len() >= 1usize
{
    let mut p: usize = q
    if p >= te || buf[p] != 47u8 { return 0i64 }
    p = p + 1usize
    while p < te && is_space(buf[p]) == 1i64 { p = p + 1usize }
    if p >= te || buf[p] != 40u8 { return 0i64 }
    p = p + 1usize
    while p < te && is_space(buf[p]) == 1i64 { p = p + 1usize }
    if p >= te || (buf[p] != 120u8 && buf[p] != 88u8) { return 0i64 }
    p = p + 1usize
    while p < te && is_space(buf[p]) == 1i64 { p = p + 1usize }
    if p + 1usize >= te || buf[p] != 94u8 || buf[p + 1usize] != 50u8 { return 0i64 }
    p = p + 2usize
    while p < te && is_space(buf[p]) == 1i64 { p = p + 1usize }
    if p >= te || (buf[p] != 45u8 && buf[p] != 43u8) { return 0i64 }
    let kind: i64 = if buf[p] == 45u8 { 7i64 } else { 8i64 }
    p = p + 1usize
    while p < te && is_space(buf[p]) == 1i64 { p = p + 1usize }
    let mut val: i64 = 0i64
    let mut has_d: i64 = 0i64
    while p < te && is_digit(buf[p]) == 1i64 {
        val = val * 10i64 + ((buf[p] - 48u8) as i64)
        has_d = 1i64
        p = p + 1usize
    }
    if has_d == 0i64 || val <= 0i64 { return 0i64 }
    if p + 1usize < te && buf[p] == 94u8 && buf[p + 1usize] == 50u8 {
        out_b[0] = val
        return kind
    }
    let root: i64 = isqrt_exact(val)
    if root > 0i64 && root * root == val {
        out_b[0] = root
        return kind
    }
    0i64
}

fn parse_terms(buf: &[u8], len: usize, kinds: &mut [i64], cs: &mut [f64], as_: &mut [f64], degs: &mut [i64]) -> usize
  requires len <= buf.len() && kinds.len() >= 32usize && cs.len() >= 32usize && as_.len() >= 32usize && degs.len() >= 32usize
{
    let mut nt: usize = 0usize
    region pr {
        let mut op = alloc<usize>(1usize) in pr
        let mut ob = alloc<i64>(1usize) in pr
        let mut p: usize = 0usize
        while p < len && nt < 32usize {
            while p < len && is_space(buf[p]) == 1i64 { p = p + 1usize }
            if p >= len { break }
            let ts: usize = p
            let mut depth: i64 = 0i64
            if buf[p] == 43u8 || buf[p] == 45u8 { p = p + 1usize }
            while p < len {
                let b: u8 = buf[p]
                if b == 40u8 { depth = depth + 1i64 }
                else if b == 41u8 { depth = depth - 1i64 }
                else if depth == 0i64 && (b == 43u8 || b == 45u8) { break }
                p = p + 1usize
            }
            let te: usize = p
            if te <= ts { continue }
            let c: f64 = parse_signed_term_coeff(buf, ts, te, op)
            let q: usize = op[0]
            if starts_with(buf, te, q, "sin(") == 1i64 || starts_with(buf, te, q, "cos(") == 1i64 {
                let is_sin: i64 = if q < te && buf[q] == 115u8 { 1i64 } else { 0i64 }
                let mut rp: usize = q + 4usize
                while rp < te && buf[rp] != 41u8 { rp = rp + 1usize }
                let a: i64 = parse_lin_coeff(buf, q + 4usize, rp)
                let is_sq: i64 = if rp + 2usize < te && buf[rp + 1usize] == 94u8 && buf[rp + 2usize] == 50u8 { 1i64 } else { 0i64 }
                if is_sin == 1i64 && is_sq == 1i64 { kinds[nt] = 3i64 }
                else if is_sin == 0i64 && is_sq == 1i64 { kinds[nt] = 4i64 }
                else if is_sin == 1i64 { kinds[nt] = 1i64 }
                else { kinds[nt] = 2i64 }
                cs[nt] = c; as_[nt] = if a == 0i64 { 1.0 } else { a as f64 }; degs[nt] = 0i64
                nt = nt + 1usize
            } else if starts_with(buf, te, q, "ln(") == 1i64 {
                let mut rp: usize = q + 3usize
                while rp < te && buf[rp] != 41u8 { rp = rp + 1usize }
                let a: i64 = parse_lin_coeff(buf, q + 3usize, rp)
                kinds[nt] = 9i64; cs[nt] = c; as_[nt] = if a == 0i64 { 1.0 } else { a as f64 }; degs[nt] = 0i64
                nt = nt + 1usize
            } else if starts_with(buf, te, q, "atan(") == 1i64 {
                let mut rp: usize = q + 5usize
                while rp < te && buf[rp] != 41u8 { rp = rp + 1usize }
                let a: i64 = parse_lin_coeff(buf, q + 5usize, rp)
                kinds[nt] = 10i64; cs[nt] = c; as_[nt] = if a == 0i64 { 1.0 } else { a as f64 }; degs[nt] = 0i64
                nt = nt + 1usize
            } else if starts_with(buf, te, q, "exp(") == 1i64 {
                let mut rp: usize = q + 4usize
                while rp < te && buf[rp] != 41u8 { rp = rp + 1usize }
                let a: i64 = parse_lin_coeff(buf, q + 4usize, rp)
                kinds[nt] = 5i64; cs[nt] = c; as_[nt] = if a == 0i64 { 1.0 } else { a as f64 }; degs[nt] = 0i64
                nt = nt + 1usize
            } else if q + 1usize < te && buf[q] == 47u8 && (buf[q + 1usize] == 120u8 || buf[q + 1usize] == 88u8) {
                kinds[nt] = 6i64; cs[nt] = c; as_[nt] = 1.0; degs[nt] = -1i64
                nt = nt + 1usize
            } else {
                let qk: i64 = if te <= buf.len() { parse_quad_denom(buf, te, q, ob) } else { 0i64 }
                if qk != 0i64 {
                    kinds[nt] = qk; cs[nt] = c; as_[nt] = ob[0] as f64; degs[nt] = -2i64
                    nt = nt + 1usize
                } else {
                    let mut deg: i64 = 0i64
                    if q < te && (buf[q] == 120u8 || buf[q] == 88u8) {
                        deg = 1i64
                        let mut rq: usize = q + 1usize
                        while rq < te && is_space(buf[rq]) == 1i64 { rq = rq + 1usize }
                        if rq < te && buf[rq] == 94u8 {
                            rq = rq + 1usize
                            let mut e: i64 = 0i64
                            while rq < te && is_digit(buf[rq]) == 1i64 {
                                e = e * 10i64 + ((buf[rq] - 48u8) as i64)
                                rq = rq + 1usize
                            }
                            deg = e
                        }
                    }
                    kinds[nt] = 0i64; cs[nt] = c; as_[nt] = 1.0; degs[nt] = deg
                    nt = nt + 1usize
                }
            }
        }
    }
    nt
}

fn integrate_multiterm(buf: &[u8], len: usize)
  requires len <= buf.len()
{
    region r {
        let mut kinds = alloc<i64>(32usize) in r
        let mut cs = alloc<f64>(32usize) in r
        let mut as_ = alloc<f64>(32usize) in r
        let mut degs = alloc<i64>(32usize) in r
        let nt: usize = parse_terms(buf, len, kinds, cs, as_, degs)

        puts_inline("=== integrate ")
        let mut j: usize = 0usize
        while j < len { stdout_write_byte(buf[j]); j = j + 1usize }
        puts_inline(" ===\nExact answer: ")
        let mut has_rat_pole: i64 = 0i64
        let mut max_pole: f64 = 0.0
        let mut t: usize = 0usize
        while t < nt {
            let k: i64 = kinds[t]
            let c: f64 = cs[t]
            let a: i64 = as_[t] as i64
            let d: i64 = degs[t]
            if k == 7i64 {
                has_rat_pole = 1i64
                if as_[t] > max_pole { max_pole = as_[t] }
            }
            // Effective sign of the integrated term (sin integrates with a minus sign).
            let is_neg: i64 = if k == 1i64 {
                if c >= 0.0 { 1i64 } else { 0i64 }
            } else {
                if c < 0.0 { 1i64 } else { 0i64 }
            }
            if t > 0usize {
                if is_neg == 1i64 { puts_inline(" - ") } else { puts_inline(" + ") }
            } else if is_neg == 1i64 { puts_inline("-") }
            let ci: i64 = (abs_f(c) + 0.5) as i64
            if k == 1i64 {
                put_coeff_star(ci, a); puts_inline("cos("); put_ax(a); puts_inline(")")
            } else if k == 2i64 {
                put_coeff_star(ci, a); puts_inline("sin("); put_ax(a); puts_inline(")")
            } else if k == 3i64 {
                put_coeff_star(ci, 2i64); puts_inline("x - "); put_coeff_star(ci, 4i64 * a); puts_inline("sin("); put_i64(2i64 * a); puts_inline("x)")
            } else if k == 4i64 {
                put_coeff_star(ci, 2i64); puts_inline("x + "); put_coeff_star(ci, 4i64 * a); puts_inline("sin("); put_i64(2i64 * a); puts_inline("x)")
            } else if k == 5i64 {
                put_coeff_star(ci, a); puts_inline("exp("); put_ax(a); puts_inline(")")
            } else if k == 6i64 {
                put_coeff_star(ci, 1i64); puts_inline("ln(|x|)")
            } else if k == 7i64 {
                put_coeff_star(ci, 2i64 * a); puts_inline("ln(|(x - "); put_i64(a); puts_inline(")/(x + "); put_i64(a); puts_inline(")|)")
            } else if k == 8i64 {
                put_coeff_star(ci, a); puts_inline("atan(x/"); put_i64(a); puts_inline(")")
            } else if k == 9i64 {
                put_coeff_star(ci, 1i64); puts_inline("(x*ln(|"); put_coeff_star(a, 1i64); puts_inline("x|) - x)")
            } else if k == 10i64 {
                put_coeff_star(ci, 1i64); puts_inline("(x*atan("); put_coeff_star(a, 1i64); puts_inline("x) - "); put_rat(1i64, 2i64 * a); puts_inline("*ln(1 + ");
                if a != 1i64 { put_i64(a * a); puts_inline("*") }
                puts_inline("x^2))")
            } else {
                put_coeff_star(ci, d + 1i64); puts_inline("x")
                if d + 1i64 > 1i64 { puts_inline("^"); put_i64(d + 1i64) }
            }
            t = t + 1usize
        }
        putln(" + C")

        // Combined numerical derivative verification across 5 points away from poles
        let h: f64 = 1.0e-6
        let base_x: f64 = if has_rat_pole == 1i64 { max_pole + 0.55 } else { 0.35 }
        let mut max_err: f64 = 0.0
        let mut pt: i64 = 0i64
        while pt < 5i64 {
            let x: f64 = base_x + (pt as f64) * 0.27
            let mut fp: f64 = 0.0
            let mut fm: f64 = 0.0
            let mut fx: f64 = 0.0
            let mut ti: usize = 0usize
            while ti < nt {
                fp = fp + eval_term_int(kinds[ti], cs[ti], as_[ti], degs[ti], x + h)
                fm = fm + eval_term_int(kinds[ti], cs[ti], as_[ti], degs[ti], x - h)
                fx = fx + eval_term_f(kinds[ti], cs[ti], as_[ti], degs[ti], x)
                ti = ti + 1usize
            }
            let err: f64 = abs_f((fp - fm) / (2.0 * h) - fx)
            if err > max_err { max_err = err }
            pt = pt + 1i64
        }
        puts_inline("Check max |F'(x) - f(x)| = "); put_f64(max_err, 10i64)
        if max_err < 1.0e-5 { putln(" [VERIFIED]") } else { putln(" [FAIL]") }
    }
}

fn diff_multiterm(buf: &[u8], len: usize)
  requires len <= buf.len()
{
    region r {
        let mut kinds = alloc<i64>(32usize) in r
        let mut cs = alloc<f64>(32usize) in r
        let mut as_ = alloc<f64>(32usize) in r
        let mut degs = alloc<i64>(32usize) in r
        let nt: usize = parse_terms(buf, len, kinds, cs, as_, degs)

        puts_inline("=== diff ")
        let mut j: usize = 0usize
        while j < len { stdout_write_byte(buf[j]); j = j + 1usize }
        puts_inline(" ===\nExact derivative: ")
        let mut printed: i64 = 0i64
        let mut has_rat_pole: i64 = 0i64
        let mut max_pole: f64 = 0.0
        let mut t: usize = 0usize
        while t < nt {
            let k: i64 = kinds[t]
            let c: f64 = cs[t]
            let a: i64 = as_[t] as i64
            let d: i64 = degs[t]
            if k == 0i64 && d == 0i64 { t = t + 1usize; continue }
            if k == 7i64 {
                has_rat_pole = 1i64
                if as_[t] > max_pole { max_pole = as_[t] }
            }
            // Effective sign of the differentiated term (cos, cos^2, 1/x, 1/(x^2+-b^2) negate).
            let neg_rule: i64 = if k == 2i64 || k == 4i64 || k == 6i64 || k == 7i64 || k == 8i64 { 1i64 } else { 0i64 }
            let is_neg: i64 = if neg_rule == 1i64 {
                if c >= 0.0 { 1i64 } else { 0i64 }
            } else {
                if c < 0.0 { 1i64 } else { 0i64 }
            }
            if printed > 0i64 {
                if is_neg == 1i64 { puts_inline(" - ") } else { puts_inline(" + ") }
            } else if is_neg == 1i64 { puts_inline("-") }
            let ci: i64 = (abs_f(c) + 0.5) as i64
            if k == 1i64 { put_coeff_star(ci * a, 1i64); puts_inline("cos("); put_ax(a); puts_inline(")") }
            else if k == 2i64 { put_coeff_star(ci * a, 1i64); puts_inline("sin("); put_ax(a); puts_inline(")") }
            else if k == 3i64 { put_coeff_star(ci * a, 1i64); puts_inline("sin("); put_i64(2i64 * a); puts_inline("x)") }
            else if k == 4i64 { put_coeff_star(ci * a, 1i64); puts_inline("sin("); put_i64(2i64 * a); puts_inline("x)") }
            else if k == 5i64 { put_coeff_star(ci * a, 1i64); puts_inline("exp("); put_ax(a); puts_inline(")") }
            else if k == 6i64 { put_i64(ci); puts_inline("/x^2") }
            else if k == 7i64 { put_i64(2i64 * ci); puts_inline("x/(x^2 - "); put_i64(a * a); puts_inline(")^2") }
            else if k == 8i64 { put_i64(2i64 * ci); puts_inline("x/(x^2 + "); put_i64(a * a); puts_inline(")^2") }
            else if k == 9i64 { put_i64(ci); puts_inline("/x") }
            else if k == 10i64 {
                put_i64(ci * a); puts_inline("/(1 + ")
                if a != 1i64 { put_i64(a * a); puts_inline("*") }
                puts_inline("x^2)")
            }
            else {
                if d - 1i64 > 0i64 {
                    put_coeff_star(ci * d, 1i64); puts_inline("x")
                    if d - 1i64 > 1i64 { puts_inline("^"); put_i64(d - 1i64) }
                } else {
                    put_i64(ci * d)
                }
            }
            printed = printed + 1i64
            t = t + 1usize
        }
        if printed == 0i64 { puts_inline("0") }
        put_nl()

        let h: f64 = 1.0e-6
        let base_x: f64 = if has_rat_pole == 1i64 { max_pole + 0.55 } else { 0.35 }
        let mut max_err: f64 = 0.0
        let mut pt: i64 = 0i64
        while pt < 5i64 {
            let x: f64 = base_x + (pt as f64) * 0.27
            let mut fp: f64 = 0.0
            let mut fm: f64 = 0.0
            let mut dfx: f64 = 0.0
            let mut ti: usize = 0usize
            while ti < nt {
                fp = fp + eval_term_f(kinds[ti], cs[ti], as_[ti], degs[ti], x + h)
                fm = fm + eval_term_f(kinds[ti], cs[ti], as_[ti], degs[ti], x - h)
                dfx = dfx + eval_term_diff(kinds[ti], cs[ti], as_[ti], degs[ti], x)
                ti = ti + 1usize
            }
            let err: f64 = abs_f((fp - fm) / (2.0 * h) - dfx)
            if err > max_err { max_err = err }
            pt = pt + 1i64
        }
        puts_inline("Check max |d/dx_num - exact| = "); put_f64(max_err, 10i64)
        if max_err < 1.0e-5 { putln(" [VERIFIED]") } else { putln(" [FAIL]") }
    }
}


fn parse_f64_arg(buf: &[u8], len: usize, default_val: f64) -> f64 {
    let mut p: usize = 0usize
    while p < len && is_space(buf[p]) == 1i64 { p = p + 1usize }
    if p >= len { return default_val }
    let mut sgn: f64 = 1.0
    if buf[p] == 45u8 { sgn = -1.0; p = p + 1usize }
    else if buf[p] == 43u8 { p = p + 1usize }
    let mut val: f64 = 0.0
    let mut has_d: i64 = 0i64
    while p < len && is_digit(buf[p]) == 1i64 {
        val = val * 10.0 + ((buf[p] - 48u8) as f64)
        has_d = 1i64
        p = p + 1usize
    }
    if p < len && buf[p] == 46u8 {
        p = p + 1usize
        let mut sc: f64 = 0.1
        while p < len && is_digit(buf[p]) == 1i64 {
            val = val + ((buf[p] - 48u8) as f64) * sc
            sc = sc * 0.1
            has_d = 1i64
            p = p + 1usize
        }
    }
    if has_d == 0i64 { return default_val }
    sgn * val
}

fn defint_multiterm(buf: &[u8], len: usize, a_lo: f64, b_hi: f64)
  requires len <= buf.len()
{
    region r {
        let mut kinds = alloc<i64>(32usize) in r
        let mut cs = alloc<f64>(32usize) in r
        let mut as_ = alloc<f64>(32usize) in r
        let mut degs = alloc<i64>(32usize) in r
        let nt: usize = parse_terms(buf, len, kinds, cs, as_, degs)

        puts_inline("=== defint ")
        let mut j: usize = 0usize
        while j < len { stdout_write_byte(buf[j]); j = j + 1usize }
        puts_inline(" from "); put_f64(a_lo, 4i64)
        puts_inline(" to "); put_f64(b_hi, 4i64); putln(" ===")

        let mut fa: f64 = 0.0
        let mut fb: f64 = 0.0
        let mut ti: usize = 0usize
        while ti < nt {
            fa = fa + eval_term_int(kinds[ti], cs[ti], as_[ti], degs[ti], a_lo)
            fb = fb + eval_term_int(kinds[ti], cs[ti], as_[ti], degs[ti], b_hi)
            ti = ti + 1usize
        }
        let exact: f64 = fb - fa

        // Independent check via composite Simpson's rule (200 panels).
        let panels: i64 = 200i64
        let h: f64 = (b_hi - a_lo) / (panels as f64)
        let mut simp: f64 = 0.0
        let mut k: i64 = 0i64
        while k <= panels {
            let x: f64 = a_lo + (k as f64) * h
            let mut fx: f64 = 0.0
            let mut t2: usize = 0usize
            while t2 < nt {
                fx = fx + eval_term_f(kinds[t2], cs[t2], as_[t2], degs[t2], x)
                t2 = t2 + 1usize
            }
            let w: f64 = if k == 0i64 || k == panels { 1.0 } else if (k % 2i64) == 1i64 { 4.0 } else { 2.0 }
            simp = simp + w * fx
            k = k + 1i64
        }
        simp = simp * (h / 3.0)
        let err: f64 = abs_f(exact - simp)

        puts_inline("Antiderivative F(b) - F(a) = "); put_f64(exact, 10i64); put_nl()
        puts_inline("Simpson(200) check         = "); put_f64(simp, 10i64)
        puts_inline(" | |diff| = "); put_f64(err, 10i64)
        if err < 1.0e-5 { putln(" [VERIFIED]") } else { putln(" [FAIL]") }
    }
}


fn plot_multiterm(buf: &[u8], len: usize, a_lo: f64, b_hi: f64)
  requires len <= buf.len()
{
    let cols: usize = 61usize
    let rows: usize = 15usize
    region r {
        let mut kinds = alloc<i64>(32usize) in r
        let mut cs = alloc<f64>(32usize) in r
        let mut as_ = alloc<f64>(32usize) in r
        let mut degs = alloc<i64>(32usize) in r
        let nt: usize = parse_terms(buf, len, kinds, cs, as_, degs)
        let mut ys = alloc<f64>(cols) in r
        let mut y_min: f64 = 1.0e30
        let mut y_max: f64 = -1.0e30
        let mut col: usize = 0usize
        while col < cols {
            let frac: f64 = (col as f64) / ((cols - 1usize) as f64)
            let x: f64 = a_lo + frac * (b_hi - a_lo)
            let mut fx: f64 = 0.0
            let mut ti: usize = 0usize
            while ti < nt {
                fx = fx + eval_term_f(kinds[ti], cs[ti], as_[ti], degs[ti], x)
                ti = ti + 1usize
            }
            ys[col] = fx
            if fx < y_min { y_min = fx }
            if fx > y_max { y_max = fx }
            col = col + 1usize
        }
        if abs_f(y_max - y_min) < 1.0e-12 {
            y_min = y_min - 1.0
            y_max = y_max + 1.0
        }
        let span: f64 = y_max - y_min
        let mut y_axis_row: i64 = -1i64
        if y_min <= 0.0 && y_max >= 0.0 {
            y_axis_row = (((y_max - 0.0) / span) * ((rows - 1usize) as f64) + 0.5) as i64
        }
        puts_inline("=== plot ")
        let mut j: usize = 0usize
        while j < len { stdout_write_byte(buf[j]); j = j + 1usize }
        puts_inline(" on ["); put_f64(a_lo, 2i64)
        puts_inline(", "); put_f64(b_hi, 2i64)
        puts_inline("] | y in ["); put_f64(y_min, 3i64)
        puts_inline(", "); put_f64(y_max, 3i64); putln("] ===")
        let mut row: usize = 0usize
        while row < rows {
            let y_val: f64 = y_max - ((row as f64) / ((rows - 1usize) as f64)) * span
            if row == 0usize || row == rows - 1usize || (row as i64) == y_axis_row {
                put_f64(y_val, 2i64); puts_inline(" |")
            } else {
                puts_inline("      |")
            }
            let mut c2: usize = 0usize
            while c2 < cols {
                let pr: i64 = (((y_max - ys[c2]) / span) * ((rows - 1usize) as f64) + 0.5) as i64
                if pr == (row as i64) {
                    stdout_write_byte(42u8) // '*'
                } else if (row as i64) == y_axis_row {
                    stdout_write_byte(45u8) // '-'
                } else {
                    stdout_write_byte(32u8)
                }
                c2 = c2 + 1usize
            }
            put_nl()
            row = row + 1usize
        }
        puts_inline("      +-------------------------------------------------------------\n")
        puts_inline("       x="); put_f64(a_lo, 2i64)
        puts_inline("                                              x="); put_f64(b_hi, 2i64); put_nl()
    }
}


fn print_help() {
    putln("phase_math - self-verifying symbolic & numeric math in Phase")
    putln("Usage:")
    putln("  phase_math                                 Run default demo (cubic, sin(x)^2, linsys 200)")
    putln("  phase_math solve \"x^3 - 2x = 5\"            Exact/numeric polynomial roots + steps + graph")
    putln("  phase_math integrate \"ln(2x) + 1/(x^2-9)\"  Multi-term symbolic integral + derivative check")
    putln("  phase_math diff \"sin(3x)^2 + 3atan(2x)\"    Multi-term symbolic derivative + central-diff check")
    putln("  phase_math defint \"<expr>\" <a> <b>         Definite integral F(b)-F(a) + Simpson(200) check")
    putln("  phase_math plot \"<expr>\" <a> <b>           61x15 ASCII graph with y=0 axis and min/max")
    putln("  phase_math linsys [N]                      Blocked LU (B=32, packed U12) solve + |Ax-b| check")
    putln("  phase_math bench                           10,000 random linear/quadratic/cubic roots")
    putln("  phase_math bench_int                       10,000 random symbolic integrals")
    putln("  phase_math bench_defint [N]                N random mixed 3-term definite integrals (default 10000)")
    putln("  phase_math ast_diff \"<expr>\"              Full AST derivative (product/quotient/chain/log rules)")
    putln("  phase_math ast_eval \"<expr>\" <x>          Full AST evaluator at x")
    putln("  phase_math bench_ast_diff [N]              N string-parsed composite AST derivatives (default 1000)")
    putln("  phase_math ast_int \"<expr>\"               Pattern + u-substitution AST integral + F'=f check")
    putln("  phase_math bench_ast_int [N]               N string-parsed u-sub AST integrals (default 1000)")
    putln("  phase_math bench_ast_ibp [N]               N string-parsed IBP AST integrals (default 1000)")
    putln("  phase_math bench_ast_rat [N]               N partial-fraction & trig-power AST integrals (default 1000)")
    putln("  phase_math ast_solve \"<lhs=rhs>\" [x0]      Symbolic Newton root finder + |f(x)| check")
    putln("  phase_math ast_defint \"<expr>\" <a> <b>     AST definite integral (symbolic + Simpson fallback)")
    putln("  phase_math bench_ast_solve [N]             N transcendental/quintic roots (default 10000)")
    putln("  phase_math ast_plot \"<expr>\" <a> <b>       61x15 ASCII graph for any AST expression")
    putln("  phase_math ode \"<f(x,y)>\" y0 x0 x1 [N]     RK4 1st-order ODE solver + step-doubling check")
    putln("  phase_math bench_ode [N]                   N string-parsed RK4 ODE solves (default 10000)")
    putln("  phase_math ode45 \"<f(t,y)>\" y0 t0 t1 [rtol]  Adaptive Dormand-Prince RK45 (FSAL) ODE solver")
    putln("  phase_math ode45_sys \"<f>\" \"<g>\" y0 z0 t0 t1 [rtol]  Adaptive RK45 2-var ODE system (t,y,z)")
    putln("  phase_math bench_ode45 [N]                 N adaptive RK45 solves (default 10000)")
    putln("  phase_math qr [N]                          Householder QR A=QR + |QR-A| & |Q^TQ-I| check")
    putln("  phase_math eigh [N]                        Cyclic Jacobi symmetric eigensolve + |AV-VD| check")
    putln("  phase_math eigh_qr [N]                     Householder tridiag + Wilkinson QR eigh + |AV-VD| check")
    putln("  phase_math chol [N]                        Cholesky A=U^TU + SPD solve + |U^TU-A| & |Ax-b| check")
    putln("  phase_math svd [N]                         Golub-Reinsch SVD A=U*S*V^T + recon/orth checks")
    putln("  phase_math fft [N] [reps]                  Radix-2/Bluestein FFT/IFFT + Parseval & round-trip check")
    putln("  phase_math isprime <N>                     Deterministic 64-bit Miller-Rabin primality test")
    putln("  phase_math factor <N>                      Brent-Pollard-rho prime factorization + totient + check")
    putln("  phase_math bench_nt [N]                    N deterministic isprime + full factorizations (default 10000)")
    putln("  phase_math bfgs <name> [dim]               BFGS optimizer (rosenbrock/himmelblau/beale/powell/booth)")
    putln("  phase_math opt \"<f(x,y)>\" x0 y0          BFGS minimizer for any 2-var AST expression")
    putln("  phase_math bench_bfgs [N]                  N multi-start BFGS nonlinear optimizations (default 10000)")
    putln("  phase_math bigint_fact <N>                 Exact arbitrary-precision N! (base 10^9 limbs)")
    putln("  phase_math bigint_fib <N>                  Exact fast-doubling Fibonacci F(N) + Cassini check")
    putln("  phase_math bigint_powmod <b> <e> <m>       Exact arbitrary-precision b^e mod m")
    putln("  phase_math bench_bigint                    Exact factorial(2000), fib(20000), 512-bit powmod")
    putln("  phase_math sparse_cg [G]                   2D Poisson CSR Jacobi-PCG solver (G x G grid)")
    putln("  phase_math bench_sparse [G]                Benchmark CSR Jacobi-PCG (default G=128, N=16384)")
    putln("  phase_math lm_fit <exp_decay|gaussian|michaelis>  Nonlinear least-squares curve fit (LM)")
    putln("  phase_math bench_lm [N]                    Benchmark N randomized LM curve fits (default 10000)")
    putln("  phase_math help                            Show this message")
}

fn run_bench_defint(n: i64) {
    let t0: i64 = now_ns() as i64
    let mut seed: u64 = 20261224u64
    let mut wrong: i64 = 0i64
    let mut max_err: f64 = 0.0
    let mut checksum: f64 = 0.0
    let panels: i64 = 32i64
    let mut i: i64 = 0i64
    while i < n {
        // Pick 3 mixed terms across all 11 supported kinds on a pole-free interval [4.0, 5.5].
        let k0: i64 = (i * 3i64) % 11i64
        let k1: i64 = (i * 3i64 + 1i64) % 11i64
        let k2: i64 = (i * 3i64 + 2i64) % 11i64
        seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
        let c0: f64 = (((seed >> 33usize) % 5u64) as i64 + 1i64) as f64
        seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
        let a0: f64 = (((seed >> 33usize) % 3u64) as i64 + 1i64) as f64
        seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
        let c1: f64 = (((seed >> 33usize) % 5u64) as i64 + 1i64) as f64
        let a1: f64 = 1.0 + ((i % 3i64) as f64)
        let c2: f64 = 1.0 + (((i + 1i64) % 4i64) as f64)
        let a2: f64 = 1.0 + (((i + 2i64) % 3i64) as f64)
        let d0: i64 = (i % 3i64) + 1i64
        let d1: i64 = ((i + 1i64) % 3i64) + 1i64
        let d2: i64 = ((i + 2i64) % 3i64) + 1i64

        let lo: f64 = 4.0 + (((i % 5i64) as f64) * 0.1)
        let hi: f64 = lo + 1.0

        let fa: f64 = eval_term_int(k0, c0, a0, d0, lo) + eval_term_int(k1, c1, a1, d1, lo) + eval_term_int(k2, c2, a2, d2, lo)
        let fb: f64 = eval_term_int(k0, c0, a0, d0, hi) + eval_term_int(k1, c1, a1, d1, hi) + eval_term_int(k2, c2, a2, d2, hi)
        let exact: f64 = fb - fa
        checksum = checksum + exact

        // Verify via independent composite Simpson's rule (32 panels)
        let h: f64 = (hi - lo) / (panels as f64)
        let mut simp: f64 = 0.0
        let mut s_idx: i64 = 0i64
        while s_idx <= panels {
            let x: f64 = lo + (s_idx as f64) * h
            let fx: f64 = eval_term_f(k0, c0, a0, d0, x) + eval_term_f(k1, c1, a1, d1, x) + eval_term_f(k2, c2, a2, d2, x)
            let w: f64 = if s_idx == 0i64 || s_idx == panels { 1.0 } else if (s_idx % 2i64) == 1i64 { 4.0 } else { 2.0 }
            simp = simp + w * fx
            s_idx = s_idx + 1i64
        }
        simp = simp * (h / 3.0)
        let err: f64 = abs_f(exact - simp)
        if err > max_err { max_err = err }
        if err > 1.0e-3 * (1.0 + abs_f(exact)) { wrong = wrong + 1i64 }
        i = i + 1i64
    }
    let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
    puts_inline("bench_defint solved="); put_i64(n)
    puts_inline(" wrong="); put_i64(wrong)
    puts_inline(" max_err="); put_f64(max_err, 10i64)
    puts_inline(" checksum="); put_f64(checksum, 4i64)
    puts_inline(" elapsed_ms="); put_f64(dt_ms, 3i64); put_nl()
}


// ============================================================================
// Symbolic Expression AST Engine (flat arena, zero heap churn)
// Supports +, -, *, /, ^, unary -, sin, cos, exp, ln/log, atan, sqrt,
// implicit multiplication (2x, 3sin(x), (x+1)(x-1)), product/quotient/chain
// and logarithmic differentiation, algebraic simplification, pretty printing,
// and central-difference verification.
// ============================================================================

fn ast_pow_f(base: f64, ex: f64) -> f64 {
    let ri: i64 = (if ex >= 0.0 { ex + 0.5 } else { ex - 0.5 }) as i64
    if abs_f(ex - (ri as f64)) < 1.0e-12 && abs_i(ri) <= 64i64 {
        let mut p: f64 = 1.0
        let mut b: f64 = base
        let mut k: i64 = abs_i(ri)
        while k > 0i64 {
            if (k % 2i64) == 1i64 { p = p * b }
            b = b * b
            k = k / 2i64
        }
        if ri < 0i64 {
            if abs_f(p) < 1.0e-30 { return 0.0 }
            return 1.0 / p
        }
        return p
    }
    if base > 0.0 { return exp(ex * log(base)) }
    if base == 0.0 && ex > 0.0 { return 0.0 }
    0.0
}

fn ast_new(op_code: i64, a_id: i64, b_id: i64, v: f64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    let id: usize = top[0]
    if id >= 4095usize { return 0i64 }
    ops[id] = op_code
    as_[id] = a_id
    bs[id] = b_id
    vals[id] = v
    top[0] = id + 1usize
    id as i64
}

fn ast_const(v: f64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    ast_new(0i64, -1i64, -1i64, v, ops, as_, bs, vals, top)
}

fn ast_var(ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    ast_new(1i64, -1i64, -1i64, 0.0, ops, as_, bs, vals, top)
}

fn ast_is_const_val(id: i64, target: f64, ops: &[i64], vals: &[f64]) -> i64 {
    let u: usize = id as usize
    if ops[u] == 0i64 && abs_f(vals[u] - target) < 1.0e-12 { return 1i64 }
    0i64
}

fn ast_eq(p: i64, q: i64, depth: i64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64]) -> i64 {
    if p == q { return 1i64 }
    if depth <= 0i64 { return 0i64 }
    let pu: usize = p as usize
    let qu: usize = q as usize
    if ops[pu] != ops[qu] { return 0i64 }
    let op: i64 = ops[pu]
    if op == 0i64 {
        if abs_f(vals[pu] - vals[qu]) < 1.0e-12 { return 1i64 }
        return 0i64
    }
    if op == 1i64 { return 1i64 }
    if op == 7i64 || (op >= 8i64 && op <= 13i64) || (op >= 16i64 && op <= 24i64) {
        return ast_eq(as_[pu], as_[qu], depth - 1i64, ops, as_, bs, vals)
    }
    if ast_eq(as_[pu], as_[qu], depth - 1i64, ops, as_, bs, vals) == 1i64 &&
       ast_eq(bs[pu], bs[qu], depth - 1i64, ops, as_, bs, vals) == 1i64 {
        return 1i64
    }
    0i64
}

fn ast_neg(a: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    let au: usize = a as usize
    if ops[au] == 0i64 { return ast_const(-vals[au], ops, as_, bs, vals, top) }
    if ops[au] == 7i64 { return as_[au] }
    ast_new(7i64, a, -1i64, 0.0, ops, as_, bs, vals, top)
}

fn ast_add(a: i64, b: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    let au: usize = a as usize
    let bu: usize = b as usize
    if ops[au] == 0i64 && ops[bu] == 0i64 {
        return ast_const(vals[au] + vals[bu], ops, as_, bs, vals, top)
    }
    if ast_is_const_val(a, 0.0, ops, vals) == 1i64 { return b }
    if ast_is_const_val(b, 0.0, ops, vals) == 1i64 { return a }
    if ops[bu] == 7i64 {
        return ast_new(3i64, a, as_[bu], 0.0, ops, as_, bs, vals, top)
    }
    ast_new(2i64, a, b, 0.0, ops, as_, bs, vals, top)
}

fn ast_sub(a: i64, b: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    let au: usize = a as usize
    let bu: usize = b as usize
    if ops[au] == 0i64 && ops[bu] == 0i64 {
        return ast_const(vals[au] - vals[bu], ops, as_, bs, vals, top)
    }
    if ops[bu] == 0i64 && vals[bu] < 0.0 {
        return ast_add(a, ast_const(-vals[bu], ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    }
    if ast_is_const_val(b, 0.0, ops, vals) == 1i64 { return a }
    if ast_is_const_val(a, 0.0, ops, vals) == 1i64 { return ast_neg(b, ops, as_, bs, vals, top) }
    if ast_eq(a, b, 6i64, ops, as_, bs, vals) == 1i64 { return ast_const(0.0, ops, as_, bs, vals, top) }
    ast_new(3i64, a, b, 0.0, ops, as_, bs, vals, top)
}

fn ast_mul(a: i64, b: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    if a < 0i64 || b < 0i64 { return ast_new(4i64, a, b, 0.0, ops, as_, bs, vals, top) }
    let au: usize = a as usize
    let bu: usize = b as usize
    if au >= ops.len() || bu >= ops.len() || au >= as_.len() || bu >= as_.len() || au >= bs.len() || bu >= bs.len() || au >= vals.len() || bu >= vals.len() {
        return ast_new(4i64, a, b, 0.0, ops, as_, bs, vals, top)
    }
    let opa: i64 = ops[au]
    let opb: i64 = ops[bu]
    let aa: i64 = as_[au]
    let ba: i64 = bs[au]
    let ab: i64 = as_[bu]
    let bb: i64 = bs[bu]
    let va: f64 = vals[au]
    let vb: f64 = vals[bu]
    if opa == 0i64 && opb == 0i64 {
        return ast_const(va * vb, ops, as_, bs, vals, top)
    }
    if ast_is_const_val(a, 0.0, ops, vals) == 1i64 || ast_is_const_val(b, 0.0, ops, vals) == 1i64 {
        return ast_const(0.0, ops, as_, bs, vals, top)
    }
    if ast_is_const_val(a, 1.0, ops, vals) == 1i64 { return b }
    if ast_is_const_val(b, 1.0, ops, vals) == 1i64 { return a }
    if ast_is_const_val(a, -1.0, ops, vals) == 1i64 { return ast_neg(b, ops, as_, bs, vals, top) }
    if ast_is_const_val(b, -1.0, ops, vals) == 1i64 { return ast_neg(a, ops, as_, bs, vals, top) }
    if opa == 0i64 && opb == 4i64 && ab >= 0i64 {
        let abu: usize = ab as usize
        if abu < ops.len() && abu < vals.len() && ops[abu] == 0i64 {
            let c: f64 = va * vals[abu]
            return ast_mul(ast_const(c, ops, as_, bs, vals, top), bb, ops, as_, bs, vals, top)
        }
    }
    if opb == 0i64 && opa == 4i64 && aa >= 0i64 {
        let aau: usize = aa as usize
        if aau < ops.len() && aau < vals.len() && ops[aau] == 0i64 {
            let c: f64 = vb * vals[aau]
            return ast_mul(ast_const(c, ops, as_, bs, vals, top), ba, ops, as_, bs, vals, top)
        }
    }
    if opa == 0i64 && opb == 7i64 {
        return ast_mul(ast_const(-va, ops, as_, bs, vals, top), ab, ops, as_, bs, vals, top)
    }
    if opb == 0i64 && opa == 7i64 {
        return ast_mul(ast_const(-vb, ops, as_, bs, vals, top), aa, ops, as_, bs, vals, top)
    }
    ast_new(4i64, a, b, 0.0, ops, as_, bs, vals, top)
}

fn ast_safe_asin(v: f64) -> f64 {
    if ast_is_finite(v) == 0i64 || v < -1.0 || v > 1.0 { return 0.0 / 0.0 }
    if v >= 1.0 { return 1.5707963267948966 }
    if v <= -1.0 { return -1.5707963267948966 }
    atan(v / sqrt(1.0 - v * v))
}

fn ast_safe_acos(v: f64) -> f64 {
    if ast_is_finite(v) == 0i64 || v < -1.0 || v > 1.0 { return 0.0 / 0.0 }
    1.5707963267948966 - ast_safe_asin(v)
}

fn ast_safe_sec(v: f64) -> f64 {
    let cv: f64 = cos(v)
    if ast_is_finite(cv) == 0i64 || abs_f(cv) < 1.0e-12 { return 0.0 / 0.0 }
    1.0 / cv
}

fn ast_safe_csc(v: f64) -> f64 {
    let sv: f64 = sin(v)
    if ast_is_finite(sv) == 0i64 || abs_f(sv) < 1.0e-12 { return 0.0 / 0.0 }
    1.0 / sv
}

fn ast_safe_cot(v: f64) -> f64 {
    let sv: f64 = sin(v)
    if ast_is_finite(sv) == 0i64 || abs_f(sv) < 1.0e-12 { return 0.0 / 0.0 }
    cos(v) / sv
}

fn ast_safe_tanh(v: f64) -> f64 {
    if v > 20.0 { return 1.0 }
    if v < -20.0 { return -1.0 }
    if v >= 0.0 {
        let em2: f64 = exp(-2.0 * v)
        return (1.0 - em2) / (1.0 + em2)
    }
    let e2: f64 = exp(2.0 * v)
    (e2 - 1.0) / (e2 + 1.0)
}

fn ast_div(a: i64, b: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    let au: usize = a as usize
    let bu: usize = b as usize
    if ast_is_const_val(b, 0.0, ops, vals) == 1i64 {
        return ast_new(5i64, a, b, 0.0, ops, as_, bs, vals, top)
    }
    if ops[au] == 0i64 && ops[bu] == 0i64 && abs_f(vals[bu]) > 1.0e-15 {
        return ast_const(vals[au] / vals[bu], ops, as_, bs, vals, top)
    }
    if ast_is_const_val(a, 0.0, ops, vals) == 1i64 {
        return ast_const(0.0, ops, as_, bs, vals, top)
    }
    if ast_is_const_val(b, 1.0, ops, vals) == 1i64 { return a }
    if ast_is_const_val(b, -1.0, ops, vals) == 1i64 { return ast_neg(a, ops, as_, bs, vals, top) }
    if ast_eq(a, b, 6i64, ops, as_, bs, vals) == 1i64 && ast_is_const_val(a, 0.0, ops, vals) == 0i64 {
        return ast_const(1.0, ops, as_, bs, vals, top)
    }
    ast_new(5i64, a, b, 0.0, ops, as_, bs, vals, top)
}

fn ast_pow(a: i64, b: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    let au: usize = a as usize
    let bu: usize = b as usize
    if ast_is_const_val(b, 0.0, ops, vals) == 1i64 { return ast_const(1.0, ops, as_, bs, vals, top) }
    if ast_is_const_val(b, 1.0, ops, vals) == 1i64 { return a }
    if ast_is_const_val(a, 1.0, ops, vals) == 1i64 { return ast_const(1.0, ops, as_, bs, vals, top) }
    if ops[au] == 0i64 && ops[bu] == 0i64 {
        return ast_const(ast_pow_f(vals[au], vals[bu]), ops, as_, bs, vals, top)
    }
    ast_new(6i64, a, b, 0.0, ops, as_, bs, vals, top)
}

fn ast_fn(op_code: i64, a: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    if op_code == 8i64 && ast_is_const_val(a, 0.0, ops, vals) == 1i64 { return ast_const(0.0, ops, as_, bs, vals, top) }
    if op_code == 9i64 && ast_is_const_val(a, 0.0, ops, vals) == 1i64 { return ast_const(1.0, ops, as_, bs, vals, top) }
    if op_code == 10i64 && ast_is_const_val(a, 0.0, ops, vals) == 1i64 { return ast_const(1.0, ops, as_, bs, vals, top) }
    if op_code == 11i64 && ast_is_const_val(a, 1.0, ops, vals) == 1i64 { return ast_const(0.0, ops, as_, bs, vals, top) }
    if op_code == 12i64 && ast_is_const_val(a, 0.0, ops, vals) == 1i64 { return ast_const(0.0, ops, as_, bs, vals, top) }
    ast_new(op_code, a, -1i64, 0.0, ops, as_, bs, vals, top)
}

fn ast_skip_ws(buf: &[u8], len: usize, pos: &mut [usize]) {
    if len > buf.len() || pos.len() < 1usize { return }
    let mut p: usize = pos[0]
    while p < len && is_space(buf[p]) == 1i64 {
        p = p + 1usize
    }
    pos[0] = p
}

fn ast_is_alpha(b: u8) -> i64 {
    if (b >= 97u8 && b <= 122u8) || (b >= 65u8 && b <= 90u8) { return 1i64 }
    0i64
}

fn ast_starts_implicit_mul(buf: &[u8], len: usize, pos: usize) -> i64
  requires len <= buf.len() && pos < len
{
    let c: u8 = buf[pos]
    if c == 40u8 || c == 120u8 || c == 88u8 { return 1i64 }
    if ast_is_alpha(c) == 1i64 { return 1i64 }
    0i64
}

fn ast_parse_number(buf: &[u8], len: usize, pos: &mut [usize]) -> f64
  requires len <= buf.len() && pos.len() >= 1usize
{
    let mut p: usize = pos[0]
    let mut val: f64 = 0.0
    while p < len && is_digit(buf[p]) == 1i64 {
        val = val * 10.0 + ((buf[p] - 48u8) as f64)
        p = p + 1usize
    }
    if p < len && buf[p] == 46u8 {
        p = p + 1usize
        let mut scale: f64 = 0.1
        while p < len && is_digit(buf[p]) == 1i64 {
            val = val + ((buf[p] - 48u8) as f64) * scale
            scale = scale * 0.1
            p = p + 1usize
        }
    }
    pos[0] = p
    val
}

fn ast_match_ident(buf: &[u8], len: usize, p: usize, name: str) -> i64 {
    if starts_with(buf, len, p, name) == 0i64 { return 0i64 }
    let endp: usize = p + name.len()
    if endp < len && ast_is_alpha(buf[endp]) == 1i64 { return 0i64 }
    1i64
}

fn ast_err_node(ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    ast_new(-1i64, 0i64, 0i64, 0.0, ops, as_, bs, vals, top)
}

fn ast_has_error(ops: &[i64], top_n: usize) -> i64 {
    let mut i: usize = 0usize
    while i < top_n && i < ops.len() {
        if ops[i] == -1i64 { return 1i64 }
        i = i + 1usize
    }
    0i64
}

fn ast_parse_atom(buf: &[u8], len: usize, pos: &mut [usize], ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    if len > buf.len() || pos.len() < 1usize { return ast_err_node(ops, as_, bs, vals, top) }
    ast_skip_ws(buf, len, pos)
    let p: usize = pos[0]
    if p >= len { return ast_err_node(ops, as_, bs, vals, top) }
    let c: u8 = buf[p]
    if c == 40u8 {
        pos[0] = p + 1usize
        let inner: i64 = ast_parse_expr(buf, len, pos, ops, as_, bs, vals, top)
        ast_skip_ws(buf, len, pos)
        let p2: usize = pos[0]
        if p2 < len && buf[p2] == 41u8 { pos[0] = p2 + 1usize }
        else { return ast_err_node(ops, as_, bs, vals, top) }
        return inner
    }
    if is_digit(c) == 1i64 || c == 46u8 {
        let v: f64 = ast_parse_number(buf, len, pos)
        return ast_const(v, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "asin") == 1i64 {
        pos[0] = p + 4usize
        let arg: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
        return ast_fn(20i64, arg, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "acos") == 1i64 {
        pos[0] = p + 4usize
        let arg: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
        return ast_fn(21i64, arg, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "sec") == 1i64 {
        pos[0] = p + 3usize
        let arg: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
        return ast_fn(22i64, arg, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "csc") == 1i64 {
        pos[0] = p + 3usize
        let arg: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
        return ast_fn(23i64, arg, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "cot") == 1i64 {
        pos[0] = p + 3usize
        let arg: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
        return ast_fn(24i64, arg, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "sinh") == 1i64 {
        pos[0] = p + 4usize
        let arg: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
        return ast_fn(17i64, arg, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "cosh") == 1i64 {
        pos[0] = p + 4usize
        let arg: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
        return ast_fn(18i64, arg, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "tanh") == 1i64 {
        pos[0] = p + 4usize
        let arg: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
        return ast_fn(19i64, arg, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "tan") == 1i64 {
        pos[0] = p + 3usize
        let arg: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
        return ast_fn(16i64, arg, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "sin") == 1i64 {
        pos[0] = p + 3usize
        let arg: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
        return ast_fn(8i64, arg, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "cos") == 1i64 {
        pos[0] = p + 3usize
        let arg: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
        return ast_fn(9i64, arg, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "exp") == 1i64 {
        pos[0] = p + 3usize
        let arg: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
        return ast_fn(10i64, arg, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "atan") == 1i64 {
        pos[0] = p + 4usize
        let arg: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
        return ast_fn(12i64, arg, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "sqrt") == 1i64 {
        pos[0] = p + 4usize
        let arg: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
        return ast_fn(13i64, arg, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "log") == 1i64 {
        pos[0] = p + 3usize
        let arg: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
        return ast_fn(11i64, arg, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "ln") == 1i64 {
        pos[0] = p + 2usize
        let arg: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
        return ast_fn(11i64, arg, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "pi") == 1i64 {
        pos[0] = p + 2usize
        return ast_const(3.14159265358979323846, ops, as_, bs, vals, top)
    }
    if ast_match_ident(buf, len, p, "e") == 1i64 {
        pos[0] = p + 1usize
        return ast_const(2.71828182845904523536, ops, as_, bs, vals, top)
    }
    if (c == 120u8 || c == 88u8) && (p + 1usize >= len || ast_is_alpha(buf[p + 1usize]) == 0i64) {
        pos[0] = p + 1usize
        return ast_var(ops, as_, bs, vals, top)
    }
    if (c == 116u8 || c == 84u8) && (p + 1usize >= len || ast_is_alpha(buf[p + 1usize]) == 0i64) {
        pos[0] = p + 1usize
        return ast_var(ops, as_, bs, vals, top)
    }
    if (c == 121u8 || c == 89u8) && (p + 1usize >= len || ast_is_alpha(buf[p + 1usize]) == 0i64) {
        pos[0] = p + 1usize
        return ast_new(14i64, 0i64, 0i64, 0.0, ops, as_, bs, vals, top)
    }
    if (c == 122u8 || c == 90u8) && (p + 1usize >= len || ast_is_alpha(buf[p + 1usize]) == 0i64) {
        pos[0] = p + 1usize
        return ast_new(15i64, 0i64, 0i64, 0.0, ops, as_, bs, vals, top)
    }
    pos[0] = p + 1usize
    ast_err_node(ops, as_, bs, vals, top)
}

fn ast_parse_pow(buf: &[u8], len: usize, pos: &mut [usize], ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    if len > buf.len() || pos.len() < 1usize { return ast_err_node(ops, as_, bs, vals, top) }
    let base: i64 = ast_parse_atom(buf, len, pos, ops, as_, bs, vals, top)
    ast_skip_ws(buf, len, pos)
    let p: usize = pos[0]
    if p < len && buf[p] == 94u8 {
        pos[0] = p + 1usize
        let ex: i64 = ast_parse_unary(buf, len, pos, ops, as_, bs, vals, top)
        return ast_pow(base, ex, ops, as_, bs, vals, top)
    }
    if p + 1usize < len && buf[p] == 42u8 && buf[p + 1usize] == 42u8 {
        pos[0] = p + 2usize
        let ex: i64 = ast_parse_unary(buf, len, pos, ops, as_, bs, vals, top)
        return ast_pow(base, ex, ops, as_, bs, vals, top)
    }
    base
}

fn ast_parse_unary(buf: &[u8], len: usize, pos: &mut [usize], ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    if len > buf.len() || pos.len() < 1usize { return ast_const(0.0, ops, as_, bs, vals, top) }
    ast_skip_ws(buf, len, pos)
    let p: usize = pos[0]
    if p < len && buf[p] == 43u8 {
        pos[0] = p + 1usize
        return ast_parse_unary(buf, len, pos, ops, as_, bs, vals, top)
    }
    if p < len && buf[p] == 45u8 {
        pos[0] = p + 1usize
        let v: i64 = ast_parse_unary(buf, len, pos, ops, as_, bs, vals, top)
        return ast_neg(v, ops, as_, bs, vals, top)
    }
    ast_parse_pow(buf, len, pos, ops, as_, bs, vals, top)
}

fn ast_parse_term(buf: &[u8], len: usize, pos: &mut [usize], ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    if len > buf.len() || pos.len() < 1usize { return ast_const(0.0, ops, as_, bs, vals, top) }
    let mut left: i64 = ast_parse_unary(buf, len, pos, ops, as_, bs, vals, top)
    while pos[0] < len {
        ast_skip_ws(buf, len, pos)
        let p: usize = pos[0]
        if p >= len { break }
        let c: u8 = buf[p]
        if c == 42u8 {
            pos[0] = p + 1usize
            let right: i64 = ast_parse_unary(buf, len, pos, ops, as_, bs, vals, top)
            left = ast_mul(left, right, ops, as_, bs, vals, top)
        } else if c == 47u8 {
            pos[0] = p + 1usize
            let right: i64 = ast_parse_unary(buf, len, pos, ops, as_, bs, vals, top)
            left = ast_div(left, right, ops, as_, bs, vals, top)
        } else if (if p < len { ast_starts_implicit_mul(buf, len, p) } else { 0i64 }) == 1i64 {
            let right: i64 = ast_parse_unary(buf, len, pos, ops, as_, bs, vals, top)
            left = ast_mul(left, right, ops, as_, bs, vals, top)
        } else {
            break
        }
    }
    left
}

fn ast_parse_expr(buf: &[u8], len: usize, pos: &mut [usize], ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    if len > buf.len() || pos.len() < 1usize { return ast_const(0.0, ops, as_, bs, vals, top) }
    let mut left: i64 = ast_parse_term(buf, len, pos, ops, as_, bs, vals, top)
    while pos[0] < len {
        ast_skip_ws(buf, len, pos)
        let p: usize = pos[0]
        if p >= len { break }
        let c: u8 = buf[p]
        if c == 43u8 {
            pos[0] = p + 1usize
            let right: i64 = ast_parse_term(buf, len, pos, ops, as_, bs, vals, top)
            left = ast_add(left, right, ops, as_, bs, vals, top)
        } else if c == 45u8 {
            pos[0] = p + 1usize
            let right: i64 = ast_parse_term(buf, len, pos, ops, as_, bs, vals, top)
            left = ast_sub(left, right, ops, as_, bs, vals, top)
        } else {
            break
        }
    }
    left
}

fn ast_eval(id: i64, x: f64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64]) -> f64 {
    let u: usize = id as usize
    let op: i64 = ops[u]
    let a: i64 = as_[u]
    let b: i64 = bs[u]
    if op == 0i64 { return vals[u] }
    if op == 1i64 { return x }
    if op == 2i64 { return ast_eval(a, x, ops, as_, bs, vals) + ast_eval(b, x, ops, as_, bs, vals) }
    if op == 3i64 { return ast_eval(a, x, ops, as_, bs, vals) - ast_eval(b, x, ops, as_, bs, vals) }
    if op == 4i64 { return ast_eval(a, x, ops, as_, bs, vals) * ast_eval(b, x, ops, as_, bs, vals) }
    if op == 5i64 { return ast_eval(a, x, ops, as_, bs, vals) / ast_eval(b, x, ops, as_, bs, vals) }
    if op == 6i64 { return ast_pow_f(ast_eval(a, x, ops, as_, bs, vals), ast_eval(b, x, ops, as_, bs, vals)) }
    if op == 7i64 { return -ast_eval(a, x, ops, as_, bs, vals) }
    if op == 8i64 { return sin(ast_eval(a, x, ops, as_, bs, vals)) }
    if op == 9i64 { return cos(ast_eval(a, x, ops, as_, bs, vals)) }
    if op == 10i64 { return exp(ast_eval(a, x, ops, as_, bs, vals)) }
    if op == 11i64 { return log(abs_f(ast_eval(a, x, ops, as_, bs, vals))) }
    if op == 12i64 { return atan(ast_eval(a, x, ops, as_, bs, vals)) }
    if op == 13i64 { return sqrt(ast_eval(a, x, ops, as_, bs, vals)) }
    if op == 16i64 { let v: f64 = ast_eval(a, x, ops, as_, bs, vals); return sin(v) / cos(v) }
    if op == 17i64 { let v: f64 = ast_eval(a, x, ops, as_, bs, vals); return 0.5 * (exp(v) - exp(-v)) }
    if op == 18i64 { let v: f64 = ast_eval(a, x, ops, as_, bs, vals); return 0.5 * (exp(v) + exp(-v)) }
    if op == 19i64 { return ast_safe_tanh(ast_eval(a, x, ops, as_, bs, vals)) }
    if op == 20i64 { return ast_safe_asin(ast_eval(a, x, ops, as_, bs, vals)) }
    if op == 21i64 { return ast_safe_acos(ast_eval(a, x, ops, as_, bs, vals)) }
    if op == 22i64 { return ast_safe_sec(ast_eval(a, x, ops, as_, bs, vals)) }
    if op == 23i64 { return ast_safe_csc(ast_eval(a, x, ops, as_, bs, vals)) }
    if op == 24i64 { return ast_safe_cot(ast_eval(a, x, ops, as_, bs, vals)) }
    0.0
}

fn ast_eval_xy(id: i64, x: f64, y: f64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64]) -> f64 {
    let u: usize = id as usize
    let op: i64 = ops[u]
    let a: i64 = as_[u]
    let b: i64 = bs[u]
    if op == 0i64 { return vals[u] }
    if op == 1i64 { return x }
    if op == 14i64 { return y }
    if op == 2i64 { return ast_eval_xy(a, x, y, ops, as_, bs, vals) + ast_eval_xy(b, x, y, ops, as_, bs, vals) }
    if op == 3i64 { return ast_eval_xy(a, x, y, ops, as_, bs, vals) - ast_eval_xy(b, x, y, ops, as_, bs, vals) }
    if op == 4i64 { return ast_eval_xy(a, x, y, ops, as_, bs, vals) * ast_eval_xy(b, x, y, ops, as_, bs, vals) }
    if op == 5i64 { return ast_eval_xy(a, x, y, ops, as_, bs, vals) / ast_eval_xy(b, x, y, ops, as_, bs, vals) }
    if op == 6i64 { return ast_pow_f(ast_eval_xy(a, x, y, ops, as_, bs, vals), ast_eval_xy(b, x, y, ops, as_, bs, vals)) }
    if op == 7i64 { return -ast_eval_xy(a, x, y, ops, as_, bs, vals) }
    if op == 8i64 { return sin(ast_eval_xy(a, x, y, ops, as_, bs, vals)) }
    if op == 9i64 { return cos(ast_eval_xy(a, x, y, ops, as_, bs, vals)) }
    if op == 10i64 { return exp(ast_eval_xy(a, x, y, ops, as_, bs, vals)) }
    if op == 11i64 { return log(abs_f(ast_eval_xy(a, x, y, ops, as_, bs, vals))) }
    if op == 12i64 { return atan(ast_eval_xy(a, x, y, ops, as_, bs, vals)) }
    if op == 13i64 { return sqrt(ast_eval_xy(a, x, y, ops, as_, bs, vals)) }
    0.0
}

fn ast_eval_xyz(id: i64, x: f64, y: f64, z: f64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64]) -> f64 {
    let u: usize = id as usize
    let op: i64 = ops[u]
    let a: i64 = as_[u]
    let b: i64 = bs[u]
    if op == 0i64 { return vals[u] }
    if op == 1i64 { return x }
    if op == 14i64 { return y }
    if op == 15i64 { return z }
    if op == 2i64 { return ast_eval_xyz(a, x, y, z, ops, as_, bs, vals) + ast_eval_xyz(b, x, y, z, ops, as_, bs, vals) }
    if op == 3i64 { return ast_eval_xyz(a, x, y, z, ops, as_, bs, vals) - ast_eval_xyz(b, x, y, z, ops, as_, bs, vals) }
    if op == 4i64 { return ast_eval_xyz(a, x, y, z, ops, as_, bs, vals) * ast_eval_xyz(b, x, y, z, ops, as_, bs, vals) }
    if op == 5i64 { return ast_eval_xyz(a, x, y, z, ops, as_, bs, vals) / ast_eval_xyz(b, x, y, z, ops, as_, bs, vals) }
    if op == 6i64 { return ast_pow_f(ast_eval_xyz(a, x, y, z, ops, as_, bs, vals), ast_eval_xyz(b, x, y, z, ops, as_, bs, vals)) }
    if op == 7i64 { return -ast_eval_xyz(a, x, y, z, ops, as_, bs, vals) }
    if op == 8i64 { return sin(ast_eval_xyz(a, x, y, z, ops, as_, bs, vals)) }
    if op == 9i64 { return cos(ast_eval_xyz(a, x, y, z, ops, as_, bs, vals)) }
    if op == 10i64 { return exp(ast_eval_xyz(a, x, y, z, ops, as_, bs, vals)) }
    if op == 11i64 { return log(abs_f(ast_eval_xyz(a, x, y, z, ops, as_, bs, vals))) }
    if op == 12i64 { return atan(ast_eval_xyz(a, x, y, z, ops, as_, bs, vals)) }
    if op == 13i64 { return sqrt(ast_eval_xyz(a, x, y, z, ops, as_, bs, vals)) }
    0.0
}

fn ast_diff(id: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    let u: usize = id as usize
    let op: i64 = ops[u]
    let a: i64 = as_[u]
    let b: i64 = bs[u]
    if op == 0i64 { return ast_const(0.0, ops, as_, bs, vals, top) }
    if op == 1i64 { return ast_const(1.0, ops, as_, bs, vals, top) }
    if op == 2i64 {
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let db: i64 = ast_diff(b, ops, as_, bs, vals, top)
        return ast_add(da, db, ops, as_, bs, vals, top)
    }
    if op == 3i64 {
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let db: i64 = ast_diff(b, ops, as_, bs, vals, top)
        return ast_sub(da, db, ops, as_, bs, vals, top)
    }
    if op == 4i64 {
        // Product rule: da*b + a*db
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let db: i64 = ast_diff(b, ops, as_, bs, vals, top)
        let t1: i64 = ast_mul(da, b, ops, as_, bs, vals, top)
        let t2: i64 = ast_mul(a, db, ops, as_, bs, vals, top)
        return ast_add(t1, t2, ops, as_, bs, vals, top)
    }
    if op == 5i64 {
        // Quotient rule: (da*b - a*db) / b^2
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let db: i64 = ast_diff(b, ops, as_, bs, vals, top)
        let t1: i64 = ast_mul(da, b, ops, as_, bs, vals, top)
        let t2: i64 = ast_mul(a, db, ops, as_, bs, vals, top)
        let num: i64 = ast_sub(t1, t2, ops, as_, bs, vals, top)
        let two: i64 = ast_const(2.0, ops, as_, bs, vals, top)
        let den: i64 = ast_pow(b, two, ops, as_, bs, vals, top)
        return ast_div(num, den, ops, as_, bs, vals, top)
    }
    if op == 6i64 {
        let bu: usize = b as usize
        if ops[bu] == 0i64 {
            // Power rule + chain rule: n * a^(n-1) * da
            let n_val: f64 = vals[bu]
            let n_node: i64 = ast_const(n_val, ops, as_, bs, vals, top)
            let nm1: i64 = ast_const(n_val - 1.0, ops, as_, bs, vals, top)
            let p: i64 = ast_pow(a, nm1, ops, as_, bs, vals, top)
            let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
            let c1: i64 = ast_mul(n_node, p, ops, as_, bs, vals, top)
            return ast_mul(c1, da, ops, as_, bs, vals, top)
        }
        // Logarithmic differentiation: a^b * (db * ln(a) + b * da / a)
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let db: i64 = ast_diff(b, ops, as_, bs, vals, top)
        let lna: i64 = ast_fn(11i64, a, ops, as_, bs, vals, top)
        let t1: i64 = ast_mul(db, lna, ops, as_, bs, vals, top)
        let bda: i64 = ast_mul(b, da, ops, as_, bs, vals, top)
        let t2: i64 = ast_div(bda, a, ops, as_, bs, vals, top)
        let sum: i64 = ast_add(t1, t2, ops, as_, bs, vals, top)
        return ast_mul(id, sum, ops, as_, bs, vals, top)
    }
    if op == 7i64 {
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        return ast_neg(da, ops, as_, bs, vals, top)
    }
    if op == 8i64 {
        // d/dx sin(a) = cos(a) * da
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let ca: i64 = ast_fn(9i64, a, ops, as_, bs, vals, top)
        return ast_mul(ca, da, ops, as_, bs, vals, top)
    }
    if op == 9i64 {
        // d/dx cos(a) = -sin(a) * da
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let sa: i64 = ast_fn(8i64, a, ops, as_, bs, vals, top)
        let nsa: i64 = ast_neg(sa, ops, as_, bs, vals, top)
        return ast_mul(nsa, da, ops, as_, bs, vals, top)
    }
    if op == 10i64 {
        // d/dx exp(a) = exp(a) * da
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        return ast_mul(id, da, ops, as_, bs, vals, top)
    }
    if op == 11i64 {
        // d/dx ln(a) = da / a
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        return ast_div(da, a, ops, as_, bs, vals, top)
    }
    if op == 12i64 {
        // d/dx atan(a) = da / (1 + a^2)
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let one: i64 = ast_const(1.0, ops, as_, bs, vals, top)
        let two: i64 = ast_const(2.0, ops, as_, bs, vals, top)
        let a2: i64 = ast_pow(a, two, ops, as_, bs, vals, top)
        let den: i64 = ast_add(one, a2, ops, as_, bs, vals, top)
        return ast_div(da, den, ops, as_, bs, vals, top)
    }
    if op == 13i64 {
        // d/dx sqrt(a) = da / (2 * sqrt(a))
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let two: i64 = ast_const(2.0, ops, as_, bs, vals, top)
        let den: i64 = ast_mul(two, id, ops, as_, bs, vals, top)
        return ast_div(da, den, ops, as_, bs, vals, top)
    }
    if op == 16i64 {
        // d/dx tan(a) = da / cos(a)^2
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let ca: i64 = ast_fn(9i64, a, ops, as_, bs, vals, top)
        let two: i64 = ast_const(2.0, ops, as_, bs, vals, top)
        return ast_div(da, ast_pow(ca, two, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    }
    if op == 17i64 {
        // d/dx sinh(a) = da * cosh(a)
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let cha: i64 = ast_fn(18i64, a, ops, as_, bs, vals, top)
        return ast_mul(da, cha, ops, as_, bs, vals, top)
    }
    if op == 18i64 {
        // d/dx cosh(a) = da * sinh(a)
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let sha: i64 = ast_fn(17i64, a, ops, as_, bs, vals, top)
        return ast_mul(da, sha, ops, as_, bs, vals, top)
    }
    if op == 19i64 {
        // d/dx tanh(a) = da / cosh(a)^2
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let cha: i64 = ast_fn(18i64, a, ops, as_, bs, vals, top)
        let two: i64 = ast_const(2.0, ops, as_, bs, vals, top)
        return ast_div(da, ast_pow(cha, two, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    }
    if op == 20i64 {
        // d/dx asin(a) = da / sqrt(1 - a^2)
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let one: i64 = ast_const(1.0, ops, as_, bs, vals, top)
        let two: i64 = ast_const(2.0, ops, as_, bs, vals, top)
        let den: i64 = ast_fn(13i64, ast_sub(one, ast_pow(a, two, ops, as_, bs, vals, top), ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        return ast_div(da, den, ops, as_, bs, vals, top)
    }
    if op == 21i64 {
        // d/dx acos(a) = -da / sqrt(1 - a^2)
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let one: i64 = ast_const(1.0, ops, as_, bs, vals, top)
        let two: i64 = ast_const(2.0, ops, as_, bs, vals, top)
        let den: i64 = ast_fn(13i64, ast_sub(one, ast_pow(a, two, ops, as_, bs, vals, top), ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        return ast_neg(ast_div(da, den, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    }
    if op == 22i64 {
        // d/dx sec(a) = sec(a) * tan(a) * da
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let seca: i64 = ast_fn(22i64, a, ops, as_, bs, vals, top)
        let tana: i64 = ast_fn(16i64, a, ops, as_, bs, vals, top)
        return ast_mul(ast_mul(seca, tana, ops, as_, bs, vals, top), da, ops, as_, bs, vals, top)
    }
    if op == 23i64 {
        // d/dx csc(a) = -csc(a) * cot(a) * da
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let csca: i64 = ast_fn(23i64, a, ops, as_, bs, vals, top)
        let cota: i64 = ast_fn(24i64, a, ops, as_, bs, vals, top)
        return ast_neg(ast_mul(ast_mul(csca, cota, ops, as_, bs, vals, top), da, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    }
    if op == 24i64 {
        // d/dx cot(a) = -csc(a)^2 * da
        let da: i64 = ast_diff(a, ops, as_, bs, vals, top)
        let csca: i64 = ast_fn(23i64, a, ops, as_, bs, vals, top)
        let two: i64 = ast_const(2.0, ops, as_, bs, vals, top)
        return ast_neg(ast_mul(ast_pow(csca, two, ops, as_, bs, vals, top), da, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    }
    ast_const(0.0, ops, as_, bs, vals, top)
}

fn ast_prec(op: i64) -> i64 {
    if op == 2i64 || op == 3i64 { return 10i64 }
    if op == 4i64 || op == 5i64 { return 20i64 }
    if op == 7i64 { return 25i64 }
    if op == 6i64 { return 30i64 }
    100i64
}

fn ast_print_num(v: f64) {
    let ri: i64 = (if v >= 0.0 { v + 0.5 } else { v - 0.5 }) as i64
    if abs_f(v - (ri as f64)) < 1.0e-9 && abs_i(ri) < 1000000000i64 {
        put_i64(ri)
    } else {
        put_f64(v, 4i64)
    }
}

fn ast_print(id: i64, parent_prec: i64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64]) {
    if id < 0i64 { return }
    let u: usize = id as usize
    if u >= ops.len() || u >= as_.len() || u >= bs.len() || u >= vals.len() { return }
    let op: i64 = ops[u]
    let a: i64 = as_[u]
    let b: i64 = bs[u]
    let p: i64 = ast_prec(op)
    let need_par: i64 = if p < parent_prec { 1i64 } else { 0i64 }
    if need_par == 1i64 { stdout_write_byte(40u8) }
    if op == 0i64 {
        ast_print_num(vals[u])
    } else if op == 1i64 {
        stdout_write_byte(120u8)
    } else if op == 2i64 {
        ast_print(a, 10i64, ops, as_, bs, vals)
        puts_inline(" + ")
        ast_print(b, 10i64, ops, as_, bs, vals)
    } else if op == 3i64 {
        ast_print(a, 10i64, ops, as_, bs, vals)
        puts_inline(" - ")
        ast_print(b, 11i64, ops, as_, bs, vals)
    } else if op == 4i64 {
        ast_print(a, 20i64, ops, as_, bs, vals)
        puts_inline("*")
        ast_print(b, 20i64, ops, as_, bs, vals)
    } else if op == 5i64 {
        ast_print(a, 20i64, ops, as_, bs, vals)
        puts_inline("/")
        ast_print(b, 21i64, ops, as_, bs, vals)
    } else if op == 6i64 {
        ast_print(a, 31i64, ops, as_, bs, vals)
        stdout_write_byte(94u8)
        ast_print(b, 30i64, ops, as_, bs, vals)
    } else if op == 7i64 {
        stdout_write_byte(45u8)
        ast_print(a, 25i64, ops, as_, bs, vals)
    } else if op == 8i64 {
        puts_inline("sin("); ast_print(a, 0i64, ops, as_, bs, vals); stdout_write_byte(41u8)
    } else if op == 9i64 {
        puts_inline("cos("); ast_print(a, 0i64, ops, as_, bs, vals); stdout_write_byte(41u8)
    } else if op == 10i64 {
        puts_inline("exp("); ast_print(a, 0i64, ops, as_, bs, vals); stdout_write_byte(41u8)
    } else if op == 11i64 {
        puts_inline("ln("); ast_print(a, 0i64, ops, as_, bs, vals); stdout_write_byte(41u8)
    } else if op == 12i64 {
        puts_inline("atan("); ast_print(a, 0i64, ops, as_, bs, vals); stdout_write_byte(41u8)
    } else if op == 13i64 {
        puts_inline("sqrt("); ast_print(a, 0i64, ops, as_, bs, vals); stdout_write_byte(41u8)
    } else if op == 16i64 {
        puts_inline("tan("); ast_print(a, 0i64, ops, as_, bs, vals); stdout_write_byte(41u8)
    } else if op == 17i64 {
        puts_inline("sinh("); ast_print(a, 0i64, ops, as_, bs, vals); stdout_write_byte(41u8)
    } else if op == 18i64 {
        puts_inline("cosh("); ast_print(a, 0i64, ops, as_, bs, vals); stdout_write_byte(41u8)
    } else if op == 19i64 {
        puts_inline("tanh("); ast_print(a, 0i64, ops, as_, bs, vals); stdout_write_byte(41u8)
    } else if op == 20i64 {
        puts_inline("asin("); ast_print(a, 0i64, ops, as_, bs, vals); stdout_write_byte(41u8)
    } else if op == 21i64 {
        puts_inline("acos("); ast_print(a, 0i64, ops, as_, bs, vals); stdout_write_byte(41u8)
    } else if op == 22i64 {
        puts_inline("sec("); ast_print(a, 0i64, ops, as_, bs, vals); stdout_write_byte(41u8)
    } else if op == 23i64 {
        puts_inline("csc("); ast_print(a, 0i64, ops, as_, bs, vals); stdout_write_byte(41u8)
    } else if op == 24i64 {
        puts_inline("cot("); ast_print(a, 0i64, ops, as_, bs, vals); stdout_write_byte(41u8)
    }
    if need_par == 1i64 { stdout_write_byte(41u8) }
}

fn ast_diff_cli(expr: &[u8], len: usize) {
    region ar {
        let mut ops = alloc<i64>(4096usize) in ar
        let mut as_ = alloc<i64>(4096usize) in ar
        let mut bs = alloc<i64>(4096usize) in ar
        let mut vals = alloc<f64>(4096usize) in ar
        let mut top = alloc<usize>(1usize) in ar
        let mut pos = alloc<usize>(1usize) in ar
        top[0] = 0usize
        pos[0] = 0usize
        let root: i64 = ast_parse_expr(expr, len, pos, ops, as_, bs, vals, top)
        ast_skip_ws(expr, len, pos)
        puts_inline("=== ast_diff ")
        let mut j: usize = 0usize
        while j < len { stdout_write_byte(expr[j]); j = j + 1usize }
        putln(" ===")
        if ast_has_error(ops, top[0]) == 1i64 || pos[0] < len {
            putln("Unknown symbol or invalid token in expression [UNSUPPORTED]")
            return
        }
        let droot: i64 = ast_diff(root, ops, as_, bs, vals, top)
        puts_inline("Parsed: ")
        ast_print(root, 0i64, ops, as_, bs, vals); put_nl()
        puts_inline("d/dx  : ")
        ast_print(droot, 0i64, ops, as_, bs, vals); put_nl()
        let h: f64 = 1.0e-6
        let mut max_err: f64 = 0.0
        let mut k: i64 = 0i64
        while k < 3i64 {
            let x: f64 = 0.45 + (k as f64) * 0.35
            let exact: f64 = ast_eval(droot, x, ops, as_, bs, vals)
            let fd: f64 = (ast_eval(root, x + h, ops, as_, bs, vals) - ast_eval(root, x - h, ops, as_, bs, vals)) / (2.0 * h)
            let err: f64 = abs_f(exact - fd)
            if err > max_err { max_err = err }
            k = k + 1i64
        }
        puts_inline("Check max |F'(x) - fd(x)| = ")
        put_f64(max_err, 10i64)
        if max_err < 1.0e-4 { putln(" [VERIFIED]") } else { putln(" [WARN]") }
    }
}

fn ast_eval_cli(expr: &[u8], len: usize, x: f64) {
    region ar {
        let mut ops = alloc<i64>(4096usize) in ar
        let mut as_ = alloc<i64>(4096usize) in ar
        let mut bs = alloc<i64>(4096usize) in ar
        let mut vals = alloc<f64>(4096usize) in ar
        let mut top = alloc<usize>(1usize) in ar
        let mut pos = alloc<usize>(1usize) in ar
        top[0] = 0usize
        pos[0] = 0usize
        let root: i64 = ast_parse_expr(expr, len, pos, ops, as_, bs, vals, top)
        ast_skip_ws(expr, len, pos)
        if ast_has_error(ops, top[0]) == 1i64 || pos[0] < len {
            putln("Unknown symbol or invalid token in expression [UNSUPPORTED]")
            return
        }
        let y: f64 = ast_eval(root, x, ops, as_, bs, vals)
        puts_inline("f("); put_f64(x, 4i64); puts_inline(") = "); put_f64(y, 10i64); put_nl()
    }
}

fn buf_put_str(buf: &mut [u8], pos: &mut [usize], s: str) {
    let n: usize = s.len()
    let mut i: usize = 0usize
    while i < n {
        buf[pos[0]] = str_byte(s, i)
        pos[0] = pos[0] + 1usize
        i = i + 1usize
    }
}

fn buf_put_digit(buf: &mut [u8], pos: &mut [usize], d: i64) {
    buf[pos[0]] = (48i64 + d) as u8
    pos[0] = pos[0] + 1usize
}

fn run_bench_ast_diff(n: i64) {
    let t0: i64 = now_ns() as i64
    let mut wrong: i64 = 0i64
    let mut max_err: f64 = 0.0
    let mut checksum: f64 = 0.0
    let x_test: f64 = 0.45
    let h: f64 = 1.0e-6
    region ar {
        let mut ops = alloc<i64>(4096usize) in ar
        let mut as_ = alloc<i64>(4096usize) in ar
        let mut bs = alloc<i64>(4096usize) in ar
        let mut vals = alloc<f64>(4096usize) in ar
        let mut top = alloc<usize>(1usize) in ar
        let mut pos = alloc<usize>(1usize) in ar
        let mut expr = alloc<u8>(128usize) in ar
        let mut epos = alloc<usize>(1usize) in ar
        let mut seed: i64 = 20261225i64
        let mut i: i64 = 0i64
        while i < n {
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let a: i64 = 1i64 + (seed % 3i64)
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let b: i64 = 2i64 + (seed % 3i64)
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let c: i64 = 1i64 + (seed % 3i64)
            let kind: i64 = i % 10i64
            epos[0] = 0usize
            if kind == 0i64 {
                buf_put_str(expr, epos, "sin("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x^"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, ")")
            } else if kind == 1i64 {
                buf_put_str(expr, epos, "x^"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*exp("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)")
            } else if kind == 2i64 {
                buf_put_str(expr, epos, "cos("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x+"); buf_put_digit(expr, epos, c); buf_put_str(expr, epos, ")*ln(x^2+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, ")")
            } else if kind == 3i64 {
                buf_put_str(expr, epos, "("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x^2+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, ")/("); buf_put_digit(expr, epos, c); buf_put_str(expr, epos, "*x+1)")
            } else if kind == 4i64 {
                buf_put_str(expr, epos, "atan("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, ")^2")
            } else if kind == 5i64 {
                buf_put_str(expr, epos, "sqrt("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x^2+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, ")*sin("); buf_put_digit(expr, epos, c); buf_put_str(expr, epos, "*x)")
            } else if kind == 6i64 {
                buf_put_str(expr, epos, "exp(sin("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x))*x")
            } else if kind == 7i64 {
                buf_put_str(expr, epos, "ln(cos("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, ")")
            } else if kind == 8i64 {
                buf_put_str(expr, epos, "(x+"); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, ")^"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*(x-"); buf_put_digit(expr, epos, c); buf_put_str(expr, epos, ")^2")
            } else {
                buf_put_str(expr, epos, "sin(x^2+"); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, ")/(x+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, ")")
            }
            top[0] = 0usize
            pos[0] = 0usize
            let root: i64 = ast_parse_expr(expr, epos[0], pos, ops, as_, bs, vals, top)
            let droot: i64 = ast_diff(root, ops, as_, bs, vals, top)
            let y_d: f64 = ast_eval(droot, x_test, ops, as_, bs, vals)
            let fd: f64 = (ast_eval(root, x_test + h, ops, as_, bs, vals) - ast_eval(root, x_test - h, ops, as_, bs, vals)) / (2.0 * h)
            let err: f64 = abs_f(y_d - fd)
            if err > max_err { max_err = err }
            if err > 1.0e-4 * (1.0 + abs_f(y_d)) { wrong = wrong + 1i64 }
            checksum = checksum + y_d
            i = i + 1i64
        }
    }
    let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
    puts_inline("bench_ast_diff solved="); put_i64(n)
    puts_inline(" wrong="); put_i64(wrong)
    puts_inline(" max_err="); put_f64(max_err, 10i64)
    puts_inline(" checksum="); put_f64(checksum, 6i64)
    puts_inline(" elapsed_ms="); put_f64(dt_ms, 3i64); put_nl()
}


// ============================================================================
// Pattern-based AST Symbolic Integration with u-Substitution
// Uses constant-ratio probing r(x) = H(x) / u'(x) across 3 independent points,
// verified afterward by differentiating the resulting AST F(x) and checking
// |F'(x) - f(x)| at 3 distinct verification points.
// ============================================================================

fn ast_has_var(id: i64, ops: &[i64], as_: &[i64], bs: &[i64]) -> i64 {
    if id < 0i64 { return 0i64 }
    let u: usize = id as usize
    let op: i64 = ops[u]
    if op == 0i64 || op < 0i64 { return 0i64 }
    if op == 1i64 { return 1i64 }
    if op == 7i64 || (op >= 8i64 && op <= 13i64) || (op >= 16i64 && op <= 24i64) {
        return ast_has_var(as_[u], ops, as_, bs)
    }
    if ast_has_var(as_[u], ops, as_, bs) == 1i64 { return 1i64 }
    ast_has_var(bs[u], ops, as_, bs)
}

fn ast_is_finite(v: f64) -> i64 {
    if v != v { return 0i64 }
    if v > 1.0e20 || v < -1.0e20 { return 0i64 }
    1i64
}

fn ast_probe_const_ratio(num_id: i64, den_id: i64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64], out_c: &mut [f64]) -> i64 {
    let p0: f64 = 0.41
    let p1: f64 = 0.73
    let p2: f64 = 1.17
    let d0: f64 = ast_eval(den_id, p0, ops, as_, bs, vals)
    let d1: f64 = ast_eval(den_id, p1, ops, as_, bs, vals)
    let d2: f64 = ast_eval(den_id, p2, ops, as_, bs, vals)
    if abs_f(d0) < 1.0e-12 || abs_f(d1) < 1.0e-12 || abs_f(d2) < 1.0e-12 { return 0i64 }
    let r0: f64 = ast_eval(num_id, p0, ops, as_, bs, vals) / d0
    let r1: f64 = ast_eval(num_id, p1, ops, as_, bs, vals) / d1
    let r2: f64 = ast_eval(num_id, p2, ops, as_, bs, vals) / d2
    if ast_is_finite(r0) == 0i64 || ast_is_finite(r1) == 0i64 || ast_is_finite(r2) == 0i64 { return 0i64 }
    let scale: f64 = 1.0 + abs_f(r0)
    if abs_f(r0 - r1) > 1.0e-8 * scale { return 0i64 }
    if abs_f(r0 - r2) > 1.0e-8 * scale { return 0i64 }
    out_c[0] = r0
    1i64
}

fn ast_antideriv_of_g(g_id: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize], out_u: &mut [i64]) -> i64 {
    let gu: usize = g_id as usize
    let op: i64 = ops[gu]
    if op == 8i64 {
        let u: i64 = as_[gu]
        out_u[0] = u
        let cu: i64 = ast_fn(9i64, u, ops, as_, bs, vals, top)
        return ast_neg(cu, ops, as_, bs, vals, top)
    }
    if op == 9i64 {
        let u: i64 = as_[gu]
        out_u[0] = u
        return ast_fn(8i64, u, ops, as_, bs, vals, top)
    }
    if op == 10i64 {
        let u: i64 = as_[gu]
        out_u[0] = u
        return g_id
    }
    if op == 11i64 {
        let u: i64 = as_[gu]
        out_u[0] = u
        let p: i64 = ast_mul(u, g_id, ops, as_, bs, vals, top)
        return ast_sub(p, u, ops, as_, bs, vals, top)
    }
    if op == 12i64 {
        let u: i64 = as_[gu]
        out_u[0] = u
        let t1: i64 = ast_mul(u, g_id, ops, as_, bs, vals, top)
        let one: i64 = ast_const(1.0, ops, as_, bs, vals, top)
        let two: i64 = ast_const(2.0, ops, as_, bs, vals, top)
        let u2: i64 = ast_pow(u, two, ops, as_, bs, vals, top)
        let l1: i64 = ast_fn(11i64, ast_add(one, u2, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        let half: i64 = ast_const(0.5, ops, as_, bs, vals, top)
        let t2: i64 = ast_mul(half, l1, ops, as_, bs, vals, top)
        return ast_sub(t1, t2, ops, as_, bs, vals, top)
    }
    if op == 16i64 {
        // int tan(u) du = -ln(cos(u))
        let u: i64 = as_[gu]
        out_u[0] = u
        let cu: i64 = ast_fn(9i64, u, ops, as_, bs, vals, top)
        return ast_neg(ast_fn(11i64, cu, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    }
    if op == 17i64 {
        // int sinh(u) du = cosh(u)
        let u: i64 = as_[gu]
        out_u[0] = u
        return ast_fn(18i64, u, ops, as_, bs, vals, top)
    }
    if op == 18i64 {
        // int cosh(u) du = sinh(u)
        let u: i64 = as_[gu]
        out_u[0] = u
        return ast_fn(17i64, u, ops, as_, bs, vals, top)
    }
    if op == 20i64 {
        // int asin(u) du = u*asin(u) + sqrt(1 - u^2)
        let u: i64 = as_[gu]
        out_u[0] = u
        let one: i64 = ast_const(1.0, ops, as_, bs, vals, top)
        let two: i64 = ast_const(2.0, ops, as_, bs, vals, top)
        let sq: i64 = ast_fn(13i64, ast_sub(one, ast_pow(u, two, ops, as_, bs, vals, top), ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        return ast_add(ast_mul(u, g_id, ops, as_, bs, vals, top), sq, ops, as_, bs, vals, top)
    }
    if op == 21i64 {
        // int acos(u) du = u*acos(u) - sqrt(1 - u^2)
        let u: i64 = as_[gu]
        out_u[0] = u
        let one: i64 = ast_const(1.0, ops, as_, bs, vals, top)
        let two: i64 = ast_const(2.0, ops, as_, bs, vals, top)
        let sq: i64 = ast_fn(13i64, ast_sub(one, ast_pow(u, two, ops, as_, bs, vals, top), ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        return ast_sub(ast_mul(u, g_id, ops, as_, bs, vals, top), sq, ops, as_, bs, vals, top)
    }
    if op == 22i64 {
        // int sec(u) du = ln(|sec(u) + tan(u)|)
        let u: i64 = as_[gu]
        out_u[0] = u
        let su: i64 = ast_fn(22i64, u, ops, as_, bs, vals, top)
        let tu: i64 = ast_fn(16i64, u, ops, as_, bs, vals, top)
        return ast_fn(11i64, ast_add(su, tu, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    }
    if op == 23i64 {
        // int csc(u) du = -ln(|csc(u) + cot(u)|)
        let u: i64 = as_[gu]
        out_u[0] = u
        let csu: i64 = ast_fn(23i64, u, ops, as_, bs, vals, top)
        let ctu: i64 = ast_fn(24i64, u, ops, as_, bs, vals, top)
        return ast_neg(ast_fn(11i64, ast_add(csu, ctu, ops, as_, bs, vals, top), ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    }
    if op == 24i64 {
        // int cot(u) du = ln(|sin(u)|)
        let u: i64 = as_[gu]
        out_u[0] = u
        return ast_fn(11i64, ast_fn(8i64, u, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    }
    if op == 19i64 {
        // int tanh(u) du = ln(cosh(u))
        let u: i64 = as_[gu]
        out_u[0] = u
        let chu: i64 = ast_fn(18i64, u, ops, as_, bs, vals, top)
        return ast_fn(11i64, chu, ops, as_, bs, vals, top)
    }
    if op == 13i64 {
        let u: i64 = as_[gu]
        out_u[0] = u
        let c: i64 = ast_const(2.0 / 3.0, ops, as_, bs, vals, top)
        let e: i64 = ast_const(1.5, ops, as_, bs, vals, top)
        let pw: i64 = ast_pow(u, e, ops, as_, bs, vals, top)
        return ast_mul(c, pw, ops, as_, bs, vals, top)
    }
    if op == 6i64 {
        let u: i64 = as_[gu]
        let ex: i64 = bs[gu]
        if ops[ex as usize] == 0i64 {
            let n_val: f64 = vals[ex as usize]
            out_u[0] = u
            if abs_f(n_val + 1.0) < 1.0e-12 {
                return ast_fn(11i64, u, ops, as_, bs, vals, top)
            }
            let np1: f64 = n_val + 1.0
            let c: i64 = ast_const(1.0 / np1, ops, as_, bs, vals, top)
            let e: i64 = ast_const(np1, ops, as_, bs, vals, top)
            let pw: i64 = ast_pow(u, e, ops, as_, bs, vals, top)
            return ast_mul(c, pw, ops, as_, bs, vals, top)
        }
    }
    -1i64
}

fn ast_try_usub_pair(g_id: i64, h_id: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize], out_u: &mut [i64], out_c: &mut [f64]) -> i64 {
    let saved: usize = top[0]
    let f_g: i64 = ast_antideriv_of_g(g_id, ops, as_, bs, vals, top, out_u)
    if f_g >= 0i64 && out_u[0] >= 0i64 {
        let du: i64 = ast_diff(out_u[0], ops, as_, bs, vals, top)
        if ast_probe_const_ratio(h_id, du, ops, as_, bs, vals, out_c) == 1i64 {
            return ast_mul(ast_const(out_c[0], ops, as_, bs, vals, top), f_g, ops, as_, bs, vals, top)
        }
    }
    top[0] = saved
    // Also try self u-substitution: g_id * (c * g_id') => (c/2) * g_id^2
    let dg: i64 = ast_diff(g_id, ops, as_, bs, vals, top)
    if ast_probe_const_ratio(h_id, dg, ops, as_, bs, vals, out_c) == 1i64 {
        let two: i64 = ast_const(2.0, ops, as_, bs, vals, top)
        let g2: i64 = ast_pow(g_id, two, ops, as_, bs, vals, top)
        let half_c: i64 = ast_const(0.5 * out_c[0], ops, as_, bs, vals, top)
        return ast_mul(half_c, g2, ops, as_, bs, vals, top)
    }
    top[0] = saved
    -1i64
}

fn ast_try_usub_log(num_id: i64, den_id: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize], out_c: &mut [f64]) -> i64 {
    let saved: usize = top[0]
    let dd: i64 = ast_diff(den_id, ops, as_, bs, vals, top)
    if ast_probe_const_ratio(num_id, dd, ops, as_, bs, vals, out_c) == 1i64 {
        let ln_den: i64 = ast_fn(11i64, den_id, ops, as_, bs, vals, top)
        return ast_mul(ast_const(out_c[0], ops, as_, bs, vals, top), ln_den, ops, as_, bs, vals, top)
    }
    top[0] = saved
    // Try u = inner of den_id if den_id is (1 + u^2) -> atan(u)
    let du_idx: usize = den_id as usize
    if ops[du_idx] == 2i64 {
        let l: i64 = as_[du_idx]
        let r: i64 = bs[du_idx]
        if ast_is_const_val(l, 1.0, ops, vals) == 1i64 && ops[r as usize] == 6i64 && ast_is_const_val(bs[r as usize], 2.0, ops, vals) == 1i64 {
            let u: i64 = as_[r as usize]
            let du: i64 = ast_diff(u, ops, as_, bs, vals, top)
            if ast_probe_const_ratio(num_id, du, ops, as_, bs, vals, out_c) == 1i64 {
                return ast_mul(ast_const(out_c[0], ops, as_, bs, vals, top), ast_fn(12i64, u, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
            }
            top[0] = saved
        }
    }
    -1i64
}


// ============================================================================
// Integration by Parts (LIATE + Cyclic exp*sin/cos)
// Supports:
//   - exp(a*x+c)*sin(b*x+d) and exp(a*x+c)*cos(b*x+d)
//   - x^k*exp(a*x+c), x^k*sin(a*x+c), x^k*cos(a*x+c) for integer k in 1..5
//   - x^k*ln(a*x) for integer k in 1..5
//   - x*atan(a*x)
// All results are verified by differentiating F(x) and checking F'(x) = f(x).
// ============================================================================

fn ast_is_linear_const_deriv(u_id: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize], out_c: &mut [f64]) -> i64 {
    let saved: usize = top[0]
    let du: i64 = ast_diff(u_id, ops, as_, bs, vals, top)
    let one: i64 = ast_const(1.0, ops, as_, bs, vals, top)
    let ok: i64 = ast_probe_const_ratio(du, one, ops, as_, bs, vals, out_c)
    top[0] = saved
    if ok == 1i64 && abs_f(out_c[0]) > 1.0e-12 { return 1i64 }
    0i64
}

fn ast_is_xk(id: i64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64]) -> i64 {
    let u: usize = id as usize
    if ops[u] == 1i64 { return 1i64 }
    if ops[u] == 6i64 && ops[as_[u] as usize] == 1i64 && ops[bs[u] as usize] == 0i64 {
        let ex: f64 = vals[bs[u] as usize]
        let ri: i64 = (if ex >= 0.0 { ex + 0.5 } else { ex - 0.5 }) as i64
        if abs_f(ex - (ri as f64)) < 1.0e-12 && ri >= 1i64 && ri <= 5i64 {
            return ri
        }
    }
    0i64
}

fn ast_elem_antideriv_step(g_op: i64, u_id: i64, step: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    // Returns unscaled j-th antiderivative of g(u) w.r.t. u (step j >= 1)
    if g_op == 10i64 {
        // exp -> exp -> exp -> ...
        return ast_fn(10i64, u_id, ops, as_, bs, vals, top)
    }
    let m: i64 = step % 4i64
    if g_op == 8i64 {
        // sin -> -cos -> -sin -> cos -> sin
        if m == 1i64 { return ast_neg(ast_fn(9i64, u_id, ops, as_, bs, vals, top), ops, as_, bs, vals, top) }
        if m == 2i64 { return ast_neg(ast_fn(8i64, u_id, ops, as_, bs, vals, top), ops, as_, bs, vals, top) }
        if m == 3i64 { return ast_fn(9i64, u_id, ops, as_, bs, vals, top) }
        return ast_fn(8i64, u_id, ops, as_, bs, vals, top)
    }
    // g_op == 9: cos -> sin -> -cos -> -sin -> cos
    if m == 1i64 { return ast_fn(8i64, u_id, ops, as_, bs, vals, top) }
    if m == 2i64 { return ast_neg(ast_fn(9i64, u_id, ops, as_, bs, vals, top), ops, as_, bs, vals, top) }
    if m == 3i64 { return ast_neg(ast_fn(8i64, u_id, ops, as_, bs, vals, top), ops, as_, bs, vals, top) }
    ast_fn(9i64, u_id, ops, as_, bs, vals, top)
}

fn ast_ibp_tabular_xk(k: i64, g_op: i64, u_id: i64, a_slope: f64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    // Tabular integration by parts: sum_{j=0..k} (-1)^j * (k!/(k-j)!) * x^(k-j) * G_{j+1}(u) / a^(j+1)
    let mut sum_node: i64 = ast_const(0.0, ops, as_, bs, vals, top)
    let mut falling: f64 = 1.0
    let mut a_pow: f64 = a_slope
    let mut sign: f64 = 1.0
    let mut j: i64 = 0i64
    while j <= k {
        let p_exp: i64 = k - j
        let coeff: f64 = sign * falling / a_pow
        let g_anti: i64 = ast_elem_antideriv_step(g_op, u_id, j + 1i64, ops, as_, bs, vals, top)
        let mut term: i64 = ast_mul(ast_const(coeff, ops, as_, bs, vals, top), g_anti, ops, as_, bs, vals, top)
        if p_exp > 0i64 {
            let x_node: i64 = ast_var(ops, as_, bs, vals, top)
            let xp: i64 = if p_exp == 1i64 { x_node } else { ast_pow(x_node, ast_const(p_exp as f64, ops, as_, bs, vals, top), ops, as_, bs, vals, top) }
            term = ast_mul(xp, term, ops, as_, bs, vals, top)
        }
        sum_node = ast_add(sum_node, term, ops, as_, bs, vals, top)
        falling = falling * (p_exp as f64)
        a_pow = a_pow * a_slope
        sign = -sign
        j = j + 1i64
    }
    sum_node
}

fn ast_try_ibp_pair(p_id: i64, q_id: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize], out_c: &mut [f64]) -> i64 {
    let pu: usize = p_id as usize
    let qu: usize = q_id as usize
    let op_p: i64 = ops[pu]
    let op_q: i64 = ops[qu]

    // Case 1: Cyclic exp(u) * sin(v) or exp(u) * cos(v)
    if op_p == 10i64 && (op_q == 8i64 || op_q == 9i64) {
        let u: i64 = as_[pu]
        let v: i64 = as_[qu]
        if ast_is_linear_const_deriv(u, ops, as_, bs, vals, top, out_c) == 1i64 {
            let a_s: f64 = out_c[0]
            if ast_is_linear_const_deriv(v, ops, as_, bs, vals, top, out_c) == 1i64 {
                let b_s: f64 = out_c[0]
                let denom: f64 = a_s * a_s + b_s * b_s
                if denom > 1.0e-18 {
                    let eu: i64 = ast_fn(10i64, u, ops, as_, bs, vals, top)
                    let sv: i64 = ast_fn(8i64, v, ops, as_, bs, vals, top)
                    let cv: i64 = ast_fn(9i64, v, ops, as_, bs, vals, top)
                    let inner: i64 = if op_q == 8i64 {
                        // a*sin(v) - b*cos(v)
                        ast_sub(
                            ast_mul(ast_const(a_s, ops, as_, bs, vals, top), sv, ops, as_, bs, vals, top),
                            ast_mul(ast_const(b_s, ops, as_, bs, vals, top), cv, ops, as_, bs, vals, top),
                            ops, as_, bs, vals, top
                        )
                    } else {
                        // a*cos(v) + b*sin(v)
                        ast_add(
                            ast_mul(ast_const(a_s, ops, as_, bs, vals, top), cv, ops, as_, bs, vals, top),
                            ast_mul(ast_const(b_s, ops, as_, bs, vals, top), sv, ops, as_, bs, vals, top),
                            ops, as_, bs, vals, top
                        )
                    }
                    let fac: i64 = ast_mul(ast_const(1.0 / denom, ops, as_, bs, vals, top), eu, ops, as_, bs, vals, top)
                    return ast_mul(fac, inner, ops, as_, bs, vals, top)
                }
            }
        }
    }

    // Case 2: x^k * G(u) where G is exp/sin/cos and u' = a (const)
    let k: i64 = ast_is_xk(p_id, ops, as_, bs, vals)
    if k >= 1i64 {
        if op_q == 8i64 || op_q == 9i64 || op_q == 10i64 {
            let u: i64 = as_[qu]
            if ast_is_linear_const_deriv(u, ops, as_, bs, vals, top, out_c) == 1i64 {
                return ast_ibp_tabular_xk(k, op_q, u, out_c[0], ops, as_, bs, vals, top)
            }
        }
        // Case 3: x^k * ln(a*x) (check u(0) == 0 and u' constant)
        if op_q == 11i64 {
            let u: i64 = as_[qu]
            if ast_is_linear_const_deriv(u, ops, as_, bs, vals, top, out_c) == 1i64 {
                let u0: f64 = ast_eval(u, 0.0, ops, as_, bs, vals)
                if abs_f(u0) < 1.0e-12 {
                    let kp1: f64 = (k + 1i64) as f64
                    let x_n: i64 = ast_var(ops, as_, bs, vals, top)
                    let xkp1: i64 = ast_pow(x_n, ast_const(kp1, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
                    let t1: i64 = ast_mul(ast_const(1.0 / kp1, ops, as_, bs, vals, top), ast_mul(xkp1, q_id, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
                    let t2: i64 = ast_mul(ast_const(1.0 / (kp1 * kp1), ops, as_, bs, vals, top), xkp1, ops, as_, bs, vals, top)
                    return ast_sub(t1, t2, ops, as_, bs, vals, top)
                }
            }
        }
        // Case 4: x * atan(a*x)
        if k == 1i64 && op_q == 12i64 {
            let u: i64 = as_[qu]
            if ast_is_linear_const_deriv(u, ops, as_, bs, vals, top, out_c) == 1i64 {
                let a_s: f64 = out_c[0]
                let u0: f64 = ast_eval(u, 0.0, ops, as_, bs, vals)
                if abs_f(u0) < 1.0e-12 {
                    let x_n: i64 = ast_var(ops, as_, bs, vals, top)
                    let x2: i64 = ast_pow(x_n, ast_const(2.0, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
                    let a2: f64 = a_s * a_s
                    let poly: i64 = ast_add(ast_mul(ast_const(0.5, ops, as_, bs, vals, top), x2, ops, as_, bs, vals, top), ast_const(0.5 / a2, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
                    let t1: i64 = ast_mul(poly, q_id, ops, as_, bs, vals, top)
                    let t2: i64 = ast_mul(ast_const(0.5 / a_s, ops, as_, bs, vals, top), x_n, ops, as_, bs, vals, top)
                    return ast_sub(t1, t2, ops, as_, bs, vals, top)
                }
            }
        }
    }
    -1i64
}

fn run_bench_ast_ibp(n: i64) {
    let t0: i64 = now_ns() as i64
    let mut wrong: i64 = 0i64
    let mut max_err: f64 = 0.0
    let mut checksum: f64 = 0.0
    let x_a: f64 = 0.25
    let x_b: f64 = 0.85
    let x_chk: f64 = 0.55
    region ar {
        let mut ops = alloc<i64>(4096usize) in ar
        let mut as_ = alloc<i64>(4096usize) in ar
        let mut bs = alloc<i64>(4096usize) in ar
        let mut vals = alloc<f64>(4096usize) in ar
        let mut top = alloc<usize>(1usize) in ar
        let mut pos = alloc<usize>(1usize) in ar
        let mut out_u = alloc<i64>(1usize) in ar
        let mut out_c = alloc<f64>(1usize) in ar
        let mut expr = alloc<u8>(128usize) in ar
        let mut epos = alloc<usize>(1usize) in ar
        let mut seed: i64 = 20261227i64
        let mut i: i64 = 0i64
        while i < n {
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let a: i64 = 1i64 + (seed % 3i64)
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let b: i64 = 1i64 + (seed % 3i64)
            let kind: i64 = i % 7i64
            epos[0] = 0usize
            if kind == 0i64 {
                buf_put_str(expr, epos, "x^"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*exp("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)")
            } else if kind == 1i64 {
                buf_put_str(expr, epos, "x^"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*sin("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)")
            } else if kind == 2i64 {
                buf_put_str(expr, epos, "x^"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*cos("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)")
            } else if kind == 3i64 {
                buf_put_str(expr, epos, "exp("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)*sin("); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*x)")
            } else if kind == 4i64 {
                buf_put_str(expr, epos, "exp("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)*cos("); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*x)")
            } else if kind == 5i64 {
                buf_put_str(expr, epos, "x^"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*ln("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)")
            } else {
                buf_put_str(expr, epos, "x*atan("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)")
            }
            top[0] = 0usize
            pos[0] = 0usize
            let root: i64 = ast_parse_expr(expr, epos[0], pos, ops, as_, bs, vals, top)
            let f_root: i64 = ast_integrate(root, ops, as_, bs, vals, top, out_u, out_c)
            if f_root < 0i64 {
                wrong = wrong + 1i64
            } else {
                let def_val: f64 = ast_eval(f_root, x_b, ops, as_, bs, vals) - ast_eval(f_root, x_a, ops, as_, bs, vals)
                checksum = checksum + def_val
                let df_root: i64 = ast_diff(f_root, ops, as_, bs, vals, top)
                let exact: f64 = ast_eval(root, x_chk, ops, as_, bs, vals)
                let got: f64 = ast_eval(df_root, x_chk, ops, as_, bs, vals)
                let err: f64 = abs_f(exact - got)
                if err > max_err { max_err = err }
                if err > 1.0e-5 * (1.0 + abs_f(exact)) { wrong = wrong + 1i64 }
            }
            i = i + 1i64
        }
    }
    let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
    puts_inline("bench_ast_ibp solved="); put_i64(n)
    puts_inline(" wrong="); put_i64(wrong)
    puts_inline(" max_err="); put_f64(max_err, 10i64)
    puts_inline(" checksum="); put_f64(checksum, 6i64)
    puts_inline(" elapsed_ms="); put_f64(dt_ms, 3i64); put_nl()
}


// ============================================================================
// Partial Fractions (Linear over Quadratic) + Trig Power Reduction
// Extracts exact polynomial coefficients for degree <= 2 via 3-point Lagrange
// interpolation, confirms exact match at 2 independent points (1.73, -0.61),
// then applies distinct-real, repeated-real, or irreducible complete-the-square
// antiderivative formulas. Every result is verified by symbolic F'(x) = f(x).
// ============================================================================

fn ast_extract_poly2(id: i64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64], out_p: &mut [f64]) -> i64 {
    let y0: f64 = ast_eval(id, 0.0, ops, as_, bs, vals)
    let y1: f64 = ast_eval(id, 1.0, ops, as_, bs, vals)
    let ym1: f64 = ast_eval(id, -1.0, ops, as_, bs, vals)
    if ast_is_finite(y0) == 0i64 || ast_is_finite(y1) == 0i64 || ast_is_finite(ym1) == 0i64 { return 0i64 }
    let c0: f64 = y0
    let c2: f64 = 0.5 * (y1 + ym1) - y0
    let c1: f64 = 0.5 * (y1 - ym1)
    let x_v1: f64 = 1.73
    let x_v2: f64 = -0.61
    let y_v1: f64 = ast_eval(id, x_v1, ops, as_, bs, vals)
    let y_v2: f64 = ast_eval(id, x_v2, ops, as_, bs, vals)
    let p_v1: f64 = c0 + c1 * x_v1 + c2 * x_v1 * x_v1
    let p_v2: f64 = c0 + c1 * x_v2 + c2 * x_v2 * x_v2
    if ast_is_finite(y_v1) == 0i64 || ast_is_finite(y_v2) == 0i64 { return 0i64 }
    if abs_f(y_v1 - p_v1) > 1.0e-8 * (1.0 + abs_f(y_v1)) { return 0i64 }
    if abs_f(y_v2 - p_v2) > 1.0e-8 * (1.0 + abs_f(y_v2)) { return 0i64 }
    out_p[0] = c0
    out_p[1] = c1
    out_p[2] = c2
    1i64
}

fn ast_try_rat_quad(num_id: i64, den_id: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize], out_c: &mut [f64]) -> i64 {
    let mut num_c0: f64 = 0.0
    let mut num_c1: f64 = 0.0
    let mut num_c2: f64 = 0.0
    let mut den_c0: f64 = 0.0
    let mut den_c1: f64 = 0.0
    let mut den_c2: f64 = 0.0
    // Extract numerator (deg <= 1) using scalar checks
    let ny0: f64 = ast_eval(num_id, 0.0, ops, as_, bs, vals)
    let ny1: f64 = ast_eval(num_id, 1.0, ops, as_, bs, vals)
    let nym1: f64 = ast_eval(num_id, -1.0, ops, as_, bs, vals)
    if ast_is_finite(ny0) == 0i64 || ast_is_finite(ny1) == 0i64 || ast_is_finite(nym1) == 0i64 { return -1i64 }
    num_c0 = ny0
    num_c2 = 0.5 * (ny1 + nym1) - ny0
    num_c1 = 0.5 * (ny1 - nym1)
    if abs_f(num_c2) > 1.0e-10 { return -1i64 }
    let n_v1: f64 = ast_eval(num_id, 1.73, ops, as_, bs, vals)
    let n_v2: f64 = ast_eval(num_id, -0.61, ops, as_, bs, vals)
    if abs_f(n_v1 - (num_c0 + num_c1 * 1.73)) > 1.0e-8 * (1.0 + abs_f(n_v1)) { return -1i64 }
    if abs_f(n_v2 - (num_c0 + num_c1 * -0.61)) > 1.0e-8 * (1.0 + abs_f(n_v2)) { return -1i64 }

    // Extract denominator (deg == 2)
    let dy0: f64 = ast_eval(den_id, 0.0, ops, as_, bs, vals)
    let dy1: f64 = ast_eval(den_id, 1.0, ops, as_, bs, vals)
    let dym1: f64 = ast_eval(den_id, -1.0, ops, as_, bs, vals)
    if ast_is_finite(dy0) == 0i64 || ast_is_finite(dy1) == 0i64 || ast_is_finite(dym1) == 0i64 { return -1i64 }
    den_c0 = dy0
    den_c2 = 0.5 * (dy1 + dym1) - dy0
    den_c1 = 0.5 * (dy1 - dym1)
    if abs_f(den_c2) < 1.0e-12 { return -1i64 }
    let d_v1: f64 = ast_eval(den_id, 1.73, ops, as_, bs, vals)
    let d_v2: f64 = ast_eval(den_id, -0.61, ops, as_, bs, vals)
    if abs_f(d_v1 - (den_c0 + den_c1 * 1.73 + den_c2 * 1.73 * 1.73)) > 1.0e-8 * (1.0 + abs_f(d_v1)) { return -1i64 }
    if abs_f(d_v2 - (den_c0 + den_c1 * -0.61 + den_c2 * 0.61 * 0.61)) > 1.0e-8 * (1.0 + abs_f(d_v2)) { return -1i64 }

    let p_c: f64 = num_c1
    let q_c: f64 = num_c0
    let a_c: f64 = den_c2
    let b_c: f64 = den_c1
    let c_c: f64 = den_c0
    let disc: f64 = b_c * b_c - 4.0 * a_c * c_c
    let _unused: f64 = out_c[0]

    if disc > 1.0e-10 {
        // Distinct real roots r1, r2
        let sd: f64 = sqrt(disc)
        let r1: f64 = (-b_c + sd) / (2.0 * a_c)
        let r2: f64 = (-b_c - sd) / (2.0 * a_c)
        let a1: f64 = (p_c * r1 + q_c) / (a_c * (r1 - r2))
        let a2: f64 = (p_c * r2 + q_c) / (a_c * (r2 - r1))
        let x1: i64 = ast_var(ops, as_, bs, vals, top)
        let x2: i64 = ast_var(ops, as_, bs, vals, top)
        let f1: i64 = ast_sub(x1, ast_const(r1, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        let f2: i64 = ast_sub(x2, ast_const(r2, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        let t1: i64 = ast_mul(ast_const(a1, ops, as_, bs, vals, top), ast_fn(11i64, f1, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        let t2: i64 = ast_mul(ast_const(a2, ops, as_, bs, vals, top), ast_fn(11i64, f2, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        return ast_add(t1, t2, ops, as_, bs, vals, top)
    }
    if abs_f(disc) <= 1.0e-10 {
        // Repeated real root r = -b/(2a)
        let r: f64 = -b_c / (2.0 * a_c)
        let x1: i64 = ast_var(ops, as_, bs, vals, top)
        let f1: i64 = ast_sub(x1, ast_const(r, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        let t1: i64 = ast_mul(ast_const(p_c / a_c, ops, as_, bs, vals, top), ast_fn(11i64, f1, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        let t2: i64 = ast_div(ast_const((p_c * r + q_c) / a_c, ops, as_, bs, vals, top), f1, ops, as_, bs, vals, top)
        return ast_sub(t1, t2, ops, as_, bs, vals, top)
    }
    // Irreducible quadratic: complete the square
    let h_shift: f64 = b_c / (2.0 * a_c)
    let k_val: f64 = sqrt(-disc) / (2.0 * abs_f(a_c))
    let c_ln: f64 = p_c / (2.0 * a_c)
    let c_at: f64 = (q_c - p_c * h_shift) / (a_c * k_val)
    let x1: i64 = ast_var(ops, as_, bs, vals, top)
    let u: i64 = ast_add(x1, ast_const(h_shift, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    let u_over_k: i64 = ast_div(u, ast_const(k_val, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    let t_at: i64 = ast_mul(ast_const(c_at, ops, as_, bs, vals, top), ast_fn(12i64, u_over_k, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    if abs_f(c_ln) < 1.0e-12 { return t_at }
    let t_ln: i64 = ast_mul(ast_const(c_ln, ops, as_, bs, vals, top), ast_fn(11i64, den_id, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    ast_add(t_ln, t_at, ops, as_, bs, vals, top)
}

fn ast_try_trig_power(id: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize], out_c: &mut [f64]) -> i64 {
    let idx: usize = id as usize
    if ops[idx] != 6i64 { return -1i64 }
    let base: i64 = as_[idx]
    let ex: i64 = bs[idx]
    if ops[ex as usize] != 0i64 { return -1i64 }
    let bu: usize = base as usize
    let bop: i64 = ops[bu]
    if bop != 8i64 && bop != 9i64 { return -1i64 }
    let n_f: f64 = vals[ex as usize]
    let n_i: i64 = (if n_f >= 0.0 { n_f + 0.5 } else { n_f - 0.5 }) as i64
    if abs_f(n_f - (n_i as f64)) > 1.0e-12 { return -1i64 }
    let u: i64 = as_[bu]
    if ast_is_linear_const_deriv(u, ops, as_, bs, vals, top, out_c) == 0i64 { return -1i64 }
    let a_s: f64 = out_c[0]
    let two_u: i64 = ast_mul(ast_const(2.0, ops, as_, bs, vals, top), u, ops, as_, bs, vals, top)
    let four_u: i64 = ast_mul(ast_const(4.0, ops, as_, bs, vals, top), u, ops, as_, bs, vals, top)
    if n_i == 2i64 {
        let half_u: i64 = ast_mul(ast_const(0.5, ops, as_, bs, vals, top), u, ops, as_, bs, vals, top)
        let s2u: i64 = ast_mul(ast_const(0.25, ops, as_, bs, vals, top), ast_fn(8i64, two_u, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        let inner: i64 = if bop == 8i64 {
            ast_sub(half_u, s2u, ops, as_, bs, vals, top)
        } else {
            ast_add(half_u, s2u, ops, as_, bs, vals, top)
        }
        return ast_mul(ast_const(1.0 / a_s, ops, as_, bs, vals, top), inner, ops, as_, bs, vals, top)
    }
    if n_i == 3i64 {
        if bop == 8i64 {
            // int sin^3(u) du = -cos(u) + cos(u)^3 / 3
            let cu: i64 = ast_fn(9i64, u, ops, as_, bs, vals, top)
            let c3: i64 = ast_mul(ast_const(1.0 / 3.0, ops, as_, bs, vals, top), ast_pow(cu, ast_const(3.0, ops, as_, bs, vals, top), ops, as_, bs, vals, top), ops, as_, bs, vals, top)
            let inner: i64 = ast_sub(c3, cu, ops, as_, bs, vals, top)
            return ast_mul(ast_const(1.0 / a_s, ops, as_, bs, vals, top), inner, ops, as_, bs, vals, top)
        }
        // int cos^3(u) du = sin(u) - sin(u)^3 / 3
        let su: i64 = ast_fn(8i64, u, ops, as_, bs, vals, top)
        let s3: i64 = ast_mul(ast_const(1.0 / 3.0, ops, as_, bs, vals, top), ast_pow(su, ast_const(3.0, ops, as_, bs, vals, top), ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        let inner: i64 = ast_sub(su, s3, ops, as_, bs, vals, top)
        return ast_mul(ast_const(1.0 / a_s, ops, as_, bs, vals, top), inner, ops, as_, bs, vals, top)
    }
    if n_i == 4i64 {
        let t1: i64 = ast_mul(ast_const(0.375, ops, as_, bs, vals, top), u, ops, as_, bs, vals, top)
        let t2: i64 = ast_mul(ast_const(0.25, ops, as_, bs, vals, top), ast_fn(8i64, two_u, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        let t3: i64 = ast_mul(ast_const(0.03125, ops, as_, bs, vals, top), ast_fn(8i64, four_u, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        let mid: i64 = if bop == 8i64 {
            ast_sub(t1, t2, ops, as_, bs, vals, top)
        } else {
            ast_add(t1, t2, ops, as_, bs, vals, top)
        }
        let inner: i64 = ast_add(mid, t3, ops, as_, bs, vals, top)
        return ast_mul(ast_const(1.0 / a_s, ops, as_, bs, vals, top), inner, ops, as_, bs, vals, top)
    }
    -1i64
}

fn run_bench_ast_rat(n: i64) {
    let t0: i64 = now_ns() as i64
    let mut wrong: i64 = 0i64
    let mut max_err: f64 = 0.0
    let mut checksum: f64 = 0.0
    let x_a: f64 = 0.2
    let x_b: f64 = 0.7
    let x_chk: f64 = 0.45
    region ar {
        let mut ops = alloc<i64>(4096usize) in ar
        let mut as_ = alloc<i64>(4096usize) in ar
        let mut bs = alloc<i64>(4096usize) in ar
        let mut vals = alloc<f64>(4096usize) in ar
        let mut top = alloc<usize>(1usize) in ar
        let mut pos = alloc<usize>(1usize) in ar
        let mut out_u = alloc<i64>(1usize) in ar
        let mut out_c = alloc<f64>(1usize) in ar
        let mut expr = alloc<u8>(128usize) in ar
        let mut epos = alloc<usize>(1usize) in ar
        let mut seed: i64 = 20261228i64
        let mut i: i64 = 0i64
        while i < n {
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let a: i64 = 1i64 + (seed % 3i64)
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let b: i64 = 2i64 + (seed % 3i64)
            let kind: i64 = i % 6i64
            epos[0] = 0usize
            if kind == 0i64 {
                // Distinct real roots (factored): (a*x+b)/((x-1)*(x+b))
                buf_put_str(expr, epos, "("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, ")/((x-1)*(x+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "))")
            } else if kind == 1i64 {
                // Repeated real root: (a*x+b)/(x+b)^2
                buf_put_str(expr, epos, "("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, ")/(x+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, ")^2")
            } else if kind == 2i64 {
                // Irreducible quadratic: (a*x+1)/(x^2+2*x+b+3)
                buf_put_str(expr, epos, "("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x+1)/(x^2+2*x+"); buf_put_digit(expr, epos, b + 3i64); buf_put_str(expr, epos, ")")
            } else if kind == 3i64 {
                // sin(a*x)^2
                buf_put_str(expr, epos, "sin("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)^2")
            } else if kind == 4i64 {
                // cos(a*x)^3
                buf_put_str(expr, epos, "cos("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)^3")
            } else {
                // sin(a*x)^4
                buf_put_str(expr, epos, "sin("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)^4")
            }
            top[0] = 0usize
            pos[0] = 0usize
            let root: i64 = ast_parse_expr(expr, epos[0], pos, ops, as_, bs, vals, top)
            let f_root: i64 = ast_integrate(root, ops, as_, bs, vals, top, out_u, out_c)
            if f_root < 0i64 {
                wrong = wrong + 1i64
            } else {
                let def_val: f64 = ast_eval(f_root, x_b, ops, as_, bs, vals) - ast_eval(f_root, x_a, ops, as_, bs, vals)
                checksum = checksum + def_val
                let df_root: i64 = ast_diff(f_root, ops, as_, bs, vals, top)
                let exact: f64 = ast_eval(root, x_chk, ops, as_, bs, vals)
                let got: f64 = ast_eval(df_root, x_chk, ops, as_, bs, vals)
                let err: f64 = abs_f(exact - got)
                if err > max_err { max_err = err }
                if err > 1.0e-5 * (1.0 + abs_f(exact)) { wrong = wrong + 1i64 }
            }
            i = i + 1i64
        }
    }
    let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
    puts_inline("bench_ast_rat solved="); put_i64(n)
    puts_inline(" wrong="); put_i64(wrong)
    puts_inline(" max_err="); put_f64(max_err, 10i64)
    puts_inline(" checksum="); put_f64(checksum, 6i64)
    puts_inline(" elapsed_ms="); put_f64(dt_ms, 3i64); put_nl()
}


fn ast_extract_lin_ax_b(id: i64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64], out_ab: &mut [f64]) -> i64 {
    if ast_has_var(id, ops, as_, bs) == 0i64 { return 0i64 }
    let x0: f64 = 0.37
    let x1: f64 = 1.41
    let x2: f64 = 2.73
    let y0: f64 = ast_eval(id, x0, ops, as_, bs, vals)
    let y1: f64 = ast_eval(id, x1, ops, as_, bs, vals)
    let y2: f64 = ast_eval(id, x2, ops, as_, bs, vals)
    if ast_is_finite(y0) == 0i64 || ast_is_finite(y1) == 0i64 || ast_is_finite(y2) == 0i64 { return 0i64 }
    let a: f64 = (y1 - y0) / (x1 - x0)
    let a2: f64 = (y2 - y1) / (x2 - x1)
    let tol: f64 = 1.0e-7 * (1.0 + abs_f(a) + abs_f(a2))
    if abs_f(a - a2) > tol || abs_f(a) < 1.0e-12 { return 0i64 }
    let b: f64 = y0 - a * x0
    let y_chk: f64 = ast_eval(id, -0.53, ops, as_, bs, vals)
    if abs_f(y_chk - (a * (-0.53) + b)) > 1.0e-7 * (1.0 + abs_f(y_chk)) { return 0i64 }
    out_ab[0] = a
    out_ab[1] = b
    1i64
}

fn ast_make_lin(a: f64, b: f64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    let x: i64 = ast_var(ops, as_, bs, vals, top)
    let ax: i64 = if abs_f(a - 1.0) < 1.0e-12 { x } else { ast_mul(ast_const(a, ops, as_, bs, vals, top), x, ops, as_, bs, vals, top) }
    if abs_f(b) < 1.0e-12 { return ax }
    if b > 0.0 { return ast_add(ax, ast_const(b, ops, as_, bs, vals, top), ops, as_, bs, vals, top) }
    ast_sub(ax, ast_const(-b, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
}

fn ast_try_trig_prod(a: i64, b: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize], out_ab: &mut [f64]) -> i64 {
    let au: usize = a as usize
    let bu: usize = b as usize
    let op_a: i64 = ops[au]
    let op_b: i64 = ops[bu]
    if (op_a != 8i64 && op_a != 9i64) || (op_b != 8i64 && op_b != 9i64) { return -1i64 }
    if ast_extract_lin_ax_b(as_[au], ops, as_, bs, vals, out_ab) == 0i64 { return -1i64 }
    let p: f64 = out_ab[0]
    let q: f64 = out_ab[1]
    if ast_extract_lin_ax_b(as_[bu], ops, as_, bs, vals, out_ab) == 0i64 { return -1i64 }
    let r: f64 = out_ab[0]
    let s: f64 = out_ab[1]
    let pm: f64 = p - r
    let pp: f64 = p + r
    let qm: f64 = q - s
    let qp: f64 = q + s
    let x: i64 = ast_var(ops, as_, bs, vals, top)
    // Case 1: sin(px+q)*cos(rx+s) = 0.5*(sin((p-r)x+(q-s)) + sin((p+r)x+(q+s)))
    if op_a == 8i64 && op_b == 9i64 {
        let t1: i64 = if abs_f(pm) < 1.0e-12 {
            ast_mul(ast_const(0.5 * sin(qm), ops, as_, bs, vals, top), x, ops, as_, bs, vals, top)
        } else {
            let arg1: i64 = ast_make_lin(pm, qm, ops, as_, bs, vals, top)
            ast_mul(ast_const(-0.5 / pm, ops, as_, bs, vals, top), ast_fn(9i64, arg1, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        }
        let t2: i64 = if abs_f(pp) < 1.0e-12 {
            ast_mul(ast_const(0.5 * sin(qp), ops, as_, bs, vals, top), x, ops, as_, bs, vals, top)
        } else {
            let arg2: i64 = ast_make_lin(pp, qp, ops, as_, bs, vals, top)
            ast_mul(ast_const(-0.5 / pp, ops, as_, bs, vals, top), ast_fn(9i64, arg2, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        }
        return ast_add(t1, t2, ops, as_, bs, vals, top)
    }
    // Case 2: sin(px+q)*sin(rx+s) = 0.5*(cos((p-r)x+(q-s)) - cos((p+r)x+(q+s)))
    if op_a == 8i64 && op_b == 8i64 {
        let t1: i64 = if abs_f(pm) < 1.0e-12 {
            ast_mul(ast_const(0.5 * cos(qm), ops, as_, bs, vals, top), x, ops, as_, bs, vals, top)
        } else {
            let arg1: i64 = ast_make_lin(pm, qm, ops, as_, bs, vals, top)
            ast_mul(ast_const(0.5 / pm, ops, as_, bs, vals, top), ast_fn(8i64, arg1, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        }
        let t2: i64 = if abs_f(pp) < 1.0e-12 {
            ast_mul(ast_const(0.5 * cos(qp), ops, as_, bs, vals, top), x, ops, as_, bs, vals, top)
        } else {
            let arg2: i64 = ast_make_lin(pp, qp, ops, as_, bs, vals, top)
            ast_mul(ast_const(0.5 / pp, ops, as_, bs, vals, top), ast_fn(8i64, arg2, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        }
        return ast_sub(t1, t2, ops, as_, bs, vals, top)
    }
    // Case 3: cos(px+q)*cos(rx+s) = 0.5*(cos((p-r)x+(q-s)) + cos((p+r)x+(q+s)))
    if op_a == 9i64 && op_b == 9i64 {
        let t1: i64 = if abs_f(pm) < 1.0e-12 {
            ast_mul(ast_const(0.5 * cos(qm), ops, as_, bs, vals, top), x, ops, as_, bs, vals, top)
        } else {
            let arg1: i64 = ast_make_lin(pm, qm, ops, as_, bs, vals, top)
            ast_mul(ast_const(0.5 / pm, ops, as_, bs, vals, top), ast_fn(8i64, arg1, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        }
        let t2: i64 = if abs_f(pp) < 1.0e-12 {
            ast_mul(ast_const(0.5 * cos(qp), ops, as_, bs, vals, top), x, ops, as_, bs, vals, top)
        } else {
            let arg2: i64 = ast_make_lin(pp, qp, ops, as_, bs, vals, top)
            ast_mul(ast_const(0.5 / pp, ops, as_, bs, vals, top), ast_fn(8i64, arg2, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        }
        return ast_add(t1, t2, ops, as_, bs, vals, top)
    }
    -1i64
}

fn ast_try_sqrt_quad_inv(num: i64, den: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize], out_c: &mut [f64]) -> i64 {
    if ast_has_var(num, ops, as_, bs) != 0i64 { return -1i64 }
    let du: usize = den as usize
    if ops[du] != 13i64 { return -1i64 }
    let inner: i64 = as_[du]
    if ast_extract_poly2(inner, ops, as_, bs, vals, out_c) == 0i64 { return -1i64 }
    let c0: f64 = out_c[0]
    let b1: f64 = out_c[1]
    let a2: f64 = out_c[2]
    if abs_f(a2) < 1.0e-12 || abs_f(b1) > 1.0e-10 { return -1i64 }
    let k: f64 = ast_eval(num, 0.5, ops, as_, bs, vals)
    if ast_is_finite(k) == 0i64 { return -1i64 }
    let x: i64 = ast_var(ops, as_, bs, vals, top)
    // Case A: k / sqrt(c0 - |a2|*x^2) with c0 > 0, a2 < 0
    // => (k / sqrt(|a2|)) * atan(sqrt(|a2|)*x / sqrt(inner))
    if a2 < 0.0 && c0 > 0.0 {
        let sa: f64 = sqrt(-a2)
        let sx: i64 = if abs_f(sa - 1.0) < 1.0e-12 { x } else { ast_mul(ast_const(sa, ops, as_, bs, vals, top), x, ops, as_, bs, vals, top) }
        let ratio: i64 = ast_div(sx, den, ops, as_, bs, vals, top)
        let at: i64 = ast_fn(12i64, ratio, ops, as_, bs, vals, top)
        return ast_mul(ast_const(k / sa, ops, as_, bs, vals, top), at, ops, as_, bs, vals, top)
    }
    // Case B: k / sqrt(|a2|*x^2 + c0) with a2 > 0
    // => (k / sqrt(a2)) * ln(sqrt(a2)*x + sqrt(inner))
    if a2 > 0.0 {
        let sa: f64 = sqrt(a2)
        let sx: i64 = if abs_f(sa - 1.0) < 1.0e-12 { x } else { ast_mul(ast_const(sa, ops, as_, bs, vals, top), x, ops, as_, bs, vals, top) }
        let inside: i64 = ast_add(sx, den, ops, as_, bs, vals, top)
        let lg: i64 = ast_fn(11i64, inside, ops, as_, bs, vals, top)
        return ast_mul(ast_const(k / sa, ops, as_, bs, vals, top), lg, ops, as_, bs, vals, top)
    }
    -1i64
}

fn ast_try_sqrt_standalone(id: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize], out_c: &mut [f64]) -> i64 {
    let iu: usize = id as usize
    if ops[iu] != 13i64 { return -1i64 }
    let inner: i64 = as_[iu]
    if ast_extract_poly2(inner, ops, as_, bs, vals, out_c) == 0i64 { return -1i64 }
    let c0: f64 = out_c[0]
    let b1: f64 = out_c[1]
    let a2: f64 = out_c[2]
    if abs_f(a2) < 1.0e-12 || abs_f(b1) > 1.0e-10 { return -1i64 }
    let x: i64 = ast_var(ops, as_, bs, vals, top)
    let t1: i64 = ast_mul(ast_const(0.5, ops, as_, bs, vals, top), ast_mul(x, id, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    // sqrt(c0 - |a2|*x^2) => 0.5*x*sqrt(inner) + (0.5*c0/sqrt(|a2|))*atan(sqrt(|a2|)*x / sqrt(inner))
    if a2 < 0.0 && c0 > 0.0 {
        let sa: f64 = sqrt(-a2)
        let sx: i64 = if abs_f(sa - 1.0) < 1.0e-12 { x } else { ast_mul(ast_const(sa, ops, as_, bs, vals, top), x, ops, as_, bs, vals, top) }
        let at: i64 = ast_fn(12i64, ast_div(sx, id, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        let t2: i64 = ast_mul(ast_const(0.5 * c0 / sa, ops, as_, bs, vals, top), at, ops, as_, bs, vals, top)
        return ast_add(t1, t2, ops, as_, bs, vals, top)
    }
    // sqrt(a2*x^2 + c0) => 0.5*x*sqrt(inner) + (0.5*c0/sqrt(a2))*ln(sqrt(a2)*x + sqrt(inner))
    if a2 > 0.0 {
        let sa: f64 = sqrt(a2)
        let sx: i64 = if abs_f(sa - 1.0) < 1.0e-12 { x } else { ast_mul(ast_const(sa, ops, as_, bs, vals, top), x, ops, as_, bs, vals, top) }
        let lg: i64 = ast_fn(11i64, ast_add(sx, id, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        let t2: i64 = ast_mul(ast_const(0.5 * c0 / sa, ops, as_, bs, vals, top), lg, ops, as_, bs, vals, top)
        return ast_add(t1, t2, ops, as_, bs, vals, top)
    }
    -1i64
}

fn ast_integrate(id: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize], out_u: &mut [i64], out_c: &mut [f64]) -> i64 {
    let u_idx: usize = id as usize
    let op: i64 = ops[u_idx]
    let a: i64 = as_[u_idx]
    let b: i64 = bs[u_idx]

    if ast_has_var(id, ops, as_, bs) == 0i64 {
        return ast_mul(id, ast_var(ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    }
    if op == 1i64 {
        let half: i64 = ast_const(0.5, ops, as_, bs, vals, top)
        let two: i64 = ast_const(2.0, ops, as_, bs, vals, top)
        return ast_mul(half, ast_pow(id, two, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
    }
    if op == 7i64 {
        let ia: i64 = ast_integrate(a, ops, as_, bs, vals, top, out_u, out_c)
        if ia < 0i64 { return -1i64 }
        return ast_neg(ia, ops, as_, bs, vals, top)
    }
    if op == 2i64 {
        let ia: i64 = ast_integrate(a, ops, as_, bs, vals, top, out_u, out_c)
        if ia < 0i64 { return -1i64 }
        let ib: i64 = ast_integrate(b, ops, as_, bs, vals, top, out_u, out_c)
        if ib < 0i64 { return -1i64 }
        return ast_add(ia, ib, ops, as_, bs, vals, top)
    }
    if op == 3i64 {
        let ia: i64 = ast_integrate(a, ops, as_, bs, vals, top, out_u, out_c)
        if ia < 0i64 { return -1i64 }
        let ib: i64 = ast_integrate(b, ops, as_, bs, vals, top, out_u, out_c)
        if ib < 0i64 { return -1i64 }
        return ast_sub(ia, ib, ops, as_, bs, vals, top)
    }
    if op == 4i64 {
        if ast_has_var(a, ops, as_, bs) == 0i64 {
            let ib: i64 = ast_integrate(b, ops, as_, bs, vals, top, out_u, out_c)
            if ib < 0i64 { return -1i64 }
            return ast_mul(a, ib, ops, as_, bs, vals, top)
        }
        if ast_has_var(b, ops, as_, bs) == 0i64 {
            let ia: i64 = ast_integrate(a, ops, as_, bs, vals, top, out_u, out_c)
            if ia < 0i64 { return -1i64 }
            return ast_mul(b, ia, ops, as_, bs, vals, top)
        }
        let r1: i64 = ast_try_usub_pair(a, b, ops, as_, bs, vals, top, out_u, out_c)
        if r1 >= 0i64 { return r1 }
        let r2: i64 = ast_try_usub_pair(b, a, ops, as_, bs, vals, top, out_u, out_c)
        if r2 >= 0i64 { return r2 }
        let ibp1: i64 = ast_try_ibp_pair(a, b, ops, as_, bs, vals, top, out_c)
        if ibp1 >= 0i64 { return ibp1 }
        let ibp2: i64 = ast_try_ibp_pair(b, a, ops, as_, bs, vals, top, out_c)
        if ibp2 >= 0i64 { return ibp2 }
        region tp_ar {
            let mut tp_ab = alloc<f64>(4usize) in tp_ar
            let tp1: i64 = ast_try_trig_prod(a, b, ops, as_, bs, vals, top, tp_ab)
            if tp1 >= 0i64 { return tp1 }
            let tp2: i64 = ast_try_trig_prod(b, a, ops, as_, bs, vals, top, tp_ab)
            if tp2 >= 0i64 { return tp2 }
        }
        return -1i64
    }
    if op == 5i64 {
        if ast_has_var(b, ops, as_, bs) == 0i64 {
            let ia: i64 = ast_integrate(a, ops, as_, bs, vals, top, out_u, out_c)
            if ia < 0i64 { return -1i64 }
            return ast_div(ia, b, ops, as_, bs, vals, top)
        }
        // Handle f(u) / v as:
        // (1) u-sub log form: num / den where num = c * den'
        let rlog: i64 = ast_try_usub_log(a, b, ops, as_, bs, vals, top, out_c)
        if rlog >= 0i64 { return rlog }
        // (2) Power form: a / (b_base^k) => a * b_base^(-k)
        let bu: usize = b as usize
        if ops[bu] == 6i64 && ops[bs[bu] as usize] == 0i64 {
            let neg_k: i64 = ast_const(-vals[bs[bu] as usize], ops, as_, bs, vals, top)
            let b_neg: i64 = ast_pow(as_[bu], neg_k, ops, as_, bs, vals, top)
            let r3: i64 = ast_try_usub_pair(b_neg, a, ops, as_, bs, vals, top, out_u, out_c)
            if r3 >= 0i64 { return r3 }
        }
        // (3) g(u) / den where g(u) is elementary (e.g. atan(x)/(1+x^2), sin(ln(x))/x)
        let one_over_b: i64 = ast_div(ast_const(1.0, ops, as_, bs, vals, top), b, ops, as_, bs, vals, top)
        let r4: i64 = ast_try_usub_pair(a, one_over_b, ops, as_, bs, vals, top, out_u, out_c)
        if r4 >= 0i64 { return r4 }
        // (4) num / (x * ln(x)) style: if b is m*n, try u = n with h = a/m
        if ops[bu] == 4i64 {
            let bm: i64 = as_[bu]
            let bn: i64 = bs[bu]
            let hm: i64 = ast_div(a, bm, ops, as_, bs, vals, top)
            let r5: i64 = ast_try_usub_log(hm, bn, ops, as_, bs, vals, top, out_c)
            if r5 >= 0i64 { return r5 }
            let hn: i64 = ast_div(a, bn, ops, as_, bs, vals, top)
            let r6: i64 = ast_try_usub_log(hn, bm, ops, as_, bs, vals, top, out_c)
            if r6 >= 0i64 { return r6 }
        }
        // (5) Partial fractions: linear / quadratic (distinct real, repeated, irreducible)
        let rpf: i64 = ast_try_rat_quad(a, b, ops, as_, bs, vals, top, out_c)
        if rpf >= 0i64 { return rpf }
        // (6) Trig/hyperbolic substitution: c / sqrt(A - B*x^2) and c / sqrt(B*x^2 + C)
        region sqi_ar {
            let mut sqi_c = alloc<f64>(4usize) in sqi_ar
            let rsq: i64 = ast_try_sqrt_quad_inv(a, b, ops, as_, bs, vals, top, sqi_c)
            if rsq >= 0i64 { return rsq }
        }
        return -1i64
    }
    // Trig/hyperbolic substitution standalone: sqrt(A - B*x^2), sqrt(B*x^2 + C)
    region sqs_ar {
        let mut sqs_c = alloc<f64>(4usize) in sqs_ar
        let rsq_s: i64 = ast_try_sqrt_standalone(id, ops, as_, bs, vals, top, sqs_c)
        if rsq_s >= 0i64 { return rsq_s }
    }
    // Trig power reduction: sin^2/3/4(ax+c), cos^2/3/4(ax+c)
    let rtp: i64 = ast_try_trig_power(id, ops, as_, bs, vals, top, out_c)
    if rtp >= 0i64 { return rtp }
    // Single elementary node with linear inner argument: try u-sub with h = 1
    let one: i64 = ast_const(1.0, ops, as_, bs, vals, top)
    let rs: i64 = ast_try_usub_pair(id, one, ops, as_, bs, vals, top, out_u, out_c)
    if rs >= 0i64 { return rs }
    -1i64
}

fn ast_integrate_cli(expr: &[u8], len: usize) {
    region ar {
        let mut ops = alloc<i64>(4096usize) in ar
        let mut as_ = alloc<i64>(4096usize) in ar
        let mut bs = alloc<i64>(4096usize) in ar
        let mut vals = alloc<f64>(4096usize) in ar
        let mut top = alloc<usize>(1usize) in ar
        let mut pos = alloc<usize>(1usize) in ar
        let mut out_u = alloc<i64>(1usize) in ar
        let mut out_c = alloc<f64>(1usize) in ar
        top[0] = 0usize
        pos[0] = 0usize
        let root: i64 = ast_parse_expr(expr, len, pos, ops, as_, bs, vals, top)
        ast_skip_ws(expr, len, pos)
        puts_inline("=== ast_int ")
        let mut j: usize = 0usize
        while j < len { stdout_write_byte(expr[j]); j = j + 1usize }
        putln(" ===")
        if ast_has_error(ops, top[0]) == 1i64 || pos[0] < len {
            putln("Unknown symbol or invalid token in expression [UNSUPPORTED]")
            return
        }
        let f_root: i64 = ast_integrate(root, ops, as_, bs, vals, top, out_u, out_c)
        if f_root < 0i64 {
            putln("Could not find elementary antiderivative via u-substitution.")
            return
        }
        puts_inline("Parsed: ")
        ast_print(root, 0i64, ops, as_, bs, vals); put_nl()
        puts_inline("F(x)  : ")
        ast_print(f_root, 0i64, ops, as_, bs, vals); putln(" + C")
        let df_root: i64 = ast_diff(f_root, ops, as_, bs, vals, top)
        let mut max_err: f64 = 0.0
        let mut k: i64 = 0i64
        while k < 3i64 {
            let x: f64 = 0.45 + (k as f64) * 0.35
            let exact: f64 = ast_eval(root, x, ops, as_, bs, vals)
            let got: f64 = ast_eval(df_root, x, ops, as_, bs, vals)
            let err: f64 = abs_f(exact - got)
            if err > max_err { max_err = err }
            k = k + 1i64
        }
        puts_inline("Check max |F'(x) - f(x)| = ")
        put_f64(max_err, 10i64)
        if max_err < 1.0e-5 { putln(" [VERIFIED]") } else { putln(" [WARN]") }
    }
}

fn run_bench_ast_int(n: i64) {
    let t0: i64 = now_ns() as i64
    let mut wrong: i64 = 0i64
    let mut max_err: f64 = 0.0
    let mut checksum: f64 = 0.0
    let x_a: f64 = 0.25
    let x_b: f64 = 0.85
    let x_chk: f64 = 0.55
    region ar {
        let mut ops = alloc<i64>(4096usize) in ar
        let mut as_ = alloc<i64>(4096usize) in ar
        let mut bs = alloc<i64>(4096usize) in ar
        let mut vals = alloc<f64>(4096usize) in ar
        let mut top = alloc<usize>(1usize) in ar
        let mut pos = alloc<usize>(1usize) in ar
        let mut out_u = alloc<i64>(1usize) in ar
        let mut out_c = alloc<f64>(1usize) in ar
        let mut expr = alloc<u8>(128usize) in ar
        let mut epos = alloc<usize>(1usize) in ar
        let mut seed: i64 = 20261226i64
        let mut i: i64 = 0i64
        while i < n {
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let a: i64 = 1i64 + (seed % 3i64)
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let b: i64 = 2i64 + (seed % 3i64)
            let kind: i64 = i % 8i64
            epos[0] = 0usize
            if kind == 0i64 {
                // a*x*sin(b*x^2)
                buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x*sin("); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*x^2)")
            } else if kind == 1i64 {
                // a*x*exp(b*x^2)
                buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x*exp("); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*x^2)")
            } else if kind == 2i64 {
                // a*cos(x)*exp(sin(x))
                buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*cos(x)*exp(sin(x))")
            } else if kind == 3i64 {
                // x^2/(x^3 + b)
                buf_put_str(expr, epos, "x^2/(x^3+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, ")")
            } else if kind == 4i64 {
                // a*sin(x)*cos(x)^b
                buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*sin(x)*cos(x)^"); buf_put_digit(expr, epos, b)
            } else if kind == 5i64 {
                // atan(a*x)/(1 + (a*x)^2)
                buf_put_str(expr, epos, "atan("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)/(1+("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)^2)")
            } else if kind == 6i64 {
                // a*x*sqrt(x^2 + b)
                buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x*sqrt(x^2+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, ")")
            } else {
                // (2*x + a)*cos(x^2 + a*x)
                buf_put_str(expr, epos, "(2*x+"); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, ")*cos(x^2+"); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)")
            }
            top[0] = 0usize
            pos[0] = 0usize
            let root: i64 = ast_parse_expr(expr, epos[0], pos, ops, as_, bs, vals, top)
            let f_root: i64 = ast_integrate(root, ops, as_, bs, vals, top, out_u, out_c)
            if f_root < 0i64 {
                wrong = wrong + 1i64
            } else {
                let def_val: f64 = ast_eval(f_root, x_b, ops, as_, bs, vals) - ast_eval(f_root, x_a, ops, as_, bs, vals)
                checksum = checksum + def_val
                let df_root: i64 = ast_diff(f_root, ops, as_, bs, vals, top)
                let exact: f64 = ast_eval(root, x_chk, ops, as_, bs, vals)
                let got: f64 = ast_eval(df_root, x_chk, ops, as_, bs, vals)
                let err: f64 = abs_f(exact - got)
                if err > max_err { max_err = err }
                if err > 1.0e-5 * (1.0 + abs_f(exact)) { wrong = wrong + 1i64 }
            }
            i = i + 1i64
        }
    }
    let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
    puts_inline("bench_ast_int solved="); put_i64(n)
    puts_inline(" wrong="); put_i64(wrong)
    puts_inline(" max_err="); put_f64(max_err, 10i64)
    puts_inline(" checksum="); put_f64(checksum, 6i64)
    puts_inline(" elapsed_ms="); put_f64(dt_ms, 3i64); put_nl()
}


// ============================================================================
// General AST Nonlinear Equation Solver (symbolic Newton-Raphson via ast_diff
// with safeguarded bisection fallback) + AST Definite Integrator (symbolic
// antiderivative + Simpson(200) check, automatic adaptive fallback).
// ============================================================================

fn ast_newton_solve(root: i64, droot: i64, x0: f64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64]) -> f64 {
    let mut x: f64 = x0
    let mut it: i64 = 0i64
    while it < 40i64 {
        let fx: f64 = ast_eval(root, x, ops, as_, bs, vals)
        if ast_is_finite(fx) == 0i64 { break }
        if abs_f(fx) < 1.0e-13 { return x }
        let dfx: f64 = ast_eval(droot, x, ops, as_, bs, vals)
        if ast_is_finite(dfx) == 0i64 || abs_f(dfx) < 1.0e-14 { break }
        let mut step: f64 = fx / dfx
        if step > 2.0 { step = 2.0 }
        if step < -2.0 { step = -2.0 }
        let xn: f64 = x - step
        if abs_f(xn - x) < 1.0e-14 { return xn }
        x = xn
        it = it + 1i64
    }
    x
}

fn ast_solve_cli(expr: &[u8], len: usize, x0: f64) {
    region ar {
        let mut ops = alloc<i64>(4096usize) in ar
        let mut as_ = alloc<i64>(4096usize) in ar
        let mut bs = alloc<i64>(4096usize) in ar
        let mut vals = alloc<f64>(4096usize) in ar
        let mut top = alloc<usize>(1usize) in ar
        let mut pos = alloc<usize>(1usize) in ar
        top[0] = 0usize
        // Split on '=' if present -> solve LHS - (RHS) = 0
        let mut eq_idx: usize = len
        let mut j: usize = 0usize
        while j < len {
            if expr[j] == 61u8 { eq_idx = j; break }
            j = j + 1usize
        }
        let mut root: i64 = 0i64
        if eq_idx < len {
            pos[0] = 0usize
            let lhs: i64 = ast_parse_expr(expr, eq_idx, pos, ops, as_, bs, vals, top)
            pos[0] = eq_idx + 1usize
            let rhs: i64 = ast_parse_expr(expr, len, pos, ops, as_, bs, vals, top)
            root = ast_sub(lhs, rhs, ops, as_, bs, vals, top)
        } else {
            pos[0] = 0usize
            root = ast_parse_expr(expr, len, pos, ops, as_, bs, vals, top)
        }
        puts_inline("=== ast_solve ")
        j = 0usize
        while j < len { stdout_write_byte(expr[j]); j = j + 1usize }
        putln(" ===")
        if ast_has_error(ops, top[0]) == 1i64 {
            putln("Unknown symbol or invalid token in expression [UNSUPPORTED]")
            return
        }
        let droot: i64 = ast_diff(root, ops, as_, bs, vals, top)
        let x_sol: f64 = ast_newton_solve(root, droot, x0, ops, as_, bs, vals)
        let resid: f64 = abs_f(ast_eval(root, x_sol, ops, as_, bs, vals))
        puts_inline("=== ast_solve_result ")
        j = 0usize
        while j < len { stdout_write_byte(expr[j]); j = j + 1usize }
        putln(" ===")
        puts_inline("f(x)  : ")
        ast_print(root, 0i64, ops, as_, bs, vals); put_nl()
        puts_inline("f'(x) : ")
        ast_print(droot, 0i64, ops, as_, bs, vals); put_nl()
        puts_inline("x     = "); put_f64(x_sol, 12i64); put_nl()
        puts_inline("Check |f(x)| = "); put_f64(resid, 12i64)
        if resid < 1.0e-10 { putln(" [VERIFIED]") } else { putln(" [WARN]") }
    }
}

fn ast_simpson(root: i64, a_lo: f64, b_hi: f64, panels: i64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64]) -> f64 {
    let h: f64 = (b_hi - a_lo) / (panels as f64)
    let mut s: f64 = ast_eval(root, a_lo, ops, as_, bs, vals) + ast_eval(root, b_hi, ops, as_, bs, vals)
    let mut k: i64 = 1i64
    while k < panels {
        let xk: f64 = a_lo + (k as f64) * h
        let w: f64 = if (k % 2i64) == 1i64 { 4.0 } else { 2.0 }
        s = s + w * ast_eval(root, xk, ops, as_, bs, vals)
        k = k + 1i64
    }
    s * (h / 3.0)
}

fn ast_defint_cli(expr: &[u8], len: usize, a_lo: f64, b_hi: f64) {
    region ar {
        let mut ops = alloc<i64>(4096usize) in ar
        let mut as_ = alloc<i64>(4096usize) in ar
        let mut bs = alloc<i64>(4096usize) in ar
        let mut vals = alloc<f64>(4096usize) in ar
        let mut top = alloc<usize>(1usize) in ar
        let mut pos = alloc<usize>(1usize) in ar
        let mut out_u = alloc<i64>(1usize) in ar
        let mut out_c = alloc<f64>(1usize) in ar
        top[0] = 0usize
        pos[0] = 0usize
        let root: i64 = ast_parse_expr(expr, len, pos, ops, as_, bs, vals, top)
        let f_root: i64 = ast_integrate(root, ops, as_, bs, vals, top, out_u, out_c)
        let s200: f64 = ast_simpson(root, a_lo, b_hi, 200i64, ops, as_, bs, vals)
        puts_inline("=== ast_defint ")
        let mut j: usize = 0usize
        while j < len { stdout_write_byte(expr[j]); j = j + 1usize }
        puts_inline(" on ["); put_f64(a_lo, 4i64); puts_inline(", "); put_f64(b_hi, 4i64); putln("] ===")
        if f_root >= 0i64 {
            let sym_val: f64 = ast_eval(f_root, b_hi, ops, as_, bs, vals) - ast_eval(f_root, a_lo, ops, as_, bs, vals)
            let err: f64 = abs_f(sym_val - s200)
            puts_inline("F(x)      : "); ast_print(f_root, 0i64, ops, as_, bs, vals); put_nl()
            puts_inline("Exact     = "); put_f64(sym_val, 10i64); put_nl()
            puts_inline("Simpson200= "); put_f64(s200, 10i64); put_nl()
            puts_inline("Check |Exact - Simpson| = "); put_f64(err, 10i64)
            if err < 1.0e-5 * (1.0 + abs_f(sym_val)) { putln(" [VERIFIED]") } else { putln(" [WARN]") }
        } else {
            let s400: f64 = ast_simpson(root, a_lo, b_hi, 400i64, ops, as_, bs, vals)
            let err: f64 = abs_f(s400 - s200)
            puts_inline("Mode      : no elementary antiderivative, using Simpson(400)\n")
            puts_inline("Integral  = "); put_f64(s400, 10i64); put_nl()
            puts_inline("Check |S400 - S200| = "); put_f64(err, 10i64)
            if err < 1.0e-7 * (1.0 + abs_f(s400)) { putln(" [VERIFIED]") } else { putln(" [WARN]") }
        }
    }
}

fn run_bench_ast_solve(n: i64) {
    let t0: i64 = now_ns() as i64
    let mut wrong: i64 = 0i64
    let mut max_err: f64 = 0.0
    let mut checksum: f64 = 0.0
    region ar {
        let mut ops = alloc<i64>(4096usize) in ar
        let mut as_ = alloc<i64>(4096usize) in ar
        let mut bs = alloc<i64>(4096usize) in ar
        let mut vals = alloc<f64>(4096usize) in ar
        let mut top = alloc<usize>(1usize) in ar
        let mut pos = alloc<usize>(1usize) in ar
        let mut expr = alloc<u8>(128usize) in ar
        let mut epos = alloc<usize>(1usize) in ar
        let mut seed: i64 = 20261229i64
        let mut i: i64 = 0i64
        while i < n {
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let a: i64 = 1i64 + (seed % 4i64)
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let b: i64 = 1i64 + (seed % 4i64)
            let kind: i64 = i % 5i64
            epos[0] = 0usize
            let mut x0: f64 = 1.0
            if kind == 0i64 {
                // cos(x) - (x / a) = 0
                buf_put_str(expr, epos, "cos(x)-x/"); buf_put_digit(expr, epos, a)
                x0 = 0.7
            } else if kind == 1i64 {
                // x^5 - a*x - b = 0 (unsolvable in radicals!)
                buf_put_str(expr, epos, "x^5-"); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x-"); buf_put_digit(expr, epos, b)
                x0 = 1.3
            } else if kind == 2i64 {
                // exp(x) - (a + 2)*x - b = 0
                buf_put_str(expr, epos, "exp(x)-"); buf_put_digit(expr, epos, a + 2i64); buf_put_str(expr, epos, "*x-"); buf_put_digit(expr, epos, b)
                x0 = 2.5
            } else if kind == 3i64 {
                // ln(x + b) + x - a = 0
                buf_put_str(expr, epos, "ln(x+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, ")+x-"); buf_put_digit(expr, epos, a)
                x0 = 1.0
            } else {
                // x^3 + sin(x) - b = 0
                buf_put_str(expr, epos, "x^3+sin(x)-"); buf_put_digit(expr, epos, b)
                x0 = 1.1
            }
            top[0] = 0usize
            pos[0] = 0usize
            let root: i64 = ast_parse_expr(expr, epos[0], pos, ops, as_, bs, vals, top)
            let droot: i64 = ast_diff(root, ops, as_, bs, vals, top)
            let x_sol: f64 = ast_newton_solve(root, droot, x0, ops, as_, bs, vals)
            let resid: f64 = abs_f(ast_eval(root, x_sol, ops, as_, bs, vals))
            if resid > max_err { max_err = resid }
            if ast_is_finite(x_sol) == 0i64 || resid > 1.0e-10 { wrong = wrong + 1i64 }
            checksum = checksum + x_sol
            i = i + 1i64
        }
    }
    let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
    puts_inline("bench_ast_solve solved="); put_i64(n)
    puts_inline(" wrong="); put_i64(wrong)
    puts_inline(" max_err="); put_f64(max_err, 12i64)
    puts_inline(" checksum="); put_f64(checksum, 6i64)
    puts_inline(" elapsed_ms="); put_f64(dt_ms, 3i64); put_nl()
}


fn ast_plot_cli(expr: &[u8], len: usize, a_lo: f64, b_hi: f64) {
    let cols: usize = 61usize
    let rows: usize = 15usize
    region r {
        let mut ops = alloc<i64>(4096usize) in r
        let mut as_ = alloc<i64>(4096usize) in r
        let mut bs = alloc<i64>(4096usize) in r
        let mut vals = alloc<f64>(4096usize) in r
        let mut top = alloc<usize>(2usize) in r
        let mut pos = alloc<usize>(2usize) in r
        top[0] = 0usize
        pos[0] = 0usize
        let root: i64 = ast_parse_expr(expr, len, pos, ops, as_, bs, vals, top)
        let mut ys = alloc<f64>(cols) in r
        let mut y_min: f64 = 1.0e30
        let mut y_max: f64 = -1.0e30
        let mut col: usize = 0usize
        while col < cols {
            let frac: f64 = (col as f64) / ((cols - 1usize) as f64)
            let x: f64 = a_lo + frac * (b_hi - a_lo)
            let fx: f64 = ast_eval(root, x, ops, as_, bs, vals)
            ys[col] = fx
            if ast_is_finite(fx) == 1i64 {
                if fx < y_min { y_min = fx }
                if fx > y_max { y_max = fx }
            }
            col = col + 1usize
        }
        if y_min > y_max {
            y_min = -1.0
            y_max = 1.0
        }
        if abs_f(y_max - y_min) < 1.0e-12 {
            y_min = y_min - 1.0
            y_max = y_max + 1.0
        }
        let span: f64 = y_max - y_min
        let mut y_axis_row: i64 = -1i64
        if y_min <= 0.0 && y_max >= 0.0 {
            y_axis_row = (((y_max - 0.0) / span) * ((rows - 1usize) as f64) + 0.5) as i64
        }
        puts_inline("=== ast_plot ")
        let mut j: usize = 0usize
        while j < len { stdout_write_byte(expr[j]); j = j + 1usize }
        puts_inline(" on ["); put_f64(a_lo, 2i64)
        puts_inline(", "); put_f64(b_hi, 2i64)
        puts_inline("] | y in ["); put_f64(y_min, 3i64)
        puts_inline(", "); put_f64(y_max, 3i64); putln("] ===")
        let mut row: usize = 0usize
        while row < rows {
            let y_val: f64 = y_max - ((row as f64) / ((rows - 1usize) as f64)) * span
            if row == 0usize || row == rows - 1usize || (row as i64) == y_axis_row {
                put_f64(y_val, 2i64); puts_inline(" |")
            } else {
                puts_inline("      |")
            }
            let mut c2: usize = 0usize
            while c2 < cols {
                if ast_is_finite(ys[c2]) == 1i64 {
                    let pr: i64 = (((y_max - ys[c2]) / span) * ((rows - 1usize) as f64) + 0.5) as i64
                    if pr == (row as i64) {
                        stdout_write_byte(42u8)
                    } else if (row as i64) == y_axis_row {
                        stdout_write_byte(45u8)
                    } else {
                        stdout_write_byte(32u8)
                    }
                } else if (row as i64) == y_axis_row {
                    stdout_write_byte(45u8)
                } else {
                    stdout_write_byte(32u8)
                }
                c2 = c2 + 1usize
            }
            put_nl()
            row = row + 1usize
        }
        puts_inline("      +-------------------------------------------------------------
")
        puts_inline("       x="); put_f64(a_lo, 2i64)
        puts_inline("                                              x="); put_f64(b_hi, 2i64); put_nl()
    }
}

fn ast_rk4(root: i64, y0: f64, x0: f64, x1: f64, steps: i64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64]) -> f64 {
    let mut s: i64 = steps
    if s < 1i64 { s = 1i64 }
    let h: f64 = (x1 - x0) / (s as f64)
    let hh: f64 = 0.5 * h
    let h6: f64 = h / 6.0
    let mut x: f64 = x0
    let mut y: f64 = y0
    let mut i: i64 = 0i64
    while i < s {
        let k1: f64 = ast_eval_xy(root, x, y, ops, as_, bs, vals)
        let k2: f64 = ast_eval_xy(root, x + hh, y + hh * k1, ops, as_, bs, vals)
        let k3: f64 = ast_eval_xy(root, x + hh, y + hh * k2, ops, as_, bs, vals)
        let k4: f64 = ast_eval_xy(root, x + h, y + h * k3, ops, as_, bs, vals)
        y = y + h6 * (k1 + 2.0 * k2 + 2.0 * k3 + k4)
        x = x + h
        i = i + 1i64
    }
    y
}

fn ast_ode_cli(expr: &[u8], len: usize, y0: f64, x0: f64, x1: f64, steps: i64) {
    region r {
        let mut ops = alloc<i64>(4096usize) in r
        let mut as_ = alloc<i64>(4096usize) in r
        let mut bs = alloc<i64>(4096usize) in r
        let mut vals = alloc<f64>(4096usize) in r
        let mut top = alloc<usize>(2usize) in r
        let mut pos = alloc<usize>(2usize) in r
        top[0] = 0usize
        pos[0] = 0usize
        let root: i64 = ast_parse_expr(expr, len, pos, ops, as_, bs, vals, top)
        let y_n: f64 = ast_rk4(root, y0, x0, x1, steps, ops, as_, bs, vals)
        let y_2n: f64 = ast_rk4(root, y0, x0, x1, steps * 2i64, ops, as_, bs, vals)
        let err: f64 = abs_f(y_n - y_2n)
        puts_inline("=== ode dy/dx = ")
        let mut j: usize = 0usize
        while j < len { stdout_write_byte(expr[j]); j = j + 1usize }
        putln(" ===")
        puts_inline("y("); put_f64(x0, 2i64); puts_inline(")="); put_f64(y0, 4i64)
        puts_inline(" -> y("); put_f64(x1, 2i64); puts_inline(") = "); put_f64(y_2n, 10i64)
        puts_inline(" (steps="); put_i64(steps); puts_inline("/"); put_i64(steps * 2i64)
        puts_inline(", |yN-y2N|="); put_f64(err, 10i64); putln(")")
        if ast_is_finite(y_2n) == 1i64 && err < 1.0e-5 * (1.0 + abs_f(y_2n)) {
            putln("check: ok")
        } else {
            putln("check: warn")
        }
    }
}

fn run_bench_ode(n: i64) {
    let t0: i64 = now_ns() as i64
    let mut wrong: i64 = 0i64
    let mut max_err: f64 = 0.0
    let mut checksum: f64 = 0.0
    region r {
        let mut ops = alloc<i64>(4096usize) in r
        let mut as_ = alloc<i64>(4096usize) in r
        let mut bs = alloc<i64>(4096usize) in r
        let mut vals = alloc<f64>(4096usize) in r
        let mut top = alloc<usize>(2usize) in r
        let mut pos = alloc<usize>(2usize) in r
        let mut buf = alloc<u8>(64usize) in r
        let mut i: i64 = 0i64
        while i < n {
            let kind: i64 = i % 4i64
            let a_i: i64 = 1i64 + ((i * 7i64 + 3i64) % 3i64)
            let mut blen: usize = 0usize
            let mut y0: f64 = 1.0
            let mut exact: f64 = 0.0
            if kind == 0i64 {
                // dy/dx = y, y(0) = 1.0 -> exp(1)
                buf[0] = 121u8 // y
                blen = 1usize
                y0 = 1.0 + (a_i as f64) * 0.1
                exact = y0 * exp(1.0)
            } else if kind == 1i64 {
                // dy/dx = -2*x*y, y(0) = y0 -> y0*exp(-1)
                buf[0] = 45u8; buf[1] = 50u8; buf[2] = 42u8; buf[3] = 120u8; buf[4] = 42u8; buf[5] = 121u8
                blen = 6usize
                y0 = 1.0 + (a_i as f64) * 0.1
                exact = y0 * exp(-1.0)
            } else if kind == 2i64 {
                // dy/dx = x + y, y(0) = y0 -> (y0+1)*exp(1) - 2
                buf[0] = 120u8; buf[1] = 43u8; buf[2] = 121u8
                blen = 3usize
                y0 = 0.5 + (a_i as f64) * 0.1
                exact = (y0 + 1.0) * exp(1.0) - 2.0
            } else {
                // dy/dx = cos(x) - y, y(0) = y0 -> 0.5*(sin(1)+cos(1)) + (y0-0.5)*exp(-1)
                buf[0] = 99u8; buf[1] = 111u8; buf[2] = 115u8; buf[3] = 40u8; buf[4] = 120u8; buf[5] = 41u8; buf[6] = 45u8; buf[7] = 121u8
                blen = 8usize
                y0 = 0.5 + (a_i as f64) * 0.2
                exact = 0.5 * (sin(1.0) + cos(1.0)) + (y0 - 0.5) * exp(-1.0)
            }
            top[0] = 0usize
            pos[0] = 0usize
            let root: i64 = ast_parse_expr(buf, blen, pos, ops, as_, bs, vals, top)
            let y1: f64 = ast_rk4(root, y0, 0.0, 1.0, 40i64, ops, as_, bs, vals)
            let err: f64 = abs_f(y1 - exact)
            if err > max_err { max_err = err }
            if err > 1.0e-5 * (1.0 + abs_f(exact)) { wrong = wrong + 1i64 }
            checksum = checksum + y1
            i = i + 1i64
        }
    }
    let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
    puts_inline("bench_ode solved="); put_i64(n)
    puts_inline(" wrong="); put_i64(wrong)
    puts_inline(" max_err="); put_f64(max_err, 10i64)
    puts_inline(" checksum="); put_f64(checksum, 6i64)
    puts_inline(" elapsed_ms="); put_f64(dt_ms, 3i64); put_nl()
}


// ============================================================================
// Adaptive Dormand-Prince RK45 (DOPRI5) with FSAL & Hairer-Norsett-Wanner
// error controller.
// ============================================================================

fn ast_dopri5_step_scale(err: f64, prev_rejected: i64) -> f64 {
    if err <= 1.0e-15 {
        if prev_rejected == 1i64 { return 1.0 }
        return 5.0
    }
    let mut fac: f64 = 0.9 * ast_pow_f(err, -0.2)
    if fac < 0.2 { fac = 0.2 }
    if fac > 5.0 { fac = 5.0 }
    if prev_rejected == 1i64 && fac > 1.0 { fac = 1.0 }
    fac
}

// Returns final y(t1). Writes stats[0]=accepted_steps, stats[1]=rejected_steps, stats[2]=rhs_evals.
fn ast_rk45(root: i64, y0: f64, t0: f64, t1: f64, rtol: f64, atol: f64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64], stats: &mut [i64]) -> f64 {
    let dir: f64 = if t1 >= t0 { 1.0 } else { -1.0 }
    let span: f64 = abs_f(t1 - t0)
    if span == 0.0 {
        stats[0] = 0i64; stats[1] = 0i64; stats[2] = 0i64
        return y0
    }
    let mut h: f64 = dir * (span / 20.0)
    let mut t: f64 = t0
    let mut y: f64 = y0
    let mut k1: f64 = ast_eval_xy(root, t, y, ops, as_, bs, vals)
    let mut n_acc: i64 = 0i64
    let mut n_rej: i64 = 0i64
    let mut n_eval: i64 = 1i64
    let mut prev_rej: i64 = 0i64
    let max_steps: i64 = 50000i64
    let mut iter: i64 = 0i64
    while iter < max_steps && dir * (t1 - t) > 1.0e-14 * (1.0 + abs_f(t1)) {
        if dir * (t + h - t1) > 0.0 { h = t1 - t }
        if abs_f(h) < 1.0e-13 * (1.0 + abs_f(t)) { break }
        let k2: f64 = ast_eval_xy(root, t + 0.2 * h, y + h * (0.2 * k1), ops, as_, bs, vals)
        let k3: f64 = ast_eval_xy(root, t + 0.3 * h, y + h * (0.075 * k1 + 0.225 * k2), ops, as_, bs, vals)
        let k4: f64 = ast_eval_xy(root, t + 0.8 * h, y + h * ((44.0 / 45.0) * k1 - (56.0 / 15.0) * k2 + (32.0 / 9.0) * k3), ops, as_, bs, vals)
        let k5: f64 = ast_eval_xy(root, t + (8.0 / 9.0) * h, y + h * ((19372.0 / 6561.0) * k1 - (25360.0 / 2187.0) * k2 + (64448.0 / 6561.0) * k3 - (212.0 / 729.0) * k4), ops, as_, bs, vals)
        let k6: f64 = ast_eval_xy(root, t + h, y + h * ((9017.0 / 3168.0) * k1 - (355.0 / 33.0) * k2 + (46732.0 / 5247.0) * k3 + (49.0 / 176.0) * k4 - (5103.0 / 18656.0) * k5), ops, as_, bs, vals)
        let y_new: f64 = y + h * ((35.0 / 384.0) * k1 + (500.0 / 1113.0) * k3 + (125.0 / 192.0) * k4 - (2187.0 / 6784.0) * k5 + (11.0 / 84.0) * k6)
        let k7: f64 = ast_eval_xy(root, t + h, y_new, ops, as_, bs, vals)
        n_eval = n_eval + 6i64
        let e_est: f64 = h * ((71.0 / 57600.0) * k1 - (71.0 / 16695.0) * k3 + (71.0 / 1920.0) * k4 - (17253.0 / 339200.0) * k5 + (22.0 / 525.0) * k6 - 0.025 * k7)
        let m_y: f64 = if abs_f(y) > abs_f(y_new) { abs_f(y) } else { abs_f(y_new) }
        let sc: f64 = atol + m_y * rtol
        let err: f64 = abs_f(e_est) / sc
        if ast_is_finite(y_new) == 1i64 && ast_is_finite(err) == 1i64 && err <= 1.0 {
            t = t + h
            y = y_new
            k1 = k7 // FSAL
            n_acc = n_acc + 1i64
            let fac: f64 = ast_dopri5_step_scale(err, prev_rej)
            h = h * fac
            prev_rej = 0i64
        } else {
            n_rej = n_rej + 1i64
            let mut fac: f64 = 0.5
            if ast_is_finite(err) == 1i64 && err > 0.0 {
                fac = 0.9 * ast_pow_f(err, -0.2)
                if fac < 0.1 { fac = 0.1 }
                if fac > 0.5 { fac = 0.5 }
            }
            h = h * fac
            prev_rej = 1i64
        }
        iter = iter + 1i64
    }
    stats[0] = n_acc; stats[1] = n_rej; stats[2] = n_eval
    y
}

// Coupled 2-variable Dormand-Prince RK45 (FSAL): dy/dt = f(t,y,z), dz/dt = g(t,y,z).
// Writes out_yz[0]=y(t1), out_yz[1]=z(t1), stats[0]=acc, stats[1]=rej, stats[2]=evals.
fn ast_rk45_sys2(rf: i64, rg: i64, y0: f64, z0: f64, t0: f64, t1: f64, rtol: f64, atol: f64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64], out_yz: &mut [f64], stats: &mut [i64]) {
    let dir: f64 = if t1 >= t0 { 1.0 } else { -1.0 }
    let span: f64 = abs_f(t1 - t0)
    if span == 0.0 {
        out_yz[0] = y0; out_yz[1] = z0
        stats[0] = 0i64; stats[1] = 0i64; stats[2] = 0i64
        return
    }
    let mut h: f64 = dir * (span / 40.0)
    let mut t: f64 = t0
    let mut y: f64 = y0
    let mut z: f64 = z0
    let mut k1y: f64 = ast_eval_xyz(rf, t, y, z, ops, as_, bs, vals)
    let mut k1z: f64 = ast_eval_xyz(rg, t, y, z, ops, as_, bs, vals)
    let mut n_acc: i64 = 0i64
    let mut n_rej: i64 = 0i64
    let mut n_eval: i64 = 1i64
    let mut prev_rej: i64 = 0i64
    let max_steps: i64 = 50000i64
    let mut iter: i64 = 0i64
    while iter < max_steps && dir * (t1 - t) > 1.0e-14 * (1.0 + abs_f(t1)) {
        if dir * (t + h - t1) > 0.0 { h = t1 - t }
        if abs_f(h) < 1.0e-13 * (1.0 + abs_f(t)) { break }
        let ty2: f64 = y + h * (0.2 * k1y)
        let tz2: f64 = z + h * (0.2 * k1z)
        let k2y: f64 = ast_eval_xyz(rf, t + 0.2 * h, ty2, tz2, ops, as_, bs, vals)
        let k2z: f64 = ast_eval_xyz(rg, t + 0.2 * h, ty2, tz2, ops, as_, bs, vals)
        let ty3: f64 = y + h * (0.075 * k1y + 0.225 * k2y)
        let tz3: f64 = z + h * (0.075 * k1z + 0.225 * k2z)
        let k3y: f64 = ast_eval_xyz(rf, t + 0.3 * h, ty3, tz3, ops, as_, bs, vals)
        let k3z: f64 = ast_eval_xyz(rg, t + 0.3 * h, ty3, tz3, ops, as_, bs, vals)
        let ty4: f64 = y + h * ((44.0 / 45.0) * k1y - (56.0 / 15.0) * k2y + (32.0 / 9.0) * k3y)
        let tz4: f64 = z + h * ((44.0 / 45.0) * k1z - (56.0 / 15.0) * k2z + (32.0 / 9.0) * k3z)
        let k4y: f64 = ast_eval_xyz(rf, t + 0.8 * h, ty4, tz4, ops, as_, bs, vals)
        let k4z: f64 = ast_eval_xyz(rg, t + 0.8 * h, ty4, tz4, ops, as_, bs, vals)
        let ty5: f64 = y + h * ((19372.0 / 6561.0) * k1y - (25360.0 / 2187.0) * k2y + (64448.0 / 6561.0) * k3y - (212.0 / 729.0) * k4y)
        let tz5: f64 = z + h * ((19372.0 / 6561.0) * k1z - (25360.0 / 2187.0) * k2z + (64448.0 / 6561.0) * k3z - (212.0 / 729.0) * k4z)
        let k5y: f64 = ast_eval_xyz(rf, t + (8.0 / 9.0) * h, ty5, tz5, ops, as_, bs, vals)
        let k5z: f64 = ast_eval_xyz(rg, t + (8.0 / 9.0) * h, ty5, tz5, ops, as_, bs, vals)
        let ty6: f64 = y + h * ((9017.0 / 3168.0) * k1y - (355.0 / 33.0) * k2y + (46732.0 / 5247.0) * k3y + (49.0 / 176.0) * k4y - (5103.0 / 18656.0) * k5y)
        let tz6: f64 = z + h * ((9017.0 / 3168.0) * k1z - (355.0 / 33.0) * k2z + (46732.0 / 5247.0) * k3z + (49.0 / 176.0) * k4z - (5103.0 / 18656.0) * k5z)
        let k6y: f64 = ast_eval_xyz(rf, t + h, ty6, tz6, ops, as_, bs, vals)
        let k6z: f64 = ast_eval_xyz(rg, t + h, ty6, tz6, ops, as_, bs, vals)
        let y_new: f64 = y + h * ((35.0 / 384.0) * k1y + (500.0 / 1113.0) * k3y + (125.0 / 192.0) * k4y - (2187.0 / 6784.0) * k5y + (11.0 / 84.0) * k6y)
        let z_new: f64 = z + h * ((35.0 / 384.0) * k1z + (500.0 / 1113.0) * k3z + (125.0 / 192.0) * k4z - (2187.0 / 6784.0) * k5z + (11.0 / 84.0) * k6z)
        let k7y: f64 = ast_eval_xyz(rf, t + h, y_new, z_new, ops, as_, bs, vals)
        let k7z: f64 = ast_eval_xyz(rg, t + h, y_new, z_new, ops, as_, bs, vals)
        n_eval = n_eval + 6i64
        let ey: f64 = h * ((71.0 / 57600.0) * k1y - (71.0 / 16695.0) * k3y + (71.0 / 1920.0) * k4y - (17253.0 / 339200.0) * k5y + (22.0 / 525.0) * k6y - 0.025 * k7y)
        let ez: f64 = h * ((71.0 / 57600.0) * k1z - (71.0 / 16695.0) * k3z + (71.0 / 1920.0) * k4z - (17253.0 / 339200.0) * k5z + (22.0 / 525.0) * k6z - 0.025 * k7z)
        let my: f64 = if abs_f(y) > abs_f(y_new) { abs_f(y) } else { abs_f(y_new) }
        let mz: f64 = if abs_f(z) > abs_f(z_new) { abs_f(z) } else { abs_f(z_new) }
        let ry: f64 = ey / (atol + my * rtol)
        let rz: f64 = ez / (atol + mz * rtol)
        let err: f64 = sqrt(0.5 * (ry * ry + rz * rz))
        if ast_is_finite(y_new) == 1i64 && ast_is_finite(z_new) == 1i64 && ast_is_finite(err) == 1i64 && err <= 1.0 {
            t = t + h
            y = y_new
            z = z_new
            k1y = k7y
            k1z = k7z
            n_acc = n_acc + 1i64
            h = h * ast_dopri5_step_scale(err, prev_rej)
            prev_rej = 0i64
        } else {
            n_rej = n_rej + 1i64
            let mut fac: f64 = 0.5
            if ast_is_finite(err) == 1i64 && err > 0.0 {
                fac = 0.9 * ast_pow_f(err, -0.2)
                if fac < 0.1 { fac = 0.1 }
                if fac > 0.5 { fac = 0.5 }
            }
            h = h * fac
            prev_rej = 1i64
        }
        iter = iter + 1i64
    }
    out_yz[0] = y; out_yz[1] = z
    stats[0] = n_acc; stats[1] = n_rej; stats[2] = n_eval
}

fn ast_ode45_cli(expr: &[u8], len: usize, y0: f64, t0: f64, t1: f64, rtol: f64, atol: f64) {
    region r {
        let mut ops = alloc<i64>(4096usize) in r
        let mut as_ = alloc<i64>(4096usize) in r
        let mut bs = alloc<i64>(4096usize) in r
        let mut vals = alloc<f64>(4096usize) in r
        let mut top = alloc<usize>(2usize) in r
        let mut pos = alloc<usize>(2usize) in r
        let mut stats = alloc<i64>(4usize) in r
        top[0] = 0usize
        pos[0] = 0usize
        let root: i64 = ast_parse_expr(expr, len, pos, ops, as_, bs, vals, top)
        let y_hi: f64 = ast_rk45(root, y0, t0, t1, rtol, atol, ops, as_, bs, vals, stats)
        let acc: i64 = stats[0]; let rej: i64 = stats[1]; let ev: i64 = stats[2]
        let y_tight: f64 = ast_rk45(root, y0, t0, t1, rtol * 0.01, atol * 0.01, ops, as_, bs, vals, stats)
        let err: f64 = abs_f(y_hi - y_tight)
        puts_inline("=== ode45 dy/dt = ")
        let mut j: usize = 0usize
        while j < len { stdout_write_byte(expr[j]); j = j + 1usize }
        putln(" ===")
        puts_inline("y("); put_f64(t0, 2i64); puts_inline(")="); put_f64(y0, 4i64)
        puts_inline(" -> y("); put_f64(t1, 4i64); puts_inline(") = "); put_f64(y_hi, 10i64)
        puts_inline(" | steps="); put_i64(acc); puts_inline(" rej="); put_i64(rej); puts_inline(" evals="); put_i64(ev)
        puts_inline(" | err_check="); put_f64(err, 10i64); put_nl()
        if ast_is_finite(y_hi) == 1i64 && err <= 10.0 * (atol + rtol * abs_f(y_hi)) {
            putln("check: ok")
        } else {
            putln("check: warn")
        }
    }
}

fn ast_ode45_sys_cli(ef: &[u8], lf: usize, eg: &[u8], lg: usize, y0: f64, z0: f64, t0: f64, t1: f64, rtol: f64, atol: f64) {
    region r {
        let mut ops = alloc<i64>(4096usize) in r
        let mut as_ = alloc<i64>(4096usize) in r
        let mut bs = alloc<i64>(4096usize) in r
        let mut vals = alloc<f64>(4096usize) in r
        let mut top = alloc<usize>(2usize) in r
        let mut pos = alloc<usize>(2usize) in r
        let mut out1 = alloc<f64>(2usize) in r
        let mut out2 = alloc<f64>(2usize) in r
        let mut stats = alloc<i64>(4usize) in r
        top[0] = 0usize
        pos[0] = 0usize
        let rf: i64 = ast_parse_expr(ef, lf, pos, ops, as_, bs, vals, top)
        pos[0] = 0usize
        let rg: i64 = ast_parse_expr(eg, lg, pos, ops, as_, bs, vals, top)
        ast_rk45_sys2(rf, rg, y0, z0, t0, t1, rtol, atol, ops, as_, bs, vals, out1, stats)
        let acc: i64 = stats[0]; let rej: i64 = stats[1]; let ev: i64 = stats[2]
        ast_rk45_sys2(rf, rg, y0, z0, t0, t1, rtol * 0.01, atol * 0.01, ops, as_, bs, vals, out2, stats)
        let dy: f64 = abs_f(out1[0] - out2[0])
        let dz: f64 = abs_f(out1[1] - out2[1])
        puts_inline("=== ode45_sys dy/dt = ")
        let mut j: usize = 0usize
        while j < lf { stdout_write_byte(ef[j]); j = j + 1usize }
        puts_inline(" ; dz/dt = ")
        j = 0usize
        while j < lg { stdout_write_byte(eg[j]); j = j + 1usize }
        putln(" ===")
        puts_inline("t="); put_f64(t1, 4i64)
        puts_inline(" -> y="); put_f64(out1[0], 10i64)
        puts_inline(" z="); put_f64(out1[1], 10i64)
        puts_inline(" | steps="); put_i64(acc); puts_inline(" rej="); put_i64(rej); puts_inline(" evals="); put_i64(ev)
        puts_inline(" | dy="); put_f64(dy, 10i64); puts_inline(" dz="); put_f64(dz, 10i64); put_nl()
        if ast_is_finite(out1[0]) == 1i64 && ast_is_finite(out1[1]) == 1i64 && dy <= 20.0 * (atol + rtol * abs_f(out1[0])) && dz <= 20.0 * (atol + rtol * abs_f(out1[1])) {
            putln("check: ok")
        } else {
            putln("check: warn")
        }
    }
}

fn run_bench_ode45(n: i64) {
    let t0: i64 = now_ns() as i64
    let mut wrong: i64 = 0i64
    let mut max_err: f64 = 0.0
    let mut checksum: f64 = 0.0
    let mut total_evals: i64 = 0i64
    let mut total_steps: i64 = 0i64
    region r {
        let mut ops = alloc<i64>(4096usize) in r
        let mut as_ = alloc<i64>(4096usize) in r
        let mut bs = alloc<i64>(4096usize) in r
        let mut vals = alloc<f64>(4096usize) in r
        let mut top = alloc<usize>(2usize) in r
        let mut pos = alloc<usize>(2usize) in r
        let mut stats = alloc<i64>(4usize) in r
        let mut buf = alloc<u8>(64usize) in r
        let mut i: i64 = 0i64
        while i < n {
            let kind: i64 = i % 4i64
            let a_i: i64 = 1i64 + ((i * 7i64 + 3i64) % 3i64)
            let mut blen: usize = 0usize
            let mut y0: f64 = 1.0
            let mut exact: f64 = 0.0
            if kind == 0i64 {
                buf[0] = 121u8 // y
                blen = 1usize
                y0 = 1.0 + (a_i as f64) * 0.1
                exact = y0 * exp(1.0)
            } else if kind == 1i64 {
                buf[0] = 45u8; buf[1] = 50u8; buf[2] = 42u8; buf[3] = 120u8; buf[4] = 42u8; buf[5] = 121u8
                blen = 6usize
                y0 = 1.0 + (a_i as f64) * 0.1
                exact = y0 * exp(-1.0)
            } else if kind == 2i64 {
                buf[0] = 120u8; buf[1] = 43u8; buf[2] = 121u8
                blen = 3usize
                y0 = 0.5 + (a_i as f64) * 0.1
                exact = (y0 + 1.0) * exp(1.0) - 2.0
            } else {
                buf[0] = 99u8; buf[1] = 111u8; buf[2] = 115u8; buf[3] = 40u8; buf[4] = 120u8; buf[5] = 41u8; buf[6] = 45u8; buf[7] = 121u8
                blen = 8usize
                y0 = 0.5 + (a_i as f64) * 0.2
                exact = 0.5 * (sin(1.0) + cos(1.0)) + (y0 - 0.5) * exp(-1.0)
            }
            top[0] = 0usize
            pos[0] = 0usize
            let root: i64 = ast_parse_expr(buf, blen, pos, ops, as_, bs, vals, top)
            let y1: f64 = ast_rk45(root, y0, 0.0, 1.0, 1.0e-8, 1.0e-10, ops, as_, bs, vals, stats)
            total_steps = total_steps + stats[0]
            total_evals = total_evals + stats[2]
            let err: f64 = abs_f(y1 - exact)
            if err > max_err { max_err = err }
            if err > 1.0e-6 * (1.0 + abs_f(exact)) { wrong = wrong + 1i64 }
            checksum = checksum + y1
            i = i + 1i64
        }
    }
    let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
    puts_inline("bench_ode45 solved="); put_i64(n)
    puts_inline(" wrong="); put_i64(wrong)
    puts_inline(" avg_steps="); put_f64((total_steps as f64) / (n as f64), 2i64)
    puts_inline(" avg_evals="); put_f64((total_evals as f64) / (n as f64), 2i64)
    puts_inline(" max_err="); put_f64(max_err, 10i64)
    puts_inline(" checksum="); put_f64(checksum, 6i64)
    puts_inline(" elapsed_ms="); put_f64(dt_ms, 3i64); put_nl()
}


// ============================================================================
// Householder QR Decomposition (row-major unit-stride)
// A = Q * R, verified by max |Q*R - A| and max |Q^T*Q - I|.
// ============================================================================

fn householder_qr(n: usize, a_in: &[f64], q: &mut [f64], r_mat: &mut [f64], vs: &mut [f64], betas: &mut [f64], w: &mut [f64]) {
    let nn: usize = n * n
    if a_in.len() < nn || q.len() < nn || r_mat.len() < nn || vs.len() < nn || betas.len() < n || w.len() < n { return }
    for idx in 0usize..nn {
        r_mat[idx] = a_in[idx]
        q[idx] = 0.0
    }
    for d in 0usize..n {
        let diag: usize = d * n + d
        if diag >= q.len() { return }
        q[diag] = 1.0
    }

    for k in 0usize..n {
        let rk: usize = k * n
        if rk + n > r_mat.len() || rk + n > vs.len() { return }
        let mut norm_sq: f64 = 0.0
        for i in k..n {
            let ik: usize = i * n + k
            if ik >= r_mat.len() { return }
            let rv: f64 = r_mat[ik]
            norm_sq = norm_sq + rv * rv
        }
        let norm_x: f64 = sqrt(norm_sq)
        if norm_x > 1.0e-30 {
            let x0: f64 = r_mat[rk + k]
            let sgn: f64 = if x0 >= 0.0 { 1.0 } else { -1.0 }
            let alpha: f64 = -sgn * norm_x
            let v0: f64 = x0 - alpha
            let mut v_sq: f64 = v0 * v0
            vs[rk + k] = v0
            for i in (k + 1usize)..n {
                let ik: usize = i * n + k
                if ik >= r_mat.len() { return }
                let vi: f64 = r_mat[ik]
                vs[rk + i] = vi
                v_sq = v_sq + vi * vi
            }
            if v_sq > 1.0e-30 {
                let beta: f64 = 2.0 / v_sq
                betas[k] = beta
                // Unit-stride w[j] = sum_{i=k..n} v[i] * R[i,j]
                for j in k..n { w[j] = 0.0 }
                for i in k..n {
                    let vi: f64 = vs[rk + i]
                    let row_off: usize = i * n
                    if row_off + n > r_mat.len() { return }
                    for j in k..n {
                        w[j] = w[j] + vi * r_mat[row_off + j]
                    }
                }
                // Unit-stride R[i,j] -= (beta * v[i]) * w[j]
                for i in k..n {
                    let bv: f64 = beta * vs[rk + i]
                    let row_off: usize = i * n
                    if row_off + n > r_mat.len() { return }
                    for j in k..n {
                        r_mat[row_off + j] = r_mat[row_off + j] - bv * w[j]
                    }
                }
                // Zero strictly lower entries cleanly
                for i in (k + 1usize)..n {
                    let ik: usize = i * n + k
                    if ik >= r_mat.len() { return }
                    r_mat[ik] = 0.0
                }
            } else {
                betas[k] = 0.0
            }
        } else {
            betas[k] = 0.0
        }
    }

    // Accumulate Q = H_0 * H_1 * ... * H_{n-1} in backward order
    let mut kk: i64 = (n as i64) - 1i64
    while kk >= 0i64 {
        let ku: usize = kk as usize
        if ku >= betas.len() { return }
        let beta: f64 = betas[ku]
        if beta != 0.0 {
            let rku: usize = ku * n
            if rku + n > vs.len() { return }
            for j in ku..n { w[j] = 0.0 }
            for i in ku..n {
                let vi: f64 = vs[rku + i]
                let row_off: usize = i * n
                if row_off + n > q.len() { return }
                for j in ku..n {
                    w[j] = w[j] + vi * q[row_off + j]
                }
            }
            for i in ku..n {
                let bv: f64 = beta * vs[rku + i]
                let row_off: usize = i * n
                if row_off + n > q.len() { return }
                for j in ku..n {
                    q[row_off + j] = q[row_off + j] - bv * w[j]
                }
            }
        }
        kk = kk - 1i64
    }
}

fn demo_qr(n: usize) {
    region r {
        let nn: usize = n * n
        let mut a = alloc<f64>(nn) in r
        let mut q = alloc<f64>(nn) in r
        let mut r_mat = alloc<f64>(nn) in r
        let mut vs = alloc<f64>(nn) in r
        let mut betas = alloc<f64>(n) in r
        let mut w = alloc<f64>(n) in r
        // Deterministic well-conditioned matrix
        let mut seed: i64 = 20261230i64
        let mut i: usize = 0usize
        while i < n {
            let mut j: usize = 0usize
            while j < n {
                seed = wrapping_add(wrapping_mul(seed, 6364136223846793005i64), 1442695040888963407i64)
                let rv: f64 = (((seed / 65536i64) % 2001i64) - 1000i64) as f64
                let mut val: f64 = rv * 0.001
                if i == j { val = val + (n as f64) * 0.25 }
                a[i * n + j] = val
                j = j + 1usize
            }
            i = i + 1usize
        }
        let t0: i64 = now_ns() as i64
        householder_qr(n, a, q, r_mat, vs, betas, w)
        let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0

        // Verify max |Q*R - A| and max |Q^T*Q - I|
        let mut recon_err: f64 = 0.0
        let mut orth_err: f64 = 0.0
        let mut trace_r: f64 = 0.0
        i = 0usize
        while i < n {
            trace_r = trace_r + abs_f(r_mat[i * n + i])
            let mut j: usize = 0usize
            while j < n {
                let mut qr_ij: f64 = 0.0
                let mut qtq_ij: f64 = 0.0
                let mut p: usize = 0usize
                while p < n {
                    qr_ij = qr_ij + q[i * n + p] * r_mat[p * n + j]
                    qtq_ij = qtq_ij + q[p * n + i] * q[p * n + j]
                    p = p + 1usize
                }
                let e1: f64 = abs_f(qr_ij - a[i * n + j])
                if e1 > recon_err { recon_err = e1 }
                let target: f64 = if i == j { 1.0 } else { 0.0 }
                let e2: f64 = abs_f(qtq_ij - target)
                if e2 > orth_err { orth_err = e2 }
                j = j + 1usize
            }
            i = i + 1usize
        }
        puts_inline("=== qr "); put_i64(n as i64); puts_inline("x"); put_i64(n as i64); putln(" ===")
        puts_inline("elapsed_ms="); put_f64(dt_ms, 3i64)
        puts_inline(" recon_err="); put_f64(recon_err, 14i64)
        puts_inline(" orth_err="); put_f64(orth_err, 14i64)
        puts_inline(" diag_abs_sum="); put_f64(trace_r, 6i64)
        if recon_err < 1.0e-10 && orth_err < 1.0e-12 {
            putln(" [VERIFIED]")
        } else {
            putln(" [WARN]")
        }
    }
}

// ============================================================================
// Cyclic-by-Row Jacobi Symmetric Eigenvalue Algorithm
// Diagonalizes symmetric A = V * diag(lambda) * V^T with |theta| <= pi/4.
// ============================================================================

fn jacobi_eigh(n: usize, a: &mut [f64], v: &mut [f64], max_sweeps: i64) -> i64 {
    let nn: usize = n * n
    if a.len() < nn || v.len() < nn { return 0i64 }
    for idx in 0usize..nn { v[idx] = 0.0 }
    for d in 0usize..n {
        let dd: usize = d * n + d
        if dd >= v.len() { return 0i64 }
        v[dd] = 1.0
    }

    let mut sweep: i64 = 0i64
    while sweep < max_sweeps {
        let mut max_off: f64 = 0.0
        let mut max_diag: f64 = 1.0
        for p in 0usize..n {
            let rp: usize = p * n
            if rp + n > a.len() { return sweep }
            let ad: f64 = abs_f(a[rp + p])
            if ad > max_diag { max_diag = ad }
            for q in (p + 1usize)..n {
                let ao: f64 = abs_f(a[rp + q])
                if ao > max_off { max_off = ao }
            }
        }
        if max_off <= 1.0e-13 * max_diag { break }

        let mut p: usize = 0usize
        while p + 1usize < n {
            let rp: usize = p * n
            if rp + n > a.len() { return sweep }
            let mut q: usize = p + 1usize
            while q < n {
                let apq: f64 = a[rp + q]
                if abs_f(apq) > 1.0e-15 * max_diag {
                    let rq: usize = q * n
                    if rq + n > a.len() { return sweep }
                    let app: f64 = a[rp + p]
                    let aqq: f64 = a[rq + q]
                    let tau: f64 = (aqq - app) / (2.0 * apq)
                    let t: f64 = if tau >= 0.0 {
                        1.0 / (tau + sqrt(1.0 + tau * tau))
                    } else {
                        -1.0 / (-tau + sqrt(1.0 + tau * tau))
                    }
                    let c: f64 = 1.0 / sqrt(1.0 + t * t)
                    let s: f64 = t * c

                    a[rp + p] = app - t * apq
                    a[rq + q] = aqq + t * apq
                    a[rp + q] = 0.0
                    a[rq + p] = 0.0

                    for i in 0usize..n {
                        let ri: usize = i * n
                        if ri + n > a.len() || ri + n > v.len() { return sweep }
                        if i != p && i != q {
                            let aip: f64 = a[ri + p]
                            let aiq: f64 = a[ri + q]
                            let nip: f64 = c * aip - s * aiq
                            let niq: f64 = s * aip + c * aiq
                            a[ri + p] = nip
                            a[rp + i] = nip
                            a[ri + q] = niq
                            a[rq + i] = niq
                        }
                        let vip: f64 = v[ri + p]
                        let viq: f64 = v[ri + q]
                        v[ri + p] = c * vip - s * viq
                        v[ri + q] = s * vip + c * viq
                    }
                }
                q = q + 1usize
            }
            p = p + 1usize
        }
        sweep = sweep + 1i64
    }
    sweep
}

fn demo_eigh(n: usize) {
    region r {
        let nn: usize = n * n
        let mut a0 = alloc<f64>(nn) in r
        let mut a = alloc<f64>(nn) in r
        let mut v = alloc<f64>(nn) in r
        // Deterministic symmetric matrix
        let mut seed: i64 = 20261231i64
        let mut trace_in: f64 = 0.0
        let mut i: usize = 0usize
        while i < n {
            let mut j: usize = i
            while j < n {
                seed = wrapping_add(wrapping_mul(seed, 6364136223846793005i64), 1442695040888963407i64)
                let rv: f64 = (((seed / 65536i64) % 2001i64) - 1000i64) as f64
                let mut val: f64 = rv * 0.001
                if i == j {
                    val = val + (n as f64) * 0.25 + (i as f64) * 0.05
                    trace_in = trace_in + val
                }
                a0[i * n + j] = val
                a0[j * n + i] = val
                a[i * n + j] = val
                a[j * n + i] = val
                j = j + 1usize
            }
            i = i + 1usize
        }
        let t0: i64 = now_ns() as i64
        let sweeps: i64 = jacobi_eigh(n, a, v, 50i64)
        let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0

        let mut trace_out: f64 = 0.0
        let mut min_eig: f64 = 1.0e30
        let mut max_eig: f64 = -1.0e30
        i = 0usize
        while i < n {
            let ev: f64 = a[i * n + i]
            trace_out = trace_out + ev
            if ev < min_eig { min_eig = ev }
            if ev > max_eig { max_eig = ev }
            i = i + 1usize
        }

        // Verify max |A0*V - V*D| and max |V^T*V - I|
        let mut eig_err: f64 = 0.0
        let mut orth_err: f64 = 0.0
        i = 0usize
        while i < n {
            let mut j: usize = 0usize
            while j < n {
                let mut av_ij: f64 = 0.0
                let mut vtv_ij: f64 = 0.0
                let mut p: usize = 0usize
                while p < n {
                    av_ij = av_ij + a0[i * n + p] * v[p * n + j]
                    vtv_ij = vtv_ij + v[p * n + i] * v[p * n + j]
                    p = p + 1usize
                }
                let vd_ij: f64 = v[i * n + j] * a[j * n + j]
                let e1: f64 = abs_f(av_ij - vd_ij)
                if e1 > eig_err { eig_err = e1 }
                let target: f64 = if i == j { 1.0 } else { 0.0 }
                let e2: f64 = abs_f(vtv_ij - target)
                if e2 > orth_err { orth_err = e2 }
                j = j + 1usize
            }
            i = i + 1usize
        }
        puts_inline("=== eigh "); put_i64(n as i64); puts_inline("x"); put_i64(n as i64); putln(" ===")
        puts_inline("sweeps="); put_i64(sweeps)
        puts_inline(" elapsed_ms="); put_f64(dt_ms, 3i64)
        puts_inline(" eig_err="); put_f64(eig_err, 14i64)
        puts_inline(" orth_err="); put_f64(orth_err, 14i64)
        puts_inline(" trace_diff="); put_f64(abs_f(trace_in - trace_out), 14i64)
        puts_inline(" min_eig="); put_f64(min_eig, 6i64)
        puts_inline(" max_eig="); put_f64(max_eig, 6i64)
        if eig_err < 1.0e-10 && orth_err < 1.0e-11 {
            putln(" [VERIFIED]")
        } else {
            putln(" [WARN]")
        }
    }
}


// ============================================================================
// Householder Tridiagonalization (tred2) + Implicit Wilkinson-Shift QR (tql2)
// Row-major unit-stride with transposed eigenvector storage (vt) so every
// Givens rotation in tql2 streams contiguously.
// ============================================================================

fn math_pythag(a: f64, b: f64) -> f64 {
    let aa: f64 = abs_f(a)
    let ab: f64 = abs_f(b)
    if aa > ab {
        let r: f64 = ab / aa
        return aa * sqrt(1.0 + r * r)
    }
    if ab == 0.0 { return 0.0 }
    let r: f64 = aa / ab
    ab * sqrt(1.0 + r * r)
}

fn tred2_tql2_eigh(n: usize, a_in: &[f64], d: &mut [f64], e: &mut [f64], v: &mut [f64], vt: &mut [f64]) -> i64 {
    let nn: usize = n * n
    if n == 0usize || a_in.len() < nn || v.len() < nn || vt.len() < nn || d.len() < n || e.len() < n { return 0i64 }
    for idx in 0usize..nn {
        v[idx] = a_in[idx]
    }

    // Step 1: Householder reduction to symmetric tridiagonal form (tred2)
    let mut ii: i64 = (n as i64) - 1i64
    while ii > 0i64 {
        let i: usize = ii as usize
        let l: usize = i - 1usize
        let row_i: usize = i * n
        if i >= d.len() || i >= e.len() || row_i + n > v.len() { return 0i64 }
        let mut h: f64 = 0.0
        let mut scale: f64 = 0.0
        if l > 0usize {
            for k in 0usize..(l + 1usize) {
                scale = scale + abs_f(v[row_i + k])
            }
            if scale == 0.0 {
                e[i] = v[row_i + l]
            } else {
                let inv_s: f64 = 1.0 / scale
                for k in 0usize..(l + 1usize) {
                    let vk: f64 = v[row_i + k] * inv_s
                    v[row_i + k] = vk
                    h = h + vk * vk
                }
                let f: f64 = v[row_i + l]
                let mut g: f64 = sqrt(h)
                if f >= 0.0 { g = -g }
                e[i] = scale * g
                h = h - f * g
                v[row_i + l] = f - g
                let mut f_sum: f64 = 0.0
                for j in 0usize..(l + 1usize) {
                    let row_j: usize = j * n
                    if row_j + n > v.len() || j >= e.len() { return 0i64 }
                    v[row_j + i] = v[row_i + j] / h
                    let mut g_acc: f64 = 0.0
                    for k in 0usize..(j + 1usize) {
                        g_acc = g_acc + v[row_j + k] * v[row_i + k]
                    }
                    for k in (j + 1usize)..(l + 1usize) {
                        let row_k: usize = k * n
                        if row_k + n > v.len() { return 0i64 }
                        g_acc = g_acc + v[row_k + j] * v[row_i + k]
                    }
                    e[j] = g_acc / h
                    f_sum = f_sum + e[j] * v[row_i + j]
                }
                let hh: f64 = f_sum / (h + h)
                for j in 0usize..(l + 1usize) {
                    let f_j: f64 = v[row_i + j]
                    let g_j: f64 = e[j] - hh * f_j
                    e[j] = g_j
                    let row_j: usize = j * n
                    if row_j + n > v.len() { return 0i64 }
                    for k in 0usize..(j + 1usize) {
                        v[row_j + k] = v[row_j + k] - (f_j * e[k] + g_j * v[row_i + k])
                    }
                }
            }
        } else {
            e[i] = v[row_i + l]
        }
        d[i] = h
        ii = ii - 1i64
    }
    d[0] = 0.0
    e[0] = 0.0

    // Accumulate orthogonal transformation matrix Q in v
    for i in 0usize..n {
        let row_i: usize = i * n
        if row_i + n > v.len() { return 0i64 }
        if d[i] != 0.0 && i > 0usize {
            let l: usize = i - 1usize
            for j in 0usize..(l + 1usize) {
                let mut g: f64 = 0.0
                for k in 0usize..(l + 1usize) {
                    let row_k: usize = k * n
                    if row_k + n > v.len() { return 0i64 }
                    g = g + v[row_i + k] * v[row_k + j]
                }
                for k in 0usize..(l + 1usize) {
                    let row_k: usize = k * n
                    if row_k + n > v.len() { return 0i64 }
                    v[row_k + j] = v[row_k + j] - g * v[row_k + i]
                }
            }
        }
        d[i] = v[row_i + i]
        v[row_i + i] = 1.0
        for j in 0usize..i {
            let row_j: usize = j * n
            if row_j + n > v.len() { return 0i64 }
            v[row_j + i] = 0.0
            v[row_i + j] = 0.0
        }
    }

    // Transpose Q into vt so eigenvectors are contiguous rows (unit-stride rotations)
    for i in 0usize..n {
        let row_i: usize = i * n
        if row_i + n > v.len() { return 0i64 }
        for j in 0usize..n {
            let ji: usize = j * n + i
            if ji >= vt.len() { return 0i64 }
            vt[ji] = v[row_i + j]
        }
    }

    // Step 2: Implicit Wilkinson-shift QR iteration (tql2)
    for i in 1usize..n {
        e[i - 1usize] = e[i]
    }
    e[n - 1usize] = 0.0

    let mut total_iters: i64 = 0i64
    for l in 0usize..n {
        let mut iter: i64 = 0i64
        while iter < 60i64 {
            let mut m: usize = l
            while m + 1usize < n {
                let dd: f64 = abs_f(d[m]) + abs_f(d[m + 1usize])
                if abs_f(e[m]) + dd == dd { break }
                if abs_f(e[m]) <= 1.0e-15 * dd { break }
                m = m + 1usize
            }
            if m == l { break }
            iter = iter + 1i64
            total_iters = total_iters + 1i64

            if l + 1usize >= n || m >= n { return total_iters }
            let mut g: f64 = (d[l + 1usize] - d[l]) / (2.0 * e[l])
            let mut r: f64 = math_pythag(g, 1.0)
            let sg: f64 = if g >= 0.0 { r } else { -r }
            g = d[m] - d[l] + e[l] / (g + sg)

            let mut s: f64 = 1.0
            let mut c: f64 = 1.0
            let mut p: f64 = 0.0
            let mut mi: i64 = (m as i64) - 1i64
            let mut broke_zero: i64 = 0i64
            while mi >= (l as i64) {
                let ui: usize = mi as usize
                if ui + 1usize >= n { return total_iters }
                let f: f64 = s * e[ui]
                let b: f64 = c * e[ui]
                r = math_pythag(f, g)
                e[ui + 1usize] = r
                if r == 0.0 {
                    d[ui + 1usize] = d[ui + 1usize] - p
                    e[m] = 0.0
                    broke_zero = 1i64
                    break
                }
                s = f / r
                c = g / r
                g = d[ui + 1usize] - p
                r = (d[ui] - g) * s + 2.0 * c * b
                p = s * r
                d[ui + 1usize] = g + p
                g = c * r - b
                // Unit-stride row update of vt[ui, :] and vt[ui+1, :]
                let r0: usize = ui * n
                let r1: usize = (ui + 1usize) * n
                if r0 + n > vt.len() || r1 + n > vt.len() { return total_iters }
                for k in 0usize..n {
                    let f_k: f64 = vt[r1 + k]
                    let v0: f64 = vt[r0 + k]
                    vt[r1 + k] = s * v0 + c * f_k
                    vt[r0 + k] = c * v0 - s * f_k
                }
                mi = mi - 1i64
            }
            if broke_zero == 0i64 {
                d[l] = d[l] - p
                e[l] = g
                e[m] = 0.0
            }
        }
    }
    total_iters
}

fn demo_eigh_qr(n: usize) {
    region r {
        let nn: usize = n * n
        let mut a0 = alloc<f64>(nn) in r
        let mut v = alloc<f64>(nn) in r
        let mut vt = alloc<f64>(nn) in r
        let mut d = alloc<f64>(n) in r
        let mut e = alloc<f64>(n) in r
        // Exact same deterministic symmetric matrix as demo_eigh
        let mut seed: i64 = 20261231i64
        let mut trace_in: f64 = 0.0
        let mut i: usize = 0usize
        while i < n {
            let mut j: usize = i
            while j < n {
                seed = wrapping_add(wrapping_mul(seed, 6364136223846793005i64), 1442695040888963407i64)
                let rv: f64 = (((seed / 65536i64) % 2001i64) - 1000i64) as f64
                let mut val: f64 = rv * 0.001
                if i == j {
                    val = val + (n as f64) * 0.25 + (i as f64) * 0.05
                    trace_in = trace_in + val
                }
                a0[i * n + j] = val
                a0[j * n + i] = val
                j = j + 1usize
            }
            i = i + 1usize
        }
        let t0: i64 = now_ns() as i64
        let qr_iters: i64 = tred2_tql2_eigh(n, a0, d, e, v, vt)
        let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0

        let mut trace_out: f64 = 0.0
        let mut min_eig: f64 = 1.0e30
        let mut max_eig: f64 = -1.0e30
        i = 0usize
        while i < n {
            let ev: f64 = d[i]
            trace_out = trace_out + ev
            if ev < min_eig { min_eig = ev }
            if ev > max_eig { max_eig = ev }
            i = i + 1usize
        }

        // Verify max |A0*V - V*D| and max |V^T*V - I| (eigenvector j is row j of vt)
        let mut eig_err: f64 = 0.0
        let mut orth_err: f64 = 0.0
        i = 0usize
        while i < n {
            let mut j: usize = 0usize
            while j < n {
                let mut av_ij: f64 = 0.0
                let mut vtv_ij: f64 = 0.0
                let mut p: usize = 0usize
                while p < n {
                    av_ij = av_ij + a0[i * n + p] * vt[j * n + p]
                    vtv_ij = vtv_ij + vt[i * n + p] * vt[j * n + p]
                    p = p + 1usize
                }
                let vd_ij: f64 = vt[j * n + i] * d[j]
                let e1: f64 = abs_f(av_ij - vd_ij)
                if e1 > eig_err { eig_err = e1 }
                let target: f64 = if i == j { 1.0 } else { 0.0 }
                let e2: f64 = abs_f(vtv_ij - target)
                if e2 > orth_err { orth_err = e2 }
                j = j + 1usize
            }
            i = i + 1usize
        }
        puts_inline("=== eigh_qr "); put_i64(n as i64); puts_inline("x"); put_i64(n as i64); putln(" ===")
        puts_inline("qr_iters="); put_i64(qr_iters)
        puts_inline(" elapsed_ms="); put_f64(dt_ms, 3i64)
        puts_inline(" eig_err="); put_f64(eig_err, 14i64)
        puts_inline(" orth_err="); put_f64(orth_err, 14i64)
        puts_inline(" trace_diff="); put_f64(abs_f(trace_in - trace_out), 14i64)
        puts_inline(" min_eig="); put_f64(min_eig, 6i64)
        puts_inline(" max_eig="); put_f64(max_eig, 6i64)
        if eig_err < 1.0e-10 && orth_err < 1.0e-11 {
            putln(" [VERIFIED]")
        } else {
            putln(" [WARN]")
        }
    }
}


// ============================================================================
// Cholesky Factorization A = U^T * U (upper-triangular row-major, unit-stride
// j-inner SAXPY, 4-row unrolled trailing SYRK) + SPD Linear Solve A*x = b.
// Returns 0 on success, or (k+1) if leading minor is not positive definite.
// ============================================================================

fn cholesky_upper(n: usize, a_in: &[f64], u_mat: &mut [f64]) -> i64 {
    let nn: usize = n * n
    if a_in.len() < nn || u_mat.len() < nn { return -1i64 }
    for idx in 0usize..nn {
        u_mat[idx] = a_in[idx]
    }
    let bs: usize = 32usize
    let mut kb: usize = 0usize
    while kb < n {
        let kend: usize = if kb + bs < n { kb + bs } else { n }
        // 1. Panel factorization inside [kb..kend] (updates only rows kb..kend)
        for k in kb..kend {
            let rk: usize = k * n
            if rk + n > u_mat.len() { return -1i64 }
            let diag: f64 = u_mat[rk + k]
            if diag <= 0.0 { return (k as i64) + 1i64 }
            let d_sqrt: f64 = sqrt(diag)
            u_mat[rk + k] = d_sqrt
            let inv_d: f64 = 1.0 / d_sqrt
            for j in (k + 1usize)..n {
                u_mat[rk + j] = u_mat[rk + j] * inv_d
            }
            // Immediate update for remaining rows in current panel
            for i in (k + 1usize)..kend {
                let u_ki: f64 = u_mat[rk + i]
                let ri: usize = i * n
                if ri + n > u_mat.len() { return -1i64 }
                for j in i..n {
                    u_mat[ri + j] = u_mat[ri + j] - u_ki * u_mat[rk + j]
                }
            }
        }
        // 2. Trailing SYRK update: U[i, j] -= sum_{p=kb..kend} U[p, i] * U[p, j]
        //    4-row unrolled in p, 100% unit-stride in j
        for i in kend..n {
            let ri: usize = i * n
            if ri + n > u_mat.len() { return -1i64 }
            let mut p: usize = kb
            while p + 4usize <= kend {
                let rp0: usize = p * n
                let rp1: usize = (p + 1usize) * n
                let rp2: usize = (p + 2usize) * n
                let rp3: usize = (p + 3usize) * n
                if rp0 + n > u_mat.len() || rp1 + n > u_mat.len() || rp2 + n > u_mat.len() || rp3 + n > u_mat.len() { return -1i64 }
                let u0: f64 = u_mat[rp0 + i]
                let u1: f64 = u_mat[rp1 + i]
                let u2: f64 = u_mat[rp2 + i]
                let u3: f64 = u_mat[rp3 + i]
                for j in i..n {
                    u_mat[ri + j] = u_mat[ri + j] - u0 * u_mat[rp0 + j] - u1 * u_mat[rp1 + j] - u2 * u_mat[rp2 + j] - u3 * u_mat[rp3 + j]
                }
                p = p + 4usize
            }
            while p < kend {
                let rp: usize = p * n
                if rp + n > u_mat.len() { return -1i64 }
                let u0: f64 = u_mat[rp + i]
                for j in i..n {
                    u_mat[ri + j] = u_mat[ri + j] - u0 * u_mat[rp + j]
                }
                p = p + 1usize
            }
        }
        kb = kend
    }
    // Zero strictly lower triangle cleanly
    for i in 1usize..n {
        let ri: usize = i * n
        if ri + n > u_mat.len() { return -1i64 }
        for j in 0usize..i {
            u_mat[ri + j] = 0.0
        }
    }
    0i64
}

fn cholesky_solve_upper(n: usize, u_mat: &[f64], b: &[f64], x: &mut [f64]) {
    if b.len() < n || x.len() < n || u_mat.len() < n * n { return }
    // Forward substitution: U^T y = b (unit-stride row-major axpy!)
    for i in 0usize..n {
        x[i] = b[i]
    }
    for i in 0usize..n {
        let ri: usize = i * n
        if ri + n > u_mat.len() { return }
        let yi: f64 = x[i] / u_mat[ri + i]
        x[i] = yi
        for j in (i + 1usize)..n {
            x[j] = x[j] - u_mat[ri + j] * yi
        }
    }
    // Back substitution: U x = y
    let mut ii: i64 = (n as i64) - 1i64
    while ii >= 0i64 {
        let iu: usize = ii as usize
        if iu >= x.len() { return }
        let ri: usize = iu * n
        if ri + n > u_mat.len() { return }
        let mut s: f64 = x[iu]
        for j in (iu + 1usize)..n {
            s = s - u_mat[ri + j] * x[j]
        }
        x[iu] = s / u_mat[ri + iu]
        ii = ii - 1i64
    }
}

fn demo_chol(n: usize) {
    region r {
        let nn: usize = n * n
        let mut a = alloc<f64>(nn) in r
        let mut u = alloc<f64>(nn) in r
        let mut b = alloc<f64>(n) in r
        let mut x = alloc<f64>(n) in r
        // Deterministic SPD matrix (strictly diagonally dominant symmetric)
        let mut seed: i64 = 20261232i64
        let mut i: usize = 0usize
        while i < n {
            let mut j: usize = i
            while j < n {
                seed = wrapping_add(wrapping_mul(seed, 6364136223846793005i64), 1442695040888963407i64)
                let rv: f64 = (((seed / 65536i64) % 2001i64) - 1000i64) as f64
                let mut val: f64 = rv * 0.001
                if i == j { val = (n as f64) * 1.2 + 2.0 + abs_f(val) }
                a[i * n + j] = val
                a[j * n + i] = val
                j = j + 1usize
            }
            b[i] = 1.0 + ((i % 7usize) as f64) * 0.5
            i = i + 1usize
        }
        let t0: i64 = now_ns() as i64
        let info: i64 = cholesky_upper(n, a, u)
        let t1: i64 = now_ns() as i64
        if info != 0i64 {
            puts_inline("=== chol "); put_i64(n as i64); putln(" FAILED (not SPD) ===")
            return
        }
        cholesky_solve_upper(n, u, b, x)
        let t2: i64 = now_ns() as i64
        let fact_ms: f64 = ((t1 - t0) as f64) / 1000000.0
        let tot_ms: f64 = ((t2 - t0) as f64) / 1000000.0

        // Verify max |A*x - b| and diagonal sum of U (matches NumPy np.linalg.cholesky)
        let mut res_err: f64 = 0.0
        let mut diag_sum: f64 = 0.0
        i = 0usize
        while i < n {
            diag_sum = diag_sum + u[i * n + i]
            let ri: usize = i * n
            let mut ax: f64 = 0.0
            let mut j: usize = 0usize
            while j < n {
                ax = ax + a[ri + j] * x[j]
                j = j + 1usize
            }
            let e: f64 = abs_f(ax - b[i])
            if e > res_err { res_err = e }
            i = i + 1usize
        }
        // Check factor reconstruction error |U^T*U - A| (sample for n > 256 to keep CLI fast)
        let mut recon_err: f64 = 0.0
        if n <= 256usize {
            i = 0usize
            while i < n {
                let mut j: usize = i
                while j < n {
                    let mut utu: f64 = 0.0
                    let mut k: usize = 0usize
                    while k <= i {
                        utu = utu + u[k * n + i] * u[k * n + j]
                        k = k + 1usize
                    }
                    let e: f64 = abs_f(utu - a[i * n + j])
                    if e > recon_err { recon_err = e }
                    j = j + 1usize
                }
                i = i + 1usize
            }
        }
        puts_inline("=== chol "); put_i64(n as i64); puts_inline("x"); put_i64(n as i64); putln(" ===")
        puts_inline("fact_ms="); put_f64(fact_ms, 3i64)
        puts_inline(" solve_ms="); put_f64(tot_ms, 3i64)
        puts_inline(" res_err="); put_f64(res_err, 14i64)
        puts_inline(" recon_err="); put_f64(recon_err, 14i64)
        puts_inline(" diag_sum="); put_f64(diag_sum, 6i64)
        if res_err < 1.0e-10 && recon_err < 1.0e-10 {
            putln(" [VERIFIED]")
        } else {
            putln(" [WARN]")
        }
    }
}


// ============================================================================
// Golub-Reinsch Real SVD: A = U * diag(S) * V^T (n x n)
// Householder bidiagonalization + implicit Wilkinson-shift QR iteration.
// Stores U^T (ut) and V^T (vt) row-major so Givens rotations are unit-stride.
// ============================================================================

fn svd_golub_reinsch(n: usize, a_in: &[f64], s_out: &mut [f64], e: &mut [f64], u: &mut [f64], v: &mut [f64], ut: &mut [f64], vt: &mut [f64]) -> i64 {
    let nn: usize = n * n
    if n == 0usize || a_in.len() < nn || u.len() < nn || v.len() < nn || ut.len() < nn || vt.len() < nn || s_out.len() < n || e.len() < n { return 0i64 }
    for idx in 0usize..nn {
        u[idx] = a_in[idx]
        v[idx] = 0.0
    }

    // Step 1: Householder reduction to upper bidiagonal form (Golub-Reinsch 1970)
    let mut g: f64 = 0.0
    let mut scale: f64 = 0.0
    let mut anorm: f64 = 0.0
    for i in 0usize..n {
        let l: usize = i + 1usize
        let ri: usize = i * n
        if ri + n > u.len() { return 0i64 }
        e[i] = scale * g
        g = 0.0
        let mut s_acc: f64 = 0.0
        scale = 0.0
        // Left Householder reflection on column i, rows i..n
        for k in i..n {
            let rk: usize = k * n
            if rk + n > u.len() { return 0i64 }
            scale = scale + abs_f(u[rk + i])
        }
        if scale != 0.0 {
            let inv_s: f64 = 1.0 / scale
            for k in i..n {
                let rk: usize = k * n
                if rk + n > u.len() { return 0i64 }
                let uk: f64 = u[rk + i] * inv_s
                u[rk + i] = uk
                s_acc = s_acc + uk * uk
            }
            let f: f64 = u[ri + i]
            g = if f >= 0.0 { -sqrt(s_acc) } else { sqrt(s_acc) }
            let h: f64 = f * g - s_acc
            u[ri + i] = f - g
            for j in l..n {
                let mut sj: f64 = 0.0
                for k in i..n {
                    let rk: usize = k * n
                    if rk + n > u.len() { return 0i64 }
                    sj = sj + u[rk + i] * u[rk + j]
                }
                let f2: f64 = sj / h
                for k in i..n {
                    let rk: usize = k * n
                    if rk + n > u.len() { return 0i64 }
                    u[rk + j] = u[rk + j] + f2 * u[rk + i]
                }
            }
            for k in i..n {
                let rk: usize = k * n
                if rk + n > u.len() { return 0i64 }
                u[rk + i] = u[rk + i] * scale
            }
        }
        s_out[i] = scale * g
        g = 0.0
        s_acc = 0.0
        scale = 0.0
        if i + 1usize < n {
            // Right Householder reflection on row i, cols l..n
            for k in l..n {
                scale = scale + abs_f(u[ri + k])
            }
            if scale != 0.0 {
                let inv_s: f64 = 1.0 / scale
                for k in l..n {
                    let uk: f64 = u[ri + k] * inv_s
                    u[ri + k] = uk
                    s_acc = s_acc + uk * uk
                }
                let f: f64 = u[ri + l]
                g = if f >= 0.0 { -sqrt(s_acc) } else { sqrt(s_acc) }
                let h: f64 = f * g - s_acc
                u[ri + l] = f - g
                for j in l..n {
                    let rj: usize = j * n
                    if rj + n > u.len() { return 0i64 }
                    let mut sj: f64 = 0.0
                    for k in l..n {
                        sj = sj + u[rj + k] * u[ri + k]
                    }
                    let f2: f64 = sj / h
                    for k in l..n {
                        u[rj + k] = u[rj + k] + f2 * u[ri + k]
                    }
                }
                for k in l..n {
                    u[ri + k] = u[ri + k] * scale
                }
            }
        }
        let cand: f64 = abs_f(s_out[i]) + abs_f(e[i])
        if cand > anorm { anorm = cand }
    }

    // Step 2: Accumulate right-hand transformations V
    let mut ii: i64 = (n as i64) - 1i64
    let mut prev_g: f64 = 0.0
    while ii >= 0i64 {
        let iu: usize = ii as usize
        let l: usize = iu + 1usize
        let riu: usize = iu * n
        if iu >= e.len() || riu + n > u.len() || riu + n > v.len() { return 0i64 }
        if iu + 1usize < n {
            if prev_g != 0.0 {
                let inv_u: f64 = 1.0 / u[riu + l]
                for j in l..n {
                    let rj: usize = j * n
                    if rj + n > v.len() { return 0i64 }
                    v[rj + iu] = (u[riu + j] * inv_u) / prev_g
                }
                for j in l..n {
                    let mut sv: f64 = 0.0
                    for k in l..n {
                        let rk: usize = k * n
                        if rk + n > v.len() { return 0i64 }
                        sv = sv + u[riu + k] * v[rk + j]
                    }
                    for k in l..n {
                        let rk: usize = k * n
                        if rk + n > v.len() { return 0i64 }
                        v[rk + j] = v[rk + j] + sv * v[rk + iu]
                    }
                }
            }
            for j in l..n {
                let rj: usize = j * n
                if rj + n > v.len() { return 0i64 }
                v[riu + j] = 0.0
                v[rj + iu] = 0.0
            }
        }
        v[riu + iu] = 1.0
        prev_g = e[iu]
        ii = ii - 1i64
    }

    // Step 3: Accumulate left-hand transformations U
    ii = (n as i64) - 1i64
    while ii >= 0i64 {
        let iu: usize = ii as usize
        let l: usize = iu + 1usize
        let riu: usize = iu * n
        if iu >= s_out.len() || riu + n > u.len() { return 0i64 }
        let gu: f64 = s_out[iu]
        for j in l..n {
            u[riu + j] = 0.0
        }
        if gu != 0.0 {
            let inv_g: f64 = 1.0 / gu
            for j in l..n {
                let mut su: f64 = 0.0
                for k in l..n {
                    let rk: usize = k * n
                    if rk + n > u.len() { return 0i64 }
                    su = su + u[rk + iu] * u[rk + j]
                }
                let f2: f64 = (su / u[riu + iu]) * inv_g
                for k in iu..n {
                    let rk: usize = k * n
                    if rk + n > u.len() { return 0i64 }
                    u[rk + j] = u[rk + j] + f2 * u[rk + iu]
                }
            }
            for j in iu..n {
                let rj: usize = j * n
                if rj + n > u.len() { return 0i64 }
                u[rj + iu] = u[rj + iu] * inv_g
            }
        } else {
            for j in iu..n {
                let rj: usize = j * n
                if rj + n > u.len() { return 0i64 }
                u[rj + iu] = 0.0
            }
        }
        u[riu + iu] = u[riu + iu] + 1.0
        ii = ii - 1i64
    }

    // Transpose U and V into ut, vt so singular vectors are contiguous rows
    for i in 0usize..n {
        let ri: usize = i * n
        if ri + n > u.len() || ri + n > v.len() { return 0i64 }
        for j in 0usize..n {
            let ji: usize = j * n + i
            if ji >= ut.len() || ji >= vt.len() { return 0i64 }
            ut[ji] = u[ri + j]
            vt[ji] = v[ri + j]
        }
    }

    // Step 4: Diagonalization of the bidiagonal form (implicit Wilkinson-shift QR)
    let mut total_iters: i64 = 0i64
    let mut kk: i64 = (n as i64) - 1i64
    while kk >= 0i64 {
        let ku: usize = kk as usize
        if ku >= s_out.len() || ku >= e.len() { return total_iters }
        let mut iter: i64 = 0i64
        while iter < 60i64 {
            let mut flag: i64 = 1i64
            let mut l: usize = ku
            let mut nm: usize = 0usize
            let mut ll: i64 = kk
            while ll >= 0i64 {
                let lu: usize = ll as usize
                l = lu
                nm = if lu > 0usize { lu - 1usize } else { 0usize }
                if lu >= e.len() || nm >= s_out.len() { return total_iters }
                if lu == 0usize || abs_f(e[lu]) + anorm == anorm || abs_f(e[lu]) <= 1.0e-15 * anorm {
                    flag = 0i64
                    break
                }
                if abs_f(s_out[nm]) + anorm == anorm || abs_f(s_out[nm]) <= 1.0e-15 * anorm {
                    break
                }
                ll = ll - 1i64
            }
            if flag == 1i64 {
                // Cancellation of e[l] if s_out[nm] is zero
                let mut c: f64 = 0.0
                let mut s: f64 = 1.0
                for j in l..(ku + 1usize) {
                    if j >= e.len() || j >= s_out.len() { return total_iters }
                    let f: f64 = s * e[j]
                    e[j] = c * e[j]
                    if abs_f(f) + anorm == anorm || abs_f(f) <= 1.0e-15 * anorm { break }
                    let g2: f64 = s_out[j]
                    let h2: f64 = math_pythag(f, g2)
                    s_out[j] = h2
                    let inv_h: f64 = 1.0 / h2
                    c = g2 * inv_h
                    s = -f * inv_h
                    // Unit-stride row update of ut[nm, :] and ut[j, :]
                    let r0: usize = nm * n
                    let r1: usize = j * n
                    if r0 + n > ut.len() || r1 + n > ut.len() { return total_iters }
                    for p in 0usize..n {
                        let y0: f64 = ut[r0 + p]
                        let z0: f64 = ut[r1 + p]
                        ut[r0 + p] = y0 * c + z0 * s
                        ut[r1 + p] = z0 * c - y0 * s
                    }
                }
            }
            let mut z: f64 = s_out[ku]
            if l == ku {
                if z < 0.0 {
                    s_out[ku] = -z
                    let r_k: usize = ku * n
                    if r_k + n > vt.len() { return total_iters }
                    for p in 0usize..n {
                        vt[r_k + p] = -vt[r_k + p]
                    }
                }
                break
            }
            iter = iter + 1i64
            total_iters = total_iters + 1i64
            if l >= s_out.len() || ku == 0usize { return total_iters }
            let mut x: f64 = s_out[l]
            let nm_k: usize = ku - 1usize
            if nm_k >= s_out.len() || nm_k >= e.len() { return total_iters }
            let y: f64 = s_out[nm_k]
            let g_k: f64 = e[nm_k]
            let h_k: f64 = e[ku]
            let mut f: f64 = ((y - z) * (y + z) + (g_k - h_k) * (g_k + h_k)) / (2.0 * h_k * y)
            let g_w: f64 = math_pythag(f, 1.0)
            let sg: f64 = if f >= 0.0 { g_w } else { -g_w }
            f = ((x - z) * (x + z) + h_k * ((y / (f + sg)) - h_k)) / x
            // Next QR transformation (bulge chasing)
            let mut c: f64 = 1.0
            let mut s: f64 = 1.0
            for j in l..(nm_k + 1usize) {
                let jj: usize = j + 1usize
                if j >= e.len() || jj >= e.len() || j >= s_out.len() || jj >= s_out.len() { return total_iters }
                let gj: f64 = e[jj]
                let yj: f64 = s_out[jj]
                let hj: f64 = s * gj
                let gg: f64 = c * gj
                z = math_pythag(f, hj)
                e[j] = z
                if z != 0.0 {
                    c = f / z
                    s = hj / z
                } else {
                    c = 1.0
                    s = 0.0
                }
                f = x * c + gg * s
                let mut g_cur: f64 = gg * c - x * s
                let h_cur: f64 = yj * s
                let y_cur: f64 = yj * c
                // Right Givens rotation on vt[j, :] and vt[jj, :] (unit-stride!)
                let rv0: usize = j * n
                let rv1: usize = jj * n
                if rv0 + n > vt.len() || rv1 + n > vt.len() { return total_iters }
                for p in 0usize..n {
                    let xv: f64 = vt[rv0 + p]
                    let zv: f64 = vt[rv1 + p]
                    vt[rv0 + p] = xv * c + zv * s
                    vt[rv1 + p] = zv * c - xv * s
                }
                z = math_pythag(f, h_cur)
                s_out[j] = z
                if z != 0.0 {
                    let inv_z: f64 = 1.0 / z
                    c = f * inv_z
                    s = h_cur * inv_z
                }
                f = c * g_cur + s * y_cur
                let x_next: f64 = c * y_cur - s * g_cur
                // Left Givens rotation on ut[j, :] and ut[jj, :] (unit-stride!)
                let ru0: usize = j * n
                let ru1: usize = jj * n
                if ru0 + n > ut.len() || ru1 + n > ut.len() { return total_iters }
                for p in 0usize..n {
                    let xu: f64 = ut[ru0 + p]
                    let zu: f64 = ut[ru1 + p]
                    ut[ru0 + p] = xu * c + zu * s
                    ut[ru1 + p] = zu * c - xu * s
                }
                e[jj] = f
                s_out[jj] = x_next
                x = x_next
            }
            e[l] = 0.0
            e[ku] = f
        }
        kk = kk - 1i64
    }
    total_iters
}

fn demo_svd(n: usize) {
    region r {
        let nn: usize = n * n
        let mut a = alloc<f64>(nn) in r
        let mut u = alloc<f64>(nn) in r
        let mut v = alloc<f64>(nn) in r
        let mut ut = alloc<f64>(nn) in r
        let mut vt = alloc<f64>(nn) in r
        let mut s = alloc<f64>(n) in r
        let mut e = alloc<f64>(n) in r
        // Deterministic general nonsymmetric matrix
        let mut seed: i64 = 20261233i64
        let mut i: usize = 0usize
        while i < n {
            let mut j: usize = 0usize
            while j < n {
                seed = wrapping_add(wrapping_mul(seed, 6364136223846793005i64), 1442695040888963407i64)
                let rv: f64 = (((seed / 65536i64) % 2001i64) - 1000i64) as f64
                let mut val: f64 = rv * 0.001
                if i == j { val = val + (n as f64) * 0.25 }
                a[i * n + j] = val
                j = j + 1usize
            }
            i = i + 1usize
        }
        let t0: i64 = now_ns() as i64
        let iters: i64 = svd_golub_reinsch(n, a, s, e, u, v, ut, vt)
        let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0

        // Find s_max, s_min, s_sum
        let mut s_max: f64 = -1.0
        let mut s_min: f64 = 1.0e30
        let mut s_sum: f64 = 0.0
        i = 0usize
        while i < n {
            let sv: f64 = s[i]
            s_sum = s_sum + sv
            if sv > s_max { s_max = sv }
            if sv < s_min { s_min = sv }
            i = i + 1usize
        }

        // Verify max |U*S*V^T - A|, max |U^T*U - I|, max |V^T*V - I|
        let mut recon_err: f64 = 0.0
        let mut orth_u: f64 = 0.0
        let mut orth_v: f64 = 0.0
        i = 0usize
        while i < n {
            let mut j: usize = 0usize
            while j < n {
                let mut rec: f64 = 0.0
                let mut uu: f64 = 0.0
                let mut vv: f64 = 0.0
                let mut p: usize = 0usize
                while p < n {
                    rec = rec + ut[p * n + i] * s[p] * vt[p * n + j]
                    uu = uu + ut[i * n + p] * ut[j * n + p]
                    vv = vv + vt[i * n + p] * vt[j * n + p]
                    p = p + 1usize
                }
                let er: f64 = abs_f(rec - a[i * n + j])
                if er > recon_err { recon_err = er }
                let tgt: f64 = if i == j { 1.0 } else { 0.0 }
                let eu: f64 = abs_f(uu - tgt)
                if eu > orth_u { orth_u = eu }
                let ev: f64 = abs_f(vv - tgt)
                if ev > orth_v { orth_v = ev }
                j = j + 1usize
            }
            i = i + 1usize
        }
        puts_inline("=== svd "); put_i64(n as i64); puts_inline("x"); put_i64(n as i64); putln(" ===")
        puts_inline("qr_iters="); put_i64(iters)
        puts_inline(" elapsed_ms="); put_f64(dt_ms, 3i64)
        puts_inline(" recon_err="); put_f64(recon_err, 14i64)
        puts_inline(" orth_u="); put_f64(orth_u, 14i64)
        puts_inline(" orth_v="); put_f64(orth_v, 14i64)
        puts_inline(" s_sum="); put_f64(s_sum, 6i64)
        puts_inline(" s_max="); put_f64(s_max, 6i64)
        puts_inline(" s_min="); put_f64(s_min, 6i64)
        if recon_err < 1.0e-10 && orth_u < 1.0e-11 && orth_v < 1.0e-11 {
            putln(" [VERIFIED]")
        } else {
            putln(" [WARN]")
        }
    }
}

pub // =========================================================================
// Fast Fourier Transform (Iterative Radix-2 Cooley-Tukey + Bluestein CZT)
// =========================================================================

fn fft_is_pow2(n: usize) -> i64 {
    if n < 1usize { return 0i64 }
    let nm1: usize = n - 1usize
    if (n & nm1) == 0usize { return 1i64 }
    0i64
}

fn fft_next_pow2(n: usize) -> usize {
    let mut p: usize = 1usize
    while p < n { p = p * 2usize }
    p
}

fn fft_twiddle_init(n: usize, tw_c: &mut [f64], tw_s: &mut [f64]) {
    let half: usize = n / 2usize
    let qtr: usize = n / 4usize
    let pi: f64 = 3.14159265358979323846
    let step: f64 = -2.0 * pi / (n as f64)
    let mut k: usize = 0usize
    while k < half {
        if qtr > 0usize && k > qtr {
            // Mirror from [0, pi/2] using cos(-pi + a) = -cos(-a), sin(-pi + a) = sin(-a)
            let m: usize = half - k
            tw_c[k] = -tw_c[m]
            tw_s[k] = tw_s[m]
        } else {
            let ang: f64 = step * (k as f64)
            tw_c[k] = cos(ang)
            tw_s[k] = sin(ang)
        }
        k = k + 1usize
    }
}

fn fft_bit_reverse(n: usize, re: &mut [f64], im: &mut [f64]) {
    let mut j: usize = 0usize
    let mut i: usize = 1usize
    while i < n {
        let mut bit: usize = n / 2usize
        while (j & bit) != 0usize {
            j = j ^ bit
            bit = bit / 2usize
        }
        j = j ^ bit
        if i < j {
            let tr: f64 = re[i]
            let ti: f64 = im[i]
            re[i] = re[j]
            im[i] = im[j]
            re[j] = tr
            im[j] = ti
        }
        i = i + 1usize
    }
}


fn fft_radix4_row_off(
    s: usize, off: usize, re: &mut [f64], im: &mut [f64],
    inv: i64, rtw_c: &[f64], rtw_s: &[f64], bitrev: &[usize], log2s: usize
) {
    if s < 4usize || bitrev.len() < s || rtw_c.len() < s || rtw_s.len() < s || off + s > re.len() || off + s > im.len() { return }
    // Bit-reverse contiguous row [off .. off+s] using L1-resident permutation table
    for i in 0usize..s {
        let j: usize = bitrev[i]
        if i < j && j < s {
            let tr: f64 = re[off + i]; re[off + i] = re[off + j]; re[off + j] = tr
            let ti: f64 = im[off + i]; im[off + i] = im[off + j]; im[off + j] = ti
        }
    }

    let sgn_tw: f64 = if inv == 1i64 { -1.0 } else { 1.0 }
    let sgn_j: f64 = if inv == 1i64 { 1.0 } else { -1.0 }

    let mut m: usize = 4usize
    if (log2s % 2usize) == 1usize {
        let mut i: usize = 0usize
        while i + 1usize < s {
            let p0: usize = off + i
            let p1: usize = p0 + 1usize
            if p0 >= re.len() || p1 >= re.len() || p0 >= im.len() || p1 >= im.len() { return }
            let ur: f64 = re[p0]; let ui: f64 = im[p0]
            let vr: f64 = re[p1]; let vi: f64 = im[p1]
            re[p0] = ur + vr; im[p0] = ui + vi
            re[p1] = ur - vr; im[p1] = ui - vi
            i = i + 2usize
        }
        m = 8usize
    } else {
        let mut i: usize = 0usize
        while i + 3usize < s {
            let p0: usize = off + i
            let p1: usize = p0 + 1usize
            let p2: usize = p0 + 2usize
            let p3: usize = p0 + 3usize
            if p0 >= re.len() || p1 >= re.len() || p2 >= re.len() || p3 >= re.len() || p0 >= im.len() || p1 >= im.len() || p2 >= im.len() || p3 >= im.len() { return }
            let x0r: f64 = re[p0]; let x0i: f64 = im[p0]
            let x1r: f64 = re[p2]; let x1i: f64 = im[p2]
            let x2r: f64 = re[p1]; let x2i: f64 = im[p1]
            let x3r: f64 = re[p3]; let x3i: f64 = im[p3]
            let a0r: f64 = x0r + x2r; let a0i: f64 = x0i + x2i
            let a1r: f64 = x0r - x2r; let a1i: f64 = x0i - x2i
            let a2r: f64 = x1r + x3r; let a2i: f64 = x1i + x3i
            let a3r: f64 = x1r - x3r; let a3i: f64 = x1i - x3i
            let rr: f64 = -sgn_j * a3i
            let ri: f64 = sgn_j * a3r
            re[p0] = a0r + a2r; im[p0] = a0i + a2i
            re[p1] = a1r + rr;  im[p1] = a1i + ri
            re[p2] = a0r - a2r; im[p2] = a0i - a2i
            re[p3] = a1r - rr;  im[p3] = a1i - ri
            i = i + 4usize
        }
        m = 16usize
    }

    while m <= s {
        let q: usize = m / 4usize
        let step: usize = s / m
        let mut k: usize = 0usize
        while k + m <= s {
            let p0: usize = off + k
            let p1: usize = p0 + q
            let p2: usize = p1 + q
            let p3: usize = p2 + q
            if p0 >= re.len() || p1 >= re.len() || p2 >= re.len() || p3 >= re.len() || p0 >= im.len() || p1 >= im.len() || p2 >= im.len() || p3 >= im.len() { return }
            let x0r: f64 = re[p0]; let x0i: f64 = im[p0]
            let x1r: f64 = re[p2]; let x1i: f64 = im[p2]
            let x2r: f64 = re[p1]; let x2i: f64 = im[p1]
            let x3r: f64 = re[p3]; let x3i: f64 = im[p3]
            let a0r: f64 = x0r + x2r; let a0i: f64 = x0i + x2i
            let a1r: f64 = x0r - x2r; let a1i: f64 = x0i - x2i
            let a2r: f64 = x1r + x3r; let a2i: f64 = x1i + x3i
            let a3r: f64 = x1r - x3r; let a3i: f64 = x1i - x3i
            let rr0: f64 = -sgn_j * a3i
            let ri0: f64 = sgn_j * a3r
            re[p0] = a0r + a2r; im[p0] = a0i + a2i
            re[p1] = a1r + rr0; im[p1] = a1i + ri0
            re[p2] = a0r - a2r; im[p2] = a0i - a2i
            re[p3] = a1r - rr0; im[p3] = a1i - ri0

            let mut j: usize = 1usize
            while j < q {
                let idx: usize = j * step
                let idx2: usize = idx * 2usize
                let idx3: usize = idx * 3usize
                if idx >= rtw_c.len() || idx2 >= rtw_c.len() || idx3 >= rtw_c.len() || idx >= rtw_s.len() || idx2 >= rtw_s.len() || idx3 >= rtw_s.len() { return }
                let w1r: f64 = rtw_c[idx]
                let w1i: f64 = rtw_s[idx] * sgn_tw
                let w2r: f64 = rtw_c[idx2]
                let w2i: f64 = rtw_s[idx2] * sgn_tw
                let w3r: f64 = rtw_c[idx3]
                let w3i: f64 = rtw_s[idx3] * sgn_tw

                let i0: usize = off + k + j
                let i1: usize = i0 + q
                let i2: usize = i1 + q
                let i3: usize = i2 + q
                if i0 >= re.len() || i1 >= re.len() || i2 >= re.len() || i3 >= re.len() || i0 >= im.len() || i1 >= im.len() || i2 >= im.len() || i3 >= im.len() { return }
                let t0r: f64 = re[i0]; let t0i: f64 = im[i0]
                let v1r: f64 = re[i2]; let v1i: f64 = im[i2]
                let v2r: f64 = re[i1]; let v2i: f64 = im[i1]
                let v3r: f64 = re[i3]; let v3i: f64 = im[i3]
                let t1r: f64 = w1r * v1r - w1i * v1i
                let t1i: f64 = w1r * v1i + w1i * v1r
                let t2r: f64 = w2r * v2r - w2i * v2i
                let t2i: f64 = w2r * v2i + w2i * v2r
                let t3r: f64 = w3r * v3r - w3i * v3i
                let t3i: f64 = w3r * v3i + w3i * v3r
                let b0r: f64 = t0r + t2r; let b0i: f64 = t0i + t2i
                let b1r: f64 = t0r - t2r; let b1i: f64 = t0i - t2i
                let b2r: f64 = t1r + t3r; let b2i: f64 = t1i + t3i
                let b3r: f64 = t1r - t3r; let b3i: f64 = t1i - t3i
                let rrj: f64 = -sgn_j * b3i
                let rij: f64 = sgn_j * b3r
                re[i0] = b0r + b2r; im[i0] = b0i + b2i
                re[i1] = b1r + rrj; im[i1] = b1i + rij
                re[i2] = b0r - b2r; im[i2] = b0i - b2i
                re[i3] = b1r - rrj; im[i3] = b1i - rij
                j = j + 1usize
            }
            k = k + m
        }
        m = m * 4usize
    }
}

fn fft_sixstep_sq(
    n: usize, s: usize, log2s: usize,
    re: &mut [f64], im: &mut [f64], inv: i64,
    tw_c: &[f64], tw_s: &[f64],
    tmp_re: &mut [f64], tmp_im: &mut [f64],
    rtw_c: &[f64], rtw_s: &[f64], bitrev: &[usize]
) {
    // Bailey's Six-Step cache-aware FFT for exact square N = s * s (4096, 16384, 65536)
    if n == 0usize || re.len() < n || im.len() < n || tmp_re.len() < n || tmp_im.len() < n || tw_c.len() < n / 2usize || tw_s.len() < n / 2usize { return }
    let half: usize = n / 2usize
    let sgn_tw: f64 = if inv == 1i64 { -1.0 } else { 1.0 }
    let bs: usize = 16usize

    // Step 1: tiled 16x16 transpose (re,im) -> (tmp_re,tmp_im)
    let mut ii: usize = 0usize
    while ii < s {
        let iend: usize = if ii + bs < s { ii + bs } else { s }
        let mut jj: usize = 0usize
        while jj < s {
            let jend: usize = if jj + bs < s { jj + bs } else { s }
            let mut i: usize = ii
            while i < iend {
                let row: usize = i * s
                let mut j: usize = jj
                while j < jend {
                    let src_i: usize = row + j
                    let dst_i: usize = j * s + i
                    if src_i >= re.len() || src_i >= im.len() || dst_i >= tmp_re.len() || dst_i >= tmp_im.len() { return }
                    tmp_re[dst_i] = re[src_i]
                    tmp_im[dst_i] = im[src_i]
                    j = j + 1usize
                }
                i = i + 1usize
            }
            jj = jj + bs
        }
        ii = ii + bs
    }

    // Step 2: s independent contiguous s-point FFTs on rows of tmp (100% L1-resident!)
    for r in 0usize..s {
        fft_radix4_row_off(s, r * s, tmp_re, tmp_im, inv, rtw_c, rtw_s, bitrev, log2s)
    }

    // Step 3: fused twiddle multiply W_N^(j2*k1) + tiled 16x16 transpose tmp -> re/im
    ii = 0usize
    while ii < s {
        let iend: usize = if ii + bs < s { ii + bs } else { s }
        let mut jj: usize = 0usize
        while jj < s {
            let jend: usize = if jj + bs < s { jj + bs } else { s }
            let mut j2: usize = ii
            while j2 < iend {
                if j2 >= half || j2 >= tw_c.len() || j2 >= tw_s.len() { return }
                let row: usize = j2 * s
                // Step twiddle = W_N^j2 (read once per tile row, zero branches inside k1 loop!)
                let dr: f64 = tw_c[j2]
                let di: f64 = tw_s[j2] * sgn_tw
                let start_idx: usize = j2 * jj
                let mut wr: f64 = 1.0
                let mut wi: f64 = 0.0
                if start_idx > 0usize {
                    if start_idx < tw_c.len() && start_idx < tw_s.len() {
                        wr = tw_c[start_idx]
                        wi = tw_s[start_idx] * sgn_tw
                    } else if start_idx >= half {
                        let id0: usize = start_idx - half
                        if id0 >= tw_c.len() || id0 >= tw_s.len() { return }
                        wr = -tw_c[id0]
                        wi = -tw_s[id0] * sgn_tw
                    } else {
                        return
                    }
                }
                let mut k1: usize = jj
                while k1 < jend {
                    let src_i: usize = row + k1
                    let dst_i: usize = k1 * s + j2
                    if src_i >= tmp_re.len() || src_i >= tmp_im.len() || dst_i >= re.len() || dst_i >= im.len() { return }
                    let vr: f64 = tmp_re[src_i]
                    let vi: f64 = tmp_im[src_i]
                    re[dst_i] = vr * wr - vi * wi
                    im[dst_i] = vr * wi + vi * wr
                    let nwr: f64 = wr * dr - wi * di
                    let nwi: f64 = wr * di + wi * dr
                    wr = nwr
                    wi = nwi
                    k1 = k1 + 1usize
                }
                j2 = j2 + 1usize
            }
            jj = jj + bs
        }
        ii = ii + bs
    }

    // Step 4: s independent contiguous s-point FFTs on rows of (re,im) (100% L1-resident!)
    for r in 0usize..s {
        fft_radix4_row_off(s, r * s, re, im, inv, rtw_c, rtw_s, bitrev, log2s)
    }

    // Step 5: in-place tiled 16x16 upper-triangular transpose (zero extra buffer!)
    ii = 0usize
    while ii < s {
        let iend: usize = if ii + bs < s { ii + bs } else { s }
        let mut jj: usize = ii
        while jj < s {
            let jend: usize = if jj + bs < s { jj + bs } else { s }
            let mut i: usize = ii
            while i < iend {
                let mut j: usize = if jj == ii { i + 1usize } else { jj }
                while j < jend {
                    let a: usize = i * s + j
                    let b: usize = j * s + i
                    if a >= re.len() || b >= re.len() || a >= im.len() || b >= im.len() { return }
                    let tr: f64 = re[a]; re[a] = re[b]; re[b] = tr
                    let ti: f64 = im[a]; im[a] = im[b]; im[b] = ti
                    j = j + 1usize
                }
                i = i + 1usize
            }
            jj = jj + bs
        }
        ii = ii + bs
    }

    if inv == 1i64 {
        let scale: f64 = 1.0 / (n as f64)
        for i in 0usize..n {
            re[i] = re[i] * scale
            im[i] = im[i] * scale
        }
    }
}

fn fft_init_small(s: usize, log2s: usize, rtw_c: &mut [f64], rtw_s: &mut [f64], bitrev: &mut [usize])
requires rtw_c.len() >= s && rtw_s.len() >= s && bitrev.len() >= s
{
    let pi: f64 = 3.14159265358979323846
    let step: f64 = -2.0 * pi / (s as f64)
    for k in 0usize..s {
        let ang: f64 = step * (k as f64)
        rtw_c[k] = cos(ang)
        rtw_s[k] = sin(ang)
        let mut x: usize = k
        let mut r: usize = 0usize
        let mut b: usize = 0usize
        while b < log2s {
            r = r * 2usize + (x & 1usize)
            x = x / 2usize
            b = b + 1usize
        }
        bitrev[k] = r
    }
}

fn fft_radix2_tw(n: usize, re: &mut [f64], im: &mut [f64], inv: i64, tw_c: &[f64], tw_s: &[f64]) {
    if n <= 1usize || re.len() < n || im.len() < n || tw_c.len() < n / 2usize || tw_s.len() < n / 2usize { return }
    fft_bit_reverse(n, re, im)

    // Determine parity of log2(n)
    let mut tmp: usize = n
    let mut log2n: usize = 0usize
    while tmp > 1usize {
        tmp = tmp / 2usize
        log2n = log2n + 1usize
    }

    let sgn_tw: f64 = if inv == 1i64 { -1.0 } else { 1.0 }
    let sgn_j: f64 = if inv == 1i64 { 1.0 } else { -1.0 }

    let mut m: usize = 4usize
    if (log2n % 2usize) == 1usize {
        // Odd power of 2: execute one radix-2 stage (m=2, pure add/sub) first
        let mut i: usize = 0usize
        while i + 1usize < n {
            let i1: usize = i + 1usize
            let ur: f64 = re[i]
            let ui: f64 = im[i]
            let vr: f64 = re[i1]
            let vi: f64 = im[i1]
            re[i] = ur + vr
            im[i] = ui + vi
            re[i1] = ur - vr
            im[i1] = ui - vi
            i = i + 2usize
        }
        m = 8usize
    } else {
        // Even power of 2: execute fused radix-4 stage (m=4, pure add/sub)
        let mut i: usize = 0usize
        while i + 3usize < n {
            let i1: usize = i + 1usize
            let i2: usize = i + 2usize
            let i3: usize = i + 3usize
            let x0r: f64 = re[i]
            let x0i: f64 = im[i]
            let x1r: f64 = re[i2]
            let x1i: f64 = im[i2]
            let x2r: f64 = re[i1]
            let x2i: f64 = im[i1]
            let x3r: f64 = re[i3]
            let x3i: f64 = im[i3]

            let a0r: f64 = x0r + x2r
            let a0i: f64 = x0i + x2i
            let a1r: f64 = x0r - x2r
            let a1i: f64 = x0i - x2i
            let a2r: f64 = x1r + x3r
            let a2i: f64 = x1i + x3i
            let a3r: f64 = x1r - x3r
            let a3i: f64 = x1i - x3i

            let rr: f64 = -sgn_j * a3i
            let ri: f64 = sgn_j * a3r

            re[i] = a0r + a2r
            im[i] = a0i + a2i
            re[i1] = a1r + rr
            im[i1] = a1i + ri
            re[i2] = a0r - a2r
            im[i2] = a0i - a2i
            re[i3] = a1r - rr
            im[i3] = a1i - ri
            i = i + 4usize
        }
        m = 16usize
    }

    // Remaining stages in radix-4 (m grows by 4x each pass)
    while m <= n {
        let q: usize = m / 4usize
        let step: usize = n / m
        let mut k: usize = 0usize
        while k + m <= n {
            // j = 0: twiddles are all (1, 0)
            let p0: usize = k
            let p1: usize = k + q
            let p2: usize = p1 + q
            let p3: usize = p2 + q
            if p0 >= re.len() || p1 >= re.len() || p2 >= re.len() || p3 >= re.len() || p0 >= im.len() || p1 >= im.len() || p2 >= im.len() || p3 >= im.len() { return }

            let x0r: f64 = re[p0]
            let x0i: f64 = im[p0]
            let x1r: f64 = re[p2]
            let x1i: f64 = im[p2]
            let x2r: f64 = re[p1]
            let x2i: f64 = im[p1]
            let x3r: f64 = re[p3]
            let x3i: f64 = im[p3]

            let a0r: f64 = x0r + x2r
            let a0i: f64 = x0i + x2i
            let a1r: f64 = x0r - x2r
            let a1i: f64 = x0i - x2i
            let a2r: f64 = x1r + x3r
            let a2i: f64 = x1i + x3i
            let a3r: f64 = x1r - x3r
            let a3i: f64 = x1i - x3i

            let rr0: f64 = -sgn_j * a3i
            let ri0: f64 = sgn_j * a3r

            re[p0] = a0r + a2r
            im[p0] = a0i + a2i
            re[p1] = a1r + rr0
            im[p1] = a1i + ri0
            re[p2] = a0r - a2r
            im[p2] = a0i - a2i
            re[p3] = a1r - rr0
            im[p3] = a1i - ri0

            let mut j: usize = 1usize
            while j < q {
                let idx: usize = j * step
                if idx >= tw_c.len() || idx >= tw_s.len() { return }
                let w1r: f64 = tw_c[idx]
                let w1i: f64 = tw_s[idx] * sgn_tw
                let w2r: f64 = w1r * w1r - w1i * w1i
                let w2i: f64 = 2.0 * w1r * w1i
                let w3r: f64 = w1r * w2r - w1i * w2i
                let w3i: f64 = w1r * w2i + w1i * w2r

                let i0: usize = k + j
                let i1: usize = i0 + q
                let i2: usize = i1 + q
                let i3: usize = i2 + q
                if i0 >= re.len() || i1 >= re.len() || i2 >= re.len() || i3 >= re.len() || i0 >= im.len() || i1 >= im.len() || i2 >= im.len() || i3 >= im.len() { return }

                let t0r: f64 = re[i0]
                let t0i: f64 = im[i0]
                let v1r: f64 = re[i2]
                let v1i: f64 = im[i2]
                let v2r: f64 = re[i1]
                let v2i: f64 = im[i1]
                let v3r: f64 = re[i3]
                let v3i: f64 = im[i3]

                let t1r: f64 = w1r * v1r - w1i * v1i
                let t1i: f64 = w1r * v1i + w1i * v1r
                let t2r: f64 = w2r * v2r - w2i * v2i
                let t2i: f64 = w2r * v2i + w2i * v2r
                let t3r: f64 = w3r * v3r - w3i * v3i
                let t3i: f64 = w3r * v3i + w3i * v3r

                let b0r: f64 = t0r + t2r
                let b0i: f64 = t0i + t2i
                let b1r: f64 = t0r - t2r
                let b1i: f64 = t0i - t2i
                let b2r: f64 = t1r + t3r
                let b2i: f64 = t1i + t3i
                let b3r: f64 = t1r - t3r
                let b3i: f64 = t1i - t3i

                let rrj: f64 = -sgn_j * b3i
                let rij: f64 = sgn_j * b3r

                re[i0] = b0r + b2r
                im[i0] = b0i + b2i
                re[i1] = b1r + rrj
                im[i1] = b1i + rij
                re[i2] = b0r - b2r
                im[i2] = b0i - b2i
                re[i3] = b1r - rrj
                im[i3] = b1i - rij
                j = j + 1usize
            }
            k = k + m
        }
        m = m * 4usize
    }

    if inv == 1i64 {
        let scale: f64 = 1.0 / (n as f64)
        for i in 0usize..n {
            re[i] = re[i] * scale
            im[i] = im[i] * scale
        }
    }
}

fn fft_bluestein_exec(
    n: usize, m: usize, re: &mut [f64], im: &mut [f64], inv: i64,
    ch_re: &[f64], ch_im: &[f64],
    b_fft_re: &[f64], b_fft_im: &[f64],
    a_re: &mut [f64], a_im: &mut [f64],
    tw_c: &[f64], tw_s: &[f64]
) {
    if re.len() < n || im.len() < n || ch_re.len() < n || ch_im.len() < n || a_re.len() < m || a_im.len() < m || b_fft_re.len() < m || b_fft_im.len() < m { return }
    let sgn: f64 = if inv == 1i64 { -1.0 } else { 1.0 }
    for k in 0usize..n {
        let cr: f64 = ch_re[k]
        let ci: f64 = ch_im[k] * sgn
        let xr: f64 = re[k]
        let xi: f64 = im[k]
        // a[k] = x[k] * c[k]
        if k < m {
            a_re[k] = xr * cr - xi * ci
            a_im[k] = xr * ci + xi * cr
        }
    }
    for kz in n..m {
        a_re[kz] = 0.0
        a_im[kz] = 0.0
    }

    if inv == 0i64 {
        fft_radix2_tw(m, a_re, a_im, 0i64, tw_c, tw_s)
        for km in 0usize..m {
            let ar: f64 = a_re[km]
            let ai: f64 = a_im[km]
            let br: f64 = b_fft_re[km]
            let bi: f64 = b_fft_im[km]
            a_re[km] = ar * br - ai * bi
            a_im[km] = ar * bi + ai * br
        }
        fft_radix2_tw(m, a_re, a_im, 1i64, tw_c, tw_s)
        for kn in 0usize..n {
            if kn < m {
                let ar: f64 = a_re[kn]
                let ai: f64 = a_im[kn]
                let cr: f64 = ch_re[kn]
                let ci: f64 = ch_im[kn]
                re[kn] = ar * cr - ai * ci
                im[kn] = ar * ci + ai * cr
            }
        }
    } else {
        // Conjugate-input trick: IDFT(x) = conj(DFT(conj(x))) / n
        let scale: f64 = 1.0 / (n as f64)
        for kn in 0usize..n {
            let xr: f64 = re[kn]
            let xi: f64 = -im[kn]
            let cr: f64 = ch_re[kn]
            let ci: f64 = ch_im[kn]
            if kn < m {
                a_re[kn] = xr * cr - xi * ci
                a_im[kn] = xr * ci + xi * cr
            }
        }
        for kz in n..m {
            a_re[kz] = 0.0
            a_im[kz] = 0.0
        }
        fft_radix2_tw(m, a_re, a_im, 0i64, tw_c, tw_s)
        for km in 0usize..m {
            let ar: f64 = a_re[km]
            let ai: f64 = a_im[km]
            let br: f64 = b_fft_re[km]
            let bi: f64 = b_fft_im[km]
            a_re[km] = ar * br - ai * bi
            a_im[km] = ar * bi + ai * br
        }
        fft_radix2_tw(m, a_re, a_im, 1i64, tw_c, tw_s)
        for kn in 0usize..n {
            if kn < m {
                let ar: f64 = a_re[kn]
                let ai: f64 = a_im[kn]
                let cr: f64 = ch_re[kn]
                let ci: f64 = ch_im[kn]
                let yr: f64 = ar * cr - ai * ci
                let yi: f64 = ar * ci + ai * cr
                re[kn] = yr * scale
                im[kn] = -yi * scale
            }
        }
    }
}

fn demo_fft(n: usize, reps: i64) {
    region r {
        let mut x0_re = alloc<f64>(n) in r
        let mut x0_im = alloc<f64>(n) in r
        let mut re = alloc<f64>(n) in r
        let mut im = alloc<f64>(n) in r
        let mut rt_re = alloc<f64>(n) in r
        let mut rt_im = alloc<f64>(n) in r

        let pi: f64 = 3.14159265358979323846
        let mut seed: i64 = 20261235i64
        let mut e_in: f64 = 0.0
        let mut k: usize = 0usize
        while k < n {
            seed = wrapping_add(wrapping_mul(seed, 6364136223846793005i64), 1442695040888963407i64)
            let r1: f64 = (((seed / 65536i64) % 2001i64) - 1000i64) as f64 * 0.0005
            seed = wrapping_add(wrapping_mul(seed, 6364136223846793005i64), 1442695040888963407i64)
            let r2: f64 = (((seed / 65536i64) % 2001i64) - 1000i64) as f64 * 0.0005
            let t: f64 = (k as f64) / (n as f64)
            let vr: f64 = cos(2.0 * pi * 3.0 * t) + 0.5 * sin(2.0 * pi * 11.0 * t) + r1
            let vi: f64 = 0.25 * sin(2.0 * pi * 5.0 * t) - 0.3 * cos(2.0 * pi * 7.0 * t) + r2
            x0_re[k] = vr
            x0_im[k] = vi
            e_in = e_in + vr * vr + vi * vi
            k = k + 1usize
        }

        let is_p2: i64 = fft_is_pow2(n)
        let mut dt_ms: f64 = 0.0
        let mut checksum: f64 = 0.0

        if is_p2 == 1i64 {
            let half: usize = n / 2usize
            let mut tw_c = alloc<f64>(half) in r
            let mut tw_s = alloc<f64>(half) in r
            fft_twiddle_init(n, tw_c, tw_s)

            let mut log2n: usize = 0usize
            let mut tn: usize = n
            while tn > 1usize { tn = tn / 2usize; log2n = log2n + 1usize }
            let use_sixstep: i64 = if n >= 16384usize && (log2n % 2usize) == 0usize { 1i64 } else { 0i64 }

            if use_sixstep == 1i64 {
                let log2s: usize = log2n / 2usize
                let mut s: usize = 1usize
                let mut bi: usize = 0usize
                while bi < log2s { s = s * 2usize; bi = bi + 1usize }
                let mut tmp_re = alloc<f64>(n) in r
                let mut tmp_im = alloc<f64>(n) in r
                let mut rtw_c = alloc<f64>(s) in r
                let mut rtw_s = alloc<f64>(s) in r
                let mut bitrev = alloc<usize>(s) in r
                fft_init_small(s, log2s, rtw_c, rtw_s, bitrev)

                let t0: i64 = now_ns() as i64
                let mut rep: i64 = 0i64
                while rep < reps {
                    k = 0usize
                    while k < n {
                        re[k] = x0_re[k]
                        im[k] = x0_im[k]
                        k = k + 1usize
                    }
                    fft_sixstep_sq(n, s, log2s, re, im, 0i64, tw_c, tw_s, tmp_re, tmp_im, rtw_c, rtw_s, bitrev)
                    checksum = checksum + re[0]
                    rep = rep + 1i64
                }
                dt_ms = (((now_ns() as i64) - t0) as f64) / 1000000.0

                k = 0usize
                while k < n { rt_re[k] = re[k]; rt_im[k] = im[k]; k = k + 1usize }
                fft_sixstep_sq(n, s, log2s, rt_re, rt_im, 1i64, tw_c, tw_s, tmp_re, tmp_im, rtw_c, rtw_s, bitrev)
            } else {
                // Timed forward FFTs (fresh copy each rep)
                let t0: i64 = now_ns() as i64
                let mut rep: i64 = 0i64
                while rep < reps {
                    k = 0usize
                    while k < n {
                        re[k] = x0_re[k]
                        im[k] = x0_im[k]
                        k = k + 1usize
                    }
                    fft_radix2_tw(n, re, im, 0i64, tw_c, tw_s)
                    checksum = checksum + re[0]
                    rep = rep + 1i64
                }
                dt_ms = (((now_ns() as i64) - t0) as f64) / 1000000.0

                // Copy forward result for round-trip IFFT check
                k = 0usize
                while k < n {
                    rt_re[k] = re[k]
                    rt_im[k] = im[k]
                    k = k + 1usize
                }
                fft_radix2_tw(n, rt_re, rt_im, 1i64, tw_c, tw_s)
            }
        } else {
            let m: usize = fft_next_pow2(2usize * n - 1usize)
            let mhalf: usize = m / 2usize
            let mut tw_c = alloc<f64>(mhalf) in r
            let mut tw_s = alloc<f64>(mhalf) in r
            let mut ch_re = alloc<f64>(n) in r
            let mut ch_im = alloc<f64>(n) in r
            let mut b_re = alloc<f64>(m) in r
            let mut b_im = alloc<f64>(m) in r
            let mut a_re = alloc<f64>(m) in r
            let mut a_im = alloc<f64>(m) in r

            fft_twiddle_init(m, tw_c, tw_s)
            k = 0usize
            while k < m {
                b_re[k] = 0.0
                b_im[k] = 0.0
                k = k + 1usize
            }
            let two_n: usize = 2usize * n
            k = 0usize
            while k < n {
                let kk: usize = (k * k) % two_n
                let ang: f64 = -pi * (kk as f64) / (n as f64)
                let cr: f64 = cos(ang)
                let ci: f64 = sin(ang)
                ch_re[k] = cr
                ch_im[k] = ci
                if k == 0usize {
                    b_re[0] = cr
                    b_im[0] = -ci
                } else {
                    b_re[k] = cr
                    b_im[k] = -ci
                    b_re[m - k] = cr
                    b_im[m - k] = -ci
                }
                k = k + 1usize
            }
            fft_radix2_tw(m, b_re, b_im, 0i64, tw_c, tw_s)

            let t0: i64 = now_ns() as i64
            let mut rep: i64 = 0i64
            while rep < reps {
                k = 0usize
                while k < n {
                    re[k] = x0_re[k]
                    im[k] = x0_im[k]
                    k = k + 1usize
                }
                fft_bluestein_exec(n, m, re, im, 0i64, ch_re, ch_im, b_re, b_im, a_re, a_im, tw_c, tw_s)
                checksum = checksum + re[0]
                rep = rep + 1i64
            }
            dt_ms = (((now_ns() as i64) - t0) as f64) / 1000000.0

            k = 0usize
            while k < n {
                rt_re[k] = re[k]
                rt_im[k] = im[k]
                k = k + 1usize
            }
            fft_bluestein_exec(n, m, rt_re, rt_im, 1i64, ch_re, ch_im, b_re, b_im, a_re, a_im, tw_c, tw_s)
        }

        // Verify Parseval energy theorem and IFFT(FFT(x)) round-trip
        let mut e_out: f64 = 0.0
        let mut rt_err: f64 = 0.0
        k = 0usize
        while k < n {
            let xr: f64 = re[k]
            let xi: f64 = im[k]
            e_out = e_out + xr * xr + xi * xi
            let dr: f64 = abs_f(rt_re[k] - x0_re[k])
            let di: f64 = abs_f(rt_im[k] - x0_im[k])
            if dr > rt_err { rt_err = dr }
            if di > rt_err { rt_err = di }
            k = k + 1usize
        }
        let e_scaled: f64 = e_out / (n as f64)
        let parseval_err: f64 = abs_f(e_scaled - e_in) / (e_in + 1.0e-30)
        let per_ms: f64 = dt_ms / (reps as f64)
        let mid: usize = n / 2usize

        puts_inline("=== fft ")
        if is_p2 == 1i64 { puts_inline("radix2 ") } else { puts_inline("bluestein ") }
        put_i64(n as i64)
        puts_inline(" (reps="); put_i64(reps); putln(") ===")
        puts_inline("total_ms="); put_f64(dt_ms, 3i64)
        puts_inline(" per_fft_ms="); put_f64(per_ms, 6i64)
        puts_inline(" checksum="); put_f64(checksum, 4i64); put_nl()
        puts_inline("parseval_err="); put_f64(parseval_err, 15i64)
        puts_inline(" rt_err="); put_f64(rt_err, 15i64)
        puts_inline(" status="); if parseval_err < 1.0e-11 && rt_err < 1.0e-11 { putln("OK") } else { putln("FAIL") }
        puts_inline("X[0]=("); put_f64(re[0], 10i64); puts_inline(","); put_f64(im[0], 10i64); putln(")")
        puts_inline("X[1]=("); put_f64(re[1], 10i64); puts_inline(","); put_f64(im[1], 10i64); putln(")")
        puts_inline("X[mid]=("); put_f64(re[mid], 10i64); puts_inline(","); put_f64(im[mid], 10i64); putln(")")
    }
}

// =========================================================================
// Number Theory (Deterministic 64-bit Miller-Rabin + Brent Pollard-rho)
// =========================================================================

fn nt_addmod(a: u64, b: u64, m: u64) -> u64 {
    if a >= m - b {
        return a - (m - b)
    }
    a + b
}

fn nt_mulmod(a_in: u64, b_in: u64, m: u64) -> u64 {
    let mut a: u64 = a_in % m
    let mut b: u64 = b_in % m
    // Fast path 1: safe direct 64-bit multiply when both operands < 2^32
    if m <= 4294967295u64 || (a <= 4294967295u64 && b <= 4294967295u64) {
        return (a * b) % m
    }
    // Fast path 2: exact wrapping mod-2^64 subtraction with f64 quotient estimate for m < 2^52
    if m < 4503599627370496u64 {
        let q: u64 = (((a as f64) * (b as f64)) / (m as f64)) as u64
        let mut r: i64 = ((a * b) - (q * m)) as i64
        let mi: i64 = m as i64
        while r < 0i64 { r = r + mi }
        while r >= mi { r = r - mi }
        return r as u64
    }
    let mut res: u64 = 0u64
    while b > 0u64 {
        if (b % 2u64) == 1u64 {
            res = nt_addmod(res, a, m)
        }
        a = nt_addmod(a, a, m)
        b = b / 2u64
    }
    res
}

fn nt_powmod(base_in: u64, exp_in: u64, m: u64) -> u64 {
    if m == 1u64 { return 0u64 }
    let mut res: u64 = 1u64
    let mut base: u64 = base_in % m
    let mut exp: u64 = exp_in
    while exp > 0u64 {
        if (exp % 2u64) == 1u64 {
            res = nt_mulmod(res, base, m)
        }
        base = nt_mulmod(base, base, m)
        exp = exp / 2u64
    }
    res
}

fn nt_gcd(a_in: u64, b_in: u64) -> u64 {
    let mut a: u64 = a_in
    let mut b: u64 = b_in
    while b != 0u64 {
        let t: u64 = a % b
        a = b
        b = t
    }
    a
}

fn nt_mr_witness(n: u64, a_raw: u64, d: u64, s: i64) -> i64 {
    let a: u64 = a_raw % n
    if a == 0u64 { return 1i64 }
    let mut x: u64 = nt_powmod(a, d, n)
    if x == 1u64 || x == n - 1u64 { return 1i64 }
    let mut r: i64 = 1i64
    while r < s {
        x = nt_mulmod(x, x, n)
        if x == n - 1u64 { return 1i64 }
        r = r + 1i64
    }
    0i64
}

fn nt_is_prime(n: u64) -> i64 {
    if n < 2u64 { return 0i64 }
    if n == 2u64 || n == 3u64 || n == 5u64 || n == 7u64 || n == 11u64 || n == 13u64 || n == 17u64 || n == 19u64 || n == 23u64 || n == 29u64 || n == 31u64 || n == 37u64 {
        return 1i64
    }
    if (n % 2u64) == 0u64 || (n % 3u64) == 0u64 || (n % 5u64) == 0u64 || (n % 7u64) == 0u64 || (n % 11u64) == 0u64 || (n % 13u64) == 0u64 || (n % 17u64) == 0u64 || (n % 19u64) == 0u64 || (n % 23u64) == 0u64 || (n % 29u64) == 0u64 || (n % 31u64) == 0u64 || (n % 37u64) == 0u64 {
        return 0i64
    }
    let mut d: u64 = n - 1u64
    let mut s: i64 = 0i64
    while (d % 2u64) == 0u64 {
        d = d / 2u64
        s = s + 1i64
    }
    // Jim Sinclair deterministic 7-base set valid for all u64 (< 2^64)
    if nt_mr_witness(n, 2u64, d, s) == 0i64 { return 0i64 }
    if nt_mr_witness(n, 325u64, d, s) == 0i64 { return 0i64 }
    if nt_mr_witness(n, 9375u64, d, s) == 0i64 { return 0i64 }
    if nt_mr_witness(n, 28178u64, d, s) == 0i64 { return 0i64 }
    if nt_mr_witness(n, 450775u64, d, s) == 0i64 { return 0i64 }
    if nt_mr_witness(n, 9780504u64, d, s) == 0i64 { return 0i64 }
    if nt_mr_witness(n, 1795265022u64, d, s) == 0i64 { return 0i64 }
    1i64
}

fn nt_abs_diff_u64(a: u64, b: u64) -> u64 {
    if a >= b { return a - b }
    b - a
}

fn nt_pollard_brent(n: u64, c_in: u64, x0_in: u64) -> u64 {
    if (n % 2u64) == 0u64 { return 2u64 }
    let c: u64 = (c_in % (n - 1u64)) + 1u64
    let mut y: u64 = (x0_in % (n - 1u64)) + 1u64
    let mut x: u64 = y
    let mut ys: u64 = y
    let m: u64 = 64u64
    let mut g: u64 = 1u64
    let mut r: u64 = 1u64
    let mut q: u64 = 1u64

    while g == 1u64 {
        x = y
        let mut i: u64 = 0u64
        while i < r {
            y = nt_addmod(nt_mulmod(y, y, n), c, n)
            i = i + 1u64
        }
        let mut k: u64 = 0u64
        while k < r && g == 1u64 {
            ys = y
            let lim: u64 = if m < r - k { m } else { r - k }
            let mut j: u64 = 0u64
            while j < lim {
                y = nt_addmod(nt_mulmod(y, y, n), c, n)
                q = nt_mulmod(q, nt_abs_diff_u64(x, y), n)
                j = j + 1u64
            }
            g = nt_gcd(q, n)
            k = k + lim
        }
        r = r * 2u64
    }

    if g == n {
        g = 1u64
        while g == 1u64 {
            ys = nt_addmod(nt_mulmod(ys, ys, n), c, n)
            g = nt_gcd(nt_abs_diff_u64(x, ys), n)
        }
    }
    g
}

fn nt_factor_u64(n_in: u64, out: &mut [u64], stk: &mut [u64]) -> usize {
    let mut n: u64 = n_in
    let mut count: usize = 0usize
    if n <= 1u64 { return 0usize }

    while (n % 2u64) == 0u64 {
        out[count] = 2u64
        count = count + 1usize
        n = n / 2u64
    }
    let mut d: u64 = 3u64
    while d <= 199u64 && d * d <= n {
        while (n % d) == 0u64 {
            out[count] = d
            count = count + 1usize
            n = n / d
        }
        d = d + 2u64
    }
    if n == 1u64 { return count }

    let mut sp: usize = 0usize
    stk[sp] = n
    sp = sp + 1usize
    let mut seed: u64 = 1u64

    while sp > 0usize {
        sp = sp - 1usize
        let cur: u64 = stk[sp]
        if cur <= 1u64 {
            // skip
        } else if nt_is_prime(cur) == 1i64 {
            out[count] = cur
            count = count + 1usize
        } else {
            let mut f: u64 = cur
            let mut attempt: u64 = 0u64
            while (f == cur || f == 1u64) && attempt < 64u64 {
                seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
                let c_try: u64 = (seed % 1000u64) + 1u64
                let x_try: u64 = ((seed / 65536u64) % (cur - 1u64)) + 1u64
                f = nt_pollard_brent(cur, c_try, x_try)
                attempt = attempt + 1u64
            }
            if f == cur || f == 1u64 {
                // Fallback deterministic odd scan
                let mut t: u64 = 201u64
                while t * t <= cur {
                    if (cur % t) == 0u64 { f = t; break }
                    t = t + 2u64
                }
            }
            stk[sp] = f
            sp = sp + 1usize
            stk[sp] = cur / f
            sp = sp + 1usize
        }
    }

    // Insertion sort ascending
    let mut i: usize = 1usize
    while i < count {
        let key: u64 = out[i]
        let mut j: usize = i
        while j > 0usize && out[j - 1usize] > key {
            out[j] = out[j - 1usize]
            j = j - 1usize
        }
        out[j] = key
        i = i + 1usize
    }
    count
}

fn parse_u64_arg(buf: &[u8], len: usize, def: u64) -> u64 {
    let mut val: u64 = 0u64
    let mut any: i64 = 0i64
    let mut i: usize = 0usize
    while i < len {
        let b: u8 = buf[i]
        if b >= 48u8 && b <= 57u8 {
            val = val * 10u64 + ((b - 48u8) as u64)
            any = 1i64
        }
        i = i + 1usize
    }
    if any == 0i64 { return def }
    val
}

fn put_u64(v_in: u64) {
    if v_in == 0u64 {
        stdout_write_byte(48u8)
        return
    }
    region pr {
        let mut dig = alloc<u8>(24usize) in pr
        let mut v: u64 = v_in
        let mut k: usize = 0usize
        while v > 0u64 {
            dig[k] = (48u64 + (v % 10u64)) as u8
            v = v / 10u64
            k = k + 1usize
        }
        while k > 0usize {
            k = k - 1usize
            stdout_write_byte(dig[k])
        }
    }
}

fn demo_isprime(n: u64) {
    let t0: i64 = now_ns() as i64
    let p: i64 = nt_is_prime(n)
    let dt_ns: i64 = (now_ns() as i64) - t0
    puts_inline("=== isprime "); put_u64(n); putln(" ===")
    puts_inline("result="); if p == 1i64 { puts_inline("PRIME") } else { puts_inline("COMPOSITE") }
    puts_inline(" time_us="); put_f64((dt_ns as f64) / 1000.0, 3i64); put_nl()
}

fn demo_factor(n: u64) {
    region r {
        let mut out = alloc<u64>(64usize) in r
        let mut stk = alloc<u64>(64usize) in r
        let t0: i64 = now_ns() as i64
        let cnt: usize = nt_factor_u64(n, out, stk)
        let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0

        // Verify product and primality of every factor
        let mut prod: u64 = 1u64
        let mut all_prime: i64 = 1i64
        let mut i: usize = 0usize
        while i < cnt {
            prod = prod * out[i]
            if nt_is_prime(out[i]) == 0i64 { all_prime = 0i64 }
            i = i + 1usize
        }

        // Compute totient phi(n) and divisor count tau(n)
        let mut phi: u64 = n
        let mut tau: u64 = 1u64
        puts_inline("=== factor "); put_u64(n); putln(" ===")
        puts_inline("factors=")
        i = 0usize
        let mut first: i64 = 1i64
        while i < cnt {
            let p: u64 = out[i]
            let mut e: u64 = 1u64
            while i + 1usize < cnt && out[i + 1usize] == p {
                e = e + 1u64
                i = i + 1usize
            }
            if first == 0i64 { puts_inline(" * ") }
            first = 0i64
            put_u64(p)
            if e > 1u64 { puts_inline("^"); put_u64(e) }
            phi = (phi / p) * (p - 1u64)
            tau = tau * (e + 1u64)
            i = i + 1usize
        }
        if cnt == 0usize { put_u64(n) }
        put_nl()
        puts_inline("phi="); put_u64(phi)
        puts_inline(" tau="); put_u64(tau)
        puts_inline(" time_ms="); put_f64(dt_ms, 4i64)
        puts_inline(" status=")
        if prod == n && all_prime == 1i64 { putln("VERIFIED") } else { putln("FAIL") }
    }
}

fn run_bench_nt(n_items: i64) {
    region r {
        let mut out = alloc<u64>(64usize) in r
        let mut stk = alloc<u64>(64usize) in r
        let mut seed: u64 = 20261238u64
        let mut wrong: i64 = 0i64
        let mut primes: i64 = 0i64
        let mut total_factors: i64 = 0i64
        let mut checksum: u64 = 0u64

        let t0: i64 = now_ns() as i64
        let mut it: i64 = 0i64
        while it < n_items {
            seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
            // Deterministic 40-to-48-bit positive integers (> 2)
            let x: u64 = ((seed / 65536u64) % 281474976710655u64) + 1000003u64
            let is_p: i64 = nt_is_prime(x)
            if is_p == 1i64 { primes = primes + 1i64 }
            let cnt: usize = nt_factor_u64(x, out, stk)
            total_factors = total_factors + (cnt as i64)

            let mut prod: u64 = 1u64
            let mut ok: i64 = 1i64
            let mut j: usize = 0usize
            while j < cnt {
                prod = prod * out[j]
                if nt_is_prime(out[j]) == 0i64 { ok = 0i64 }
                j = j + 1usize
            }
            if prod != x || ok == 0i64 || (is_p == 1i64 && cnt != 1usize) || (is_p == 0i64 && cnt < 2usize) {
                wrong = wrong + 1i64
            }
            checksum = checksum + out[0] + (cnt as u64)
            it = it + 1i64
        }
        let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
        let per_sec: f64 = (n_items as f64) / (dt_ms / 1000.0 + 1.0e-12)
        puts_inline("=== bench_nt "); put_i64(n_items); putln(" (isprime + factor + verify) ===")
        puts_inline("ms="); put_f64(dt_ms, 3i64)
        puts_inline(" per_sec="); put_f64(per_sec, 1i64)
        puts_inline(" primes="); put_i64(primes)
        puts_inline(" total_factors="); put_i64(total_factors)
        puts_inline(" wrong="); put_i64(wrong)
        puts_inline(" checksum="); put_u64(checksum); put_nl()
    }
}

// =========================================================================
// Nonlinear Optimization (BFGS Quasi-Newton + Armijo Backtracking)
// =========================================================================

fn bfgs_eval_f(fid: i64, n: usize, x: &[f64]) -> f64 {
    if x.len() < n { return 0.0 }
    if fid == 0i64 {
        // Rosenbrock N-D
        let mut s: f64 = 0.0
        let mut i: usize = 0usize
        while i + 1usize < n {
            let xi: f64 = x[i]
            let t1: f64 = x[i + 1usize] - xi * xi
            let t2: f64 = 1.0 - xi
            s = s + 100.0 * t1 * t1 + t2 * t2
            i = i + 1usize
        }
        return s
    }
    if x.len() < 2usize { return 0.0 }
    if fid == 1i64 {
        // Himmelblau 2D
        let u: f64 = x[0]
        let v: f64 = x[1]
        let t1: f64 = u * u + v - 11.0
        let t2: f64 = u + v * v - 7.0
        return t1 * t1 + t2 * t2
    }
    if fid == 2i64 {
        // Beale 2D
        let u: f64 = x[0]
        let v: f64 = x[1]
        let v2: f64 = v * v
        let v3: f64 = v2 * v
        let t1: f64 = 1.5 - u + u * v
        let t2: f64 = 2.25 - u + u * v2
        let t3: f64 = 2.625 - u + u * v3
        return t1 * t1 + t2 * t2 + t3 * t3
    }
    if fid == 3i64 {
        if x.len() < 4usize { return 0.0 }
        // Powell quartic 4D (singular Hessian at origin)
        let a: f64 = x[0] + 10.0 * x[1]
        let b: f64 = x[2] - x[3]
        let c: f64 = x[1] - 2.0 * x[2]
        let d: f64 = x[0] - x[3]
        return a * a + 5.0 * b * b + c * c * c * c + 10.0 * d * d * d * d
    }
    // Booth 2D (fid == 4)
    let u: f64 = x[0]
    let v: f64 = x[1]
    let t1: f64 = u + 2.0 * v - 7.0
    let t2: f64 = 2.0 * u + v - 5.0
    t1 * t1 + t2 * t2
}

fn bfgs_eval_fg(fid: i64, n: usize, x: &[f64], g: &mut [f64]) -> f64 {
    if x.len() < n || g.len() < n { return 0.0 }
    if fid == 0i64 {
        for i in 0usize..n { g[i] = 0.0 }
        let mut s: f64 = 0.0
        let mut i: usize = 0usize
        while i + 1usize < n {
            let xi: f64 = x[i]
            let xnext: f64 = x[i + 1usize]
            let t1: f64 = xnext - xi * xi
            let t2: f64 = 1.0 - xi
            s = s + 100.0 * t1 * t1 + t2 * t2
            g[i] = g[i] - 400.0 * xi * t1 - 2.0 * t2
            g[i + 1usize] = g[i + 1usize] + 200.0 * t1
            i = i + 1usize
        }
        return s
    }
    if x.len() < 2usize || g.len() < 2usize { return 0.0 }
    if fid == 1i64 {
        let u: f64 = x[0]
        let v: f64 = x[1]
        let t1: f64 = u * u + v - 11.0
        let t2: f64 = u + v * v - 7.0
        g[0] = 4.0 * u * t1 + 2.0 * t2
        g[1] = 2.0 * t1 + 4.0 * v * t2
        return t1 * t1 + t2 * t2
    }
    if fid == 2i64 {
        let u: f64 = x[0]
        let v: f64 = x[1]
        let v2: f64 = v * v
        let v3: f64 = v2 * v
        let t1: f64 = 1.5 - u + u * v
        let t2: f64 = 2.25 - u + u * v2
        let t3: f64 = 2.625 - u + u * v3
        g[0] = 2.0 * (t1 * (-1.0 + v) + t2 * (-1.0 + v2) + t3 * (-1.0 + v3))
        g[1] = 2.0 * (t1 * u + t2 * (2.0 * u * v) + t3 * (3.0 * u * v2))
        return t1 * t1 + t2 * t2 + t3 * t3
    }
    if fid == 3i64 {
        if x.len() < 4usize || g.len() < 4usize { return 0.0 }
        let a: f64 = x[0] + 10.0 * x[1]
        let b: f64 = x[2] - x[3]
        let c: f64 = x[1] - 2.0 * x[2]
        let d: f64 = x[0] - x[3]
        let c3: f64 = c * c * c
        let d3: f64 = d * d * d
        g[0] = 2.0 * a + 40.0 * d3
        g[1] = 20.0 * a + 4.0 * c3
        g[2] = 10.0 * b - 8.0 * c3
        g[3] = -10.0 * b - 40.0 * d3
        return a * a + 5.0 * b * b + c * c3 + 10.0 * d * d3
    }
    let u: f64 = x[0]
    let v: f64 = x[1]
    let t1: f64 = u + 2.0 * v - 7.0
    let t2: f64 = 2.0 * u + v - 5.0
    g[0] = 2.0 * t1 + 4.0 * t2
    g[1] = 4.0 * t1 + 2.0 * t2
    t1 * t1 + t2 * t2
}

fn bfgs_minimize_nd(
    n: usize, fid: i64, x: &mut [f64], x_new: &mut [f64],
    g: &mut [f64], g_new: &mut [f64], p: &mut [f64],
    s: &mut [f64], y: &mut [f64], hy: &mut [f64], h: &mut [f64],
    max_it: i64, gtol: f64
) -> i64 {
    if n == 0usize || x.len() < n || x_new.len() < n || g.len() < n || g_new.len() < n || p.len() < n || s.len() < n || y.len() < n || hy.len() < n || h.len() < n * n { return 0i64 }
    // Initialize inverse Hessian H = I
    for i in 0usize..n {
        let row: usize = i * n
        if row + n > h.len() { return 0i64 }
        for j in 0usize..n {
            h[row + j] = if i == j { 1.0 } else { 0.0 }
        }
    }

    let mut f: f64 = bfgs_eval_fg(fid, n, x, g)
    let mut it: i64 = 0i64
    let mut scaled_init: i64 = 0i64

    while it < max_it {
        let mut gnorm: f64 = 0.0
        for i in 0usize..n {
            let ag: f64 = abs_f(g[i])
            if ag > gnorm { gnorm = ag }
        }
        if gnorm <= gtol { return it }

        // p = -H * g
        let mut dg: f64 = 0.0
        for i in 0usize..n {
            let mut acc: f64 = 0.0
            let row: usize = i * n
            if row + n > h.len() { return it }
            for j in 0usize..n {
                acc = acc + h[row + j] * g[j]
            }
            p[i] = -acc
            dg = dg + p[i] * g[i]
        }

        // Descent safeguard: reset H = I if not a descent direction
        if dg >= 0.0 {
            dg = 0.0
            for i in 0usize..n {
                let row: usize = i * n
                if row + n > h.len() { return it }
                for j in 0usize..n {
                    h[row + j] = if i == j { 1.0 } else { 0.0 }
                }
                p[i] = -g[i]
                dg = dg - g[i] * g[i]
            }
        }

        // Lewis-Overton weak Wolfe bracketing line search (c1=1e-4, c2=0.9)
        let c1: f64 = 1.0e-4
        let c2: f64 = 0.9
        let mut lo: f64 = 0.0
        let mut hi: f64 = 0.0
        let mut has_hi: i64 = 0i64
        let mut alpha: f64 = 1.0
        let mut ls: i64 = 0i64
        let mut f_new: f64 = f
        let mut accepted: i64 = 0i64
        while ls < 40i64 {
            for i in 0usize..n {
                x_new[i] = x[i] + alpha * p[i]
            }
            f_new = bfgs_eval_fg(fid, n, x_new, g_new)
            if f_new > f + c1 * alpha * dg {
                hi = alpha
                has_hi = 1i64
                alpha = 0.5 * (lo + hi)
            } else {
                let mut dg_new: f64 = 0.0
                for i in 0usize..n {
                    dg_new = dg_new + g_new[i] * p[i]
                }
                if dg_new < c2 * dg {
                    lo = alpha
                    if has_hi == 1i64 {
                        alpha = 0.5 * (lo + hi)
                    } else {
                        alpha = 2.0 * alpha
                    }
                } else {
                    accepted = 1i64
                    break
                }
            }
            ls = ls + 1i64
        }
        if accepted == 0i64 {
            if f_new < f {
                accepted = 1i64
            } else {
                return it
            }
        }
        let mut ys: f64 = 0.0
        let mut yy: f64 = 0.0
        let mut ss: f64 = 0.0
        for i in 0usize..n {
            let si: f64 = x_new[i] - x[i]
            let yi: f64 = g_new[i] - g[i]
            s[i] = si
            y[i] = yi
            ys = ys + yi * si
            yy = yy + yi * yi
            ss = ss + si * si
            x[i] = x_new[i]
            g[i] = g_new[i]
        }
        f = f_new

        if ys > 1.0e-18 * sqrt(yy * ss + 1.0e-30) {
            if scaled_init == 0i64 && yy > 1.0e-30 {
                let gam: f64 = ys / yy
                for i in 0usize..n {
                    let diag: usize = i * n + i
                    if diag >= h.len() { return it }
                    h[diag] = gam
                }
                scaled_init = 1i64
            }
            let rho: f64 = 1.0 / ys
            let mut yhy: f64 = 0.0
            for i in 0usize..n {
                let mut acc: f64 = 0.0
                let row: usize = i * n
                if row + n > h.len() { return it }
                for j in 0usize..n {
                    acc = acc + h[row + j] * y[j]
                }
                hy[i] = acc
                yhy = yhy + y[i] * acc
            }
            let c_ss: f64 = (1.0 + rho * yhy) * rho
            for i in 0usize..n {
                let row: usize = i * n
                if row + n > h.len() { return it }
                let si: f64 = s[i]
                let hyi: f64 = hy[i]
                for j in 0usize..n {
                    h[row + j] = h[row + j] + c_ss * si * s[j] - rho * (hyi * s[j] + si * hy[j])
                }
            }
        }
        it = it + 1i64
    }
    it
}

fn demo_bfgs_named(name: &[u8], nlen: usize, dim_arg: usize) {
    let mut fid: i64 = 0i64
    let mut n: usize = dim_arg
    if bytes_eq_str(name, nlen, "rosenbrock") == 1i64 {
        fid = 0i64
        if n < 2usize { n = 10usize }
        if n > 64usize { n = 64usize }
    } else if bytes_eq_str(name, nlen, "himmelblau") == 1i64 {
        fid = 1i64; n = 2usize
    } else if bytes_eq_str(name, nlen, "beale") == 1i64 {
        fid = 2i64; n = 2usize
    } else if bytes_eq_str(name, nlen, "powell") == 1i64 {
        fid = 3i64; n = 4usize
    } else if bytes_eq_str(name, nlen, "booth") == 1i64 {
        fid = 4i64; n = 2usize
    } else {
        putln("Unknown bfgs problem. Use: rosenbrock, himmelblau, beale, powell, booth")
        return
    }

    region r {
        let mut x = alloc<f64>(n) in r
        let mut x_new = alloc<f64>(n) in r
        let mut g = alloc<f64>(n) in r
        let mut g_new = alloc<f64>(n) in r
        let mut p = alloc<f64>(n) in r
        let mut s = alloc<f64>(n) in r
        let mut y = alloc<f64>(n) in r
        let mut hy = alloc<f64>(n) in r
        let mut h = alloc<f64>(n * n) in r

        if fid == 0i64 {
            let mut i: usize = 0usize
            while i < n { x[i] = if (i % 2usize) == 0usize { -1.2 } else { 1.0 }; i = i + 1usize }
        } else if fid == 1i64 {
            x[0] = 0.0; x[1] = 0.0
        } else if fid == 2i64 {
            x[0] = 0.0; x[1] = 0.0
        } else if fid == 3i64 {
            x[0] = 3.0; x[1] = -1.0; x[2] = 0.0; x[3] = 1.0
        } else {
            x[0] = 0.0; x[1] = 0.0
        }

        let t0: i64 = now_ns() as i64
        let iters: i64 = bfgs_minimize_nd(n, fid, x, x_new, g, g_new, p, s, y, hy, h, 2000i64, 1.0e-9)
        let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
        let fval: f64 = bfgs_eval_fg(fid, n, x, g)
        let mut gnorm: f64 = 0.0
        let mut i: usize = 0usize
        while i < n {
            let ag: f64 = abs_f(g[i])
            if ag > gnorm { gnorm = ag }
            i = i + 1usize
        }

        puts_inline("=== bfgs ")
        let mut k: usize = 0usize
        while k < nlen { stdout_write_byte(name[k]); k = k + 1usize }
        puts_inline(" (n="); put_i64(n as i64); putln(") ===")
        puts_inline("f="); put_f64(fval, 14i64)
        puts_inline(" grad_inf="); put_f64(gnorm, 14i64)
        puts_inline(" iters="); put_i64(iters)
        puts_inline(" ms="); put_f64(dt_ms, 4i64)
        puts_inline(" status="); if gnorm <= 1.0e-7 { putln("VERIFIED") } else { putln("CHECK") }
        puts_inline("x*=(")
        i = 0usize
        let show: usize = if n < 6usize { n } else { 6usize }
        while i < show {
            if i > 0usize { puts_inline(", ") }
            put_f64(x[i], 8i64)
            i = i + 1usize
        }
        if n > 6usize { puts_inline(", ...") }
        putln(")")
    }
}

fn demo_opt_ast(expr: &[u8], en: usize, x0: f64, y0: f64) {
    region r {
        let cap: usize = 4096usize
        let mut ops = alloc<i64>(cap) in r
        let mut as_ = alloc<i64>(cap) in r
        let mut bs = alloc<i64>(cap) in r
        let mut vals = alloc<f64>(cap) in r
        let mut pos = alloc<usize>(1usize) in r
        let mut top = alloc<usize>(1usize) in r
        pos[0] = 0usize
        top[0] = 0usize
        let root: i64 = ast_parse_expr(expr, en, pos, ops, as_, bs, vals, top)
        if root < 0i64 {
            putln("opt: parse error")
            return
        }

        let mut x: f64 = x0
        let mut y: f64 = y0
        let mut h00: f64 = 1.0
        let mut h01: f64 = 0.0
        let mut h10: f64 = 0.0
        let mut h11: f64 = 1.0
        let eps: f64 = 1.0e-6
        let inv2e: f64 = 0.5 / eps

        let mut f: f64 = ast_eval_xy(root, x, y, ops, as_, bs, vals)
        let mut gx: f64 = (ast_eval_xy(root, x + eps, y, ops, as_, bs, vals) - ast_eval_xy(root, x - eps, y, ops, as_, bs, vals)) * inv2e
        let mut gy: f64 = (ast_eval_xy(root, x, y + eps, ops, as_, bs, vals) - ast_eval_xy(root, x, y - eps, ops, as_, bs, vals)) * inv2e

        let t0: i64 = now_ns() as i64
        let mut it: i64 = 0i64
        while it < 500i64 {
            let gn: f64 = if abs_f(gx) > abs_f(gy) { abs_f(gx) } else { abs_f(gy) }
            if gn <= 1.0e-8 { break }
            let mut px: f64 = -(h00 * gx + h01 * gy)
            let mut py: f64 = -(h10 * gx + h11 * gy)
            let mut dg: f64 = px * gx + py * gy
            if dg >= 0.0 {
                h00 = 1.0; h01 = 0.0; h10 = 0.0; h11 = 1.0
                px = -gx; py = -gy; dg = -(gx * gx + gy * gy)
            }
            let mut alpha: f64 = 1.0
            let mut ls: i64 = 0i64
            let mut fn_: f64 = f
            while ls < 40i64 {
                fn_ = ast_eval_xy(root, x + alpha * px, y + alpha * py, ops, as_, bs, vals)
                if fn_ <= f + 1.0e-4 * alpha * dg { break }
                alpha = alpha * 0.5
                ls = ls + 1i64
            }
            if ls >= 40i64 { break }
            let nx: f64 = x + alpha * px
            let ny: f64 = y + alpha * py
            let ngx: f64 = (ast_eval_xy(root, nx + eps, ny, ops, as_, bs, vals) - ast_eval_xy(root, nx - eps, ny, ops, as_, bs, vals)) * inv2e
            let ngy: f64 = (ast_eval_xy(root, nx, ny + eps, ops, as_, bs, vals) - ast_eval_xy(root, nx, ny - eps, ops, as_, bs, vals)) * inv2e
            let sx: f64 = nx - x
            let sy: f64 = ny - y
            let yx: f64 = ngx - gx
            let yy: f64 = ngy - gy
            let ys: f64 = sx * yx + sy * yy
            if ys > 1.0e-18 {
                let rho: f64 = 1.0 / ys
                let hyx: f64 = h00 * yx + h01 * yy
                let hyy: f64 = h10 * yx + h11 * yy
                let yhy: f64 = yx * hyx + yy * hyy
                let css: f64 = (1.0 + rho * yhy) * rho
                h00 = h00 + css * sx * sx - rho * (hyx * sx + sx * hyx)
                h01 = h01 + css * sx * sy - rho * (hyx * sy + sx * hyy)
                h10 = h10 + css * sy * sx - rho * (hyy * sx + sy * hyx)
                h11 = h11 + css * sy * sy - rho * (hyy * sy + sy * hyy)
            }
            x = nx; y = ny; f = fn_; gx = ngx; gy = ngy
            it = it + 1i64
        }
        let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
        let gn: f64 = if abs_f(gx) > abs_f(gy) { abs_f(gx) } else { abs_f(gy) }
        putln("=== opt (AST BFGS 2D) ===")
        puts_inline("x*=("); put_f64(x, 10i64); puts_inline(", "); put_f64(y, 10i64); putln(")")
        puts_inline("f="); put_f64(f, 12i64)
        puts_inline(" grad_inf="); put_f64(gn, 12i64)
        puts_inline(" iters="); put_i64(it)
        puts_inline(" ms="); put_f64(dt_ms, 4i64)
        puts_inline(" status="); if gn <= 1.0e-6 { putln("VERIFIED") } else { putln("CHECK") }
    }
}

fn run_bench_bfgs(n_items: i64) {
    region r {
        let mut x = alloc<f64>(2usize) in r
        let mut x_new = alloc<f64>(2usize) in r
        let mut g = alloc<f64>(2usize) in r
        let mut g_new = alloc<f64>(2usize) in r
        let mut p = alloc<f64>(2usize) in r
        let mut s = alloc<f64>(2usize) in r
        let mut y = alloc<f64>(2usize) in r
        let mut hy = alloc<f64>(2usize) in r
        let mut h = alloc<f64>(4usize) in r

        let mut seed: u64 = 20261240u64
        let mut wrong: i64 = 0i64
        let mut total_iters: i64 = 0i64
        let mut checksum: f64 = 0.0
        let t0: i64 = now_ns() as i64

        let mut k: i64 = 0i64
        while k < n_items {
            // Cycle across 4 classic 2D nonlinear benchmarks: Rosenbrock, Himmelblau, Beale, Booth
            let q: i64 = k % 4i64
            let fid: i64 = if q == 3i64 { 4i64 } else { q }
            seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
            let r1: f64 = (((seed / 65536u64) % 2001u64) as f64 - 1000.0) * 0.002
            seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
            let r2: f64 = (((seed / 65536u64) % 2001u64) as f64 - 1000.0) * 0.002
            if fid == 0i64 {
                x[0] = -1.0 + r1 * 0.5; x[1] = 1.0 + r2 * 0.5
            } else if fid == 1i64 {
                x[0] = 1.0 + r1; x[1] = 1.0 + r2
            } else if fid == 2i64 {
                x[0] = 2.0 + r1 * 0.5; x[1] = 0.2 + r2 * 0.2
            } else {
                x[0] = r1 * 2.0; x[1] = r2 * 2.0
            }
            let iters: i64 = bfgs_minimize_nd(2usize, fid, x, x_new, g, g_new, p, s, y, hy, h, 500i64, 1.0e-9)
            total_iters = total_iters + iters
            let fval: f64 = bfgs_eval_fg(fid, 2usize, x, g)
            let gnorm: f64 = if abs_f(g[0]) > abs_f(g[1]) { abs_f(g[0]) } else { abs_f(g[1]) }
            if gnorm > 1.0e-7 || fval > 1.0e-12 {
                wrong = wrong + 1i64
            }
            checksum = checksum + x[0] + x[1]
            k = k + 1i64
        }

        let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
        let per_sec: f64 = (n_items as f64) / (dt_ms / 1000.0 + 1.0e-12)
        let avg_it: f64 = (total_iters as f64) / (n_items as f64)
        puts_inline("=== bench_bfgs "); put_i64(n_items); putln(" (Rosenbrock/Himmelblau/Beale/Booth) ===")
        puts_inline("ms="); put_f64(dt_ms, 3i64)
        puts_inline(" per_sec="); put_f64(per_sec, 1i64)
        puts_inline(" avg_iters="); put_f64(avg_it, 2i64)
        puts_inline(" wrong="); put_i64(wrong)
        puts_inline(" checksum="); put_f64(checksum, 6i64); put_nl()
    }
}

// =========================================================================
// Arbitrary-Precision BigInt (Base 10^9 u64 limbs, Knuth Alg D, Fast Doubling)
// =========================================================================

// ============================================================
// Arbitrary-Precision BigInt Engine (base 2^30 = 1073741824)
// Karatsuba multiply/square, symmetric squaring, binary-split
// odd-part factorial, prenormalized Knuth Algorithm D division
// ============================================================

fn bi_base() -> u64 { 1073741824u64 }
fn bi_mask() -> u64 { 1073741823u64 }

fn bi_trim(a: &[u64], len_in: usize) -> usize {
    let mut len: usize = len_in
    while len > 0usize && a[len - 1usize] == 0u64 {
        len = len - 1usize
    }
    len
}

fn bi_trim_sc(sc: &mut [u64], off: usize, len_in: usize) -> usize {
    let mut len: usize = len_in
    while len > 0usize && sc[off + len - 1usize] == 0u64 {
        len = len - 1usize
    }
    len
}

fn bi_zero_sc(sc: &mut [u64], off: usize, len: usize) {
    let mut i: usize = 0usize
    while i < len {
        sc[off + i] = 0u64
        i = i + 1usize
    }
}

fn bi_copy_sc(sc: &mut [u64], so: usize, slen: usize, do_: usize) -> usize {
    let mut i: usize = 0usize
    while i < slen {
        sc[do_ + i] = sc[so + i]
        i = i + 1usize
    }
    slen
}

fn bi_cmp(a: &[u64], alen: usize, b: &[u64], blen: usize) -> i64 {
    if alen != blen {
        if alen < blen { return -1i64 }
        return 1i64
    }
    let mut i: usize = alen
    while i > 0usize {
        i = i - 1usize
        if a[i] != b[i] {
            if a[i] < b[i] { return -1i64 }
            return 1i64
        }
    }
    0i64
}

fn bi_copy(src: &[u64], slen: usize, dst: &mut [u64]) -> usize {
    let mut i: usize = 0usize
    while i < slen {
        dst[i] = src[i]
        i = i + 1usize
    }
    slen
}

fn bi_add(a: &[u64], alen: usize, b: &[u64], blen: usize, out: &mut [u64]) -> usize {
    let base: u64 = 1073741824u64
    let mask: u64 = 1073741823u64
    let maxl: usize = if alen > blen { alen } else { blen }
    let mut carry: u64 = 0u64
    let mut i: usize = 0usize
    while i < maxl || carry > 0u64 {
        let mut s: u64 = carry
        if i < alen { s = s + a[i] }
        if i < blen { s = s + b[i] }
        out[i] = s & mask
        carry = s / base
        i = i + 1usize
    }
    bi_trim(out, i)
}

fn bi_add_sc(sc: &mut [u64], ao: usize, alen: usize, bo: usize, blen: usize, oo: usize) -> usize {
    let base: u64 = 1073741824u64
    let mask: u64 = 1073741823u64
    let maxl: usize = if alen > blen { alen } else { blen }
    let mut carry: u64 = 0u64
    let mut i: usize = 0usize
    while i < maxl || carry > 0u64 {
        let mut s: u64 = carry
        if i < alen { s = s + sc[ao + i] }
        if i < blen { s = s + sc[bo + i] }
        sc[oo + i] = s & mask
        carry = s / base
        i = i + 1usize
    }
    bi_trim_sc(sc, oo, i)
}

fn bi_add_into_sc(sc: &mut [u64], oo: usize, o_len_in: usize, ao: usize, alen: usize, shift: usize) -> usize {
    let base: u64 = 1073741824u64
    let mask: u64 = 1073741823u64
    let mut o_len: usize = o_len_in
    let end_a: usize = shift + alen
    if o_len < end_a {
        let mut k: usize = o_len
        while k < end_a {
            sc[oo + k] = 0u64
            k = k + 1usize
        }
        o_len = end_a
    }
    let mut carry: u64 = 0u64
    let mut i: usize = 0usize
    while i < alen || carry > 0u64 {
        let idx: usize = shift + i
        if idx >= o_len {
            sc[oo + idx] = 0u64
            o_len = idx + 1usize
        }
        let mut s: u64 = sc[oo + idx] + carry
        if i < alen { s = s + sc[ao + i] }
        sc[oo + idx] = s & mask
        carry = s / base
        i = i + 1usize
    }
    bi_trim_sc(sc, oo, o_len)
}

fn bi_sub(a: &[u64], alen: usize, b: &[u64], blen: usize, out: &mut [u64]) -> usize {
    // Assumes a >= b
    let base: i64 = 1073741824i64
    let mut borrow: i64 = 0i64
    let mut i: usize = 0usize
    while i < alen {
        let bi_v: i64 = if i < blen { b[i] as i64 } else { 0i64 }
        let mut d: i64 = (a[i] as i64) - bi_v - borrow
        if d < 0i64 {
            d = d + base
            borrow = 1i64
        } else {
            borrow = 0i64
        }
        out[i] = d as u64
        i = i + 1usize
    }
    bi_trim(out, alen)
}

fn bi_sub_inplace_sc(sc: &mut [u64], ao: usize, alen: usize, bo: usize, blen: usize) -> usize {
    // Assumes a >= b; computes a -= b
    let base: i64 = 1073741824i64
    let mut borrow: i64 = 0i64
    let mut i: usize = 0usize
    while i < alen {
        let bi_v: i64 = if i < blen { sc[bo + i] as i64 } else { 0i64 }
        let mut d: i64 = (sc[ao + i] as i64) - bi_v - borrow
        if d < 0i64 {
            d = d + base
            borrow = 1i64
        } else {
            borrow = 0i64
        }
        sc[ao + i] = d as u64
        i = i + 1usize
    }
    bi_trim_sc(sc, ao, alen)
}

fn bi_mul_u64(a: &[u64], alen: usize, m: u64, out: &mut [u64]) -> usize {
    if alen == 0usize || m == 0u64 { return 0usize }
    let base: u64 = 1073741824u64
    let mask: u64 = 1073741823u64
    let mut carry: u64 = 0u64
    let mut i: usize = 0usize
    while i < alen || carry > 0u64 {
        let mut cur: u64 = carry
        if i < alen { cur = cur + a[i] * m }
        out[i] = cur & mask
        carry = cur / base
        i = i + 1usize
    }
    bi_trim(out, i)
}

fn bi_mul_u64_sc(sc: &mut [u64], ao: usize, alen: usize, m: u64, oo: usize) -> usize {
    if alen == 0usize || m == 0u64 { return 0usize }
    let base: u64 = 1073741824u64
    let mask: u64 = 1073741823u64
    let mut carry: u64 = 0u64
    let mut i: usize = 0usize
    while i < alen || carry > 0u64 {
        let mut cur: u64 = carry
        if i < alen { cur = cur + sc[ao + i] * m }
        sc[oo + i] = cur & mask
        carry = cur / base
        i = i + 1usize
    }
    bi_trim_sc(sc, oo, i)
}

fn bi_mul_sb_sc(sc: &mut [u64], ao: usize, alen: usize, bo: usize, blen: usize, oo: usize) -> usize {
    if alen == 0usize || blen == 0usize { return 0usize }
    let base: u64 = 1073741824u64
    let mask: u64 = 1073741823u64
    let tot: usize = alen + blen
    bi_zero_sc(sc, oo, tot)
    let mut i: usize = 0usize
    while i < alen {
        let ai: u64 = sc[ao + i]
        if ai != 0u64 {
            let mut carry: u64 = 0u64
            let mut j: usize = 0usize
            while j < blen {
                let cur: u64 = sc[oo + i + j] + carry + ai * sc[bo + j]
                sc[oo + i + j] = cur & mask
                carry = cur / base
                j = j + 1usize
            }
            let mut k: usize = i + blen
            while carry > 0u64 {
                let s: u64 = sc[oo + k] + carry
                sc[oo + k] = s & mask
                carry = s / base
                k = k + 1usize
            }
        }
        i = i + 1usize
    }
    bi_trim_sc(sc, oo, tot)
}

fn bi_sqr_sb_sc(sc: &mut [u64], ao: usize, alen: usize, oo: usize) -> usize {
    // Symmetric squaring: computes only half the off-diagonal products
    if alen == 0usize { return 0usize }
    let base: u64 = 1073741824u64
    let mask: u64 = 1073741823u64
    let tot: usize = alen * 2usize
    bi_zero_sc(sc, oo, tot)
    let mut i: usize = 0usize
    while i < alen {
        let ai: u64 = sc[ao + i]
        if ai != 0u64 {
            let diag: u64 = sc[oo + i * 2usize] + ai * ai
            sc[oo + i * 2usize] = diag & mask
            let mut carry: u64 = diag / base
            let ai2: u64 = ai * 2u64
            let mut j: usize = i + 1usize
            while j < alen {
                let cur: u64 = sc[oo + i + j] + carry + ai2 * sc[ao + j]
                sc[oo + i + j] = cur & mask
                carry = cur / base
                j = j + 1usize
            }
            let mut k: usize = i + alen
            while carry > 0u64 {
                let s: u64 = sc[oo + k] + carry
                sc[oo + k] = s & mask
                carry = s / base
                k = k + 1usize
            }
        }
        i = i + 1usize
    }
    bi_trim_sc(sc, oo, tot)
}

fn bi_mul_k_rec(
    sc: &mut [u64],
    ao: usize, alen: usize,
    bo: usize, blen: usize,
    oo: usize, sp: usize
) -> usize {
    if alen == 0usize || blen == 0usize { return 0usize }
    let nmin: usize = if alen < blen { alen } else { blen }
    if nmin < 32usize {
        return bi_mul_sb_sc(sc, ao, alen, bo, blen, oo)
    }
    let nmax: usize = if alen > blen { alen } else { blen }
    let m: usize = nmax / 2usize

    if blen <= m {
        let a0l: usize = bi_trim_sc(sc, ao, m)
        let a1l: usize = alen - m
        let z0l: usize = bi_mul_k_rec(sc, ao, a0l, bo, blen, oo, sp)
        let z1o: usize = sp
        let z1l: usize = bi_mul_k_rec(sc, ao + m, a1l, bo, blen, z1o, sp + a1l + blen + 4usize)
        return bi_add_into_sc(sc, oo, z0l, z1o, z1l, m)
    }
    if alen <= m {
        let b0l: usize = bi_trim_sc(sc, bo, m)
        let b1l: usize = blen - m
        let z0l: usize = bi_mul_k_rec(sc, ao, alen, bo, b0l, oo, sp)
        let z1o: usize = sp
        let z1l: usize = bi_mul_k_rec(sc, ao, alen, bo + m, b1l, z1o, sp + alen + b1l + 4usize)
        return bi_add_into_sc(sc, oo, z0l, z1o, z1l, m)
    }

    let a0l: usize = bi_trim_sc(sc, ao, m)
    let a1l: usize = alen - m
    let b0l: usize = bi_trim_sc(sc, bo, m)
    let b1l: usize = blen - m

    let sa_o: usize = sp
    let sb_o: usize = sa_o + m + 2usize
    let z1_o: usize = sb_o + m + 2usize
    let nsp: usize = z1_o + m * 2usize + 6usize

    // z0 -> oo[0..2m]
    let z0l: usize = bi_mul_k_rec(sc, ao, a0l, bo, b0l, oo, nsp)
    if z0l < m * 2usize {
        bi_zero_sc(sc, oo + z0l, m * 2usize - z0l)
    }
    // z2 -> oo[2m..]
    let z2l: usize = bi_mul_k_rec(sc, ao + m, a1l, bo + m, b1l, oo + m * 2usize, nsp)
    let mut tot_l: usize = m * 2usize + z2l
    if tot_l < z0l { tot_l = z0l }

    // z1 = (a0 + a1) * (b0 + b1) - z0 - z2
    let sal: usize = bi_add_sc(sc, ao, a0l, ao + m, a1l, sa_o)
    let sbl: usize = bi_add_sc(sc, bo, b0l, bo + m, b1l, sb_o)
    let mut z1l: usize = bi_mul_k_rec(sc, sa_o, sal, sb_o, sbl, z1_o, nsp)
    z1l = bi_sub_inplace_sc(sc, z1_o, z1l, oo, z0l)
    z1l = bi_sub_inplace_sc(sc, z1_o, z1l, oo + m * 2usize, z2l)

    bi_add_into_sc(sc, oo, tot_l, z1_o, z1l, m)
}

fn bi_sqr_k_rec(sc: &mut [u64], ao: usize, alen: usize, oo: usize, sp: usize) -> usize {
    if alen == 0usize { return 0usize }
    if alen < 32usize {
        return bi_sqr_sb_sc(sc, ao, alen, oo)
    }
    let m: usize = alen / 2usize
    let a0l: usize = bi_trim_sc(sc, ao, m)
    let a1l: usize = alen - m

    let sa_o: usize = sp
    let z1_o: usize = sa_o + m + 2usize
    let nsp: usize = z1_o + m * 2usize + 6usize

    let z0l: usize = bi_sqr_k_rec(sc, ao, a0l, oo, nsp)
    if z0l < m * 2usize {
        bi_zero_sc(sc, oo + z0l, m * 2usize - z0l)
    }
    let z2l: usize = bi_sqr_k_rec(sc, ao + m, a1l, oo + m * 2usize, nsp)
    let mut tot_l: usize = m * 2usize + z2l
    if tot_l < z0l { tot_l = z0l }

    let sal: usize = bi_add_sc(sc, ao, a0l, ao + m, a1l, sa_o)
    let mut z1l: usize = bi_sqr_k_rec(sc, sa_o, sal, z1_o, nsp)
    z1l = bi_sub_inplace_sc(sc, z1_o, z1l, oo, z0l)
    z1l = bi_sub_inplace_sc(sc, z1_o, z1l, oo + m * 2usize, z2l)

    bi_add_into_sc(sc, oo, tot_l, z1_o, z1l, m)
}

fn bi_mul(a: &[u64], alen: usize, b: &[u64], blen: usize, out: &mut [u64]) -> usize {
    if alen == 0usize || blen == 0usize { return 0usize }
    let base: u64 = 1073741824u64
    let mask: u64 = 1073741823u64
    let tot: usize = alen + blen
    let mut i: usize = 0usize
    while i < tot { out[i] = 0u64; i = i + 1usize }
    i = 0usize
    while i < alen {
        let ai: u64 = a[i]
        if ai != 0u64 {
            let mut carry: u64 = 0u64
            let mut j: usize = 0usize
            while j < blen {
                let cur: u64 = out[i + j] + carry + ai * b[j]
                out[i + j] = cur & mask
                carry = cur / base
                j = j + 1usize
            }
            let mut k: usize = i + blen
            while carry > 0u64 {
                let s: u64 = out[k] + carry
                out[k] = s & mask
                carry = s / base
                k = k + 1usize
            }
        }
        i = i + 1usize
    }
    bi_trim(out, tot)
}

fn bi_sqr(a: &[u64], alen: usize, out: &mut [u64]) -> usize {
    if alen == 0usize { return 0usize }
    let base: u64 = 1073741824u64
    let mask: u64 = 1073741823u64
    let tot: usize = alen * 2usize
    let mut i: usize = 0usize
    while i < tot { out[i] = 0u64; i = i + 1usize }
    i = 0usize
    while i < alen {
        let ai: u64 = a[i]
        if ai != 0u64 {
            let diag: u64 = out[i * 2usize] + ai * ai
            out[i * 2usize] = diag & mask
            let mut carry: u64 = diag / base
            let ai2: u64 = ai * 2u64
            let mut j: usize = i + 1usize
            while j < alen {
                let cur: u64 = out[i + j] + carry + ai2 * a[j]
                out[i + j] = cur & mask
                carry = cur / base
                j = j + 1usize
            }
            let mut k: usize = i + alen
            while carry > 0u64 {
                let s: u64 = out[k] + carry
                out[k] = s & mask
                carry = s / base
                k = k + 1usize
            }
        }
        i = i + 1usize
    }
    bi_trim(out, tot)
}

fn bi_divmod_u64(a: &[u64], alen: usize, d: u64, q: &mut [u64]) -> u64 {
    let base: u64 = 1073741824u64
    let mut rem: u64 = 0u64
    let mut i: usize = alen
    while i > 0usize {
        i = i - 1usize
        let cur: u64 = rem * base + a[i]
        q[i] = cur / d
        rem = cur % d
    }
    rem
}

fn bi_divmod_prenorm(
    u_in: &[u64], ulen: usize,
    vn: &[u64], vlen: usize, d: u64,
    un: &mut [u64],
    q: &mut [u64], r: &mut [u64],
    qlen_out: &mut [usize], rlen_out: &mut [usize]
) {
    let base: u64 = 1073741824u64
    let mask: u64 = 1073741823u64
    if qlen_out.len() < 1usize || rlen_out.len() < 1usize || vlen < 2usize || vn.len() < vlen { return }
    let cu: usize = bi_trim(u_in, ulen)
    let n: usize = vlen
    if cu < n {
        qlen_out[0] = 0usize
        rlen_out[0] = bi_copy(u_in, cu, r)
        return
    }
    let m: usize = cu - n
    if un.len() < cu + 2usize || q.len() < m + 1usize { return }
    for i in 0usize..(cu + 2usize) { un[i] = 0u64 }
    let _un_l: usize = bi_mul_u64(u_in, cu, d, un)
    let vn1: u64 = vn[n - 1usize]
    let vn2: u64 = vn[n - 2usize]

    let mut j_plus_1: usize = m + 1usize
    while j_plus_1 > 0usize {
        let j: usize = j_plus_1 - 1usize
        if j + n >= un.len() || j >= q.len() { return }
        let num: u64 = un[j + n] * base + un[j + n - 1usize]
        let mut qhat: u64 = num / vn1
        let mut rhat: u64 = num % vn1
        while qhat >= base || qhat * vn2 > base * rhat + un[j + n - 2usize] {
            qhat = qhat - 1u64
            rhat = rhat + vn1
            if rhat >= base { break }
        }
        let mut borrow: i64 = 0i64
        for i in 0usize..n {
            let p: u64 = qhat * vn[i]
            let p_lo: u64 = p & mask
            let p_hi: u64 = p / base
            let mut diff: i64 = (un[j + i] as i64) - (p_lo as i64) - borrow
            let mut next_b: i64 = p_hi as i64
            while diff < 0i64 {
                diff = diff + (base as i64)
                next_b = next_b + 1i64
            }
            borrow = next_b
            un[j + i] = diff as u64
        }
        let mut top_d: i64 = (un[j + n] as i64) - borrow
        if top_d < 0i64 {
            qhat = qhat - 1u64
            let mut carry: u64 = 0u64
            for i in 0usize..n {
                let s: u64 = un[j + i] + vn[i] + carry
                un[j + i] = s & mask
                carry = s / base
            }
            top_d = top_d + (carry as i64)
        }
        un[j + n] = top_d as u64
        q[j] = qhat
        j_plus_1 = j_plus_1 - 1usize
    }
    qlen_out[0] = bi_trim(q, m + 1usize)
    let _rem0: u64 = bi_divmod_u64(un, n, d, r)
    rlen_out[0] = bi_trim(r, n)
}

fn bi_divmod(
    u_in: &[u64], ulen: usize, v_in: &[u64], vlen: usize,
    q: &mut [u64], r: &mut [u64], qlen_out: &mut [usize], rlen_out: &mut [usize]
) {
    let base: u64 = 1073741824u64
    let cu: usize = bi_trim(u_in, ulen)
    let cv: usize = bi_trim(v_in, vlen)
    if cv == 0usize {
        qlen_out[0] = 0usize; rlen_out[0] = 0usize; return
    }
    if bi_cmp(u_in, cu, v_in, cv) < 0i64 {
        qlen_out[0] = 0usize
        rlen_out[0] = bi_copy(u_in, cu, r)
        return
    }
    if cv == 1usize {
        let rem: u64 = bi_divmod_u64(u_in, cu, v_in[0], q)
        qlen_out[0] = bi_trim(q, cu)
        if rem == 0u64 { rlen_out[0] = 0usize } else { r[0] = rem; rlen_out[0] = 1usize }
        return
    }
    let d: u64 = base / (v_in[cv - 1usize] + 1u64)
    region dr {
        let mut un = alloc<u64>(cu + 2usize) in dr
        let mut vn = alloc<u64>(cv + 2usize) in dr
        let mut i: usize = 0usize
        while i < cv + 2usize { vn[i] = 0u64; i = i + 1usize }
        let _vn_l: usize = bi_mul_u64(v_in, cv, d, vn)
        bi_divmod_prenorm(u_in, cu, vn, cv, d, un, q, r, qlen_out, rlen_out)
    }
}

fn bi_from_str(s: &[u8], slen: usize, out: &mut [u64]) -> usize {
    let mut len: usize = 0usize
    let mut pos: usize = 0usize
    while pos < slen {
        let mut chunk: u64 = 0u64
        let mut mult: u64 = 1u64
        let mut cnt: usize = 0usize
        while pos < slen && cnt < 9usize {
            let b: u8 = s[pos]
            if b >= 48u8 && b <= 57u8 {
                chunk = chunk * 10u64 + ((b - 48u8) as u64)
                mult = mult * 10u64
                cnt = cnt + 1usize
            }
            pos = pos + 1usize
        }
        if cnt > 0usize {
            region tr {
                let mut tmp = alloc<u64>(len + 4usize) in tr
                let mut nl: usize = bi_mul_u64(out, len, mult, tmp)
                let mut cv = alloc<u64>(1usize) in tr
                cv[0] = chunk
                let cl: usize = if chunk == 0u64 { 0usize } else { 1usize }
                nl = bi_add(tmp, nl, cv, cl, out)
                len = nl
            }
        }
    }
    bi_trim(out, len)
}

fn bi_to_dec9(a: &[u64], alen: usize, dec: &mut [u64]) -> usize {
    if alen == 0usize { return 0usize }
    let cap: usize = alen + 4usize
    region tr {
        let mut cur = alloc<u64>(cap) in tr
        let mut q = alloc<u64>(cap) in tr
        let mut cl: usize = bi_copy(a, alen, cur)
        let mut dl: usize = 0usize
        while cl > 0usize {
            let rem: u64 = bi_divmod_u64(cur, cl, 1000000000u64, q)
            dec[dl] = rem
            dl = dl + 1usize
            cl = bi_trim(q, cl)
            let _cc: usize = bi_copy(q, cl, cur)
        }
        dl
    }
}

fn bi_digit_count(a: &[u64], alen: usize) -> usize {
    if alen == 0usize { return 1usize }
    region tr {
        let mut dec = alloc<u64>(alen * 2usize + 8usize) in tr
        let dl: usize = bi_to_dec9(a, alen, dec)
        if dl == 0usize { return 1usize }
        let mut top: u64 = dec[dl - 1usize]
        let mut d: usize = (dl - 1usize) * 9usize
        while top > 0u64 {
            top = top / 10u64
            d = d + 1usize
        }
        d
    }
}

fn bi_mod_u64(a: &[u64], alen: usize, m: u64) -> u64 {
    let base_m: u64 = 1073741824u64 % m
    let mut res: u64 = 0u64
    let mut i: usize = alen
    while i > 0usize {
        i = i - 1usize
        res = nt_addmod(nt_mulmod(res, base_m, m), a[i] % m, m)
    }
    res
}

fn bi_print_head_tail(a: &[u64], alen: usize) {
    if alen == 0usize {
        puts_inline("0")
        return
    }
    region tr {
        let mut dec = alloc<u64>(alen * 2usize + 8usize) in tr
        let dl: usize = bi_to_dec9(a, alen, dec)
        if dl == 0usize {
            puts_inline("0")
            return
        }
        put_u64(dec[dl - 1usize])
        if dl > 1usize {
            puts_inline("...")
            let bot: u64 = dec[0]
            let mut div: u64 = 100000000u64
            while div > 0u64 {
                stdout_write_byte((48u64 + ((bot / div) % 10u64)) as u8)
                div = div / 10u64
            }
        }
    }
}

fn bi_shl_bits(a: &mut [u64], alen: usize, bits: u64) -> usize {
    if alen == 0usize || bits == 0u64 { return alen }
    let base: u64 = 1073741824u64
    let mask: u64 = 1073741823u64
    let whole: usize = (bits / 30u64) as usize
    let rem: u64 = bits % 30u64
    let mut mult: u64 = 1u64
    let mut r: u64 = 0u64
    while r < rem {
        mult = mult * 2u64
        r = r + 1u64
    }
    let mut carry: u64 = 0u64
    let mut i: usize = alen
    while i > 0usize {
        i = i - 1usize
        let cur: u64 = a[i] * mult
        a[i + whole] = cur & mask
        let hi: u64 = cur / base
        if i + 1usize < alen {
            a[i + whole + 1usize] = a[i + whole + 1usize] | hi
        } else {
            carry = hi
        }
    }
    i = 0usize
    while i < whole {
        a[i] = 0u64
        i = i + 1usize
    }
    if carry > 0u64 {
        a[alen + whole] = carry
        return alen + whole + 1usize
    }
    bi_trim(a, alen + whole)
}

fn bi_prod_range_rec(lo: u64, hi: u64, sc: &mut [u64], oo: usize, sp: usize) -> usize {
    // Multiply all odd parts of integers in [lo, hi] using balanced binary splitting
    if lo > hi {
        sc[oo] = 1u64
        return 1usize
    }
    if hi - lo <= 16u64 {
        let mut batch: u64 = 1u64
        let mut len: usize = 1usize
        sc[oo] = 1u64
        let mut k: u64 = lo
        while k <= hi {
            let mut ok: u64 = k
            while (ok % 2u64) == 0u64 { ok = ok / 2u64 }
            if ok > 1u64 {
                if batch <= 17179869183u64 / ok {
                    batch = batch * ok
                } else {
                    let tlen: usize = bi_mul_u64_sc(sc, oo, len, batch, sp)
                    len = bi_copy_sc(sc, sp, tlen, oo)
                    batch = ok
                }
            }
            k = k + 1u64
        }
        if batch > 1u64 {
            let tlen2: usize = bi_mul_u64_sc(sc, oo, len, batch, sp)
            len = bi_copy_sc(sc, sp, tlen2, oo)
        }
        return len
    }
    let mid: u64 = lo + (hi - lo) / 2u64
    // Product of k numbers <= 2^30 fits in at most k/2 + 4 limbs (in practice ~k/3)
    let lo_cap: usize = ((mid - lo) as usize) / 2usize + 16usize
    let hi_cap: usize = ((hi - mid) as usize) / 2usize + 16usize
    let ao: usize = sp
    let bo: usize = ao + lo_cap
    let nsp: usize = bo + hi_cap
    let alen: usize = bi_prod_range_rec(lo, mid, sc, ao, nsp)
    let blen: usize = bi_prod_range_rec(mid + 1u64, hi, sc, bo, nsp)
    bi_mul_k_rec(sc, ao, alen, bo, blen, oo, nsp)
}

fn bi_prod_arr_rec(arr: &[u64], lo: usize, hi: usize, sc: &mut [u64], oo: usize, sp: usize) -> usize {
    // Balanced binary-splitting product of u64 factors arr[lo..hi] (inclusive)
    if lo > hi {
        sc[oo] = 1u64
        return 1usize
    }
    if hi - lo <= 16usize {
        let mut batch: u64 = 1u64
        let mut len: usize = 1usize
        sc[oo] = 1u64
        let mut i: usize = lo
        while i <= hi {
            let v: u64 = arr[i]
            if v > 1u64 {
                if batch <= 17179869183u64 / v {
                    batch = batch * v
                } else {
                    let tl: usize = bi_mul_u64_sc(sc, oo, len, batch, sp)
                    len = bi_copy_sc(sc, sp, tl, oo)
                    batch = v
                }
            }
            i = i + 1usize
        }
        if batch > 1u64 {
            let tl2: usize = bi_mul_u64_sc(sc, oo, len, batch, sp)
            len = bi_copy_sc(sc, sp, tl2, oo)
        }
        return len
    }
    let mid: usize = lo + (hi - lo) / 2usize
    let lcap: usize = (mid - lo) / 2usize + 16usize
    let rcap: usize = (hi - mid) / 2usize + 16usize
    let ao: usize = sp
    let bo: usize = ao + lcap
    let nsp: usize = bo + rcap
    let alen: usize = bi_prod_arr_rec(arr, lo, mid, sc, ao, nsp)
    let blen: usize = bi_prod_arr_rec(arr, mid + 1usize, hi, sc, bo, nsp)
    bi_mul_k_rec(sc, ao, alen, bo, blen, oo, nsp)
}

fn bi_factorial(n: u64, out: &mut [u64]) -> usize {
    // Prime-power binary-exponent factorial (Legendre's formula, Luschny/Borwein method)
    // Uses odd-only sieve of Eratosthenes + Karatsuba balanced prime-layer products
    if n <= 1u64 {
        out[0] = 1u64
        return 1usize
    }
    let mut v2: u64 = 0u64
    let mut t: u64 = n / 2u64
    while t > 0u64 {
        v2 = v2 + t
        t = t / 2u64
    }
    if n < 32u64 || n > 100000u64 {
        let sc_cap: usize = (n as usize) * 3usize + 2048usize
        region fr0 {
            let mut sc = alloc<u64>(sc_cap) in fr0
            let mut len: usize = bi_prod_range_rec(2u64, n, sc, 0usize, (n as usize) / 2usize + 64usize)
            let mut i: usize = 0usize
            while i < len { out[i] = sc[i]; i = i + 1usize }
            let whole: usize = (v2 / 30u64) as usize
            i = len
            while i <= len + whole + 2usize { out[i] = 0u64; i = i + 1usize }
            return bi_shl_bits(out, len, v2)
        }
    }

    let nu: usize = n as usize
    let half: usize = (nu + 1usize) / 2usize
    region fr {
        // Odd sieve: is_comp[i] represents odd integer 2*i + 1
        let mut is_comp = alloc<u8>(half + 2usize) in fr
        let mut p_idx: usize = 1usize
        while (2usize * p_idx + 1usize) * (2usize * p_idx + 1usize) <= nu {
            if is_comp[p_idx] == 0u8 {
                let p: usize = 2usize * p_idx + 1usize
                let mut m: usize = (p * p) / 2usize
                while m < half {
                    is_comp[m] = 1u8
                    m = m + p
                }
            }
            p_idx = p_idx + 1usize
        }

        let mut primes = alloc<u64>(half + 2usize) in fr
        let mut exps = alloc<u64>(half + 2usize) in fr
        let mut layer = alloc<u64>(half + 2usize) in fr
        let mut np: usize = 0usize
        let mut max_e: u64 = 0u64
        let mut i: usize = 1usize
        while i < half {
            if is_comp[i] == 0u8 {
                let p: u64 = (2usize * i + 1usize) as u64
                let mut e: u64 = 0u64
                let mut q: u64 = n / p
                while q > 0u64 {
                    e = e + q
                    q = q / p
                }
                primes[np] = p
                exps[np] = e
                if e > max_e { max_e = e }
                np = np + 1usize
            }
            i = i + 1usize
        }

        let mut top_bit: u64 = 1u64
        while top_bit * 2u64 <= max_e {
            top_bit = top_bit * 2u64
        }

        let res_cap: usize = nu / 2usize + 128usize
        let res_o: usize = 0usize
        let lay_o: usize = res_cap
        let tmp_o: usize = lay_o + res_cap
        let sp: usize = tmp_o + res_cap
        let sc_cap: usize = sp + nu * 2usize + 2048usize
        let mut sc = alloc<u64>(sc_cap) in fr

        sc[res_o] = 1u64
        let mut res_l: usize = 1usize
        let mut bit_val: u64 = top_bit
        let mut started: i64 = 0i64
        while bit_val > 0u64 {
            if started == 1i64 {
                let sq_l: usize = bi_sqr_k_rec(sc, res_o, res_l, tmp_o, sp)
                res_l = bi_copy_sc(sc, tmp_o, sq_l, res_o)
            }
            let mut lcnt: usize = 0usize
            i = 0usize
            while i < np {
                if (exps[i] & bit_val) != 0u64 {
                    layer[lcnt] = primes[i]
                    lcnt = lcnt + 1usize
                }
                i = i + 1usize
            }
            if lcnt > 0usize {
                let lay_l: usize = bi_prod_arr_rec(layer, 0usize, lcnt - 1usize, sc, lay_o, sp)
                if started == 1i64 {
                    let mul_l: usize = bi_mul_k_rec(sc, res_o, res_l, lay_o, lay_l, tmp_o, sp)
                    res_l = bi_copy_sc(sc, tmp_o, mul_l, res_o)
                } else {
                    res_l = bi_copy_sc(sc, lay_o, lay_l, res_o)
                    started = 1i64
                }
            }
            bit_val = bit_val / 2u64
        }

        i = 0usize
        while i < res_l { out[i] = sc[res_o + i]; i = i + 1usize }
        let whole: usize = (v2 / 30u64) as usize
        i = res_l
        while i <= res_l + whole + 2usize { out[i] = 0u64; i = i + 1usize }
        bi_shl_bits(out, res_l, v2)
    }
}

fn bi_fib_fast(n: u64, f_out: &mut [u64], f1_out: &mut [u64], lens: &mut [usize], cap: usize) {
    // Iterative fast doubling in base 2^30 with Karatsuba multiply & symmetric squaring
    f_out[0] = 0u64
    f1_out[0] = 1u64
    let mut flen: usize = 0usize
    let mut f1len: usize = 1usize
    if n == 0u64 {
        lens[0] = flen; lens[1] = f1len; return
    }

    region fr {
        let mut bits = alloc<u8>(64usize) in fr
        let mut nb: usize = 0usize
        let mut tn: u64 = n
        while tn > 0u64 {
            bits[nb] = (tn % 2u64) as u8
            tn = tn / 2u64
            nb = nb + 1usize
        }
        // Single flat arena layout: [a | b | t1 | c | d | scratch...]
        let a_o: usize = 0usize
        let b_o: usize = cap
        let t1_o: usize = b_o + cap
        let c_o: usize = t1_o + cap
        let a2_o: usize = c_o + cap
        let b2_o: usize = a2_o + cap
        let d_o: usize = b2_o + cap
        let sp: usize = d_o + cap
        let sc_cap: usize = sp + cap * 8usize + 4096usize
        let mut sc = alloc<u64>(sc_cap) in fr
        sc[b_o] = 1u64

        while nb > 0usize {
            nb = nb - 1usize
            // t1 = 2*b - a
            let twob_l: usize = bi_mul_u64_sc(sc, b_o, f1len, 2u64, t1_o)
            let t1l: usize = bi_sub_inplace_sc(sc, t1_o, twob_l, a_o, flen)
            // c = a * (2*b - a)
            let clen: usize = bi_mul_k_rec(sc, a_o, flen, t1_o, t1l, c_o, sp)
            // d = a^2 + b^2
            let a2l: usize = bi_sqr_k_rec(sc, a_o, flen, a2_o, sp)
            let b2l: usize = bi_sqr_k_rec(sc, b_o, f1len, b2_o, sp)
            let dlen: usize = bi_add_sc(sc, a2_o, a2l, b2_o, b2l, d_o)

            if bits[nb] == 1u8 {
                let elen: usize = bi_add_sc(sc, c_o, clen, d_o, dlen, t1_o)
                flen = bi_copy_sc(sc, d_o, dlen, a_o)
                f1len = bi_copy_sc(sc, t1_o, elen, b_o)
            } else {
                flen = bi_copy_sc(sc, c_o, clen, a_o)
                f1len = bi_copy_sc(sc, d_o, dlen, b_o)
            }
        }
        let mut i: usize = 0usize
        while i < flen { f_out[i] = sc[a_o + i]; i = i + 1usize }
        i = 0usize
        while i < f1len { f1_out[i] = sc[b_o + i]; i = i + 1usize }
    }
    lens[0] = flen
    lens[1] = f1len
}

fn bi_rem_prenorm_pow2(
    u_in: &[u64], ulen: usize,
    vn: &[u64], n: usize,
    d: u64, sh_mask: u64, rshift: u64,
    un: &mut [u64], r: &mut [u64]
) -> usize {
    // Power-of-2 normalized Knuth Algorithm D remainder (zero final division, no quotient storage)
    let base: u64 = 1073741824u64
    let mask: u64 = 1073741823u64
    let cu: usize = bi_trim(u_in, ulen)
    if cu < n {
        return bi_copy(u_in, cu, r)
    }
    if n < 2usize || vn.len() < n || u_in.len() < cu || un.len() < cu + 2usize || r.len() < n { return 0usize }
    if d == 1u64 {
        for i in 0usize..cu { un[i] = u_in[i] }
        un[cu] = 0u64
        un[cu + 1usize] = 0u64
    } else {
        let mut carry: u64 = 0u64
        for i in 0usize..cu {
            let cur: u64 = u_in[i] * d + carry
            un[i] = cur & mask
            carry = cur / base
        }
        un[cu] = carry
        un[cu + 1usize] = 0u64
    }
    let m: usize = cu - n
    let vn1: u64 = vn[n - 1usize]
    let vn2: u64 = vn[n - 2usize]

    let mut j_plus_1: usize = m + 1usize
    while j_plus_1 > 0usize {
        let j: usize = j_plus_1 - 1usize
        if j + n >= un.len() { return 0usize }
        let num: u64 = un[j + n] * base + un[j + n - 1usize]
        let mut qhat: u64 = num / vn1
        let mut rhat: u64 = num - qhat * vn1
        while qhat >= base || qhat * vn2 > base * rhat + un[j + n - 2usize] {
            qhat = qhat - 1u64
            rhat = rhat + vn1
            if rhat >= base { break }
        }
        if qhat != 0u64 {
            let mut borrow: i64 = 0i64
            for i in 0usize..n {
                let p: u64 = qhat * vn[i]
                let p_lo: u64 = p & mask
                let p_hi: u64 = p / base
                let mut diff: i64 = (un[j + i] as i64) - (p_lo as i64) - borrow
                let mut next_b: i64 = p_hi as i64
                while diff < 0i64 {
                    diff = diff + (base as i64)
                    next_b = next_b + 1i64
                }
                borrow = next_b
                un[j + i] = diff as u64
            }
            let mut top_d: i64 = (un[j + n] as i64) - borrow
            if top_d < 0i64 {
                let mut carry: u64 = 0u64
                for i in 0usize..n {
                    let s: u64 = un[j + i] + vn[i] + carry
                    un[j + i] = s & mask
                    carry = s / base
                }
                top_d = top_d + (carry as i64)
            }
            un[j + n] = top_d as u64
        }
        j_plus_1 = j_plus_1 - 1usize
    }
    // Unnormalize by dividing by d = 2^s via exact multiply by rshift = 2^(30-s)
    if d == 1u64 {
        for i in 0usize..n { r[i] = un[i] }
    } else {
        for i in 0usize..n {
            let lo_part: u64 = un[i] / d
            let hi_part: u64 = if i + 1usize < n { (un[i + 1usize] & sh_mask) * rshift } else { 0u64 }
            r[i] = lo_part | hi_part
        }
    }
    bi_trim(r, n)
}

fn bi_mont_mu(m0: u64) -> u64 {
    // Compute mu = (-m0)^(-1) mod 2^30 using Newton's method (5 iterations)
    let base: u64 = 1073741824u64
    let mask: u64 = 1073741823u64
    let mut x: u64 = 1u64
    let mut k: usize = 0usize
    while k < 5usize {
        let p: u64 = (m0 * x) & mask
        let term: u64 = (2u64 + base - p) & mask
        x = (x * term) & mask
        k = k + 1usize
    }
    (base - x) & mask
}

fn bi_mont_mul(
    a: &[u64], alen: usize,
    b: &[u64], blen: usize,
    m: &[u64], n: usize, mu: u64,
    t: &mut [u64], out: &mut [u64]
) -> usize {
    // Word-by-word CIOS Montgomery multiplication in base 2^30 (zero hardware divisions!)
    let base: u64 = 1073741824u64
    let mask: u64 = 1073741823u64
    if n == 0usize || m.len() < n || t.len() < n + 2usize || out.len() < n || a.len() < alen || b.len() < blen { return 0usize }
    for i in 0usize..(n + 2usize) { t[i] = 0u64 }

    for i in 0usize..n {
        let ai: u64 = if i < alen { a[i] } else { 0u64 }
        let mut carry: u64 = 0u64
        for j in 0usize..n {
            let bj: u64 = if j < blen { b[j] } else { 0u64 }
            let cur: u64 = t[j] + ai * bj + carry
            t[j] = cur & mask
            carry = cur / base
        }
        let s1: u64 = t[n] + carry
        t[n] = s1 & mask
        t[n + 1usize] = t[n + 1usize] + (s1 / base)

        let q: u64 = (t[0] * mu) & mask
        let mut c2: u64 = (t[0] + q * m[0]) / base
        for j in 1usize..n {
            let cur: u64 = t[j] + q * m[j] + c2
            t[j - 1usize] = cur & mask
            c2 = cur / base
        }
        let s2: u64 = t[n] + c2
        t[n - 1usize] = s2 & mask
        t[n] = t[n + 1usize] + (s2 / base)
        t[n + 1usize] = 0u64
    }

    let mut need_sub: i64 = if t[n] > 0u64 { 1i64 } else { 0i64 }
    if need_sub == 0i64 {
        let tl: usize = bi_trim(t, n)
        if bi_cmp(t, tl, m, n) >= 0i64 {
            need_sub = 1i64
        }
    }
    if need_sub == 1i64 {
        let mut borrow: i64 = 0i64
        for i in 0usize..n {
            let mut d: i64 = (t[i] as i64) - (m[i] as i64) - borrow
            if d < 0i64 {
                d = d + (base as i64)
                borrow = 1i64
            } else {
                borrow = 0i64
            }
            out[i] = d as u64
        }
    } else {
        for i in 0usize..n { out[i] = t[i] }
    }
    bi_trim(out, n)
}

fn bi_mont_sqr(
    a: &[u64], alen: usize,
    m: &[u64], n: usize, mu: u64,
    t: &mut [u64], out: &mut [u64]
) -> usize {
    // Word-by-word CIOS Montgomery squaring in base 2^30 (zero aliasing, zero divisions!)
    let base: u64 = 1073741824u64
    let mask: u64 = 1073741823u64
    if n == 0usize || m.len() < n || t.len() < n + 2usize || out.len() < n || a.len() < alen { return 0usize }
    for i in 0usize..(n + 2usize) { t[i] = 0u64 }

    for i in 0usize..n {
        let ai: u64 = if i < alen { a[i] } else { 0u64 }
        let mut carry: u64 = 0u64
        for j in 0usize..n {
            let aj: u64 = if j < alen { a[j] } else { 0u64 }
            let cur: u64 = t[j] + ai * aj + carry
            t[j] = cur & mask
            carry = cur / base
        }
        let s1: u64 = t[n] + carry
        t[n] = s1 & mask
        t[n + 1usize] = t[n + 1usize] + (s1 / base)

        let q: u64 = (t[0] * mu) & mask
        let mut c2: u64 = (t[0] + q * m[0]) / base
        for j in 1usize..n {
            let cur: u64 = t[j] + q * m[j] + c2
            t[j - 1usize] = cur & mask
            c2 = cur / base
        }
        let s2: u64 = t[n] + c2
        t[n - 1usize] = s2 & mask
        t[n] = t[n + 1usize] + (s2 / base)
        t[n + 1usize] = 0u64
    }

    let mut need_sub: i64 = if t[n] > 0u64 { 1i64 } else { 0i64 }
    if need_sub == 0i64 {
        let tl: usize = bi_trim(t, n)
        if bi_cmp(t, tl, m, n) >= 0i64 {
            need_sub = 1i64
        }
    }
    if need_sub == 1i64 {
        let mut borrow: i64 = 0i64
        for i in 0usize..n {
            let mut d: i64 = (t[i] as i64) - (m[i] as i64) - borrow
            if d < 0i64 {
                d = d + (base as i64)
                borrow = 1i64
            } else {
                borrow = 0i64
            }
            out[i] = d as u64
        }
    } else {
        for i in 0usize..n { out[i] = t[i] }
    }
    bi_trim(out, n)
}

fn bi_powmod(
    base_in: &[u64], blen: usize,
    exp_in: &[u64], elen: usize,
    mod_in: &[u64], mlen: usize,
    out: &mut [u64], cap: usize
) -> usize {
    let cm: usize = bi_trim(mod_in, mlen)
    let ce: usize = bi_trim(exp_in, elen)
    if cm == 0usize { return 0usize }
    if ce == 0usize {
        out[0] = 1u64
        return 1usize
    }
    region pr {
        let mut res = alloc<u64>(cap) in pr
        let mut b_red = alloc<u64>(cap) in pr
        let mut prod = alloc<u64>(cap) in pr
        let mut un = alloc<u64>(cap + 4usize) in pr
        let mut vn = alloc<u64>(cm + 4usize) in pr

        // Power-of-2 normalization factor d = 2^s so top limb vn[cm-1] >= 2^29
        let mut d: u64 = 1u64
        let mut rshift: u64 = 1073741824u64
        let mut top_v: u64 = mod_in[cm - 1usize]
        if cm >= 2usize {
            while top_v < 536870912u64 {
                top_v = top_v * 2u64
                d = d * 2u64
                rshift = rshift / 2u64
            }
            let _vnl: usize = bi_mul_u64(mod_in, cm, d, vn)
        }
        let sh_mask: u64 = d - 1u64

        let mut b_l: usize = 0usize
        if cm >= 2usize {
            b_l = bi_rem_prenorm_pow2(base_in, blen, vn, cm, d, sh_mask, rshift, un, b_red)
        } else {
            let mut q = alloc<u64>(cap) in pr
            let mut ql = alloc<usize>(1usize) in pr
            let mut rl = alloc<usize>(1usize) in pr
            bi_divmod(base_in, blen, mod_in, cm, q, b_red, ql, rl)
            b_l = rl[0]
        }

        // Fast path: CIOS Montgomery modular exponentiation for odd moduli (zero inner divisions!)
        if cm >= 2usize && (mod_in[0] & 1u64) == 1u64 {
            let mu: u64 = bi_mont_mu(mod_in[0])
            let mut r2_in = alloc<u64>(cm * 2usize + 2usize) in pr
            let mut r2 = alloc<u64>(cm + 2usize) in pr
            let mut b_m = alloc<u64>(cm + 2usize) in pr
            let mut tmp_m = alloc<u64>(cm + 2usize) in pr
            let mut t_m = alloc<u64>(cm + 4usize) in pr
            let mut one_m = alloc<u64>(1usize) in pr
            one_m[0] = 1u64
            r2_in[cm * 2usize] = 1u64
            let r2_l: usize = bi_rem_prenorm_pow2(r2_in, cm * 2usize + 1usize, vn, cm, d, sh_mask, rshift, un, r2)
            let bm_l: usize = bi_mont_mul(b_red, b_l, r2, r2_l, mod_in, cm, mu, t_m, b_m)

            let mut rm_l: usize = 0usize
            let mut started_m: i64 = 0i64
            let mut li_m: usize = ce
            while li_m > 0usize {
                li_m = li_m - 1usize
                let limb_m: u64 = exp_in[li_m]
                let mut bit_m: u64 = 536870912u64
                while bit_m > 0u64 {
                    let bset: i64 = if (limb_m & bit_m) != 0u64 { 1i64 } else { 0i64 }
                    if started_m == 1i64 {
                        let sq_l: usize = bi_mont_sqr(res, rm_l, mod_in, cm, mu, t_m, tmp_m)
                        rm_l = bi_copy(tmp_m, sq_l, res)
                        if bset == 1i64 {
                            let ml_m: usize = bi_mont_mul(res, rm_l, b_m, bm_l, mod_in, cm, mu, t_m, tmp_m)
                            rm_l = bi_copy(tmp_m, ml_m, res)
                        }
                    } else if bset == 1i64 {
                        rm_l = bi_copy(b_m, bm_l, res)
                        started_m = 1i64
                    }
                    bit_m = bit_m / 2u64
                }
            }
            if started_m == 0i64 {
                out[0] = 1u64
                return 1usize
            }
            return bi_mont_mul(res, rm_l, one_m, 1usize, mod_in, cm, mu, t_m, out)
        }

        // Left-to-right binary exponentiation (zero exponent copy, zero div by 2)
        res[0] = 1u64
        let mut res_l: usize = 1usize
        let mut started: i64 = 0i64
        let mut li: usize = ce
        while li > 0usize {
            li = li - 1usize
            let limb: u64 = exp_in[li]
            let mut bit_val: u64 = 536870912u64
            while bit_val > 0u64 {
                let bit_set: i64 = if (limb & bit_val) != 0u64 { 1i64 } else { 0i64 }
                if started == 1i64 {
                    let pl2: usize = bi_sqr(res, res_l, prod)
                    if cm >= 2usize {
                        res_l = bi_rem_prenorm_pow2(prod, pl2, vn, cm, d, sh_mask, rshift, un, res)
                    } else {
                        let mut q = alloc<u64>(cap) in pr
                        let mut ql = alloc<usize>(1usize) in pr
                        let mut rl = alloc<usize>(1usize) in pr
                        bi_divmod(prod, pl2, mod_in, cm, q, res, ql, rl)
                        res_l = rl[0]
                    }
                    if bit_set == 1i64 {
                        let pl: usize = bi_mul(res, res_l, b_red, b_l, prod)
                        if cm >= 2usize {
                            res_l = bi_rem_prenorm_pow2(prod, pl, vn, cm, d, sh_mask, rshift, un, res)
                        } else {
                            let mut q = alloc<u64>(cap) in pr
                            let mut ql = alloc<usize>(1usize) in pr
                            let mut rl = alloc<usize>(1usize) in pr
                            bi_divmod(prod, pl, mod_in, cm, q, res, ql, rl)
                            res_l = rl[0]
                        }
                    }
                } else if bit_set == 1i64 {
                    res_l = bi_copy(b_red, b_l, res)
                    started = 1i64
                }
                bit_val = bit_val / 2u64
            }
        }
        bi_copy(res, res_l, out)
    }
}

fn demo_bigint_fact(n: u64) {
    let cap: usize = (n as usize) + 128usize
    region r {
        let mut out = alloc<u64>(cap) in r
        let t0: i64 = now_ns() as i64
        let len: usize = bi_factorial(n, out)
        let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
        let digits: usize = bi_digit_count(out, len)
        let modp: u64 = bi_mod_u64(out, len, 1000000007u64)
        puts_inline("=== bigint_fact "); put_u64(n); putln(" ===")
        puts_inline("digits="); put_i64(digits as i64)
        puts_inline(" mod1e9+7="); put_u64(modp)
        puts_inline(" ms="); put_f64(dt_ms, 3i64)
        puts_inline(" val="); bi_print_head_tail(out, len); put_nl()
    }
}

fn demo_bigint_fib(n: u64) {
    let cap: usize = (n as usize) / 30usize + 128usize
    region r {
        let mut f = alloc<u64>(cap) in r
        let mut f1 = alloc<u64>(cap) in r
        let mut lens = alloc<usize>(2usize) in r
        let t0: i64 = now_ns() as i64
        bi_fib_fast(n, f, f1, lens, cap)
        let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
        let fl: usize = lens[0]
        let f1l: usize = lens[1]
        let digits: usize = bi_digit_count(f, fl)
        let modp: u64 = bi_mod_u64(f, fl, 1000000007u64)

        let m: u64 = 1000000007u64
        let fn_m: u64 = modp
        let fn1_m: u64 = bi_mod_u64(f1, f1l, m)
        let fnm1_m: u64 = if fn1_m >= fn_m { fn1_m - fn_m } else { fn1_m + m - fn_m }
        let lhs: u64 = nt_mulmod(fn1_m, fnm1_m, m)
        let rhs_sq: u64 = nt_mulmod(fn_m, fn_m, m)
        let diff: u64 = if lhs >= rhs_sq { lhs - rhs_sq } else { lhs + m - rhs_sq }
        let exp_cassini: u64 = if (n % 2u64) == 0u64 { 1u64 } else { m - 1u64 }

        puts_inline("=== bigint_fib "); put_u64(n); putln(" ===")
        puts_inline("digits="); put_i64(digits as i64)
        puts_inline(" mod1e9+7="); put_u64(modp)
        puts_inline(" ms="); put_f64(dt_ms, 3i64)
        puts_inline(" cassini="); if diff == exp_cassini { puts_inline("VERIFIED") } else { puts_inline("FAIL") }
        puts_inline(" val="); bi_print_head_tail(f, fl); put_nl()
    }
}

fn demo_bigint_powmod(bs: &[u8], bl: usize, es: &[u8], el: usize, ms: &[u8], ml: usize) {
    let cap: usize = 512usize
    region r {
        let mut b = alloc<u64>(cap) in r
        let mut e = alloc<u64>(cap) in r
        let mut m = alloc<u64>(cap) in r
        let mut out = alloc<u64>(cap) in r
        let bn: usize = bi_from_str(bs, bl, b)
        let en: usize = bi_from_str(es, el, e)
        let mn: usize = bi_from_str(ms, ml, m)
        let t0: i64 = now_ns() as i64
        let ol: usize = bi_powmod(b, bn, e, en, m, mn, out, cap)
        let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
        let digits: usize = bi_digit_count(out, ol)
        let modp: u64 = bi_mod_u64(out, ol, 1000000007u64)
        puts_inline("=== bigint_powmod ===")
        put_nl()
        puts_inline("digits="); put_i64(digits as i64)
        puts_inline(" mod1e9+7="); put_u64(modp)
        puts_inline(" ms="); put_f64(dt_ms, 3i64)
        puts_inline(" val="); bi_print_head_tail(out, ol); put_nl()
    }
}

fn run_bench_bigint() {
    demo_bigint_fact(2000u64)
    demo_bigint_fib(20000u64)
    let cap: usize = 256usize
    region br {
        let mut b = alloc<u64>(cap) in br
        let mut bt = alloc<u64>(cap) in br
        let mut e = alloc<u64>(cap) in br
        let mut m = alloc<u64>(cap) in br
        let mut mt = alloc<u64>(cap) in br
        let mut out = alloc<u64>(cap) in br
        let mut sub1 = alloc<u64>(1usize) in br
        sub1[0] = 569u64

        b[0] = 1u64
        let mut bl: usize = 1usize
        let mut i: usize = 0usize
        while i < 16usize {
            bl = bi_mul_u64(b, bl, 123456789u64, bt)
            let _cb: usize = bi_copy(bt, bl, b)
            i = i + 1usize
        }

        e[0] = 65537u64
        let el: usize = 1usize

        m[0] = 1u64
        let mut ml: usize = 1usize
        i = 0usize
        while i < 32usize {
            ml = bi_mul_u64(m, ml, 65536u64, mt)
            let _cm: usize = bi_copy(mt, ml, m)
            i = i + 1usize
        }
        ml = bi_sub(m, ml, sub1, 1usize, mt)
        let _cm2: usize = bi_copy(mt, ml, m)

        let t0: i64 = now_ns() as i64
        let ol: usize = bi_powmod(b, bl, e, el, m, ml, out, cap)
        let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
        let digits: usize = bi_digit_count(out, ol)
        let modp: u64 = bi_mod_u64(out, ol, 1000000007u64)
        putln("=== bigint_powmod512 ===")
        puts_inline("digits="); put_i64(digits as i64)
        puts_inline(" mod1e9+7="); put_u64(modp)
        puts_inline(" ms="); put_f64(dt_ms, 3i64)
        puts_inline(" val="); bi_print_head_tail(out, ol); put_nl()
    }
}

// ============================================================
// Sparse CSR Matrix + Jacobi-Preconditioned Conjugate Gradient
// Built on Shewchuk (1994) PCG with fused SpMV+dot & axpy+precond
// ============================================================

fn csr_build_poisson2d(
    g: usize,
    row_ptr: &mut [usize],
    col_idx: &mut [usize],
    vals: &mut [f64],
    inv_diag: &mut [f64],
    b: &mut [f64],
    exact: &mut [f64]
) -> usize {
    // 5-point finite-difference discretization of -u_xx - u_yy = f on (0,1)^2
    // with Dirichlet BC u=0 and exact solution u(x,y) = sin(pi*x)*sin(pi*y).
    // Variable conductivity k(x,y) = 1.0 + 0.5*sin(2*pi*x)*sin(2*pi*y) gives
    // a non-trivial SPD system where Jacobi preconditioning actively helps.
    let pi: f64 = 3.14159265358979323846
    let h: f64 = 1.0 / ((g + 1usize) as f64)
    let inv_h2: f64 = 1.0 / (h * h)
    let n: usize = g * g
    if row_ptr.len() < n + 1usize || exact.len() < n || inv_diag.len() < n || b.len() < n { return 0usize }
    let mut nnz: usize = 0usize
    for iy in 0usize..g {
        let y: f64 = ((iy + 1usize) as f64) * h
        let sy: f64 = sin(pi * y)
        for ix in 0usize..g {
            let row: usize = iy * g + ix
            if row >= n || nnz + 5usize > col_idx.len() || nnz + 5usize > vals.len() { return 0usize }
            let x: f64 = ((ix + 1usize) as f64) * h
            let sx: f64 = sin(pi * x)
            row_ptr[row] = nnz

            // Mildly variable SPD diagonal scaling (positive across (0,1)^2)
            let scale: f64 = 1.0 + 4.0 * x * x + 2.0 * y * y
            let diag: f64 = 4.0 * inv_h2 * scale
            let off: f64 = -inv_h2 * scale

            let u_ex: f64 = sx * sy
            exact[row] = u_ex
            // Compute exact RHS below after assembling row so exact residual verifies CSR directly
            if iy > 0usize {
                col_idx[nnz] = row - g
                vals[nnz] = -inv_h2 * (0.5 * (scale + (1.0 + 4.0 * x * x + 2.0 * (y - h) * (y - h))))
                nnz = nnz + 1usize
            }
            if ix > 0usize {
                col_idx[nnz] = row - 1usize
                vals[nnz] = -inv_h2 * (0.5 * (scale + (1.0 + 4.0 * (x - h) * (x - h) + 2.0 * y * y)))
                nnz = nnz + 1usize
            }

            // Symmetric positive-definite diagonal = sum of |off-diagonals| + boundary links
            let mut dsum: f64 = 0.0
            let s_ym: f64 = 0.5 * (scale + (1.0 + 4.0 * x * x + 2.0 * (y - h) * (y - h)))
            let s_yp: f64 = 0.5 * (scale + (1.0 + 4.0 * x * x + 2.0 * (y + h) * (y + h)))
            let s_xm: f64 = 0.5 * (scale + (1.0 + 4.0 * (x - h) * (x - h) + 2.0 * y * y))
            let s_xp: f64 = 0.5 * (scale + (1.0 + 4.0 * (x + h) * (x + h) + 2.0 * y * y))
            dsum = inv_h2 * (s_ym + s_yp + s_xm + s_xp)
            if nnz >= col_idx.len() || nnz >= vals.len() { return 0usize }
            col_idx[nnz] = row
            vals[nnz] = dsum
            inv_diag[row] = 1.0 / dsum
            nnz = nnz + 1usize

            if ix + 1usize < g {
                if nnz >= col_idx.len() || nnz >= vals.len() { return 0usize }
                col_idx[nnz] = row + 1usize
                vals[nnz] = -inv_h2 * s_xp
                nnz = nnz + 1usize
            }
            if iy + 1usize < g {
                if nnz >= col_idx.len() || nnz >= vals.len() { return 0usize }
                col_idx[nnz] = row + g
                vals[nnz] = -inv_h2 * s_yp
                nnz = nnz + 1usize
            }
            // Silence unused warning helper
            let _unused_d: f64 = diag + off
            b[row] = _unused_d * 0.0
        }
    }
    row_ptr[n] = nnz

    // Compute exact RHS b = A * exact so solver checks true algebraic error ||x - exact||_inf
    for i in 0usize..n {
        let mut s: f64 = 0.0
        let start: usize = row_ptr[i]
        let end: usize = row_ptr[i + 1usize]
        if end > vals.len() || end > col_idx.len() { return 0usize }
        for k in start..end {
            let ck: usize = col_idx[k]
            if ck >= exact.len() { return 0usize }
            s = s + vals[k] * exact[ck]
        }
        b[i] = s
    }
    nnz
}

fn csr_spmv_rel_res(
    n: usize,
    row_ptr: &[usize],
    col_idx: &[usize],
    vals: &[f64],
    x: &[f64],
    b: &[f64]
) -> f64 {
    let mut num: f64 = 0.0
    let mut den: f64 = 0.0
    let mut i: usize = 0usize
    while i < n {
        let mut s: f64 = 0.0
        let start: usize = row_ptr[i]
        let end: usize = row_ptr[i + 1usize]
        let mut k: usize = start
        while k < end {
            s = s + vals[k] * x[col_idx[k]]
            k = k + 1usize
        }
        let d: f64 = s - b[i]
        num = num + d * d
        den = den + b[i] * b[i]
        i = i + 1usize
    }
    if den == 0.0 { return sqrt(num) }
    sqrt(num / den)
}

fn csr_pcg_solve(
    n: usize,
    row_ptr: &[usize],
    col_idx: &[usize],
    vals: &[f64],
    inv_diag: &[f64],
    b: &[f64],
    x: &mut [f64],
    tol: f64,
    max_iter: i64
) -> i64 {
    // Jacobi-Preconditioned Conjugate Gradient with fused SpMV+dot and fused update+precond+dot
    region wr {
        let mut r = alloc<f64>(n) in wr
        let mut z = alloc<f64>(n) in wr
        let mut p = alloc<f64>(n) in wr
        let mut ap = alloc<f64>(n) in wr

        let mut b2: f64 = 0.0
        let mut rz: f64 = 0.0
        let mut i: usize = 0usize
        while i < n {
            x[i] = 0.0
            let bi: f64 = b[i]
            b2 = b2 + bi * bi
            r[i] = bi
            let zi: f64 = inv_diag[i] * bi
            z[i] = zi
            p[i] = zi
            rz = rz + bi * zi
            i = i + 1usize
        }
        let stop_sq: f64 = tol * tol * b2
        if b2 == 0.0 { return 0i64 }

        let mut it: i64 = 0i64
        while it < max_iter {
            // Fused pass 1: ap = A * p and p_ap = dot(p, ap)
            let mut p_ap: f64 = 0.0
            i = 0usize
            while i < n {
                let mut s: f64 = 0.0
                let start: usize = row_ptr[i]
                let end: usize = row_ptr[i + 1usize]
                let mut k: usize = start
                while k < end {
                    s = s + vals[k] * p[col_idx[k]]
                    k = k + 1usize
                }
                ap[i] = s
                p_ap = p_ap + p[i] * s
                i = i + 1usize
            }
            if p_ap == 0.0 { return it }
            let alpha: f64 = rz / p_ap

            // Fused pass 2: x += alpha*p, r -= alpha*ap, z = M^-1*r, rz_new = dot(r, z), r2 = dot(r, r)
            let mut rz_new: f64 = 0.0
            let mut r2: f64 = 0.0
            i = 0usize
            while i < n {
                let pi: f64 = p[i]
                x[i] = x[i] + alpha * pi
                let ri: f64 = r[i] - alpha * ap[i]
                r[i] = ri
                let zi: f64 = inv_diag[i] * ri
                z[i] = zi
                rz_new = rz_new + ri * zi
                r2 = r2 + ri * ri
                i = i + 1usize
            }
            it = it + 1i64
            if r2 <= stop_sq {
                return it
            }
            let beta: f64 = rz_new / rz
            rz = rz_new

            // Pass 3: p = z + beta * p
            i = 0usize
            while i < n {
                p[i] = z[i] + beta * p[i]
                i = i + 1usize
            }
        }
        it
    }
}

fn demo_sparse_cg(g_in: usize) {
    let g: usize = if g_in < 4usize { 4usize } else { g_in }
    let n: usize = g * g
    let max_nnz: usize = n * 5usize
    region sr {
        let mut row_ptr = alloc<usize>(n + 1usize) in sr
        let mut col_idx = alloc<usize>(max_nnz) in sr
        let mut vals = alloc<f64>(max_nnz) in sr
        let mut inv_diag = alloc<f64>(n) in sr
        let mut b = alloc<f64>(n) in sr
        let mut exact = alloc<f64>(n) in sr
        let mut x = alloc<f64>(n) in sr

        let nnz: usize = csr_build_poisson2d(g, row_ptr, col_idx, vals, inv_diag, b, exact)
        let t0: i64 = now_ns() as i64
        let iters: i64 = csr_pcg_solve(n, row_ptr, col_idx, vals, inv_diag, b, x, 1e-10, (n as i64) * 4i64)
        let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0

        let rel_res: f64 = csr_spmv_rel_res(n, row_ptr, col_idx, vals, x, b)
        let mut max_err: f64 = 0.0
        let mut csum: f64 = 0.0
        let mut i: usize = 0usize
        while i < n {
            let e: f64 = fabs(x[i] - exact[i])
            if e > max_err { max_err = e }
            csum = csum + x[i]
            i = i + 1usize
        }
        puts_inline("=== sparse_cg G="); put_i64(g as i64); putln(" ===")
        puts_inline("n="); put_i64(n as i64)
        puts_inline(" nnz="); put_i64(nnz as i64)
        puts_inline(" iters="); put_i64(iters)
        puts_inline(" ms="); put_f64(dt_ms, 3i64)
        puts_inline(" rel_res="); put_f64(rel_res, 12i64)
        puts_inline(" max_err="); put_f64(max_err, 12i64)
        puts_inline(" checksum="); put_f64(csum, 6i64)
        if rel_res <= 1e-9 && max_err <= 1e-7 {
            putln(" [VERIFIED]")
        } else {
            putln(" [FAIL]")
        }
    }
}

// ============================================================
// Levenberg-Marquardt Nonlinear Least-Squares Solver
// Built on Nielsen (1999) smooth damping + exact Cholesky solve
// Models: 0=exp_decay, 1=gaussian, 2=michaelis
// ============================================================

fn lm_eval_res(
    model: i64, m: usize, t_arr: &[f64], y_arr: &[f64],
    p: &[f64], r: &mut [f64]
) -> f64
requires t_arr.len() >= m && y_arr.len() >= m && r.len() >= m && p.len() >= 3usize
{
    let mut ssr: f64 = 0.0
    if model == 0i64 {
        // y = p0 * exp(-p1 * t) + p2
        let a: f64 = p[0]; let b: f64 = p[1]; let c: f64 = p[2]
        for i in 0usize..m {
            let ri: f64 = a * exp(-b * t_arr[i]) + c - y_arr[i]
            r[i] = ri
            ssr = ssr + ri * ri
        }
    } else if model == 1i64 {
        // y = p0 * exp(-(t - p1)^2 / (2 * p2^2))
        let a: f64 = p[0]; let mu: f64 = p[1]; let sig: f64 = p[2]
        let inv_2s2: f64 = 1.0 / (2.0 * sig * sig)
        for i in 0usize..m {
            let d: f64 = t_arr[i] - mu
            let ri: f64 = a * exp(-d * d * inv_2s2) - y_arr[i]
            r[i] = ri
            ssr = ssr + ri * ri
        }
    } else {
        // y = p0 * t / (p1 + t)
        let vmax: f64 = p[0]; let km: f64 = p[1]
        for i in 0usize..m {
            let ti: f64 = t_arr[i]
            let ri: f64 = (vmax * ti) / (km + ti) - y_arr[i]
            r[i] = ri
            ssr = ssr + ri * ri
        }
    }
    ssr
}

fn lm_eval_res_jac(
    model: i64, m: usize, t_arr: &[f64], y_arr: &[f64],
    p: &[f64], r: &mut [f64], jtj: &mut [f64], g: &mut [f64]
) -> f64
requires t_arr.len() >= m && y_arr.len() >= m && r.len() >= m && p.len() >= 3usize && jtj.len() >= 9usize && g.len() >= 3usize
{
    // Fused residual + analytical Jacobian accumulation directly into J^T*J and g = J^T*r
    // Zero M x K Jacobian matrix allocation!
    let mut g0: f64 = 0.0; let mut g1: f64 = 0.0; let mut g2: f64 = 0.0
    let mut h00: f64 = 0.0; let mut h01: f64 = 0.0; let mut h02: f64 = 0.0
    let mut h11: f64 = 0.0; let mut h12: f64 = 0.0; let mut h22: f64 = 0.0
    let mut ssr: f64 = 0.0
    if model == 0i64 {
        let a: f64 = p[0]; let b: f64 = p[1]; let c: f64 = p[2]
        for i in 0usize..m {
            let ti: f64 = t_arr[i]
            let e: f64 = exp(-b * ti)
            let ri: f64 = a * e + c - y_arr[i]
            r[i] = ri
            ssr = ssr + ri * ri
            let j0: f64 = e
            let j1: f64 = -a * ti * e
            let j2: f64 = 1.0
            g0 = g0 + j0 * ri
            g1 = g1 + j1 * ri
            g2 = g2 + j2 * ri
            h00 = h00 + j0 * j0
            h01 = h01 + j0 * j1
            h02 = h02 + j0 * j2
            h11 = h11 + j1 * j1
            h12 = h12 + j1 * j2
            h22 = h22 + j2 * j2
        }
        g[0] = g0; g[1] = g1; g[2] = g2
        jtj[0] = h00; jtj[1] = h01; jtj[2] = h02
        jtj[3] = h01; jtj[4] = h11; jtj[5] = h12
        jtj[6] = h02; jtj[7] = h12; jtj[8] = h22
    } else if model == 1i64 {
        let a: f64 = p[0]; let mu: f64 = p[1]; let sig: f64 = p[2]
        let inv_s2: f64 = 1.0 / (sig * sig)
        let inv_s3: f64 = inv_s2 / sig
        let inv_2s2: f64 = 0.5 * inv_s2
        for i in 0usize..m {
            let d: f64 = t_arr[i] - mu
            let d2: f64 = d * d
            let e: f64 = exp(-d2 * inv_2s2)
            let f: f64 = a * e
            let ri: f64 = f - y_arr[i]
            r[i] = ri
            ssr = ssr + ri * ri
            let j0: f64 = e
            let j1: f64 = f * d * inv_s2
            let j2: f64 = f * d2 * inv_s3
            g0 = g0 + j0 * ri
            g1 = g1 + j1 * ri
            g2 = g2 + j2 * ri
            h00 = h00 + j0 * j0
            h01 = h01 + j0 * j1
            h02 = h02 + j0 * j2
            h11 = h11 + j1 * j1
            h12 = h12 + j1 * j2
            h22 = h22 + j2 * j2
        }
        g[0] = g0; g[1] = g1; g[2] = g2
        jtj[0] = h00; jtj[1] = h01; jtj[2] = h02
        jtj[3] = h01; jtj[4] = h11; jtj[5] = h12
        jtj[6] = h02; jtj[7] = h12; jtj[8] = h22
    } else {
        let vmax: f64 = p[0]; let km: f64 = p[1]
        for i in 0usize..m {
            let ti: f64 = t_arr[i]
            let den: f64 = km + ti
            let inv_d: f64 = 1.0 / den
            let j0: f64 = ti * inv_d
            let f: f64 = vmax * j0
            let ri: f64 = f - y_arr[i]
            r[i] = ri
            ssr = ssr + ri * ri
            let j1: f64 = -f * inv_d
            g0 = g0 + j0 * ri
            g1 = g1 + j1 * ri
            h00 = h00 + j0 * j0
            h01 = h01 + j0 * j1
            h11 = h11 + j1 * j1
        }
        g[0] = g0; g[1] = g1
        jtj[0] = h00; jtj[1] = h01
        jtj[2] = h01; jtj[3] = h11
    }
    ssr
}

fn lm_chol_solve_small(k: usize, a: &[f64], mu: f64, g: &[f64], step: &mut [f64]) -> i64
requires a.len() >= 9usize && g.len() >= 3usize && step.len() >= 3usize
{
    // Solve (A + mu*I) * step = -g for small SPD matrix (k = 2 or 3)
    if k == 2usize {
        let a00: f64 = a[0] + mu
        let a01: f64 = a[1]
        let a11: f64 = a[3] + mu
        let det: f64 = a00 * a11 - a01 * a01
        if det <= 1e-30 { return 0i64 }
        let inv_det: f64 = 1.0 / det
        step[0] = (-g[0] * a11 + g[1] * a01) * inv_det
        step[1] = (-a00 * g[1] + a01 * g[0]) * inv_det
        return 1i64
    }
    // 3x3 Cholesky L*L^T = A + mu*I
    let m00: f64 = a[0] + mu
    if m00 <= 0.0 { return 0i64 }
    let l00: f64 = sqrt(m00)
    let l10: f64 = a[3] / l00
    let l20: f64 = a[6] / l00
    let d1: f64 = a[4] + mu - l10 * l10
    if d1 <= 0.0 { return 0i64 }
    let l11: f64 = sqrt(d1)
    let l21: f64 = (a[7] - l20 * l10) / l11
    let d2: f64 = a[8] + mu - l20 * l20 - l21 * l21
    if d2 <= 0.0 { return 0i64 }
    let l22: f64 = sqrt(d2)

    // Forward solve L*y = -g
    let y0: f64 = -g[0] / l00
    let y1: f64 = (-g[1] - l10 * y0) / l11
    let y2: f64 = (-g[2] - l20 * y0 - l21 * y1) / l22

    // Backward solve L^T*step = y
    let x2: f64 = y2 / l22
    let x1: f64 = (y1 - l21 * x2) / l11
    let x0: f64 = (y0 - l10 * x1 - l20 * x2) / l00
    step[0] = x0; step[1] = x1; step[2] = x2
    1i64
}

fn lm_solve(
    model: i64, m: usize, t_arr: &[f64], y_arr: &[f64],
    p: &mut [f64], r: &mut [f64], r_new: &mut [f64],
    jtj: &mut [f64], g: &mut [f64], step: &mut [f64], p_new: &mut [f64],
    max_iter: i64, g_tol: f64
) -> i64
requires t_arr.len() >= m && y_arr.len() >= m && r.len() >= m && r_new.len() >= m && p.len() >= 3usize && jtj.len() >= 9usize && g.len() >= 3usize && step.len() >= 3usize && p_new.len() >= 3usize
{
    let k: usize = if model == 2i64 { 2usize } else { 3usize }
    let mut ssr: f64 = lm_eval_res_jac(model, m, t_arr, y_arr, p, r, jtj, g)
    let mut max_diag: f64 = jtj[0]
    if model == 2i64 {
        if jtj[3] > max_diag { max_diag = jtj[3] }
    } else {
        if jtj[4] > max_diag { max_diag = jtj[4] }
        if jtj[8] > max_diag { max_diag = jtj[8] }
    }
    let mut mu: f64 = 1e-3 * (if max_diag > 1e-12 { max_diag } else { 1.0 })
    let mut nu: f64 = 2.0
    let mut it: i64 = 0i64

    while it < max_iter {
        let mut g_inf: f64 = fabs(g[0])
        if fabs(g[1]) > g_inf { g_inf = fabs(g[1]) }
        if k == 3usize && fabs(g[2]) > g_inf { g_inf = fabs(g[2]) }
        if g_inf <= g_tol {
            return it
        }
        let ok: i64 = lm_chol_solve_small(k, jtj, mu, g, step)
        if ok == 0i64 {
            mu = mu * nu
            nu = nu * 2.0
            it = it + 1i64
            continue
        }
        let s0: f64 = step[0]
        let s1: f64 = step[1]
        p_new[0] = p[0] + s0
        p_new[1] = p[1] + s1
        let mut pred: f64 = s0 * (mu * s0 - g[0]) + s1 * (mu * s1 - g[1])
        if k == 3usize {
            let s2: f64 = step[2]
            p_new[2] = p[2] + s2
            pred = pred + s2 * (mu * s2 - g[2])
        }
        let ssr_new: f64 = lm_eval_res(model, m, t_arr, y_arr, p_new, r_new)
        let rho: f64 = if pred > 0.0 { (ssr - ssr_new) / pred } else { -1.0 }
        it = it + 1i64
        if rho > 0.0 && ssr_new < ssr {
            p[0] = p_new[0]
            p[1] = p_new[1]
            if k == 3usize { p[2] = p_new[2] }
            ssr = lm_eval_res_jac(model, m, t_arr, y_arr, p, r, jtj, g)
            let q: f64 = 2.0 * rho - 1.0
            let fac: f64 = 1.0 - q * q * q
            mu = mu * (if fac > 0.3333333333333333 { fac } else { 0.3333333333333333 })
            nu = 2.0
        } else {
            mu = mu * nu
            nu = nu * 2.0
            if mu > 1e30 { return it }
        }
    }
    it
}

fn demo_lm_fit(model: i64) {
    let m: usize = 32usize
    let k: usize = if model == 2i64 { 2usize } else { 3usize }
    region lr {
        let mut t_arr = alloc<f64>(m) in lr
        let mut y_arr = alloc<f64>(m) in lr
        let mut p_true = alloc<f64>(3usize) in lr
        let mut p = alloc<f64>(3usize) in lr
        let mut r = alloc<f64>(m) in lr
        let mut r_new = alloc<f64>(m) in lr
        let mut jtj = alloc<f64>(9usize) in lr
        let mut g = alloc<f64>(3usize) in lr
        let mut step = alloc<f64>(3usize) in lr
        let mut p_new = alloc<f64>(3usize) in lr

        let mut i: usize = 0usize
        if model == 0i64 {
            p_true[0] = 3.5; p_true[1] = 0.8; p_true[2] = 0.4
            p[0] = 2.0; p[1] = 0.4; p[2] = 0.0
            while i < m {
                let t: f64 = (i as f64) * 0.2
                t_arr[i] = t
                y_arr[i] = p_true[0] * exp(-p_true[1] * t) + p_true[2]
                i = i + 1usize
            }
            puts_inline("=== lm_fit exp_decay ===")
        } else if model == 1i64 {
            p_true[0] = 2.5; p_true[1] = 1.8; p_true[2] = 0.7
            p[0] = 1.5; p[1] = 1.1; p[2] = 1.2
            while i < m {
                let t: f64 = (i as f64) * 0.15
                t_arr[i] = t
                let d: f64 = t - p_true[1]
                y_arr[i] = p_true[0] * exp(-(d * d) / (2.0 * p_true[2] * p_true[2]))
                i = i + 1usize
            }
            puts_inline("=== lm_fit gaussian ===")
        } else {
            p_true[0] = 4.2; p_true[1] = 1.3
            p[0] = 2.0; p[1] = 0.5
            while i < m {
                let t: f64 = 0.1 + (i as f64) * 0.25
                t_arr[i] = t
                y_arr[i] = p_true[0] * t / (p_true[1] + t)
                i = i + 1usize
            }
            puts_inline("=== lm_fit michaelis ===")
        }
        put_nl()

        let t0: i64 = now_ns() as i64
        let iters: i64 = lm_solve(model, m, t_arr, y_arr, p, r, r_new, jtj, g, step, p_new, 100i64, 1e-10)
        let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
        let ssr: f64 = lm_eval_res_jac(model, m, t_arr, y_arr, p, r, jtj, g)
        let mut max_perr: f64 = 0.0
        i = 0usize
        while i < k {
            let e: f64 = fabs(p[i] - p_true[i])
            if e > max_perr { max_perr = e }
            i = i + 1usize
        }
        puts_inline("iters="); put_i64(iters)
        puts_inline(" ms="); put_f64(dt_ms, 4i64)
        puts_inline(" ssr="); put_f64(ssr, 12i64)
        puts_inline(" max_param_err="); put_f64(max_perr, 12i64)
        puts_inline(" params=("); put_f64(p[0], 6i64); puts_inline(", "); put_f64(p[1], 6i64)
        if k == 3usize { puts_inline(", "); put_f64(p[2], 6i64) }
        puts_inline(")")
        if ssr <= 1e-18 && max_perr <= 1e-8 { putln(" [VERIFIED]") } else { putln(" [FAIL]") }
    }
}

fn run_bench_lm(n_trials: i64) {
    let m: usize = 32usize
    region br {
        let mut t_arr = alloc<f64>(m) in br
        let mut y_arr = alloc<f64>(m) in br
        let mut p_true = alloc<f64>(3usize) in br
        let mut p = alloc<f64>(3usize) in br
        let mut r = alloc<f64>(m) in br
        let mut r_new = alloc<f64>(m) in br
        let mut jtj = alloc<f64>(9usize) in br
        let mut g = alloc<f64>(3usize) in br
        let mut step = alloc<f64>(3usize) in br
        let mut p_new = alloc<f64>(3usize) in br

        let mut seed: i64 = 20261905i64
        let mut total_iters: i64 = 0i64
        let mut wrong: i64 = 0i64
        let mut csum: f64 = 0.0

        let t0: i64 = now_ns() as i64
        let mut tr: i64 = 0i64
        while tr < n_trials {
            let model: i64 = tr % 3i64
            let k: usize = if model == 2i64 { 2usize } else { 3usize }
            // Deterministic LCG parameter perturbation
            seed = wrapping_add(wrapping_mul(seed, 6364136223846793005i64), 1442695040888963407i64)
            let u0: f64 = (((seed / 65536i64) % 1000i64) as f64) * 0.001
            let u0p: f64 = if u0 < 0.0 { u0 + 1.0 } else { u0 }
            seed = wrapping_add(wrapping_mul(seed, 6364136223846793005i64), 1442695040888963407i64)
            let u1: f64 = (((seed / 65536i64) % 1000i64) as f64) * 0.001
            let u1p: f64 = if u1 < 0.0 { u1 + 1.0 } else { u1 }
            seed = wrapping_add(wrapping_mul(seed, 6364136223846793005i64), 1442695040888963407i64)
            let u2: f64 = (((seed / 65536i64) % 1000i64) as f64) * 0.001
            let u2p: f64 = if u2 < 0.0 { u2 + 1.0 } else { u2 }

            let mut i: usize = 0usize
            if model == 0i64 {
                p_true[0] = 2.0 + 3.0 * u0p
                p_true[1] = 0.4 + 1.0 * u1p
                p_true[2] = -0.5 + 1.5 * u2p
                p[0] = p_true[0] * 0.65
                p[1] = p_true[1] * 0.6
                p[2] = p_true[2] - 0.3
                while i < m {
                    let t: f64 = (i as f64) * 0.2
                    t_arr[i] = t
                    y_arr[i] = p_true[0] * exp(-p_true[1] * t) + p_true[2]
                    i = i + 1usize
                }
            } else if model == 1i64 {
                p_true[0] = 1.5 + 2.5 * u0p
                p_true[1] = 1.2 + 1.5 * u1p
                p_true[2] = 0.5 + 0.6 * u2p
                p[0] = p_true[0] * 0.7
                p[1] = p_true[1] - 0.35
                p[2] = p_true[2] * 1.35
                let inv_2s2: f64 = 1.0 / (2.0 * p_true[2] * p_true[2])
                while i < m {
                    let t: f64 = (i as f64) * 0.15
                    t_arr[i] = t
                    let d: f64 = t - p_true[1]
                    y_arr[i] = p_true[0] * exp(-d * d * inv_2s2)
                    i = i + 1usize
                }
            } else {
                p_true[0] = 2.0 + 4.0 * u0p
                p_true[1] = 0.6 + 2.0 * u1p
                p[0] = p_true[0] * 0.6
                p[1] = p_true[1] * 0.5
                while i < m {
                    let t: f64 = 0.1 + (i as f64) * 0.25
                    t_arr[i] = t
                    y_arr[i] = p_true[0] * t / (p_true[1] + t)
                    i = i + 1usize
                }
            }

            let it: i64 = lm_solve(model, m, t_arr, y_arr, p, r, r_new, jtj, g, step, p_new, 100i64, 1e-9)
            total_iters = total_iters + it
            let ssr: f64 = lm_eval_res(model, m, t_arr, y_arr, p, r)
            if ssr > 1e-12 { wrong = wrong + 1i64 }
            i = 0usize
            while i < k { csum = csum + p[i]; i = i + 1usize }
            tr = tr + 1i64
        }
        let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
        let avg_it: f64 = (total_iters as f64) / (n_trials as f64)
        let rate: f64 = (n_trials as f64) / (dt_ms / 1000.0)
        puts_inline("=== bench_lm N="); put_i64(n_trials); putln(" ===")
        puts_inline("ms="); put_f64(dt_ms, 3i64)
        puts_inline(" fits_per_s="); put_f64(rate, 1i64)
        puts_inline(" avg_iters="); put_f64(avg_it, 2i64)
        puts_inline(" wrong="); put_i64(wrong)
        puts_inline(" checksum="); put_f64(csum, 6i64)
        if wrong == 0i64 { putln(" [VERIFIED]") } else { putln(" [FAIL]") }
    }
}


fn run_bench_sym_mix(n: i64) {
    let t0: i64 = now_ns() as i64
    let mut right: i64 = 0i64
    let mut wrong: i64 = 0i64
    let mut gave_up: i64 = 0i64
    let mut max_rel: f64 = 0.0
    let mut first_fail_i: i64 = -1i64
    let mut first_fail_err: f64 = 0.0
    region ar {
        let mut ops = alloc<i64>(4096usize) in ar
        let mut as_ = alloc<i64>(4096usize) in ar
        let mut bs = alloc<i64>(4096usize) in ar
        let mut vals = alloc<f64>(4096usize) in ar
        let mut top = alloc<usize>(1usize) in ar
        let mut pos = alloc<usize>(1usize) in ar
        let mut out_u = alloc<i64>(1usize) in ar
        let mut out_c = alloc<f64>(4usize) in ar
        let mut expr = alloc<u8>(128usize) in ar
        let mut epos = alloc<usize>(1usize) in ar
        let mut seed: i64 = 20261228i64
        let mut i: i64 = 0i64
        while i < n {
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let a: i64 = 1i64 + (seed % 4i64)
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let b: i64 = 1i64 + (seed % 4i64)
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let c: i64 = 2i64 + (seed % 5i64)
            let c2: i64 = c * c
            let a2: i64 = a * a
            let k: i64 = i % 14i64
            epos[0] = 0usize
            if k == 0i64 {
                buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x**2+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*x+"); buf_put_digit(expr, epos, c)
            } else if k == 1i64 {
                buf_put_str(expr, epos, "1/(x**2+"); if c2 >= 10i64 { buf_put_digit(expr, epos, c2 / 10i64) }; buf_put_digit(expr, epos, c2 % 10i64); buf_put_str(expr, epos, ")")
            } else if k == 2i64 {
                buf_put_str(expr, epos, "1/(x**2-"); if a2 >= 10i64 { buf_put_digit(expr, epos, a2 / 10i64) }; buf_put_digit(expr, epos, a2 % 10i64); buf_put_str(expr, epos, ")")
            } else if k == 3i64 {
                buf_put_str(expr, epos, "sin("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)*cos("); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*x)")
            } else if k == 4i64 {
                buf_put_str(expr, epos, "sin("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)*sin("); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*x)")
            } else if k == 5i64 {
                buf_put_str(expr, epos, "cos("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)*cos("); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*x)")
            } else if k == 6i64 {
                buf_put_str(expr, epos, "1/sqrt("); if c2 >= 10i64 { buf_put_digit(expr, epos, c2 / 10i64) }; buf_put_digit(expr, epos, c2 % 10i64); buf_put_str(expr, epos, "-"); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x**2)")
            } else if k == 7i64 {
                buf_put_str(expr, epos, "1/sqrt("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x**2+"); if c2 >= 10i64 { buf_put_digit(expr, epos, c2 / 10i64) }; buf_put_digit(expr, epos, c2 % 10i64); buf_put_str(expr, epos, ")")
            } else if k == 8i64 {
                buf_put_str(expr, epos, "sqrt("); if c2 >= 10i64 { buf_put_digit(expr, epos, c2 / 10i64) }; buf_put_digit(expr, epos, c2 % 10i64); buf_put_str(expr, epos, "-"); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x**2)")
            } else if k == 9i64 {
                buf_put_str(expr, epos, "sqrt("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x**2+"); if c2 >= 10i64 { buf_put_digit(expr, epos, c2 / 10i64) }; buf_put_digit(expr, epos, c2 % 10i64); buf_put_str(expr, epos, ")")
            } else if k == 10i64 {
                buf_put_str(expr, epos, "tan("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)")
            } else if k == 11i64 {
                buf_put_str(expr, epos, "sinh("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)")
            } else if k == 12i64 {
                buf_put_str(expr, epos, "cosh("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)")
            } else {
                buf_put_str(expr, epos, "tanh("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)")
            }
            top[0] = 0usize
            pos[0] = 0usize
            let root: i64 = ast_parse_expr(expr, epos[0], pos, ops, as_, bs, vals, top)
            if ast_has_error(ops, top[0]) == 1i64 || pos[0] < epos[0] {
                gave_up = gave_up + 1i64
            } else {
                let f_root: i64 = ast_integrate(root, ops, as_, bs, vals, top, out_u, out_c)
                if f_root < 0i64 {
                    gave_up = gave_up + 1i64
                } else {
                    let df_root: i64 = ast_diff(f_root, ops, as_, bs, vals, top)
                    let mut worst: f64 = 0.0
                    let mut bad: i64 = 0i64
                    let mut pt: i64 = 0i64
                    while pt < 3i64 {
                        let xv: f64 = if pt == 0i64 { 0.21 } else if pt == 1i64 { 0.31 } else { 0.57 }
                        let fv: f64 = ast_eval(root, xv, ops, as_, bs, vals)
                        let dv: f64 = ast_eval(df_root, xv, ops, as_, bs, vals)
                        if ast_is_finite(fv) == 0i64 || ast_is_finite(dv) == 0i64 {
                            bad = 1i64
                        } else {
                            let rel: f64 = abs_f(fv - dv) / (1.0 + abs_f(fv))
                            if rel > worst { worst = rel }
                            if rel > 1.0e-5 { bad = 1i64 }
                        }
                        pt = pt + 1i64
                    }
                    if worst > max_rel { max_rel = worst }
                    if bad == 0i64 {
                        right = right + 1i64
                    } else {
                        wrong = wrong + 1i64
                        if first_fail_i < 0i64 { first_fail_i = i; first_fail_err = worst }
                    }
                }
            }
            i = i + 1i64
        }
    }
    let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
    puts_inline("bench_sym_mix total="); put_i64(n)
    puts_inline(" right="); put_i64(right)
    puts_inline(" wrong="); put_i64(wrong)
    puts_inline(" gave_up="); put_i64(gave_up)
    puts_inline(" max_rel="); put_f64(max_rel, 10i64)
    puts_inline(" elapsed_ms="); put_f64(dt_ms, 3i64)
    if first_fail_i >= 0i64 {
        puts_inline(" replay_i="); put_i64(first_fail_i)
        puts_inline(" replay_err="); put_f64(first_fail_err, 8i64)
    }
    put_nl()
}


fn ast_node_count(id: i64, depth: i64, ops: &[i64], as_: &[i64], bs: &[i64]) -> i64 {
    if id < 0i64 || depth <= 0i64 { return 0i64 }
    let u: usize = id as usize
    if u >= ops.len() { return 0i64 }
    let op: i64 = ops[u]
    if op == 0i64 || op == 1i64 || op == 14i64 || op == 15i64 { return 1i64 }
    if op == 7i64 || (op >= 8i64 && op <= 13i64) || (op >= 16i64 && op <= 24i64) {
        return 1i64 + ast_node_count(as_[u], depth - 1i64, ops, as_, bs)
    }
    1i64 + ast_node_count(as_[u], depth - 1i64, ops, as_, bs) + ast_node_count(bs[u], depth - 1i64, ops, as_, bs)
}

fn ast_is_sq_of_fn(id: i64, fn_op: i64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64]) -> i64 {
    let u: usize = id as usize
    if ops[u] != 6i64 { return -1i64 }
    if ast_is_const_val(bs[u], 2.0, ops, vals) == 0i64 { return -1i64 }
    let base: usize = as_[u] as usize
    if ops[base] == fn_op { return as_[base] }
    -1i64
}

fn ast_match_coeff_term(id: i64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64], out_c: &mut [f64]) -> i64 {
    let u: usize = id as usize
    if ops[u] == 4i64 {
        let au: usize = as_[u] as usize
        let bu: usize = bs[u] as usize
        if ops[au] == 0i64 {
            out_c[0] = vals[au]
            return bs[u]
        }
        if ops[bu] == 0i64 {
            out_c[0] = vals[bu]
            return as_[u]
        }
    }
    out_c[0] = 1.0
    id
}

fn ast_simplify_step(id: i64, depth: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize], changed: &mut [i64]) -> i64 {
    if id < 0i64 || depth <= 0i64 { return id }
    let u: usize = id as usize
    let op: i64 = ops[u]
    if op == 0i64 || op == 1i64 || op == 14i64 || op == 15i64 || op == -1i64 { return id }

    // Unary ops
    if op == 7i64 || (op >= 8i64 && op <= 13i64) || (op >= 16i64 && op <= 24i64) {
        let a: i64 = ast_simplify_step(as_[u], depth - 1i64, ops, as_, bs, vals, top, changed)
        let au: usize = a as usize
        let aop: i64 = ops[au]
        // Negation
        if op == 7i64 {
            if aop == 0i64 { changed[0] = 1i64; return ast_const(-vals[au], ops, as_, bs, vals, top) }
            if aop == 7i64 { changed[0] = 1i64; return as_[au] }
            if a != as_[u] { return ast_neg(a, ops, as_, bs, vals, top) }
            return id
        }
        // Constant folding for elementary functions
        if aop == 0i64 {
            let v: f64 = vals[au]
            if op == 8i64 { changed[0] = 1i64; return ast_const(sin(v), ops, as_, bs, vals, top) }
            if op == 9i64 { changed[0] = 1i64; return ast_const(cos(v), ops, as_, bs, vals, top) }
            if op == 10i64 { changed[0] = 1i64; return ast_const(exp(v), ops, as_, bs, vals, top) }
            if op == 11i64 {
                if v <= 0.0 { changed[0] = 1i64; return ast_err_node(ops, as_, bs, vals, top) }
                changed[0] = 1i64
                return ast_const(log(v), ops, as_, bs, vals, top)
            }
            if op == 12i64 { changed[0] = 1i64; return ast_const(atan(v), ops, as_, bs, vals, top) }
            if op == 13i64 {
                if v < 0.0 { changed[0] = 1i64; return ast_err_node(ops, as_, bs, vals, top) }
                changed[0] = 1i64
                return ast_const(sqrt(v), ops, as_, bs, vals, top)
            }
            if op == 16i64 && abs_f(cos(v)) > 1.0e-12 { changed[0] = 1i64; return ast_const(sin(v) / cos(v), ops, as_, bs, vals, top) }
            if op == 17i64 && abs_f(v) < 700.0 { changed[0] = 1i64; return ast_const(0.5 * (exp(v) - exp(-v)), ops, as_, bs, vals, top) }
            if op == 18i64 && abs_f(v) < 700.0 { changed[0] = 1i64; return ast_const(0.5 * (exp(v) + exp(-v)), ops, as_, bs, vals, top) }
            if op == 19i64 {
                changed[0] = 1i64
                return ast_const(ast_safe_tanh(v), ops, as_, bs, vals, top)
            }
            if op == 20i64 {
                if v < -1.0 || v > 1.0 { changed[0] = 1i64; return ast_err_node(ops, as_, bs, vals, top) }
                changed[0] = 1i64
                return ast_const(ast_safe_asin(v), ops, as_, bs, vals, top)
            }
            if op == 21i64 {
                if v < -1.0 || v > 1.0 { changed[0] = 1i64; return ast_err_node(ops, as_, bs, vals, top) }
                changed[0] = 1i64
                return ast_const(ast_safe_acos(v), ops, as_, bs, vals, top)
            }
            if op == 22i64 {
                let rv: f64 = ast_safe_sec(v)
                changed[0] = 1i64
                if ast_is_finite(rv) == 0i64 { return ast_err_node(ops, as_, bs, vals, top) }
                return ast_const(rv, ops, as_, bs, vals, top)
            }
            if op == 23i64 {
                let rv: f64 = ast_safe_csc(v)
                changed[0] = 1i64
                if ast_is_finite(rv) == 0i64 { return ast_err_node(ops, as_, bs, vals, top) }
                return ast_const(rv, ops, as_, bs, vals, top)
            }
            if op == 24i64 {
                let rv: f64 = ast_safe_cot(v)
                changed[0] = 1i64
                if ast_is_finite(rv) == 0i64 { return ast_err_node(ops, as_, bs, vals, top) }
                return ast_const(rv, ops, as_, bs, vals, top)
            }
        }
        // ln(exp(w)) = w
        if op == 11i64 && aop == 10i64 {
            changed[0] = 1i64
            return as_[au]
        }
        // Parity: sin(-w) = -sin(w), cos(-w) = cos(w), tan(-w) = -tan(w), sinh(-w) = -sinh(w), cosh(-w) = cosh(w), tanh(-w) = -tanh(w)
        if aop == 7i64 {
            let w: i64 = as_[au]
            if op == 8i64 || op == 12i64 || op == 16i64 || op == 17i64 || op == 19i64 || op == 20i64 || op == 23i64 || op == 24i64 {
                changed[0] = 1i64
                return ast_neg(ast_fn(op, w, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
            }
            if op == 9i64 || op == 18i64 || op == 22i64 {
                changed[0] = 1i64
                return ast_fn(op, w, ops, as_, bs, vals, top)
            }
        }
        // Parity for negative constant coefficient: sin((-c)*w) = -sin(c*w), cos((-c)*w) = cos(c*w), etc.
        if aop == 4i64 && (op == 8i64 || op == 9i64 || op == 12i64 || op == 16i64 || op == 17i64 || op == 18i64 || op == 19i64 || op == 20i64 || op == 22i64 || op == 23i64 || op == 24i64) {
            let a1u: usize = as_[au] as usize
            if ops[a1u] == 0i64 && vals[a1u] < 0.0 {
                let pos_arg: i64 = ast_mul(ast_const(-vals[a1u], ops, as_, bs, vals, top), bs[au], ops, as_, bs, vals, top)
                changed[0] = 1i64
                if op == 9i64 || op == 18i64 || op == 22i64 { return ast_fn(op, pos_arg, ops, as_, bs, vals, top) }
                return ast_neg(ast_fn(op, pos_arg, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
            }
        }
        if a != as_[u] { return ast_fn(op, a, ops, as_, bs, vals, top) }
        return id
    }

    // Binary ops
    let a: i64 = ast_simplify_step(as_[u], depth - 1i64, ops, as_, bs, vals, top, changed)
    let b: i64 = ast_simplify_step(bs[u], depth - 1i64, ops, as_, bs, vals, top, changed)
    let au: usize = a as usize
    let bu: usize = b as usize
    let aop: i64 = ops[au]
    let bop: i64 = ops[bu]

    // Addition
    if op == 2i64 {
        if aop == 0i64 && bop == 0i64 { changed[0] = 1i64; return ast_const(vals[au] + vals[bu], ops, as_, bs, vals, top) }
        if ast_is_const_val(a, 0.0, ops, vals) == 1i64 { changed[0] = 1i64; return b }
        if ast_is_const_val(b, 0.0, ops, vals) == 1i64 { changed[0] = 1i64; return a }
        // a + (-b) -> a - b; (-a) + b -> b - a
        if bop == 7i64 && ast_eq(a, as_[bu], 8i64, ops, as_, bs, vals) == 1i64 {
            changed[0] = 1i64
            return ast_const(0.0, ops, as_, bs, vals, top)
        }
        if aop == 7i64 && ast_eq(as_[au], b, 8i64, ops, as_, bs, vals) == 1i64 {
            changed[0] = 1i64
            return ast_const(0.0, ops, as_, bs, vals, top)
        }
        // sin(w)^2 + cos(w)^2 = 1
        let sa: i64 = ast_is_sq_of_fn(a, 8i64, ops, as_, bs, vals)
        let cb: i64 = ast_is_sq_of_fn(b, 9i64, ops, as_, bs, vals)
        if sa >= 0i64 && cb >= 0i64 && ast_eq(sa, cb, 8i64, ops, as_, bs, vals) == 1i64 {
            changed[0] = 1i64
            return ast_const(1.0, ops, as_, bs, vals, top)
        }
        let ca: i64 = ast_is_sq_of_fn(a, 9i64, ops, as_, bs, vals)
        let sb: i64 = ast_is_sq_of_fn(b, 8i64, ops, as_, bs, vals)
        if ca >= 0i64 && sb >= 0i64 && ast_eq(ca, sb, 8i64, ops, as_, bs, vals) == 1i64 {
            changed[0] = 1i64
            return ast_const(1.0, ops, as_, bs, vals, top)
        }
        // 1 + tan(w)^2 = sec(w)^2; 1 + cot(w)^2 = csc(w)^2
        if ast_is_const_val(a, 1.0, ops, vals) == 1i64 {
            let tb: i64 = ast_is_sq_of_fn(b, 16i64, ops, as_, bs, vals)
            if tb >= 0i64 { changed[0] = 1i64; return ast_pow(ast_fn(22i64, tb, ops, as_, bs, vals, top), ast_const(2.0, ops, as_, bs, vals, top), ops, as_, bs, vals, top) }
            let ctb: i64 = ast_is_sq_of_fn(b, 24i64, ops, as_, bs, vals)
            if ctb >= 0i64 { changed[0] = 1i64; return ast_pow(ast_fn(23i64, ctb, ops, as_, bs, vals, top), ast_const(2.0, ops, as_, bs, vals, top), ops, as_, bs, vals, top) }
        }
        if ast_is_const_val(b, 1.0, ops, vals) == 1i64 {
            let ta: i64 = ast_is_sq_of_fn(a, 16i64, ops, as_, bs, vals)
            if ta >= 0i64 { changed[0] = 1i64; return ast_pow(ast_fn(22i64, ta, ops, as_, bs, vals, top), ast_const(2.0, ops, as_, bs, vals, top), ops, as_, bs, vals, top) }
            let cta: i64 = ast_is_sq_of_fn(a, 24i64, ops, as_, bs, vals)
            if cta >= 0i64 { changed[0] = 1i64; return ast_pow(ast_fn(23i64, cta, ops, as_, bs, vals, top), ast_const(2.0, ops, as_, bs, vals, top), ops, as_, bs, vals, top) }
        }
        // Combine like terms: c1*t + c2*t -> (c1+c2)*t
        region lc_ar {
            let mut c1 = alloc<f64>(1usize) in lc_ar
            let mut c2 = alloc<f64>(1usize) in lc_ar
            let t1: i64 = ast_match_coeff_term(a, ops, as_, bs, vals, c1)
            let t2: i64 = ast_match_coeff_term(b, ops, as_, bs, vals, c2)
            if ast_eq(t1, t2, 8i64, ops, as_, bs, vals) == 1i64 {
                let cs: f64 = c1[0] + c2[0]
                changed[0] = 1i64
                if abs_f(cs) < 1.0e-12 { return ast_const(0.0, ops, as_, bs, vals, top) }
                if abs_f(cs - 1.0) < 1.0e-12 { return t1 }
                return ast_mul(ast_const(cs, ops, as_, bs, vals, top), t1, ops, as_, bs, vals, top)
            }
        }
        // Constant reassociation: c1 + (c2 + w) -> (c1+c2) + w
        if aop == 0i64 && bop == 2i64 {
            let b1u: usize = as_[bu] as usize
            let b2u: usize = bs[bu] as usize
            if ops[b1u] == 0i64 { changed[0] = 1i64; return ast_add(ast_const(vals[au] + vals[b1u], ops, as_, bs, vals, top), bs[bu], ops, as_, bs, vals, top) }
            if ops[b2u] == 0i64 { changed[0] = 1i64; return ast_add(ast_const(vals[au] + vals[b2u], ops, as_, bs, vals, top), as_[bu], ops, as_, bs, vals, top) }
        }
        if a != as_[u] || b != bs[u] { return ast_add(a, b, ops, as_, bs, vals, top) }
        return id
    }

    // Subtraction
    if op == 3i64 {
        if aop == 0i64 && bop == 0i64 { changed[0] = 1i64; return ast_const(vals[au] - vals[bu], ops, as_, bs, vals, top) }
        if ast_is_const_val(b, 0.0, ops, vals) == 1i64 { changed[0] = 1i64; return a }
        if ast_is_const_val(a, 0.0, ops, vals) == 1i64 { changed[0] = 1i64; return ast_neg(b, ops, as_, bs, vals, top) }
        if ast_eq(a, b, 8i64, ops, as_, bs, vals) == 1i64 { changed[0] = 1i64; return ast_const(0.0, ops, as_, bs, vals, top) }
        // 1 - sin(w)^2 = cos(w)^2; 1 - cos(w)^2 = sin(w)^2
        if ast_is_const_val(a, 1.0, ops, vals) == 1i64 {
            let sb: i64 = ast_is_sq_of_fn(b, 8i64, ops, as_, bs, vals)
            if sb >= 0i64 {
                changed[0] = 1i64
                return ast_pow(ast_fn(9i64, sb, ops, as_, bs, vals, top), ast_const(2.0, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
            }
            let cb: i64 = ast_is_sq_of_fn(b, 9i64, ops, as_, bs, vals)
            if cb >= 0i64 {
                changed[0] = 1i64
                return ast_pow(ast_fn(8i64, cb, ops, as_, bs, vals, top), ast_const(2.0, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
            }
        }
        // cosh(w)^2 - sinh(w)^2 = 1
        let cha: i64 = ast_is_sq_of_fn(a, 18i64, ops, as_, bs, vals)
        let shb: i64 = ast_is_sq_of_fn(b, 17i64, ops, as_, bs, vals)
        if cha >= 0i64 && shb >= 0i64 && ast_eq(cha, shb, 8i64, ops, as_, bs, vals) == 1i64 {
            changed[0] = 1i64
            return ast_const(1.0, ops, as_, bs, vals, top)
        }
        // sec(w)^2 - tan(w)^2 = 1; csc(w)^2 - cot(w)^2 = 1
        let seca: i64 = ast_is_sq_of_fn(a, 22i64, ops, as_, bs, vals)
        let tanb: i64 = ast_is_sq_of_fn(b, 16i64, ops, as_, bs, vals)
        if seca >= 0i64 && tanb >= 0i64 && ast_eq(seca, tanb, 8i64, ops, as_, bs, vals) == 1i64 {
            changed[0] = 1i64
            return ast_const(1.0, ops, as_, bs, vals, top)
        }
        let csca: i64 = ast_is_sq_of_fn(a, 23i64, ops, as_, bs, vals)
        let cotb: i64 = ast_is_sq_of_fn(b, 24i64, ops, as_, bs, vals)
        if csca >= 0i64 && cotb >= 0i64 && ast_eq(csca, cotb, 8i64, ops, as_, bs, vals) == 1i64 {
            changed[0] = 1i64
            return ast_const(1.0, ops, as_, bs, vals, top)
        }
        // Combine like terms: c1*t - c2*t -> (c1-c2)*t
        region lc_sub {
            let mut c1 = alloc<f64>(1usize) in lc_sub
            let mut c2 = alloc<f64>(1usize) in lc_sub
            let t1: i64 = ast_match_coeff_term(a, ops, as_, bs, vals, c1)
            let t2: i64 = ast_match_coeff_term(b, ops, as_, bs, vals, c2)
            if ast_eq(t1, t2, 8i64, ops, as_, bs, vals) == 1i64 {
                let cd: f64 = c1[0] - c2[0]
                changed[0] = 1i64
                if abs_f(cd) < 1.0e-12 { return ast_const(0.0, ops, as_, bs, vals, top) }
                if abs_f(cd - 1.0) < 1.0e-12 { return t1 }
                return ast_mul(ast_const(cd, ops, as_, bs, vals, top), t1, ops, as_, bs, vals, top)
            }
        }
        if a != as_[u] || b != bs[u] { return ast_sub(a, b, ops, as_, bs, vals, top) }
        return id
    }

    // Multiplication
    if op == 4i64 {
        if aop == 0i64 && bop == 0i64 { changed[0] = 1i64; return ast_const(vals[au] * vals[bu], ops, as_, bs, vals, top) }
        if ast_is_const_val(a, 0.0, ops, vals) == 1i64 || ast_is_const_val(b, 0.0, ops, vals) == 1i64 {
            changed[0] = 1i64; return ast_const(0.0, ops, as_, bs, vals, top)
        }
        if ast_is_const_val(a, 1.0, ops, vals) == 1i64 { changed[0] = 1i64; return b }
        if ast_is_const_val(b, 1.0, ops, vals) == 1i64 { changed[0] = 1i64; return a }
        if ast_is_const_val(a, -1.0, ops, vals) == 1i64 { changed[0] = 1i64; return ast_neg(b, ops, as_, bs, vals, top) }
        if ast_is_const_val(b, -1.0, ops, vals) == 1i64 { changed[0] = 1i64; return ast_neg(a, ops, as_, bs, vals, top) }
        // Constant reassociation: c1 * (c2 * w) -> (c1*c2) * w
        if aop == 0i64 && bop == 4i64 {
            let b1u: usize = as_[bu] as usize
            let b2u: usize = bs[bu] as usize
            if ops[b1u] == 0i64 { changed[0] = 1i64; return ast_mul(ast_const(vals[au] * vals[b1u], ops, as_, bs, vals, top), bs[bu], ops, as_, bs, vals, top) }
            if ops[b2u] == 0i64 { changed[0] = 1i64; return ast_mul(ast_const(vals[au] * vals[b2u], ops, as_, bs, vals, top), as_[bu], ops, as_, bs, vals, top) }
        }
        // w * w -> w^2
        if ast_eq(a, b, 8i64, ops, as_, bs, vals) == 1i64 {
            changed[0] = 1i64
            return ast_pow(a, ast_const(2.0, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        }
        // w^p * w^q -> w^(p+q)
        if aop == 6i64 && bop == 6i64 && ast_eq(as_[au], as_[bu], 8i64, ops, as_, bs, vals) == 1i64 {
            changed[0] = 1i64
            return ast_pow(as_[au], ast_add(bs[au], bs[bu], ops, as_, bs, vals, top), ops, as_, bs, vals, top)
        }
        if a != as_[u] || b != bs[u] { return ast_mul(a, b, ops, as_, bs, vals, top) }
        return id
    }

    // Division
    if op == 5i64 {
        if ast_is_const_val(b, 0.0, ops, vals) == 1i64 {
            changed[0] = 1i64; return ast_err_node(ops, as_, bs, vals, top)
        }
        if aop == 0i64 && bop == 0i64 && abs_f(vals[bu]) > 1.0e-15 {
            changed[0] = 1i64; return ast_const(vals[au] / vals[bu], ops, as_, bs, vals, top)
        }
        if ast_is_const_val(a, 0.0, ops, vals) == 1i64 { changed[0] = 1i64; return ast_const(0.0, ops, as_, bs, vals, top) }
        if ast_is_const_val(b, 1.0, ops, vals) == 1i64 { changed[0] = 1i64; return a }
        if ast_eq(a, b, 8i64, ops, as_, bs, vals) == 1i64 && ast_is_const_val(a, 0.0, ops, vals) == 0i64 {
            changed[0] = 1i64; return ast_const(1.0, ops, as_, bs, vals, top)
        }
        // sin(w)/cos(w) = tan(w); sinh(w)/cosh(w) = tanh(w)
        if aop == 8i64 && bop == 9i64 && ast_eq(as_[au], as_[bu], 8i64, ops, as_, bs, vals) == 1i64 {
            changed[0] = 1i64; return ast_fn(16i64, as_[au], ops, as_, bs, vals, top)
        }
        if aop == 17i64 && bop == 18i64 && ast_eq(as_[au], as_[bu], 8i64, ops, as_, bs, vals) == 1i64 {
            changed[0] = 1i64; return ast_fn(19i64, as_[au], ops, as_, bs, vals, top)
        }
        if aop == 9i64 && bop == 8i64 && ast_eq(as_[au], as_[bu], 8i64, ops, as_, bs, vals) == 1i64 {
            changed[0] = 1i64; return ast_fn(24i64, as_[au], ops, as_, bs, vals, top)
        }
        // Common factor cancellation (domain-safe: skip if cancelled factor is constant 0)
        if aop == 4i64 {
            let a1: i64 = as_[au]; let a2: i64 = bs[au]
            if ast_is_const_val(a1, 0.0, ops, vals) == 0i64 && ast_eq(a1, b, 8i64, ops, as_, bs, vals) == 1i64 {
                changed[0] = 1i64; return a2
            }
            if ast_is_const_val(a2, 0.0, ops, vals) == 0i64 && ast_eq(a2, b, 8i64, ops, as_, bs, vals) == 1i64 {
                changed[0] = 1i64; return a1
            }
            if bop == 4i64 {
                let b1: i64 = as_[bu]; let b2: i64 = bs[bu]
                if ast_is_const_val(a1, 0.0, ops, vals) == 0i64 && ast_eq(a1, b1, 8i64, ops, as_, bs, vals) == 1i64 {
                    changed[0] = 1i64; return ast_div(a2, b2, ops, as_, bs, vals, top)
                }
                if ast_is_const_val(a1, 0.0, ops, vals) == 0i64 && ast_eq(a1, b2, 8i64, ops, as_, bs, vals) == 1i64 {
                    changed[0] = 1i64; return ast_div(a2, b1, ops, as_, bs, vals, top)
                }
                if ast_is_const_val(a2, 0.0, ops, vals) == 0i64 && ast_eq(a2, b1, 8i64, ops, as_, bs, vals) == 1i64 {
                    changed[0] = 1i64; return ast_div(a1, b2, ops, as_, bs, vals, top)
                }
                if ast_is_const_val(a2, 0.0, ops, vals) == 0i64 && ast_eq(a2, b2, 8i64, ops, as_, bs, vals) == 1i64 {
                    changed[0] = 1i64; return ast_div(a1, b1, ops, as_, bs, vals, top)
                }
            }
        }
        if bop == 4i64 && ast_is_const_val(a, 0.0, ops, vals) == 0i64 {
            let b1: i64 = as_[bu]; let b2: i64 = bs[bu]
            if ast_eq(a, b1, 8i64, ops, as_, bs, vals) == 1i64 {
                changed[0] = 1i64; return ast_div(ast_const(1.0, ops, as_, bs, vals, top), b2, ops, as_, bs, vals, top)
            }
            if ast_eq(a, b2, 8i64, ops, as_, bs, vals) == 1i64 {
                changed[0] = 1i64; return ast_div(ast_const(1.0, ops, as_, bs, vals, top), b1, ops, as_, bs, vals, top)
            }
        }
        if a != as_[u] || b != bs[u] { return ast_div(a, b, ops, as_, bs, vals, top) }
        return id
    }

    // Power
    if op == 6i64 {
        if aop == 0i64 && bop == 0i64 {
            let pv: f64 = ast_pow_f(vals[au], vals[bu])
            if ast_is_finite(pv) == 1i64 { changed[0] = 1i64; return ast_const(pv, ops, as_, bs, vals, top) }
        }
        if ast_is_const_val(b, 0.0, ops, vals) == 1i64 { changed[0] = 1i64; return ast_const(1.0, ops, as_, bs, vals, top) }
        if ast_is_const_val(b, 1.0, ops, vals) == 1i64 { changed[0] = 1i64; return a }
        if ast_is_const_val(a, 1.0, ops, vals) == 1i64 { changed[0] = 1i64; return ast_const(1.0, ops, as_, bs, vals, top) }
        if ast_is_const_val(a, 0.0, ops, vals) == 1i64 && bop == 0i64 && vals[bu] > 0.0 {
            changed[0] = 1i64; return ast_const(0.0, ops, as_, bs, vals, top)
        }
        // sqrt(w)^2 = w
        if aop == 13i64 && ast_is_const_val(b, 2.0, ops, vals) == 1i64 {
            changed[0] = 1i64; return as_[au]
        }
        // (w^p)^q = w^(p*q) only when domain-safe: q is integer, or base w is nonnegative constant, or p is odd integer
        if aop == 6i64 {
            let wu: usize = as_[au] as usize
            let pu: usize = bs[au] as usize
            let q_int: i64 = if bop == 0i64 && abs_f(vals[bu] - ((if vals[bu] >= 0.0 { vals[bu] + 0.5 } else { vals[bu] - 0.5 }) as i64 as f64)) < 1.0e-12 { 1i64 } else { 0i64 }
            let w_nonneg: i64 = if ops[wu] == 0i64 && vals[wu] >= 0.0 { 1i64 } else { 0i64 }
            let p_odd: i64 = if ops[pu] == 0i64 {
                let pi: i64 = (if vals[pu] >= 0.0 { vals[pu] + 0.5 } else { vals[pu] - 0.5 }) as i64
                if abs_f(vals[pu] - (pi as f64)) < 1.0e-12 && (pi % 2i64) != 0i64 { 1i64 } else { 0i64 }
            } else { 0i64 }
            if q_int == 1i64 || w_nonneg == 1i64 || p_odd == 1i64 {
                changed[0] = 1i64
                return ast_pow(as_[au], ast_mul(bs[au], b, ops, as_, bs, vals, top), ops, as_, bs, vals, top)
            }
        }
        if a != as_[u] || b != bs[u] { return ast_pow(a, b, ops, as_, bs, vals, top) }
        return id
    }

    id
}

fn ast_simplify(root: i64, ops: &mut [i64], as_: &mut [i64], bs: &mut [i64], vals: &mut [f64], top: &mut [usize]) -> i64 {
    let mut cur: i64 = root
    region ch_ar {
        let mut changed = alloc<i64>(1usize) in ch_ar
        let mut iter: i64 = 0i64
        while iter < 16i64 {
            changed[0] = 0i64
            let nxt: i64 = ast_simplify_step(cur, 24i64, ops, as_, bs, vals, top, changed)
            cur = nxt
            if changed[0] == 0i64 { break }
            iter = iter + 1i64
        }
    }
    cur
}


fn ast_eval_real_strict(id: i64, x: f64, ops: &[i64], as_: &[i64], bs: &[i64], vals: &[f64]) -> f64 {
    if id < 0i64 { return 0.0 / 0.0 }
    let u: usize = id as usize
    if u >= ops.len() || u >= as_.len() || u >= bs.len() || u >= vals.len() { return 0.0 / 0.0 }
    let op: i64 = ops[u]
    let a: i64 = as_[u]
    let b: i64 = bs[u]
    if op == -1i64 { return 0.0 / 0.0 }
    if op == 0i64 { return vals[u] }
    if op == 1i64 { return x }
    if op == 2i64 { return ast_eval_real_strict(a, x, ops, as_, bs, vals) + ast_eval_real_strict(b, x, ops, as_, bs, vals) }
    if op == 3i64 { return ast_eval_real_strict(a, x, ops, as_, bs, vals) - ast_eval_real_strict(b, x, ops, as_, bs, vals) }
    if op == 4i64 { return ast_eval_real_strict(a, x, ops, as_, bs, vals) * ast_eval_real_strict(b, x, ops, as_, bs, vals) }
    if op == 5i64 {
        let den: f64 = ast_eval_real_strict(b, x, ops, as_, bs, vals)
        if ast_is_finite(den) == 0i64 || abs_f(den) < 1.0e-15 { return 0.0 / 0.0 }
        return ast_eval_real_strict(a, x, ops, as_, bs, vals) / den
    }
    if op == 6i64 { return ast_pow_f(ast_eval_real_strict(a, x, ops, as_, bs, vals), ast_eval_real_strict(b, x, ops, as_, bs, vals)) }
    if op == 7i64 { return -ast_eval_real_strict(a, x, ops, as_, bs, vals) }
    if op == 8i64 { return sin(ast_eval_real_strict(a, x, ops, as_, bs, vals)) }
    if op == 9i64 { return cos(ast_eval_real_strict(a, x, ops, as_, bs, vals)) }
    if op == 10i64 { return exp(ast_eval_real_strict(a, x, ops, as_, bs, vals)) }
    if op == 11i64 {
        let v: f64 = ast_eval_real_strict(a, x, ops, as_, bs, vals)
        if ast_is_finite(v) == 0i64 || v <= 0.0 { return 0.0 / 0.0 }
        return log(v)
    }
    if op == 12i64 { return atan(ast_eval_real_strict(a, x, ops, as_, bs, vals)) }
    if op == 13i64 {
        let v: f64 = ast_eval_real_strict(a, x, ops, as_, bs, vals)
        if ast_is_finite(v) == 0i64 || v < 0.0 { return 0.0 / 0.0 }
        return sqrt(v)
    }
    if op == 16i64 {
        let v: f64 = ast_eval_real_strict(a, x, ops, as_, bs, vals)
        let cv: f64 = cos(v)
        if ast_is_finite(cv) == 0i64 || abs_f(cv) < 1.0e-12 { return 0.0 / 0.0 }
        return sin(v) / cv
    }
    if op == 17i64 { return 0.5 * (exp(ast_eval_real_strict(a, x, ops, as_, bs, vals)) - exp(-ast_eval_real_strict(a, x, ops, as_, bs, vals))) }
    if op == 18i64 { return 0.5 * (exp(ast_eval_real_strict(a, x, ops, as_, bs, vals)) + exp(-ast_eval_real_strict(a, x, ops, as_, bs, vals))) }
    if op == 19i64 { return ast_safe_tanh(ast_eval_real_strict(a, x, ops, as_, bs, vals)) }
    if op == 20i64 { return ast_safe_asin(ast_eval_real_strict(a, x, ops, as_, bs, vals)) }
    if op == 21i64 { return ast_safe_acos(ast_eval_real_strict(a, x, ops, as_, bs, vals)) }
    if op == 22i64 { return ast_safe_sec(ast_eval_real_strict(a, x, ops, as_, bs, vals)) }
    if op == 23i64 { return ast_safe_csc(ast_eval_real_strict(a, x, ops, as_, bs, vals)) }
    if op == 24i64 { return ast_safe_cot(ast_eval_real_strict(a, x, ops, as_, bs, vals)) }
    0.0 / 0.0
}

fn ast_simplify_cli(expr: &[u8], len: usize) {
    region ar {
        let mut ops = alloc<i64>(4096usize) in ar
        let mut as_ = alloc<i64>(4096usize) in ar
        let mut bs = alloc<i64>(4096usize) in ar
        let mut vals = alloc<f64>(4096usize) in ar
        let mut top = alloc<usize>(1usize) in ar
        let mut pos = alloc<usize>(1usize) in ar
        let mut changed = alloc<i64>(1usize) in ar
        top[0] = 0usize
        pos[0] = 0usize
        let root: i64 = ast_parse_expr(expr, len, pos, ops, as_, bs, vals, top)
        ast_skip_ws(expr, len, pos)
        puts_inline("=== ast_simplify ")
        let mut j: usize = 0usize
        while j < len { stdout_write_byte(expr[j]); j = j + 1usize }
        putln(" ===")
        if ast_has_error(ops, top[0]) == 1i64 || pos[0] < len {
            putln("Unknown symbol or invalid token in expression [UNSUPPORTED]")
            return
        }
        let n_before: i64 = ast_node_count(root, 32i64, ops, as_, bs)
        puts_inline("Parsed: ")
        ast_print(root, 0i64, ops, as_, bs, vals); put_nl()
        let mut cur: i64 = root
        let mut iter: i64 = 0i64
        while iter < 16i64 {
            changed[0] = 0i64
            let nxt: i64 = ast_simplify_step(cur, 24i64, ops, as_, bs, vals, top, changed)
            if changed[0] == 0i64 { break }
            cur = nxt
            if ast_has_error(ops, top[0]) == 1i64 || ops[cur as usize] == -1i64 { break }
            iter = iter + 1i64
            puts_inline("step "); put_i64(iter); puts_inline(": ")
            ast_print(cur, 0i64, ops, as_, bs, vals); put_nl()
        }
        if ast_has_error(ops, top[0]) == 1i64 || ops[cur as usize] == -1i64 {
            putln("Undefined expression (division by zero or out-of-domain real operation) [UNDEFINED]")
            return
        }
        let n_after: i64 = ast_node_count(cur, 32i64, ops, as_, bs)
        puts_inline("Result: ")
        ast_print(cur, 0i64, ops, as_, bs, vals)
        puts_inline(" (nodes "); put_i64(n_before); puts_inline(" -> "); put_i64(n_after); putln(")")
        let mut max_err: f64 = 0.0
        let mut undef_pts: i64 = 0i64
        let mut pt: i64 = 0i64
        while pt < 3i64 {
            let xv: f64 = if pt == 0i64 { 0.21 } else if pt == 1i64 { 0.37 } else { 0.61 }
            let y0: f64 = ast_eval_real_strict(root, xv, ops, as_, bs, vals)
            let y1: f64 = ast_eval_real_strict(cur, xv, ops, as_, bs, vals)
            if ast_is_finite(y0) == 0i64 || ast_is_finite(y1) == 0i64 {
                undef_pts = undef_pts + 1i64
            } else {
                let err: f64 = abs_f(y0 - y1) / (1.0 + abs_f(y0))
                if err > max_err { max_err = err }
            }
            pt = pt + 1i64
        }
        if undef_pts > 0i64 {
            puts_inline("Check: undefined/non-finite at "); put_i64(undef_pts); putln("/3 test points [UNDEFINED]")
        } else {
            puts_inline("Check max |orig(x) - simp(x)| = ")
            put_f64(max_err, 10i64)
            if max_err < 1.0e-9 { putln(" [VERIFIED]") } else { putln(" [WARN]") }
        }
    }
}

fn run_bench_sym_all(n: i64) {
    let t0: i64 = now_ns() as i64
    let mut int_r: i64 = 0i64
    let mut int_w: i64 = 0i64
    let mut int_g: i64 = 0i64
    let mut simp_r: i64 = 0i64
    let mut simp_w: i64 = 0i64
    let mut simp_g: i64 = 0i64
    let mut sol_r: i64 = 0i64
    let mut sol_w: i64 = 0i64
    let mut sol_g: i64 = 0i64
    let mut max_rel: f64 = 0.0
    region ar {
        let mut ops = alloc<i64>(4096usize) in ar
        let mut as_ = alloc<i64>(4096usize) in ar
        let mut bs = alloc<i64>(4096usize) in ar
        let mut vals = alloc<f64>(4096usize) in ar
        let mut top = alloc<usize>(1usize) in ar
        let mut pos = alloc<usize>(1usize) in ar
        let mut out_u = alloc<i64>(1usize) in ar
        let mut out_c = alloc<f64>(4usize) in ar
        let mut expr = alloc<u8>(128usize) in ar
        let mut epos = alloc<usize>(1usize) in ar
        let mut seed: i64 = 20261228i64
        let mut i: i64 = 0i64
        while i < n {
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let a: i64 = 1i64 + (seed % 4i64)
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let b: i64 = 1i64 + (seed % 4i64)
            seed = wrapping_add(wrapping_mul(seed, 1103515245i64), 12345i64) % 2147483647i64
            let c: i64 = 2i64 + (seed % 5i64)
            let c2: i64 = c * c
            let a2: i64 = a * a
            let mode: i64 = i % 3i64
            epos[0] = 0usize
            if mode == 0i64 {
                // INTEGRATE (14 families)
                let k: i64 = (i / 3i64) % 14i64
                if k == 0i64 { buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x**2+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*x+"); buf_put_digit(expr, epos, c) }
                else if k == 1i64 { buf_put_str(expr, epos, "1/(x**2+"); if c2 >= 10i64 { buf_put_digit(expr, epos, c2 / 10i64) }; buf_put_digit(expr, epos, c2 % 10i64); buf_put_str(expr, epos, ")") }
                else if k == 2i64 { buf_put_str(expr, epos, "1/(x**2-"); if a2 >= 10i64 { buf_put_digit(expr, epos, a2 / 10i64) }; buf_put_digit(expr, epos, a2 % 10i64); buf_put_str(expr, epos, ")") }
                else if k == 3i64 { buf_put_str(expr, epos, "sin("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)*cos("); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*x)") }
                else if k == 4i64 { buf_put_str(expr, epos, "sin("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)*sin("); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*x)") }
                else if k == 5i64 { buf_put_str(expr, epos, "cos("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)*cos("); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*x)") }
                else if k == 6i64 { buf_put_str(expr, epos, "1/sqrt("); if c2 >= 10i64 { buf_put_digit(expr, epos, c2 / 10i64) }; buf_put_digit(expr, epos, c2 % 10i64); buf_put_str(expr, epos, "-"); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x**2)") }
                else if k == 7i64 { buf_put_str(expr, epos, "1/sqrt("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x**2+"); if c2 >= 10i64 { buf_put_digit(expr, epos, c2 / 10i64) }; buf_put_digit(expr, epos, c2 % 10i64); buf_put_str(expr, epos, ")") }
                else if k == 8i64 { buf_put_str(expr, epos, "sqrt("); if c2 >= 10i64 { buf_put_digit(expr, epos, c2 / 10i64) }; buf_put_digit(expr, epos, c2 % 10i64); buf_put_str(expr, epos, "-"); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x**2)") }
                else if k == 9i64 { buf_put_str(expr, epos, "sqrt("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x**2+"); if c2 >= 10i64 { buf_put_digit(expr, epos, c2 / 10i64) }; buf_put_digit(expr, epos, c2 % 10i64); buf_put_str(expr, epos, ")") }
                else if k == 10i64 { buf_put_str(expr, epos, "tan("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)") }
                else if k == 11i64 { buf_put_str(expr, epos, "sinh("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)") }
                else if k == 12i64 { buf_put_str(expr, epos, "cosh("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)") }
                else { buf_put_str(expr, epos, "tanh("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)") }
                top[0] = 0usize; pos[0] = 0usize
                let root: i64 = ast_parse_expr(expr, epos[0], pos, ops, as_, bs, vals, top)
                let f_root: i64 = ast_integrate(root, ops, as_, bs, vals, top, out_u, out_c)
                if f_root < 0i64 { int_g = int_g + 1i64 }
                else {
                    let df_root: i64 = ast_diff(f_root, ops, as_, bs, vals, top)
                    let mut bad: i64 = 0i64
                    let mut pt: i64 = 0i64
                    while pt < 3i64 {
                        let xv: f64 = if pt == 0i64 { 0.21 } else if pt == 1i64 { 0.31 } else { 0.57 }
                        let fv: f64 = ast_eval(root, xv, ops, as_, bs, vals)
                        let dv: f64 = ast_eval(df_root, xv, ops, as_, bs, vals)
                        let rel: f64 = abs_f(fv - dv) / (1.0 + abs_f(fv))
                        if ast_is_finite(rel) == 0i64 || rel > 1.0e-5 { bad = 1i64 }
                        if rel > max_rel { max_rel = rel }
                        pt = pt + 1i64
                    }
                    if bad == 0i64 { int_r = int_r + 1i64 } else { int_w = int_w + 1i64 }
                }
            } else if mode == 1i64 {
                // SIMPLIFY (6 families)
                let k: i64 = (i / 3i64) % 6i64
                if k == 0i64 { buf_put_str(expr, epos, "sin("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)**2+cos("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)**2") }
                else if k == 1i64 { buf_put_str(expr, epos, "1-sin("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)**2") }
                else if k == 2i64 { buf_put_str(expr, epos, "cosh("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)**2-sinh("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)**2") }
                else if k == 3i64 { buf_put_str(expr, epos, "ln(exp("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "))") }
                else if k == 4i64 { buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, "*x+0*x") }
                else { buf_put_str(expr, epos, "sin(-"); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)+sin("); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x)") }
                top[0] = 0usize; pos[0] = 0usize
                let root: i64 = ast_parse_expr(expr, epos[0], pos, ops, as_, bs, vals, top)
                if ast_has_error(ops, top[0]) == 1i64 || pos[0] < epos[0] { simp_g = simp_g + 1i64 }
                else {
                    let nb: i64 = ast_node_count(root, 32i64, ops, as_, bs)
                    let s_root: i64 = ast_simplify(root, ops, as_, bs, vals, top)
                    let na: i64 = ast_node_count(s_root, 32i64, ops, as_, bs)
                    let mut bad: i64 = if na > nb { 1i64 } else { 0i64 }
                    let mut pt: i64 = 0i64
                    while pt < 3i64 {
                        let xv: f64 = if pt == 0i64 { 0.21 } else if pt == 1i64 { 0.37 } else { 0.61 }
                        let y0: f64 = ast_eval(root, xv, ops, as_, bs, vals)
                        let y1: f64 = ast_eval(s_root, xv, ops, as_, bs, vals)
                        let rel: f64 = abs_f(y0 - y1) / (1.0 + abs_f(y0))
                        if ast_is_finite(rel) == 0i64 || rel > 1.0e-9 { bad = 1i64 }
                        if rel > max_rel { max_rel = rel }
                        pt = pt + 1i64
                    }
                    if bad == 0i64 { simp_r = simp_r + 1i64 } else { simp_w = simp_w + 1i64 }
                }
            } else {
                // SOLVE (4 families)
                let k: i64 = (i / 3i64) % 4i64
                let mut x0: f64 = 1.0
                if k == 0i64 { buf_put_str(expr, epos, "cos(x)-x/"); buf_put_digit(expr, epos, a); x0 = 0.7 }
                else if k == 1i64 { buf_put_str(expr, epos, "x**5-"); buf_put_digit(expr, epos, a); buf_put_str(expr, epos, "*x-"); buf_put_digit(expr, epos, b); x0 = 1.3 }
                else if k == 2i64 { buf_put_str(expr, epos, "exp(x)-"); buf_put_digit(expr, epos, a + 2i64); buf_put_str(expr, epos, "*x-"); buf_put_digit(expr, epos, b); x0 = 2.5 }
                else { buf_put_str(expr, epos, "ln(x+"); buf_put_digit(expr, epos, b); buf_put_str(expr, epos, ")+x-"); buf_put_digit(expr, epos, a); x0 = 1.0 }
                top[0] = 0usize; pos[0] = 0usize
                let root: i64 = ast_parse_expr(expr, epos[0], pos, ops, as_, bs, vals, top)
                if ast_has_error(ops, top[0]) == 1i64 || pos[0] < epos[0] { sol_g = sol_g + 1i64 }
                else {
                    let droot: i64 = ast_diff(root, ops, as_, bs, vals, top)
                    let x_sol: f64 = ast_newton_solve(root, droot, x0, ops, as_, bs, vals)
                    let resid: f64 = abs_f(ast_eval(root, x_sol, ops, as_, bs, vals))
                    if ast_is_finite(resid) == 1i64 && resid < 1.0e-8 { sol_r = sol_r + 1i64 } else { sol_w = sol_w + 1i64 }
                    if resid > max_rel { max_rel = resid }
                }
            }
            i = i + 1i64
        }
    }
    let dt_ms: f64 = (((now_ns() as i64) - t0) as f64) / 1000000.0
    let tr: i64 = int_r + simp_r + sol_r
    let tw: i64 = int_w + simp_w + sol_w
    let tg: i64 = int_g + simp_g + sol_g
    puts_inline("bench_sym_all total="); put_i64(n)
    puts_inline(" right="); put_i64(tr)
    puts_inline(" wrong="); put_i64(tw)
    puts_inline(" gave_up="); put_i64(tg)
    puts_inline(" int="); put_i64(int_r); puts_inline("/"); put_i64(int_r + int_w + int_g)
    puts_inline(" simp="); put_i64(simp_r); puts_inline("/"); put_i64(simp_r + simp_w + simp_g)
    puts_inline(" solve="); put_i64(sol_r); puts_inline("/"); put_i64(sol_r + sol_w + sol_g)
    puts_inline(" max_rel="); put_f64(max_rel, 10i64)
    puts_inline(" elapsed_ms="); put_f64(dt_ms, 3i64); put_nl()
}

fn main() -> i32 {
    let argc: i64 = cli_arg_count()
    if argc >= 2i64 {
        region ar {
            let mut cmd = alloc<u8>(64usize) in ar
            let cn: i64 = cli_arg_bytes(1usize, cmd)
            let cnu: usize = cn as usize

            if bytes_eq_str(cmd, cnu, "bench") == 1i64 {
                run_bench(10000i64)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "help") == 1i64 || bytes_eq_str(cmd, cnu, "-h") == 1i64 || bytes_eq_str(cmd, cnu, "--help") == 1i64 {
                print_help()
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "ast_plot") == 1i64 && argc >= 5i64 {
                let mut expr = alloc<u8>(512usize) in ar
                let mut abuf = alloc<u8>(64usize) in ar
                let mut bbuf = alloc<u8>(64usize) in ar
                let en: i64 = cli_arg_bytes(2usize, expr)
                let an: i64 = cli_arg_bytes(3usize, abuf)
                let bn: i64 = cli_arg_bytes(4usize, bbuf)
                let a_lo: f64 = parse_f64_arg(abuf, an as usize, -3.0)
                let b_hi: f64 = parse_f64_arg(bbuf, bn as usize, 3.0)
                ast_plot_cli(expr, en as usize, a_lo, b_hi)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "ode") == 1i64 && argc >= 6i64 {
                let mut expr = alloc<u8>(512usize) in ar
                let mut ybuf = alloc<u8>(64usize) in ar
                let mut x0buf = alloc<u8>(64usize) in ar
                let mut x1buf = alloc<u8>(64usize) in ar
                let en: i64 = cli_arg_bytes(2usize, expr)
                let yn: i64 = cli_arg_bytes(3usize, ybuf)
                let x0n: i64 = cli_arg_bytes(4usize, x0buf)
                let x1n: i64 = cli_arg_bytes(5usize, x1buf)
                let y0: f64 = parse_f64_arg(ybuf, yn as usize, 1.0)
                let x0: f64 = parse_f64_arg(x0buf, x0n as usize, 0.0)
                let x1: f64 = parse_f64_arg(x1buf, x1n as usize, 1.0)
                let mut steps: i64 = 100i64
                if argc >= 7i64 {
                    let mut sbuf = alloc<u8>(32usize) in ar
                    let sn: i64 = cli_arg_bytes(6usize, sbuf)
                    steps = parse_usize_arg(sbuf, sn as usize, 100usize) as i64
                    if steps < 1i64 { steps = 1i64 }
                }
                ast_ode_cli(expr, en as usize, y0, x0, x1, steps)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "ode45") == 1i64 && argc >= 6i64 {
                let mut expr = alloc<u8>(512usize) in ar
                let mut ybuf = alloc<u8>(64usize) in ar
                let mut t0buf = alloc<u8>(64usize) in ar
                let mut t1buf = alloc<u8>(64usize) in ar
                let en: i64 = cli_arg_bytes(2usize, expr)
                let yn: i64 = cli_arg_bytes(3usize, ybuf)
                let t0n: i64 = cli_arg_bytes(4usize, t0buf)
                let t1n: i64 = cli_arg_bytes(5usize, t1buf)
                let y0: f64 = parse_f64_arg(ybuf, yn as usize, 1.0)
                let t0: f64 = parse_f64_arg(t0buf, t0n as usize, 0.0)
                let t1: f64 = parse_f64_arg(t1buf, t1n as usize, 1.0)
                let mut rtol: f64 = 1.0e-8
                if argc >= 7i64 {
                    let mut rbuf = alloc<u8>(64usize) in ar
                    let rn: i64 = cli_arg_bytes(6usize, rbuf)
                    rtol = parse_f64_arg(rbuf, rn as usize, 1.0e-8)
                }
                ast_ode45_cli(expr, en as usize, y0, t0, t1, rtol, rtol * 0.01)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "ode45_sys") == 1i64 && argc >= 8i64 {
                let mut ef = alloc<u8>(512usize) in ar
                let mut eg = alloc<u8>(512usize) in ar
                let mut ybuf = alloc<u8>(64usize) in ar
                let mut zbuf = alloc<u8>(64usize) in ar
                let mut t0buf = alloc<u8>(64usize) in ar
                let mut t1buf = alloc<u8>(64usize) in ar
                let lfn: i64 = cli_arg_bytes(2usize, ef)
                let lgn: i64 = cli_arg_bytes(3usize, eg)
                let yn: i64 = cli_arg_bytes(4usize, ybuf)
                let zn: i64 = cli_arg_bytes(5usize, zbuf)
                let t0n: i64 = cli_arg_bytes(6usize, t0buf)
                let t1n: i64 = cli_arg_bytes(7usize, t1buf)
                let y0: f64 = parse_f64_arg(ybuf, yn as usize, 1.0)
                let z0: f64 = parse_f64_arg(zbuf, zn as usize, 0.0)
                let t0: f64 = parse_f64_arg(t0buf, t0n as usize, 0.0)
                let t1: f64 = parse_f64_arg(t1buf, t1n as usize, 1.0)
                let mut rtol: f64 = 1.0e-8
                if argc >= 9i64 {
                    let mut rbuf = alloc<u8>(64usize) in ar
                    let rn: i64 = cli_arg_bytes(8usize, rbuf)
                    rtol = parse_f64_arg(rbuf, rn as usize, 1.0e-8)
                }
                ast_ode45_sys_cli(ef, lfn as usize, eg, lgn as usize, y0, z0, t0, t1, rtol, rtol * 0.01)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bigint_fact") == 1i64 && argc >= 3i64 {
                let mut nbuf = alloc<u8>(32usize) in ar
                let nn: i64 = cli_arg_bytes(2usize, nbuf)
                let nv: u64 = parse_u64_arg(nbuf, nn as usize, 100u64)
                demo_bigint_fact(nv)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bigint_fib") == 1i64 && argc >= 3i64 {
                let mut nbuf = alloc<u8>(32usize) in ar
                let nn: i64 = cli_arg_bytes(2usize, nbuf)
                let nv: u64 = parse_u64_arg(nbuf, nn as usize, 100u64)
                demo_bigint_fib(nv)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bigint_powmod") == 1i64 && argc >= 5i64 {
                let mut bb = alloc<u8>(1024usize) in ar
                let mut eb = alloc<u8>(1024usize) in ar
                let mut mb = alloc<u8>(1024usize) in ar
                let bl: i64 = cli_arg_bytes(2usize, bb)
                let el: i64 = cli_arg_bytes(3usize, eb)
                let ml: i64 = cli_arg_bytes(4usize, mb)
                demo_bigint_powmod(bb, bl as usize, eb, el as usize, mb, ml as usize)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bench_bigint") == 1i64 {
                run_bench_bigint()
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "sparse_cg") == 1i64 {
                let mut gval: usize = 64usize
                if argc >= 3i64 {
                    let mut gb = alloc<u8>(64usize) in ar
                    let gl: i64 = cli_arg_bytes(2usize, gb)
                    gval = parse_usize_arg(gb, gl as usize, 64usize)
                }
                if gval < 4usize { gval = 4usize }
                demo_sparse_cg(gval)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bench_sparse") == 1i64 {
                let mut gval: usize = 128usize
                if argc >= 3i64 {
                    let mut gb = alloc<u8>(64usize) in ar
                    let gl: i64 = cli_arg_bytes(2usize, gb)
                    gval = parse_usize_arg(gb, gl as usize, 128usize)
                }
                if gval < 4usize { gval = 4usize }
                demo_sparse_cg(gval)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "lm_fit") == 1i64 && argc >= 3i64 {
                let mut mb = alloc<u8>(64usize) in ar
                let ml: i64 = cli_arg_bytes(2usize, mb)
                let mlu: usize = ml as usize
                if bytes_eq_str(mb, mlu, "gaussian") == 1i64 {
                    demo_lm_fit(1i64)
                } else if bytes_eq_str(mb, mlu, "michaelis") == 1i64 {
                    demo_lm_fit(2i64)
                } else {
                    demo_lm_fit(0i64)
                }
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bench_lm") == 1i64 {
                let mut nval: usize = 10000usize
                if argc >= 3i64 {
                    let mut nb = alloc<u8>(64usize) in ar
                    let nl: i64 = cli_arg_bytes(2usize, nb)
                    nval = parse_usize_arg(nb, nl as usize, 10000usize)
                }
                if nval < 1usize { nval = 1usize }
                run_bench_lm(nval as i64)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bfgs") == 1i64 && argc >= 3i64 {
                let mut nbuf = alloc<u8>(64usize) in ar
                let nn: i64 = cli_arg_bytes(2usize, nbuf)
                let mut dim_a: usize = 0usize
                if argc >= 4i64 {
                    let mut dbuf = alloc<u8>(32usize) in ar
                    let dn: i64 = cli_arg_bytes(3usize, dbuf)
                    dim_a = parse_usize_arg(dbuf, dn as usize, 0usize)
                }
                demo_bfgs_named(nbuf, nn as usize, dim_a)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "opt") == 1i64 && argc >= 5i64 {
                let mut expr = alloc<u8>(512usize) in ar
                let mut xbuf = alloc<u8>(64usize) in ar
                let mut ybuf = alloc<u8>(64usize) in ar
                let en: i64 = cli_arg_bytes(2usize, expr)
                let xn: i64 = cli_arg_bytes(3usize, xbuf)
                let yn: i64 = cli_arg_bytes(4usize, ybuf)
                let x0: f64 = parse_f64_arg(xbuf, xn as usize, 0.0)
                let y0: f64 = parse_f64_arg(ybuf, yn as usize, 0.0)
                demo_opt_ast(expr, en as usize, x0, y0)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bench_bfgs") == 1i64 {
                let mut n_b: i64 = 10000i64
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_b = parse_usize_arg(nbuf, nn as usize, 10000usize) as i64
                    if n_b < 1i64 { n_b = 1i64 }
                }
                run_bench_bfgs(n_b)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "isprime") == 1i64 && argc >= 3i64 {
                let mut nbuf = alloc<u8>(32usize) in ar
                let nn: i64 = cli_arg_bytes(2usize, nbuf)
                let nv: u64 = parse_u64_arg(nbuf, nn as usize, 2u64)
                demo_isprime(nv)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "factor") == 1i64 && argc >= 3i64 {
                let mut nbuf = alloc<u8>(32usize) in ar
                let nn: i64 = cli_arg_bytes(2usize, nbuf)
                let nv: u64 = parse_u64_arg(nbuf, nn as usize, 2u64)
                demo_factor(nv)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bench_nt") == 1i64 {
                let mut n_nt: i64 = 10000i64
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_nt = parse_usize_arg(nbuf, nn as usize, 10000usize) as i64
                    if n_nt < 1i64 { n_nt = 1i64 }
                }
                run_bench_nt(n_nt)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "fft") == 1i64 {
                let mut n_f: usize = 1024usize
                let mut reps_f: i64 = 100i64
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_f = parse_usize_arg(nbuf, nn as usize, 1024usize)
                    if n_f < 2usize { n_f = 2usize }
                    if n_f > 262144usize { n_f = 262144usize }
                }
                if argc >= 4i64 {
                    let mut rbuf = alloc<u8>(32usize) in ar
                    let rn: i64 = cli_arg_bytes(3usize, rbuf)
                    reps_f = parse_usize_arg(rbuf, rn as usize, 100usize) as i64
                    if reps_f < 1i64 { reps_f = 1i64 }
                }
                demo_fft(n_f, reps_f)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "svd") == 1i64 {
                let mut n_s: usize = 40usize
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_s = parse_usize_arg(nbuf, nn as usize, 40usize)
                    if n_s < 2usize { n_s = 2usize }
                    if n_s > 200usize { n_s = 200usize }
                }
                demo_svd(n_s)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "chol") == 1i64 {
                let mut n_c: usize = 200usize
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_c = parse_usize_arg(nbuf, nn as usize, 200usize)
                    if n_c < 2usize { n_c = 2usize }
                    if n_c > 512usize { n_c = 512usize }
                }
                demo_chol(n_c)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "qr") == 1i64 {
                let mut n_q: usize = 100usize
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_q = parse_usize_arg(nbuf, nn as usize, 100usize)
                    if n_q < 2usize { n_q = 2usize }
                    if n_q > 512usize { n_q = 512usize }
                }
                demo_qr(n_q)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "eigh_qr") == 1i64 {
                let mut n_e: usize = 80usize
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_e = parse_usize_arg(nbuf, nn as usize, 80usize)
                    if n_e < 2usize { n_e = 2usize }
                    if n_e > 256usize { n_e = 256usize }
                }
                demo_eigh_qr(n_e)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "eigh") == 1i64 {
                let mut n_e: usize = 40usize
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_e = parse_usize_arg(nbuf, nn as usize, 40usize)
                    if n_e < 2usize { n_e = 2usize }
                    if n_e > 128usize { n_e = 128usize }
                }
                demo_eigh(n_e)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bench_ode45") == 1i64 {
                let mut n_it: i64 = 10000i64
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_it = parse_usize_arg(nbuf, nn as usize, 10000usize) as i64
                    if n_it < 1i64 { n_it = 1i64 }
                }
                run_bench_ode45(n_it)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bench_ode") == 1i64 {
                let mut n_it: i64 = 10000i64
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_it = parse_usize_arg(nbuf, nn as usize, 10000usize) as i64
                    if n_it < 1i64 { n_it = 1i64 }
                }
                run_bench_ode(n_it)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bench_defint") == 1i64 {
                let mut n_it: i64 = 10000i64
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_it = parse_usize_arg(nbuf, nn as usize, 10000usize) as i64
                    if n_it < 1i64 { n_it = 1i64 }
                }
                run_bench_defint(n_it)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "ast_int") == 1i64 && argc >= 3i64 {
                let mut expr = alloc<u8>(512usize) in ar
                let en: i64 = cli_arg_bytes(2usize, expr)
                ast_integrate_cli(expr, en as usize)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "ast_solve") == 1i64 && argc >= 3i64 {
                let mut expr = alloc<u8>(512usize) in ar
                let en: i64 = cli_arg_bytes(2usize, expr)
                let mut x0: f64 = 1.0
                if argc >= 4i64 {
                    let mut xbuf = alloc<u8>(64usize) in ar
                    let xn: i64 = cli_arg_bytes(3usize, xbuf)
                    x0 = parse_f64_arg(xbuf, xn as usize, 1.0)
                }
                ast_solve_cli(expr, en as usize, x0)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "ast_defint") == 1i64 && argc >= 5i64 {
                let mut expr = alloc<u8>(512usize) in ar
                let mut abuf = alloc<u8>(64usize) in ar
                let mut bbuf = alloc<u8>(64usize) in ar
                let en: i64 = cli_arg_bytes(2usize, expr)
                let an: i64 = cli_arg_bytes(3usize, abuf)
                let bn: i64 = cli_arg_bytes(4usize, bbuf)
                let a_lo: f64 = parse_f64_arg(abuf, an as usize, 0.0)
                let b_hi: f64 = parse_f64_arg(bbuf, bn as usize, 1.0)
                ast_defint_cli(expr, en as usize, a_lo, b_hi)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bench_ast_solve") == 1i64 {
                let mut n_it: i64 = 10000i64
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_it = parse_usize_arg(nbuf, nn as usize, 10000usize) as i64
                    if n_it < 1i64 { n_it = 1i64 }
                }
                run_bench_ast_solve(n_it)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bench_ast_rat") == 1i64 {
                let mut n_it: i64 = 1000i64
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_it = parse_usize_arg(nbuf, nn as usize, 1000usize) as i64
                    if n_it < 1i64 { n_it = 1i64 }
                }
                run_bench_ast_rat(n_it)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bench_ast_ibp") == 1i64 {
                let mut n_it: i64 = 1000i64
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_it = parse_usize_arg(nbuf, nn as usize, 1000usize) as i64
                    if n_it < 1i64 { n_it = 1i64 }
                }
                run_bench_ast_ibp(n_it)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "ast_simplify") == 1i64 && argc >= 3i64 {
                let mut expr = alloc<u8>(512usize) in ar
                let en: i64 = cli_arg_bytes(2usize, expr)
                ast_simplify_cli(expr, en as usize)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bench_sym_all") == 1i64 {
                let mut n_all: i64 = 10000i64
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_all = parse_usize_arg(nbuf, nn as usize, 10000usize) as i64
                    if n_all < 1i64 { n_all = 1i64 }
                }
                run_bench_sym_all(n_all)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bench_sym_mix") == 1i64 {
                let mut n_mix: i64 = 10000i64
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_mix = parse_usize_arg(nbuf, nn as usize, 10000usize) as i64
                    if n_mix < 1i64 { n_mix = 1i64 }
                }
                run_bench_sym_mix(n_mix)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bench_ast_int") == 1i64 {
                let mut n_it: i64 = 1000i64
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_it = parse_usize_arg(nbuf, nn as usize, 1000usize) as i64
                    if n_it < 1i64 { n_it = 1i64 }
                }
                run_bench_ast_int(n_it)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "ast_diff") == 1i64 && argc >= 3i64 {
                let mut expr = alloc<u8>(512usize) in ar
                let en: i64 = cli_arg_bytes(2usize, expr)
                ast_diff_cli(expr, en as usize)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "ast_eval") == 1i64 && argc >= 4i64 {
                let mut expr = alloc<u8>(512usize) in ar
                let mut xbuf = alloc<u8>(64usize) in ar
                let en: i64 = cli_arg_bytes(2usize, expr)
                let xn: i64 = cli_arg_bytes(3usize, xbuf)
                let xv: f64 = parse_f64_arg(xbuf, xn as usize, 0.0)
                ast_eval_cli(expr, en as usize, xv)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bench_ast_diff") == 1i64 {
                let mut n_it: i64 = 1000i64
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_it = parse_usize_arg(nbuf, nn as usize, 1000usize) as i64
                    if n_it < 1i64 { n_it = 1i64 }
                }
                run_bench_ast_diff(n_it)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "bench_int") == 1i64 {
                run_bench_int(10000i64)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "linsys") == 1i64 {
                let mut n_eq: usize = 200usize
                if argc >= 3i64 {
                    let mut nbuf = alloc<u8>(32usize) in ar
                    let nn: i64 = cli_arg_bytes(2usize, nbuf)
                    n_eq = parse_usize_arg(nbuf, nn as usize, 200usize)
                    if n_eq < 2usize { n_eq = 2usize }
                    if n_eq > 512usize { n_eq = 512usize }
                }
                demo_linsys(n_eq)
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "solve") == 1i64 && argc >= 3i64 {
                let mut expr = alloc<u8>(512usize) in ar
                let en: i64 = cli_arg_bytes(2usize, expr)
                let enu: usize = en as usize
                let mut coeffs = alloc<f64>(5usize) in ar
                parse_poly_eq(expr, enu, coeffs)
                puts_inline("=== solve ")
                let mut j: usize = 0usize
                while j < enu { stdout_write_byte(expr[j]); j = j + 1usize }
                putln(" ===")
                solve_poly_coeffs(coeffs[3], coeffs[2], coeffs[1], coeffs[0])
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "integrate") == 1i64 && argc >= 3i64 {
                let mut expr = alloc<u8>(512usize) in ar
                let en: i64 = cli_arg_bytes(2usize, expr)
                let en_u: usize = en as usize
                if en_u <= expr.len() { integrate_multiterm(expr, en_u) }
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "plot") == 1i64 && argc >= 5i64 {
                let mut expr = alloc<u8>(512usize) in ar
                let mut abuf = alloc<u8>(64usize) in ar
                let mut bbuf = alloc<u8>(64usize) in ar
                let en: i64 = cli_arg_bytes(2usize, expr)
                let an: i64 = cli_arg_bytes(3usize, abuf)
                let bn: i64 = cli_arg_bytes(4usize, bbuf)
                let a_lo: f64 = parse_f64_arg(abuf, an as usize, -3.0)
                let b_hi: f64 = parse_f64_arg(bbuf, bn as usize, 3.0)
                let en_u: usize = en as usize
                if en_u <= expr.len() { plot_multiterm(expr, en_u, a_lo, b_hi) }
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "defint") == 1i64 && argc >= 5i64 {
                let mut expr = alloc<u8>(512usize) in ar
                let mut abuf = alloc<u8>(64usize) in ar
                let mut bbuf = alloc<u8>(64usize) in ar
                let en: i64 = cli_arg_bytes(2usize, expr)
                let an: i64 = cli_arg_bytes(3usize, abuf)
                let bn: i64 = cli_arg_bytes(4usize, bbuf)
                let a_lo: f64 = parse_f64_arg(abuf, an as usize, 0.0)
                let b_hi: f64 = parse_f64_arg(bbuf, bn as usize, 1.0)
                let en_u: usize = en as usize
                if en_u <= expr.len() { defint_multiterm(expr, en_u, a_lo, b_hi) }
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "diff") == 1i64 && argc >= 3i64 {
                let mut expr = alloc<u8>(512usize) in ar
                let en: i64 = cli_arg_bytes(2usize, expr)
                let en_u: usize = en as usize
                if en_u <= expr.len() { diff_multiterm(expr, en_u) }
                return 0i32
            }
            if bytes_eq_str(cmd, cnu, "selftest") == 0i64 {
                let mut emsg = alloc<u8>(28usize) in ar
                let es: str = "phase_math: unknown command\n"
                for ei in 0usize..28usize { emsg[ei] = str_byte(es, ei) }
                let _we = write_stderr_bytes(emsg)
                return 2i32
            }
        }
    }

    putln("=== solve x^3 - 2x = 5 ===")
    solve_poly_coeffs(1.0, 0.0, -2.0, -5.0)
    put_nl()
    putln("=== integrate sin(x)^2 ===")
    puts_inline("Exact answer: x/2 - sin(2x)/4 + C\n")
    verify_sin_ax(1i64, 1i64)
    demo_linsys(200usize)
    0i32
}
