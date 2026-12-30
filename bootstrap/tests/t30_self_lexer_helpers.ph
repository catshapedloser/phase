// Self-hosted compiler lexer/parser helper parity test:
// exercises &&, ||, !, true/false, else-if chains, bitwise ^/&/>>/<<,
// compound +=/-=, counted for loops, `as i64` casts, and implicit tail returns.

fn is_space(c: i64) -> i64 {
    if c == 32 || c == 9 || c == 10 || c == 13 {
        return 1;
    }
    0
}

fn is_digit(c: i64) -> i64 {
    if c >= 48 && c <= 57 {
        return 1;
    }
    0
}

fn is_alpha(c: i64) -> i64 {
    if (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 95 {
        return 1;
    }
    0
}

fn is_alnum(c: i64) -> i64 {
    if is_alpha(c) != 0 || is_digit(c) != 0 {
        return 1;
    }
    0
}

fn fnv_byte(h: i64, b: i64) -> i64 {
    let x: i64 = (h ^ (b & 255)) * 16777619;
    x & 2147483647
}

fn op_prec(tok: i64) -> i64 {
    if tok == 54 || tok == 55 || tok == 56 {
        return 11;
    } else if tok == 52 || tok == 53 {
        return 10;
    } else if tok == 73 || tok == 74 {
        return 9;
    } else if tok == 59 || tok == 60 || tok == 61 || tok == 62 {
        return 8;
    } else if tok == 57 || tok == 58 {
        return 7;
    } else if tok == 68 {
        return 6;
    } else if tok == 70 {
        return 5;
    } else if tok == 69 {
        return 4;
    } else if tok == 71 {
        return 3;
    } else if tok == 72 {
        return 2;
    }
    0
}

fn main() -> i64 {
    let mut h: i64 = 2166136261;
    let mut non_space: i64 = 0;
    let mut ident_chars: i64 = 0;

    for c in 0..128 {
        if !(is_space(c) != 0) {
            non_space += 1;
        }
        if is_alnum(c) != 0 {
            ident_chars += 1;
            h = fnv_byte(h, c);
        }
    }

    let mut prec_sum: i64 = 0;
    for t in 50..76 {
        let p: i64 = op_prec(t);
        if p > 0 {
            prec_sum += p * (t - 49);
            h = fnv_byte(h, p);
        }
    }

    let mut flag: i64 = 0;
    if true && !false {
        flag += 7;
    } else if false || true {
        flag -= 3;
    }

    let combined: i64 = ((h & 1048575) + (non_space << 4) + (ident_chars << 2) + prec_sum + flag) as i64;
    combined
}
