fn mk(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64, g: i64, h: i64, i: i64, k: i64) in r -> aff fn(i64) -> i64 { |j: i64| j + a + b + c + d + e + f + g + h + i + k }
fn use1(q: aff fn(i64) -> i64) -> i64 { region b { let w = alloc<i64>(64) in b; for m in 0..w.len { w[m] = 1000 }; q(1) + w[1] } }
fn main() -> i32 { let n = cli_arg_count() as i64; let q = region a { mk(n, n, n, n, n, n, n, n, n, n) in a }; println("{use1(q)}"); 0 }
