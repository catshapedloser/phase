// a closure with much to remember is kept in the region it is made in. The sanitizer has not confirmed this one
fn ap(f: fn(i64) -> i64) -> fn(i64) -> i64 { f }
fn main() -> i32 { let a = cli_arg_count() as i64; let b = a + 1; let c = a + 2; let d = a + 3; let e = a + 4; let f = a + 5; let g = a + 6; let i = a + 7; let k = a + 8; let l = a + 9; let mut q = ap(|j: i64| j); region r { q = ap(|j: i64| j + a + b + c + d + e + f + g + i + k + l) }; region r2 { let w = alloc<i64>(100) in r2; for m in 0..100 { w[m] = 1000 }; println("{q(1)}") }; 0 }
