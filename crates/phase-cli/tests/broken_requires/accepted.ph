const DEBUG: i64 = 0
fn half(n: i64) -> i64 requires n > 0 { n / 2 }
let k = 0
if k > 0 { println(half(k)) }
if DEBUG != 0 { println(half(DEBUG)) }
let ok = k > 0 && half(k) > 1
match k { 0 => println("none"), _ => println(half(k)) }
let mut m = 0
m += 4
println(half(m))
for i in 0..0 { println(half(0)) }
fn many(xs: &[i64]) -> i64 requires xs.len() > 2 { xs[2] }
fn at(i: usize) -> usize requires i < 5 { i }
fn never() -> i64 { return 1; half(0) }
fn pass(xs: &[i64]) -> i64 { many(xs) }
println(pass([1, 2, 3]))
if k > 0 { println(at(k as usize - 1)) }
println(never())
let wide: u64 = 18446744073709551615
if k > 0 { println(at((wide * wide) as usize)) }
if k == 0 { stop("the end") }
println(half(k))
