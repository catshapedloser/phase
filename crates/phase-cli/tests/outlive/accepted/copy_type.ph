// prints: 8|abab|1
fn twice<copy T>(x: T) -> (T, T) { (x, x) }
fn main() -> i32 {
let (b, c) = twice(4i64)
let (d, e) = twice("ab")
let (f, g) = twice((1i64, 2.5))
print_i64(b + c)
println("{d}{e}")
let (h, i) = f
print_i64(h)
return 0
}
