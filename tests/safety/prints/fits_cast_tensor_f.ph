// prints: 1
fn main() -> i32 {
let a = tensor<i64>[2](1i64)
let b = a[0] as f64
println("{b}")
return 0
}
