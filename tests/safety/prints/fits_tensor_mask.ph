// prints: 1
fn main() -> i32 {
let a = tensor<f32>[2, 2](1.0f32)
let i = 1usize
println("{a[i, 0]}")
return 0
}
