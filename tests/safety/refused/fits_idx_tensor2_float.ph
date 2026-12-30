// refused: E_TYPE_MISMATCH
fn main() -> i32 {
let a = tensor<f32>[3, 3](7.0f32)
let f = 1.5
println("{a[f, 0]}")
return 0
}
