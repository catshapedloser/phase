// refused: E_TYPE_MISMATCH
// `x` can be anything. With 0.5 the list held 0.
fn fill<copy T>(x: T) -> i32 {
    let t = tensor<i32>[4](x)
    t[2]
}
fn main() {
    print("{}", fill(0.5))
}
