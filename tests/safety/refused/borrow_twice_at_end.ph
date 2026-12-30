// refused: E_BORROW_ALIAS
fn bad_persist(mut x: f64) {
    let r1 = &mut x
    let r2 = &mut x
}
pub fn main() -> i32 { 0i32 }
