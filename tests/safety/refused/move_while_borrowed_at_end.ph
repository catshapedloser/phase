// refused: E_BORROW_ALIAS
fn move_while_borrowed(mut q: qreg<2>) { let r = &mut q
 measure_all(q) }
pub fn main() -> i32 { 0i32 }
