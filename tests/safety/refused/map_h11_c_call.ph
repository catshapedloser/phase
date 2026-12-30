// refused: E_UNSAFE_REQUIRED
#link_name("strlen")
extern "C" fn c_strlen(p: *u8) -> usize;
pub fn main() -> i32 { print_i64(c_strlen(64usize as *u8) as i64)
  0i32 }
