// prints: 3
#link_name("strlen")
extern "C" fn c_strlen(p: *u8) -> usize;
pub fn main() -> i32 { let a = [65u8, 66u8, 67u8, 0u8]
  let mut n = 0usize
  unsafe { n = c_strlen(a.as_ptr()) }
  print_i64(n as i64)
  0i32 }
