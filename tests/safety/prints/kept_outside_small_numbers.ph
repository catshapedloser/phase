// prints: 6127 401539072 8 16 65280 5 65 1.5 2.5 12
// fixed: small numbers and f32 keep their own size in outside functions
#link_name("llvm.bswap.i16")
extern "C" fn sw16(x: u16) -> u16;
#link_name("llvm.bswap.i32")
extern "C" fn sw32(x: u32) -> u32;
#link_name("llvm.ctpop.i8")
extern "C" fn pop8(x: u8) -> u8;
#link_name("llvm.ctpop.i16")
extern "C" fn pop16(x: i16) -> i16;
#link_name("llvm.fabs.f32")
extern "C" fn absf(x: f32) -> f32;
extern "C" fn abs(x: i32) -> i32;
extern "C" fn toupper(x: i32) -> i32;
extern "C" fn sqrtf(x: f32) -> f32;
extern "C" fn ldexpf(x: f32, n: i32) -> f32;
fn main() -> i32 {
  unsafe {
    print_i64(sw16(0xef17u16) as i64)
    print_i64(sw32(0xef17u32) as i64)
    print_i64(pop8(255u8) as i64)
    print_i64(pop16(-1i16) as i64)
    print_i64(sw16(0x00ffu16) as i64)
    print_i64(abs(-5i32) as i64)
    print_i64(toupper(97i32) as i64)
    print_f64(sqrtf(2.25f32) as f64)
    print_f64(absf(-2.5f32) as f64)
    print_f64(ldexpf(1.5f32, 3i32) as f64)
  }
  0
}
