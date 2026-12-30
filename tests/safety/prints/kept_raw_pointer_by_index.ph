// prints: 8 8 200 1.50 2.25 -6 8
// fixed: 0a5ab2b the compiler written in Phase checked p[i] through a raw pointer as if p were a list
extern "C" { fn malloc(n: usize) -> *mut u8; }
pub fn main() -> i32 { let mut at = 0i64
  unsafe { at = malloc(80000usize) as usize as i64
    let whole = at as usize as *mut i64
    whole[3usize] = 7i64; whole[9000usize] = 8i64; whole[3usize] += 1i64
    let small = (at + 100i64) as usize as *mut u8
    small[1usize] = 200u8
    let half = (at + 200i64) as usize as *mut f32
    half[2usize] = 1.5f32
    let real = (at + 400i64) as usize as *mut f64
    real[4usize] = 2.25f64
    let four = (at + 600i64) as usize as *mut i32
    four[5usize] = -6i32
    println("{whole[3usize]} {whole[9000usize]} {small[1usize]} {half[2usize]} {real[4usize]} {four[5usize]} {(at as usize as *mut i64)[3usize]}") }
  0i32 }
