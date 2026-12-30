// refused: E_BORROW_ALIAS
fn rows(o: &mut [i64], s: &[i64], w: usize, h: usize)
  requires o.len == w * h
  requires s.len == w * h
{
  par for y in 0..h { for x in 0usize..w { o[y * w + x] = s[(h - 1usize - y) * w + x] + 1i64 } }
}
fn main() -> i32 { let mut t = tensor<i64>[4096](1i64)
  rows(t.as_flat_mut(), t.as_flat(), 64usize, 64usize)
  0i32 }
