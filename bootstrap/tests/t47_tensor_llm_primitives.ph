// Test 47: Native LLVM IR tensor primitives (matmul, rmsnorm, silu_mul, softmax, argmax) + .len() slice method syntax

pub fn slice_len(s: &[f32]) -> usize {
  s.len()
}

// Cover the one-token path, partial tiles, two full tiles and a final row.
fn check_projection() {
  region rows {
    let a = alloc<f32>(15usize) in rows
    let b = alloc<f32>(48usize) in rows
    let z = alloc<f32>(81usize) in rows
    for i in 0usize..15usize { a[i] = (i as f32) - 5.0f32 }
    for i in 0usize..48usize { b[i] = (i as f32) - 17.0f32 }
    for cols in 1usize..17usize {
      z[5usize * cols] = -33.0f32
      assert(tensor_matmul_f32(a, b, z, 5usize, cols, 3usize) == 0)
      for row in 0usize..5usize {
        for col in 0usize..cols {
          let mut sum = 0.0f32
          for p in 0usize..3usize {
            sum = sum + a[row * 3usize + p] * b[p * cols + col]
          }
          assert(z[row * cols + col] == sum)
        }
      }
      assert(z[5usize * cols] == -33.0f32)
    }
    // Reordering the inner sum can turn zero into one.
    for i in 0usize..48usize { b[i] = 1.0f32 }
    a[0usize] = 9007199254740992.0f32
    a[1usize] = 1.0f32
    a[2usize] = -9007199254740992.0f32
    assert(tensor_matmul_f32(a, b, z, 5usize, 16usize, 3usize) == 0)
    for j in 0usize..16usize { assert(z[j] == 0.0f32) }

    // Two 32-column panels, a short final row group and an odd inner size.
    let left = alloc<f32>(35usize * 17usize) in rows
    let right = alloc<f32>(17usize * 64usize) in rows
    let product = alloc<f32>(35usize * 64usize + 1usize) in rows
    for j in 0usize..left.len { left[j] = (j % 19usize) as f32 - 9.0f32 }
    for j in 0usize..right.len { right[j] = (j % 23usize) as f32 - 11.0f32 }
    product[2240usize] = 13.0f32
    assert(tensor_matmul_f32(left, right, product, 35usize, 64usize, 17usize) == 0)
    for row in 0usize..35usize {
      for col in 0usize..64usize {
        let mut sum = 0.0f32
        for j in 0usize..17usize {
          sum = sum + left[row * 17usize + j] * right[j * 64usize + col]
        }
        assert(product[row * 64usize + col] == sum)
      }
    }
    assert(product[2240usize] == 13.0f32)

    // Empty inner dimensions still write the full result and no more.
    z[4usize] = -33.0f32
    assert(tensor_matmul_f32(a, b, z, 2usize, 2usize, 0usize) == 0)
    for j in 0usize..4usize { assert(z[j] == 0.0f32) }
    assert(z[4usize] == -33.0f32)

    // All three products wrap to zero at this size on 64-bit targets.
    let huge = 4294967296usize
    z[0usize] = 73.0f32
    assert(tensor_matmul_f32(a, b, z, huge, huge, huge) == -2)
    assert(tensor_rmsnorm_f32(a, b, z, huge, huge, 0.00001f32) == -1)
    assert(tensor_softmax_f32(a, z, huge, huge) != 0)
    // Invalid data in a later row must leave the first row untouched.
    a[3usize] = bitcast_u32_f32(0x7fc00001u32)
    assert(tensor_rmsnorm_f32(a, b, z, 2usize, 2usize, 0.00001f32) == -4)
    assert(tensor_silu_mul_f32(a, b, z, 4usize) == -4)
    assert(z[0usize] == 73.0f32)
  }
}

#test
fn test_tensor_llm_primitives() {
  check_projection()
  // 1. tensor_matmul_f32: [2, 3] x [3, 2] -> [2, 2]
  let a: [f32; 6] = [1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32]
  let b: [f32; 6] = [7.0f32, 8.0f32, 9.0f32, 10.0f32, 11.0f32, 12.0f32]
  let mut out: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  assert(slice_len(&a) == 6usize)
  assert(tensor_matmul_f32(&a, &b, &mut out, 2, 2, 3) == 0)
  // [58, 64; 139, 154] -> sum = 415
  let msum = (out[0] + out[1] + out[2] + out[3]) as i64
  assert(msum == 415)

  // Bounds check: too-small output returns -2
  let mut tiny: [f32; 1] = [0.0f32]
  assert(tensor_matmul_f32(&a, &b, &mut tiny, 2, 2, 3) == -2)

  // 2. tensor_rmsnorm_f32: [1, 4] with uniform x=[2,2,2,2], w=[1,1,1,1] -> rms=2 -> out=[1,1,1,1]
  let x: [f32; 4] = [2.0f32, 2.0f32, 2.0f32, 2.0f32]
  let w: [f32; 4] = [1.0f32, 1.0f32, 1.0f32, 1.0f32]
  let mut h: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  assert(tensor_rmsnorm_f32(&x, &w, &mut h, 1, 4, 0.00001f32) == 0)
  assert(((h[0] * 100.0f32) as i64) >= 99)

  // 3. tensor_silu_mul_f32: gate=[0, 0, 0, 0], up=[2, 2, 2, 2] -> 0
  let g: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  let mut sw: [f32; 4] = [1.0f32, 1.0f32, 1.0f32, 1.0f32]
  assert(tensor_silu_mul_f32(&g, &x, &mut sw, 4) == 0)
  assert((sw[0] as i64) == 0)

  // 4. tensor_softmax_f32: [1, 4] on [1, 1, 1, 1] -> [0.25, 0.25, 0.25, 0.25] -> sum*100 == 100
  let mut probs: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  assert(tensor_softmax_f32(&w, &mut probs, 1, 4) == 0)
  assert((((probs[0] + probs[1] + probs[2] + probs[3]) * 100.0f32 + 0.5f32) as i64) == 100)

  // 5. tensor_argmax_f32
  let logits: [f32; 5] = [-10.0f32, -3.5f32, -1.25f32, -8.0f32, -2.0f32]
  assert(tensor_argmax_f32(&logits, 5usize) == 2i64)
  assert(tensor_argmax_f32(&logits, 0usize) == -1i64)
  assert(tensor_argmax_f32(&logits, 10usize) == -2i64)
}

pub fn main() -> i64 {
  check_projection()
  let a: [f32; 6] = [1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32]
  let b: [f32; 6] = [7.0f32, 8.0f32, 9.0f32, 10.0f32, 11.0f32, 12.0f32]
  let mut out: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  let _r1 = tensor_matmul_f32(&a, &b, &mut out, 2, 2, 3)
  let msum = (out[0] + out[1] + out[2] + out[3]) as i64
  let mut probs: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  let _r2 = tensor_softmax_f32(&out, &mut probs, 1, 4)
  let best = tensor_argmax_f32(&probs, slice_len(&out))
  // msum=415, best=3, slice_len(&a)=6 -> 424
  msum + best + (slice_len(&a) as i64)
}
