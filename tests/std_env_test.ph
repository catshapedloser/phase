// Self-contained unit tests for std/env.ph safe POSIX environment wrappers.

use std::env::{
  env_is_nonempty,
  env_is_nonempty_bytes,
  env_get_bytes,
  env_get_bytes_key,
  env_get_i64,
  env_get_i64_bytes,
  env_set,
  env_set_bytes,
  env_unset
};

fn main() -> i32 {
  let mut buf = tensor<u8>[4096usize](0u8)

  // Case 1: invalid empty key
  let empty_k = tensor<u8>[0usize](0u8)
  if env_is_nonempty_bytes(empty_k.as_flat()) { return 1i32 }
  if env_is_nonempty("") { return 2i32 }
  if env_get_bytes("", buf.as_flat_mut()) != -1i64 { return 3i32 }

  // Case 2: invalid key with embedded NUL
  let mut nul_k = tensor<u8>[3usize](0u8)
  nul_k[0usize] = 65u8
  nul_k[1usize] = 0u8
  nul_k[2usize] = 66u8
  if env_is_nonempty_bytes(nul_k.as_flat()) { return 4i32 }

  // Case 3: unset variable
  if env_is_nonempty("PHASE_STD_ENV_MISSING") { return 5i32 }
  if env_get_bytes("PHASE_STD_ENV_MISSING", buf.as_flat_mut()) != -1i64 { return 6i32 }

  // Case 4: always-set POSIX PATH variable
  let mut k_path = tensor<u8>[4usize](0u8)
  k_path[0usize] = 80u8
  k_path[1usize] = 65u8
  k_path[2usize] = 84u8
  k_path[3usize] = 72u8
  if !env_is_nonempty_bytes(k_path.as_flat()) { return 7i32 }
  if !env_is_nonempty("PATH") { return 8i32 }
  let path_len: i64 = env_get_bytes("PATH", buf.as_flat_mut())
  if path_len <= 0i64 { return 9i32 }

  // Case 5: small buffer truncates cleanly to out.len()
  let mut tiny = tensor<u8>[2usize](0u8)
  let tlen: i64 = env_get_bytes("PATH", tiny.as_flat_mut())
  if tlen != 2i64 { return 10i32 }

  // Case 6: reject '=' in key name
  if env_set("BAD=KEY", "1") != -1i32 { return 11i32 }
  if env_is_nonempty("BAD=KEY") { return 12i32 }

  // Case 7: set/get/unset round-trip (str and bytes)
  if env_set("PHASE_STD_ENV_TEST_K", "hello_env") != 0i32 { return 13i32 }
  if !env_is_nonempty("PHASE_STD_ENV_TEST_K") { return 14i32 }
  let glen: i64 = env_get_bytes("PHASE_STD_ENV_TEST_K", buf.as_flat_mut())
  if glen != 9i64 || buf[0usize] != 104u8 || buf[8usize] != 118u8 { return 15i32 }
  let mut bkey = tensor<u8>[20usize](0u8)
  let kstr: str = "PHASE_STD_ENV_TEST_K"
  for i in 0usize..20usize { bkey[i] = str_byte(kstr, i) }
  let blen: i64 = env_get_bytes_key(bkey.as_flat(), buf.as_flat_mut())
  if blen != 9i64 || buf[0usize] != 104u8 { return 16i32 }
  let mut bval = tensor<u8>[3usize](0u8)
  bval[0usize] = 45u8
  bval[1usize] = 52u8
  bval[2usize] = 50u8
  if env_set_bytes(bkey.as_flat(), bval.as_flat()) != 0i32 { return 17i32 }
  if env_get_i64("PHASE_STD_ENV_TEST_K", 99i64) != -42i64 { return 18i32 }
  if env_get_i64_bytes(bkey.as_flat(), 99i64) != -42i64 { return 19i32 }

  // Case 8: malformed and overflowing integer env values return default
  if env_set("PHASE_STD_ENV_TEST_K", "not_a_num") != 0i32 { return 20i32 }
  if env_get_i64("PHASE_STD_ENV_TEST_K", 77i64) != 77i64 { return 21i32 }
  if env_set("PHASE_STD_ENV_TEST_K", "99999999999999999999999") != 0i32 { return 22i32 }
  if env_get_i64("PHASE_STD_ENV_TEST_K", 77i64) != 77i64 { return 23i32 }
  if env_unset("PHASE_STD_ENV_TEST_K") != 0i32 { return 24i32 }
  if env_is_nonempty("PHASE_STD_ENV_TEST_K") { return 25i32 }

  println("STD_ENV_TEST_PASS cases=8 path_len={}", path_len)
  0i32
}
