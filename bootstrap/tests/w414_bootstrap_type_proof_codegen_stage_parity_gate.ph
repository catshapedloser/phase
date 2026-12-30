// Pure-Phase Self-Hosted Compiler Stage 1 == Stage 2 Parity Gate (bootstrap/tests/):
// Typecheck error parity, discharged-proof count parity, IR instruction floor (>= 1),
// and emitted codegen binary byte-size parity. Zero C wrappers.

fn type_err_parity_ok(s1_errs: i64, s2_errs: i64) -> i64
    requires s1_errs >= 0
    requires s2_errs >= 0
{
    if s1_errs == s2_errs {
        return 1;
    }
    return 0;
}

fn proof_count_parity_ok(s1_proofs: i64, s2_proofs: i64) -> i64
    requires s1_proofs >= 0
    requires s2_proofs >= 0
{
    if s1_proofs == s2_proofs {
        return 1;
    }
    return 0;
}

fn ir_ops_floor_ok(ir_ops: i64) -> i64
    requires ir_ops >= 0
{
    if ir_ops >= 1 {
        return 1;
    }
    return 0;
}

fn codegen_bytes_parity_ok(s1_bytes: i64, s2_bytes: i64) -> i64
    requires s1_bytes >= 0
    requires s2_bytes >= 0
{
    if s1_bytes >= 1 {
        if s1_bytes == s2_bytes {
            return 1;
        }
    }
    return 0;
}

#test
fn test_01_type_and_proof_parity() {
    assert(type_err_parity_ok(0, 0) == 1);
    assert(type_err_parity_ok(2, 2) == 1);
    assert(type_err_parity_ok(0, 1) == 0);
    assert(proof_count_parity_ok(14, 14) == 1);
    assert(proof_count_parity_ok(14, 13) == 0);
}

#test
fn test_02_ir_and_codegen_parity() {
    assert(ir_ops_floor_ok(1) == 1);
    assert(ir_ops_floor_ok(128) == 1);
    assert(ir_ops_floor_ok(0) == 0);
    assert(codegen_bytes_parity_ok(4096, 4096) == 1);
    assert(codegen_bytes_parity_ok(0, 0) == 0);
    assert(codegen_bytes_parity_ok(4096, 4097) == 0);
}

fn main() -> i64 {
    let t: i64 = type_err_parity_ok(0, 0);
    let p: i64 = proof_count_parity_ok(42, 42);
    let i: i64 = ir_ops_floor_ok(256);
    let c: i64 = codegen_bytes_parity_ok(16384, 16384);
    print_i64(t * 1000 + p * 100 + i * 10 + c);
    return 0;
}
