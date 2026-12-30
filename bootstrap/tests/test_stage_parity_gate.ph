// Pure-Phase Self-Hosted Compiler Bootstrap Parity Gate Contracts:
// Stage-1 == Stage-2 IR hash parity, AST node budget guard, local-slot
// stack-frame ceiling check, and deterministic exit-code parity.
// Zero C wrappers.

fn ir_hash_parity_ok(stage1_hash: i64, stage2_hash: i64) -> i64
    requires stage1_hash > 0
    requires stage2_hash > 0
{
    if stage1_hash == stage2_hash {
        return 1;
    }
    return 0;
}

fn ast_budget_ok(node_count: i64, max_nodes: i64) -> i64
    requires node_count >= 0
    requires max_nodes > 0
{
    if node_count <= max_nodes {
        return 1;
    }
    return 0;
}

fn frame_slots_ok(used_slots: i64, max_slots: i64) -> i64
    requires used_slots >= 0
    requires max_slots > 0
{
    if used_slots <= max_slots {
        return 1;
    }
    return 0;
}

fn exit_code_parity_ok(c1: i64, c2: i64) -> i64
    requires c1 >= 0
    requires c2 >= 0
{
    if c1 == c2 {
        return 1;
    }
    return 0;
}

#test
fn test_01_ir_and_ast() {
    assert(ir_hash_parity_ok(512009, 512009) == 1);
    assert(ir_hash_parity_ok(512009, 512010) == 0);
    assert(ast_budget_ok(1279, 65536) == 1);
    assert(ast_budget_ok(70000, 65536) == 0);
}

#test
fn test_02_frame_and_exit() {
    assert(frame_slots_ok(24, 256) == 1);
    assert(frame_slots_ok(300, 256) == 0);
    assert(exit_code_parity_ok(0, 0) == 1);
    assert(exit_code_parity_ok(0, 1) == 0);
}

fn main() -> i64 {
    let i: i64 = ir_hash_parity_ok(512009, 512009);
    let a: i64 = ast_budget_ok(1279, 65536);
    let f: i64 = frame_slots_ok(24, 256);
    let e: i64 = exit_code_parity_ok(0, 0);
    print_i64(i * 1000 + a * 100 + f * 10 + e);
    return 0;
}
