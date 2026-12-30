#![forbid(unsafe_code)]

//! Canonical <= 28-opcode SSA/CFG Micro-MIR for Phase (Unified Ultra-Core v2.0 Step 6).
//!
//! Modules:
//! - [`ir`]: Canonical SSA/CFG Micro-MIR types, opcodes, terminators, attributes, and Wuffs interval facts.
//! - [`verify`]: Fail-closed verifier checking SSA uniqueness, dominators, CFG, types, regions, and contracts.
//! - [`text`]: Deterministic ASCII text printer and parser with lossless round-trip.
//! - [`lower`]: HIR-to-MIR lowering from `phase_ast::Program` + `phase_hir::TypedHir`.
//! - [`mem2reg`]: Dominator-frontier SSA promotion for non-address-taken scalar slots.
//! - [`wuffs_bce`]: Forward CFG Wuffs interval-fact propagation and fail-closed bounds-check elision.
//! - [`emit_llvm`]: Minimal Micro-MIR to opaque-pointer LLVM IR backend emitter.

pub mod emit_llvm;
pub mod ir;
pub mod lower;
pub mod mem2reg;
pub mod text;
pub mod verify;
pub mod wuffs_bce;

pub use emit_llvm::{emit_llvm_ir, EmitLlvmError};
pub use ir::{
    AggregateKind, AssertKind, BasicBlock, BlockId, ConstVal, DestReq, IntervalFact, MarkKind, MirAttr,
    MirBinOp, MirContract, MirContractKind, MirExtern, MirFunc, MirInst, MirModule, MirOp,
    MirParam, MirStruct, MirTerm, MirType, MirUnOp, ParamMode, RegionId, ValueId, MAX_MIR_OPCODES,
    MIR_OPCODE_COUNT,
};
pub use lower::{lower_hir_to_mir, LowerError};
pub use mem2reg::{run_mem2reg, run_mem2reg_func, strip_marks, Mem2RegStats};
pub use text::{format_mir, parse_mir, ParseMirError};
pub use verify::{verify_mir, MirError};
pub use wuffs_bce::{run_wuffs_bce, run_wuffs_bce_func, BceStats};
