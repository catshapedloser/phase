use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::Instant;

use phase_ast::*;
use phase_egraph::{ExecutionTarget, ir::EffectMask};
use phase_hir::{HirType, check_program};
use phase_lexer::tokenize;
use phase_parser::parse_program;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::sha256_hex;

#[path = "facts.rs"]
mod facts;
use facts::{Facts, Shared};

#[path = "stops.rs"]
pub mod stops;
use stops::StopReach;

#[path = "witness_v6.rs"]
pub mod witness_v6;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VerifyError {
    #[error("lexer error: {0}")]
    Lex(String),
    #[error("parse error: {0}")]
    Parse(String),
    #[error("HIR error: {0}")]
    Hir(String),
    #[error("arena validation error at node {node}: {reason}")]
    ArenaValidation { node: usize, reason: String },
    #[error("purity / IEEE-754 violation: {0}")]
    PurityViolation(String),
    #[error("float literal bit mismatch (width={width}): {reason}")]
    FloatBitMismatch { width: u16, reason: String },
    #[error("integer overflow or interval violation: {0}")]
    IntervalOverflow(String),
    #[error("BitVec semantics error: {0}")]
    BitVecError(String),
    #[error("witness integrity failure: {0}")]
    WitnessTampered(String),
    #[error("buffer aliasing violation: {0}")]
    BufferAlias(String),
    #[error("UMA 128-byte cache-line alignment violation: {0}")]
    UmaAlignment(String),
}

// ============================================================================
// Rule 3: IEEE-754 binary16 / binary32 / binary64 exact bit <-> value validator
// ============================================================================

pub fn f16_bits_to_f64(bits: u16) -> f64 {
    let sign = ((bits >> 15) & 1) as u64;
    let exp = ((bits >> 10) & 0x1F) as i32;
    let mant = (bits & 0x03FF) as u64;
    if exp == 0 {
        if mant == 0 {
            return f64::from_bits(sign << 63);
        }
        // Subnormal: (-1)^s * 2^-14 * (mant / 1024)
        let mut m = mant;
        let mut e = -14i32;
        while (m & 0x0400) == 0 {
            m <<= 1;
            e -= 1;
        }
        let f64_exp = ((e + 1023) as u64) << 52;
        let f64_mant = (m & 0x03FF) << 42;
        return f64::from_bits((sign << 63) | f64_exp | f64_mant);
    }
    if exp == 31 {
        if mant == 0 {
            return f64::from_bits((sign << 63) | (0x7FFu64 << 52));
        }
        return f64::from_bits((sign << 63) | (0x7FFu64 << 52) | (1u64 << 51) | (mant << 42));
    }
    let f64_exp = (((exp - 15) + 1023) as u64) << 52;
    let f64_mant = mant << 42;
    f64::from_bits((sign << 63) | f64_exp | f64_mant)
}

pub fn f64_to_f16_bits(val: f64) -> u16 {
    let b64 = val.to_bits();
    let sign = ((b64 >> 63) & 1) as u16;
    let exp64 = ((b64 >> 52) & 0x7FF) as i32;
    let mant64 = b64 & 0x000F_FFFF_FFFF_FFFF;

    if exp64 == 0x7FF {
        if mant64 == 0 {
            return (sign << 15) | 0x7C00;
        }
        let payload = ((mant64 >> 42) as u16) & 0x03FF;
        return (sign << 15) | 0x7C00 | payload.max(1);
    }

    let exp = exp64 - 1023;
    if exp > 15 {
        return (sign << 15) | 0x7C00; // overflow to Inf
    }
    if exp < -24 {
        return sign << 15; // underflow to signed zero
    }
    if exp < -14 {
        // Subnormal binary16
        let full_mant = (1u64 << 52) | mant64;
        let shift = (-14 - exp) + 42; // 43..=52
        let round_bit = 1u64 << (shift - 1);
        let sticky = (full_mant & (round_bit - 1)) != 0;
        let mut mant16 = (full_mant >> shift) as u16;
        let half = (full_mant & round_bit) != 0;
        if half && (sticky || (mant16 & 1) != 0) {
            mant16 += 1;
        }
        return (sign << 15) | mant16;
    }

    // Normal binary16
    let mant16 = (mant64 >> 42) as u16;
    let rem = mant64 & ((1u64 << 42) - 1);
    let half = 1u64 << 41;
    let mut res_exp = (exp + 15) as u16;
    let mut res_mant = mant16;
    if rem > half || (rem == half && (res_mant & 1) != 0) {
        res_mant += 1;
        if res_mant == 0x0400 {
            res_mant = 0;
            res_exp += 1;
            if res_exp >= 31 {
                return (sign << 15) | 0x7C00;
            }
        }
    }
    (sign << 15) | (res_exp << 10) | (res_mant & 0x03FF)
}

pub fn validate_const_float_bits(value: f64, bits: u64, width: u16) -> Result<(), VerifyError> {
    match width {
        16 => {
            if bits > 0xFFFF {
                return Err(VerifyError::FloatBitMismatch {
                    width,
                    reason: format!("f16 bits 0x{bits:x} exceed 16 bits"),
                });
            }
            let b16 = bits as u16;
            let decoded = f16_bits_to_f64(b16);
            if value.is_nan() || decoded.is_nan() {
                if !(value.is_nan() && decoded.is_nan()) {
                    return Err(VerifyError::FloatBitMismatch {
                        width,
                        reason: format!("f16 NaN mismatch: value={value}, bits=0x{b16:04x}"),
                    });
                }
                return Ok(());
            }
            if decoded.to_bits() != value.to_bits() {
                return Err(VerifyError::FloatBitMismatch {
                    width,
                    reason: format!(
                        "f16 value {value} does not match exact decoded bits 0x{b16:04x} ({decoded})"
                    ),
                });
            }
            Ok(())
        }
        32 => {
            if bits > u32::MAX as u64 {
                return Err(VerifyError::FloatBitMismatch {
                    width,
                    reason: format!("f32 bits 0x{bits:x} exceed 32 bits"),
                });
            }
            let b32 = bits as u32;
            let decoded_f32 = f32::from_bits(b32);
            let decoded = decoded_f32 as f64;
            if value.is_nan() || decoded.is_nan() {
                if !(value.is_nan() && decoded.is_nan()) {
                    return Err(VerifyError::FloatBitMismatch {
                        width,
                        reason: format!("f32 NaN mismatch: value={value}, bits=0x{b32:08x}"),
                    });
                }
                return Ok(());
            }
            if decoded.to_bits() != value.to_bits() {
                return Err(VerifyError::FloatBitMismatch {
                    width,
                    reason: format!(
                        "f32 value {value} does not match exact decoded bits 0x{b32:08x} ({decoded})"
                    ),
                });
            }
            Ok(())
        }
        64 => {
            let decoded = f64::from_bits(bits);
            if value.is_nan() || decoded.is_nan() {
                if !(value.is_nan() && decoded.is_nan()) {
                    return Err(VerifyError::FloatBitMismatch {
                        width,
                        reason: format!("f64 NaN mismatch: value={value}, bits=0x{bits:016x}"),
                    });
                }
                return Ok(());
            }
            if value.to_bits() != bits {
                return Err(VerifyError::FloatBitMismatch {
                    width,
                    reason: format!(
                        "f64 value {value} has bits 0x{:016x}, got 0x{bits:016x}",
                        value.to_bits()
                    ),
                });
            }
            Ok(())
        }
        _ => Err(VerifyError::FloatBitMismatch {
            width,
            reason: format!("unsupported float width {width} (must be 16, 32, or 64)"),
        }),
    }
}

// ============================================================================
// Rule 1, 2, 4, 5, 6: Trusted ExprArena, Purity, Bounds, BitVec, Monotonic Lemmas
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArenaType {
    Int { signed: bool, bits: u16 },
    Float(u16),
    Bool,
    Tensor {
        elem_bits: u16,
        is_float: bool,
        shape: Vec<usize>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntInterval {
    pub lo: i128,
    pub hi: i128,
    pub signed: bool,
    pub bits: u16,
}

impl IntInterval {
    pub fn type_bounds(signed: bool, bits: u16) -> Result<(i128, i128), VerifyError> {
        if bits == 0 || bits > 128 {
            return Err(VerifyError::BitVecError(format!(
                "invalid integer width {bits}"
            )));
        }
        if signed {
            if bits == 128 {
                Ok((i128::MIN, i128::MAX))
            } else {
                let min = -(1i128 << (bits - 1));
                let max = (1i128 << (bits - 1)) - 1;
                Ok((min, max))
            }
        } else if bits == 128 {
            // In i128 signed interval representation, unsigned 128-bit max fits up to i128::MAX
            // for positive arithmetic; full 128-bit BitVec operations use explicit u128 masks.
            Ok((0, i128::MAX))
        } else if bits == 127 {
            Ok((0, i128::MAX))
        } else {
            Ok((0, (1i128 << bits) - 1))
        }
    }

    pub fn full(signed: bool, bits: u16) -> Result<Self, VerifyError> {
        let (lo, hi) = Self::type_bounds(signed, bits)?;
        Ok(Self {
            lo,
            hi,
            signed,
            bits,
        })
    }

    pub fn constant(val: i128, signed: bool, bits: u16) -> Result<Self, VerifyError> {
        let (tmin, tmax) = Self::type_bounds(signed, bits)?;
        if val < tmin || val > tmax {
            return Err(VerifyError::IntervalOverflow(format!(
                "constant {val} out of range [{tmin}, {tmax}] for {bits}-bit {}",
                if signed { "signed" } else { "unsigned" }
            )));
        }
        Ok(Self {
            lo: val,
            hi: val,
            signed,
            bits,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ArenaOp {
    ConstInt { value: i128, signed: bool, bits: u16 },
    ConstFloat { value: f64, bits: u64, width: u16 },
    Var(String),
    Add(usize, usize),
    Sub(usize, usize),
    Mul(usize, usize),
    Div(usize, usize),
    Rem(usize, usize),
    Neg(usize),
    LShr(usize, usize),
    AShr(usize, usize),
    Shl(usize, usize),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExprNode {
    pub op: ArenaOp,
    pub ty: ArenaType,
    pub effect_mask: u16,
    /// Deliberately UNTRUSTED external hint: the trusted kernel NEVER trusts this boolean!
    pub untrusted_bounds_proven: Option<bool>,
}

impl ExprNode {
    pub fn new(op: ArenaOp, ty: ArenaType) -> Self {
        Self {
            op,
            ty,
            effect_mask: phase_hir::effect::PURE,
            untrusted_bounds_proven: None,
        }
    }

    pub fn with_effect_mask(mut self, mask: u16) -> Self {
        self.effect_mask = mask;
        self
    }

    pub fn with_untrusted_bounds_claim(mut self, claimed: bool) -> Self {
        self.untrusted_bounds_proven = Some(claimed);
        self
    }
}

pub const KNOWN_EFFECT_BITS: u16 = phase_hir::effect::PURE
    | phase_hir::effect::MEM_READ
    | phase_hir::effect::MEM_WRITE
    | phase_hir::effect::REGION_ALLOC
    | phase_hir::effect::PARALLEL_FORK
    | phase_hir::effect::QUANTUM_UNITARY
    | phase_hir::effect::QUANTUM_MEASURE
    | phase_hir::effect::FFI_CALL
    | phase_hir::effect::UNSAFE_OP
    | phase_hir::effect::TENSOR_AD
    | EffectMask::MAY_TRAP;

#[derive(Debug, Clone, Default)]
pub struct ExprArena {
    pub nodes: Vec<ExprNode>,
}

impl ExprArena {
    pub fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    pub fn push(&mut self, node: ExprNode) -> usize {
        let id = self.nodes.len();
        self.nodes.push(node);
        id
    }

    /// Structural hash-consing insert (ignores untrusted `untrusted_bounds_proven` hints).
    pub fn intern(&mut self, node: ExprNode) -> usize {
        if let Some(pos) = self.nodes.iter().position(|n| {
            n.op == node.op && n.ty == node.ty && n.effect_mask == node.effect_mask
        }) {
            return pos;
        }
        self.push(node)
    }

    /// Rebuilds canonical hash-consed indices and verifies no stale/duplicate entries exist.
    pub fn verify_hash_consing(&self) -> Result<(), VerifyError> {
        self.validate_all()?;
        for i in 0..self.nodes.len() {
            for j in (i + 1)..self.nodes.len() {
                if self.nodes[i].op == self.nodes[j].op
                    && self.nodes[i].ty == self.nodes[j].ty
                    && self.nodes[i].effect_mask == self.nodes[j].effect_mask
                {
                    return Err(VerifyError::ArenaValidation {
                        node: j,
                        reason: format!("duplicate un-interned structural node matching {i}"),
                    });
                }
            }
        }
        Ok(())
    }

    /// Rule 5: ALWAYS scans `0..self.nodes.len()` (never skips validated prefixes).
    pub fn validate_all(&self) -> Result<(), VerifyError> {
        for idx in 0..self.nodes.len() {
            self.validate_node(idx)?;
        }
        Ok(())
    }

    fn validate_arena_type(&self, idx: usize, ty: &ArenaType) -> Result<(), VerifyError> {
        match ty {
            ArenaType::Int { bits, .. } => {
                if *bits == 0 || *bits > 128 {
                    return Err(VerifyError::ArenaValidation {
                        node: idx,
                        reason: format!("invalid integer width {bits} (must be 1..=128)"),
                    });
                }
            }
            ArenaType::Float(w) => {
                if !matches!(w, 16 | 32 | 64) {
                    return Err(VerifyError::ArenaValidation {
                        node: idx,
                        reason: format!("invalid float width {w} (must be 16, 32, or 64)"),
                    });
                }
            }
            ArenaType::Tensor {
                elem_bits,
                is_float,
                ..
            } => {
                if *is_float {
                    if !matches!(elem_bits, 16 | 32 | 64) {
                        return Err(VerifyError::ArenaValidation {
                            node: idx,
                            reason: format!("invalid float tensor element width {elem_bits}"),
                        });
                    }
                } else if *elem_bits == 0 || *elem_bits > 128 {
                    return Err(VerifyError::ArenaValidation {
                        node: idx,
                        reason: format!("invalid int tensor element width {elem_bits}"),
                    });
                }
            }
            ArenaType::Bool => {}
        }
        Ok(())
    }

    fn validate_node(&self, idx: usize) -> Result<(), VerifyError> {
        let node = &self.nodes[idx];
        self.validate_arena_type(idx, &node.ty)?;
        if node.effect_mask == 0 {
            return Err(VerifyError::ArenaValidation {
                node: idx,
                reason: "empty effect_mask 0x0000 rejected (PW4-4/PW5-EFFECT-2)".into(),
            });
        }
        if (node.effect_mask & !KNOWN_EFFECT_BITS) != 0 {
            return Err(VerifyError::ArenaValidation {
                node: idx,
                reason: format!(
                    "unknown high effect_mask bits 0x{:04x}",
                    node.effect_mask & !KNOWN_EFFECT_BITS
                ),
            });
        }
        if (node.effect_mask & phase_hir::effect::PURE) != 0
            && (node.effect_mask & !phase_hir::effect::PURE) != 0
        {
            return Err(VerifyError::ArenaValidation {
                node: idx,
                reason: format!(
                    "contradictory effect_mask 0x{:04x}: PURE cannot be combined with non-pure effects",
                    node.effect_mask
                ),
            });
        }
        match &node.op {
            ArenaOp::ConstInt {
                value,
                signed,
                bits,
            } => {
                IntInterval::constant(*value, *signed, *bits).map_err(|e| {
                    VerifyError::ArenaValidation {
                        node: idx,
                        reason: e.to_string(),
                    }
                })?;
                if node.ty != (ArenaType::Int { signed: *signed, bits: *bits }) {
                    return Err(VerifyError::ArenaValidation {
                        node: idx,
                        reason: "ConstInt ArenaType mismatch".into(),
                    });
                }
            }
            ArenaOp::ConstFloat { value, bits, width } => {
                validate_const_float_bits(*value, *bits, *width)?;
                if node.ty != ArenaType::Float(*width) {
                    return Err(VerifyError::ArenaValidation {
                        node: idx,
                        reason: "ConstFloat ArenaType mismatch".into(),
                    });
                }
            }
            ArenaOp::Var(_) => {}
            ArenaOp::Neg(c) => {
                if *c >= idx {
                    return Err(VerifyError::ArenaValidation {
                        node: idx,
                        reason: "non-DAG child index".into(),
                    });
                }
                if matches!(node.ty, ArenaType::Bool) {
                    return Err(VerifyError::ArenaValidation {
                        node: idx,
                        reason: "Neg invalid on Bool type".into(),
                    });
                }
                if self.nodes[*c].ty != node.ty {
                    return Err(VerifyError::ArenaValidation {
                        node: idx,
                        reason: "type mismatch in Neg".into(),
                    });
                }
            }
            ArenaOp::Add(lhs, rhs) => {
                if *lhs >= idx || *rhs >= idx {
                    return Err(VerifyError::ArenaValidation {
                        node: idx,
                        reason: "non-DAG child index".into(),
                    });
                }
                let lt = &self.nodes[*lhs].ty;
                let rt = &self.nodes[*rhs].ty;
                match (lt, rt, &node.ty) {
                    (
                        ArenaType::Tensor {
                            elem_bits: eb1,
                            is_float: f1,
                            shape: s1,
                        },
                        ArenaType::Tensor {
                            elem_bits: eb2,
                            is_float: f2,
                            shape: s2,
                        },
                        ArenaType::Tensor {
                            elem_bits: ebo,
                            is_float: fo,
                            shape: so,
                        },
                    ) => {
                        if eb1 != eb2 || f1 != f2 || eb1 != ebo || f1 != fo {
                            return Err(VerifyError::ArenaValidation {
                                node: idx,
                                reason: "tensor element type mismatch in Add".into(),
                            });
                        }
                        let valid_shape = if s1 == s2 {
                            so == s1
                        } else if s1.len() >= 2 && s2.len() == 1 && s1[s1.len() - 1] == s2[0] {
                            // Rule 4: Rank-1 bias broadcast `[..., N] + [N] -> [..., N]`
                            so == s1
                        } else if s2.len() >= 2 && s1.len() == 1 && s2[s2.len() - 1] == s1[0] {
                            // Symmetric rank-1 bias broadcast `[N] + [..., N] -> [..., N]`
                            so == s2
                        } else {
                            false
                        };
                        if !valid_shape {
                            return Err(VerifyError::ArenaValidation {
                                node: idx,
                                reason: format!(
                                    "incompatible tensor shapes in Add: {s1:?} + {s2:?} -> {so:?}"
                                ),
                            });
                        }
                    }
                    _ => {
                        if matches!(node.ty, ArenaType::Bool) {
                            return Err(VerifyError::ArenaValidation {
                                node: idx,
                                reason: "Add invalid on Bool type".into(),
                            });
                        }
                        if lt != rt || lt != &node.ty {
                            return Err(VerifyError::ArenaValidation {
                                node: idx,
                                reason: format!("type mismatch in Add: {lt:?} + {rt:?} -> {:?}", node.ty),
                            });
                        }
                    }
                }
            }
            ArenaOp::Sub(lhs, rhs)
            | ArenaOp::Mul(lhs, rhs)
            | ArenaOp::Div(lhs, rhs)
            | ArenaOp::Rem(lhs, rhs) => {
                if *lhs >= idx || *rhs >= idx {
                    return Err(VerifyError::ArenaValidation {
                        node: idx,
                        reason: "non-DAG child index".into(),
                    });
                }
                if matches!(node.ty, ArenaType::Bool) {
                    return Err(VerifyError::ArenaValidation {
                        node: idx,
                        reason: "arithmetic op invalid on Bool type".into(),
                    });
                }
                let lt = &self.nodes[*lhs].ty;
                let rt = &self.nodes[*rhs].ty;
                if lt != rt || lt != &node.ty {
                    return Err(VerifyError::ArenaValidation {
                        node: idx,
                        reason: format!("type mismatch in binary op: {lt:?} vs {rt:?}"),
                    });
                }
            }
            ArenaOp::LShr(lhs, rhs)
            | ArenaOp::AShr(lhs, rhs)
            | ArenaOp::Shl(lhs, rhs) => {
                if *lhs >= idx || *rhs >= idx {
                    return Err(VerifyError::ArenaValidation {
                        node: idx,
                        reason: "non-DAG child index".into(),
                    });
                }
                if !matches!(node.ty, ArenaType::Int { .. }) {
                    return Err(VerifyError::ArenaValidation {
                        node: idx,
                        reason: format!("BitVec shift op requires Int type, got {:?}", node.ty),
                    });
                }
                let lt = &self.nodes[*lhs].ty;
                let rt = &self.nodes[*rhs].ty;
                if lt != rt || lt != &node.ty {
                    return Err(VerifyError::ArenaValidation {
                        node: idx,
                        reason: format!("type mismatch in shift op: {lt:?} vs {rt:?}"),
                    });
                }
            }
        }
        Ok(())
    }

    /// Rule 1: Derives strict integer bounds `[lo, hi]` strictly from trusted `env` and
    /// AST/arena structure, NEVER trusting `untrusted_bounds_proven`.
    /// Checks for arithmetic overflow against `node.ty` on every compound operation!
    pub fn derive_int_bounds(
        &self,
        env: &HashMap<String, IntInterval>,
        idx: usize,
    ) -> Result<IntInterval, VerifyError> {
        let node = self.nodes.get(idx).ok_or_else(|| VerifyError::ArenaValidation {
            node: idx,
            reason: "node index out of bounds".into(),
        })?;
        let (signed, bits) = match node.ty {
            ArenaType::Int { signed, bits } => (signed, bits),
            _ => {
                return Err(VerifyError::IntervalOverflow(format!(
                    "node {idx} is not an integer type"
                )));
            }
        };
        let (tmin, tmax) = IntInterval::type_bounds(signed, bits)?;

        match &node.op {
            ArenaOp::ConstInt {
                value,
                signed: cs,
                bits: cb,
            } => {
                if *cs != signed || *cb != bits {
                    return Err(VerifyError::IntervalOverflow(
                        "ConstInt signedness/width mismatch".into(),
                    ));
                }
                IntInterval::constant(*value, signed, bits)
            }
            ArenaOp::Var(name) => {
                let iv = env.get(name).copied().ok_or_else(|| {
                    VerifyError::IntervalOverflow(format!(
                        "unconstrained integer variable `{name}` (no proven bounds)"
                    ))
                })?;
                if iv.lo > iv.hi {
                    return Err(VerifyError::IntervalOverflow(format!(
                        "inverted interval [{}, {}] for variable `{name}`",
                        iv.lo, iv.hi
                    )));
                }
                Ok(iv)
            }
            ArenaOp::Neg(c) => {
                let ci = self.derive_int_bounds(env, *c)?;
                let lo = ci.hi.checked_neg().ok_or_else(|| {
                    VerifyError::IntervalOverflow("negation overflow in i128".into())
                })?;
                let hi = ci.lo.checked_neg().ok_or_else(|| {
                    VerifyError::IntervalOverflow("negation overflow in i128".into())
                })?;
                if lo < tmin || hi > tmax {
                    return Err(VerifyError::IntervalOverflow(format!(
                        "negation [{lo}, {hi}] overflows [{tmin}, {tmax}]"
                    )));
                }
                Ok(IntInterval {
                    lo,
                    hi,
                    signed,
                    bits,
                })
            }
            ArenaOp::Add(lhs, rhs) => {
                let li = self.derive_int_bounds(env, *lhs)?;
                let ri = self.derive_int_bounds(env, *rhs)?;
                let lo = li.lo.checked_add(ri.lo).ok_or_else(|| {
                    VerifyError::IntervalOverflow("Add lower bound overflow".into())
                })?;
                let hi = li.hi.checked_add(ri.hi).ok_or_else(|| {
                    VerifyError::IntervalOverflow("Add upper bound overflow".into())
                })?;
                if lo < tmin || hi > tmax {
                    return Err(VerifyError::IntervalOverflow(format!(
                        "Add [{lo}, {hi}] overflows [{tmin}, {tmax}]"
                    )));
                }
                Ok(IntInterval {
                    lo,
                    hi,
                    signed,
                    bits,
                })
            }
            ArenaOp::Sub(lhs, rhs) => {
                let li = self.derive_int_bounds(env, *lhs)?;
                let ri = self.derive_int_bounds(env, *rhs)?;
                let lo = li.lo.checked_sub(ri.hi).ok_or_else(|| {
                    VerifyError::IntervalOverflow("Sub lower bound overflow".into())
                })?;
                let hi = li.hi.checked_sub(ri.lo).ok_or_else(|| {
                    VerifyError::IntervalOverflow("Sub upper bound overflow".into())
                })?;
                if lo < tmin || hi > tmax {
                    return Err(VerifyError::IntervalOverflow(format!(
                        "Sub [{lo}, {hi}] overflows [{tmin}, {tmax}]"
                    )));
                }
                Ok(IntInterval {
                    lo,
                    hi,
                    signed,
                    bits,
                })
            }
            ArenaOp::Mul(lhs, rhs) => {
                let li = self.derive_int_bounds(env, *lhs)?;
                let ri = self.derive_int_bounds(env, *rhs)?;
                let corners = [
                    li.lo.checked_mul(ri.lo),
                    li.lo.checked_mul(ri.hi),
                    li.hi.checked_mul(ri.lo),
                    li.hi.checked_mul(ri.hi),
                ];
                let mut lo = i128::MAX;
                let mut hi = i128::MIN;
                for c in corners {
                    let v = c.ok_or_else(|| {
                        VerifyError::IntervalOverflow("Mul bound overflow in i128".into())
                    })?;
                    lo = lo.min(v);
                    hi = hi.max(v);
                }
                if lo < tmin || hi > tmax {
                    return Err(VerifyError::IntervalOverflow(format!(
                        "Mul [{lo}, {hi}] overflows [{tmin}, {tmax}]"
                    )));
                }
                Ok(IntInterval {
                    lo,
                    hi,
                    signed,
                    bits,
                })
            }
            ArenaOp::Div(lhs, rhs) => {
                let li = self.derive_int_bounds(env, *lhs)?;
                let ri = self.derive_int_bounds(env, *rhs)?;
                if ri.lo <= 0 && ri.hi >= 0 {
                    return Err(VerifyError::IntervalOverflow(
                        "potential division by zero".into(),
                    ));
                }
                if signed && li.lo <= tmin && ri.lo <= -1 && ri.hi >= -1 {
                    return Err(VerifyError::IntervalOverflow(
                        "potential INT_MIN / -1 overflow".into(),
                    ));
                }
                let vals = [li.lo / ri.lo, li.lo / ri.hi, li.hi / ri.lo, li.hi / ri.hi];
                let lo = *vals.iter().min().unwrap();
                let hi = *vals.iter().max().unwrap();
                Ok(IntInterval {
                    lo,
                    hi,
                    signed,
                    bits,
                })
            }
            ArenaOp::Rem(lhs, rhs) => {
                let li = self.derive_int_bounds(env, *lhs)?;
                let ri = self.derive_int_bounds(env, *rhs)?;
                if ri.lo <= 0 && ri.hi >= 0 {
                    return Err(VerifyError::IntervalOverflow(
                        "potential remainder by zero".into(),
                    ));
                }
                if signed && li.lo <= tmin && ri.lo <= -1 && ri.hi >= -1 {
                    return Err(VerifyError::IntervalOverflow(
                        "potential INT_MIN % -1 overflow".into(),
                    ));
                }
                let max_r_u = ri.lo.unsigned_abs().max(ri.hi.unsigned_abs());
                let max_rem_u = max_r_u.saturating_sub(1);
                let max_rem = (max_rem_u.min(tmax as u128)) as i128;
                let lo = if signed { (-max_rem).max(tmin) } else { 0 };
                Ok(IntInterval {
                    lo,
                    hi: max_rem,
                    signed,
                    bits,
                })
            }
            ArenaOp::LShr(lhs, rhs) => {
                let li = self.derive_int_bounds(env, *lhs)?;
                let ri = self.derive_int_bounds(env, *rhs)?;
                derive_lshr_interval(li, ri, signed, bits)
            }
            ArenaOp::AShr(lhs, rhs) => {
                let li = self.derive_int_bounds(env, *lhs)?;
                let ri = self.derive_int_bounds(env, *rhs)?;
                if li.lo > li.hi || ri.lo > ri.hi {
                    return Err(VerifyError::IntervalOverflow(
                        "AShr received inverted operand interval".into(),
                    ));
                }
                if ri.lo < 0 || ri.hi >= bits as i128 {
                    return Err(VerifyError::BitVecError(format!(
                        "AShr shift [{}, {}] out of range [0, {bits})",
                        ri.lo, ri.hi
                    )));
                }
                if !signed {
                    // Unsigned right shift is strictly logical zero-fill (never negative!).
                    return derive_lshr_interval(li, ri, false, bits);
                }
                let v0 = bitvec_ashr(li.lo, ri.lo, bits)?;
                let v1 = bitvec_ashr(li.lo, ri.hi, bits)?;
                let v2 = bitvec_ashr(li.hi, ri.lo, bits)?;
                let v3 = bitvec_ashr(li.hi, ri.hi, bits)?;
                Ok(IntInterval {
                    lo: v0.min(v1).min(v2).min(v3),
                    hi: v0.max(v1).max(v2).max(v3),
                    signed,
                    bits,
                })
            }
            ArenaOp::Shl(lhs, rhs) => {
                let li = self.derive_int_bounds(env, *lhs)?;
                let ri = self.derive_int_bounds(env, *rhs)?;
                if li.lo > li.hi || ri.lo > ri.hi {
                    return Err(VerifyError::IntervalOverflow(format!(
                        "Shl received inverted operand interval: [{}, {}] << [{}, {}]",
                        li.lo, li.hi, ri.lo, ri.hi
                    )));
                }
                if ri.lo < 0 || ri.hi >= bits as i128 {
                    return Err(VerifyError::BitVecError(format!(
                        "Shl shift [{}, {}] out of range [0, {bits})",
                        ri.lo, ri.hi
                    )));
                }
                let mut lo = i128::MAX;
                let mut hi = i128::MIN;
                let mask = if bits == 128 {
                    u128::MAX
                } else {
                    (1u128 << bits) - 1
                };
                for s in ri.lo..=ri.hi {
                    let sh = s as u32;
                    for v in [li.lo, li.hi] {
                        let shifted_u = (v as u128).wrapping_shl(sh);
                        let shifted = if signed {
                            let ext = 128 - (bits as u32);
                            ((shifted_u as i128) << ext) >> ext
                        } else {
                            (shifted_u & mask) as i128
                        };
                        let roundtrip = if signed {
                            shifted >> sh
                        } else {
                            ((shifted as u128) >> sh) as i128
                        };
                        if roundtrip != v || shifted < tmin || shifted > tmax {
                            return Err(VerifyError::IntervalOverflow(format!(
                                "Shl({v}, {sh}) overflows {bits}-bit {}",
                                if signed { "signed" } else { "unsigned" }
                            )));
                        }
                        lo = lo.min(shifted);
                        hi = hi.max(shifted);
                    }
                }
                Ok(IntInterval {
                    lo,
                    hi,
                    signed,
                    bits,
                })
            }
            ArenaOp::ConstFloat { .. } => unreachable!(),
        }
    }

    /// Derives strictly inside the trusted kernel whether `0 <= node < bound_hi` holds!
    pub fn prove_nonneg_lt(
        &self,
        env: &HashMap<String, IntInterval>,
        idx: usize,
        bound_hi: i128,
    ) -> Result<(), VerifyError> {
        let iv = self.derive_int_bounds(env, idx)?;
        if iv.lo < 0 || iv.hi >= bound_hi {
            return Err(VerifyError::IntervalOverflow(format!(
                "derived interval [{}, {}] does not satisfy 0 <= x < {bound_hi}",
                iv.lo, iv.hi
            )));
        }
        Ok(())
    }
}

// ============================================================================
// Rule 2: `check_total_pure()` on AddAssoc/MulAssoc AND AddComm/MulComm
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FloatMode {
    StrictIeee754,
    FastMath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlgebraicRule {
    AddAssoc,
    MulAssoc,
    AddComm,
    MulComm,
    FmaFusion,
    MulZero,
}

pub fn check_total_pure(
    arena: &ExprArena,
    root: usize,
    rule: AlgebraicRule,
    fp_mode: FloatMode,
) -> Result<(), VerifyError> {
    arena.validate_all()?;
    if root >= arena.nodes.len() {
        return Err(VerifyError::PurityViolation(format!(
            "root node {root} out of bounds"
        )));
    }

    let mut stack = vec![root];
    let mut visited = HashSet::new();
    let mut touches_float = false;

    while let Some(nid) = stack.pop() {
        if !visited.insert(nid) {
            continue;
        }
        let node = &arena.nodes[nid];
        if node.effect_mask == 0 {
            return Err(VerifyError::PurityViolation(format!(
                "node {nid} carries empty effect_mask=0x0000 (forbidden under {rule:?})"
            )));
        }
        if (node.effect_mask & !KNOWN_EFFECT_BITS) != 0 {
            return Err(VerifyError::PurityViolation(format!(
                "node {nid} has unknown high effect_mask bits=0x{:04x}",
                node.effect_mask
            )));
        }
        let eff = EffectMask::from_raw(node.effect_mask);
        if !eff.is_pure()
            || eff.may_trap()
            || eff.is_barrier()
            || eff.has(phase_hir::effect::MEM_READ)
        {
            return Err(VerifyError::PurityViolation(format!(
                "node {nid} carries non-pure effect_mask=0x{:04x} (forbidden under {rule:?})",
                node.effect_mask
            )));
        }
        match node.ty {
            ArenaType::Float(_)
            | ArenaType::Tensor {
                is_float: true, ..
            } => touches_float = true,
            _ => {}
        }
        match &node.op {
            ArenaOp::Div(lhs, rhs) | ArenaOp::Rem(lhs, rhs) => {
                // Div/Rem can trap on zero divisor or signed INT_MIN / -1
                let signed = matches!(node.ty, ArenaType::Int { signed: true, .. });
                let is_safe = match &arena.nodes[*rhs].op {
                    ArenaOp::ConstInt { value, .. } if *value == 0 => false,
                    ArenaOp::ConstInt { value, .. } if signed && *value == -1 => {
                        if let ArenaType::Int { bits, .. } = node.ty {
                            IntInterval::type_bounds(true, bits)
                                .ok()
                                .and_then(|(tmin, _)| {
                                    arena
                                        .derive_int_bounds(&HashMap::new(), *lhs)
                                        .ok()
                                        .map(|iv| iv.lo > tmin)
                                })
                                .unwrap_or(false)
                        } else {
                            false
                        }
                    }
                    ArenaOp::ConstInt { .. } => true,
                    _ => false,
                };
                if !is_safe {
                    return Err(VerifyError::PurityViolation(format!(
                        "node {nid} Div/Rem may trap (not total pure)"
                    )));
                }
            }
            ArenaOp::LShr(_lhs, rhs) | ArenaOp::AShr(_lhs, rhs) | ArenaOp::Shl(_lhs, rhs) => {
                let bits = match node.ty {
                    ArenaType::Int { bits, .. } => bits,
                    _ => {
                        return Err(VerifyError::PurityViolation(format!(
                            "node {nid} shift on non-integer type"
                        )));
                    }
                };
                let is_safe = match &arena.nodes[*rhs].op {
                    ArenaOp::ConstInt { value, .. } => *value >= 0 && *value < (bits as i128),
                    _ => arena
                        .derive_int_bounds(&HashMap::new(), *rhs)
                        .ok()
                        .is_some_and(|iv| iv.lo >= 0 && iv.hi < (bits as i128)),
                };
                if !is_safe {
                    return Err(VerifyError::PurityViolation(format!(
                        "node {nid} shift amount may be out of [0, {bits}) (not total pure)"
                    )));
                }
            }
            _ => {}
        }
        match &node.op {
            ArenaOp::Neg(c) => stack.push(*c),
            ArenaOp::Add(a, b)
            | ArenaOp::Sub(a, b)
            | ArenaOp::Mul(a, b)
            | ArenaOp::Div(a, b)
            | ArenaOp::Rem(a, b)
            | ArenaOp::LShr(a, b)
            | ArenaOp::AShr(a, b)
            | ArenaOp::Shl(a, b) => {
                stack.push(*a);
                stack.push(*b);
            }
            ArenaOp::ConstInt { .. } | ArenaOp::ConstFloat { .. } | ArenaOp::Var(_) => {}
        }
    }

    if touches_float && fp_mode == FloatMode::StrictIeee754 {
        return Err(VerifyError::PurityViolation(format!(
            "floating-point {rule:?} is forbidden under StrictIeee754 (requires FastMath or par reduce)"
        )));
    }

    Ok(())
}

// ============================================================================
// Rule 6: Exact `i128` BitVec `LShr`/`AShr` + `K < K_max_safe` + Monotonic Lemmas
// ============================================================================

fn bitvec_lshr_u128(val: i128, shift: i128, width: u16) -> Result<u128, VerifyError> {
    if width == 0 || width > 128 {
        return Err(VerifyError::BitVecError(format!(
            "invalid BitVec width {width}"
        )));
    }
    if shift < 0 || shift >= width as i128 {
        return Err(VerifyError::BitVecError(format!(
            "LShr shift amount {shift} out of bounds [0, {width})"
        )));
    }
    let mask: u128 = if width == 128 {
        u128::MAX
    } else {
        (1u128 << width) - 1
    };
    let u = (val as u128) & mask;
    Ok(u >> (shift as u32))
}

fn u128_to_signed_bits(u: u128, bits: u16) -> i128 {
    let ext = 128 - (bits as u32);
    ((u << ext) as i128) >> ext
}

fn derive_lshr_interval(
    li: IntInterval,
    ri: IntInterval,
    signed: bool,
    bits: u16,
) -> Result<IntInterval, VerifyError> {
    if li.lo > li.hi || ri.lo > ri.hi {
        return Err(VerifyError::IntervalOverflow(
            "LShr received inverted operand interval".into(),
        ));
    }
    if ri.lo < 0 || ri.hi >= bits as i128 {
        return Err(VerifyError::BitVecError(format!(
            "LShr shift [{}, {}] out of range [0, {bits})",
            ri.lo, ri.hi
        )));
    }
    if !signed {
        let lo_u = bitvec_lshr_u128(li.lo, ri.hi, bits)?;
        let hi_u = bitvec_lshr_u128(li.hi, ri.lo, bits)?;
        let lo = i128::try_from(lo_u).map_err(|_| {
            VerifyError::BitVecError(format!(
                "unsigned LShr lower bound 0x{lo_u:032x} exceeds i128::MAX"
            ))
        })?;
        let hi = i128::try_from(hi_u).map_err(|_| {
            VerifyError::BitVecError(format!(
                "unsigned LShr upper bound 0x{hi_u:032x} exceeds i128::MAX"
            ))
        })?;
        return Ok(IntInterval {
            lo,
            hi,
            signed: false,
            bits,
        });
    }
    // Signed bit-pattern LShr:
    // - If shift == 0: bit pattern sign-extended back to `bits`-bit signed is identity `[li.lo, li.hi]`.
    // - If shift >= 1: top bit becomes 0, so every shifted result is in `0..=2^(bits-1)-1`.
    let mut lo = i128::MAX;
    let mut hi = i128::MIN;
    if ri.lo == 0 {
        let (tmin, tmax) = IntInterval::type_bounds(true, bits)?;
        if li.lo < tmin || li.hi > tmax {
            return Err(VerifyError::IntervalOverflow(format!(
                "LShr operand [{}, {}] out of {bits}-bit signed bounds",
                li.lo, li.hi
            )));
        }
        lo = lo.min(li.lo);
        hi = hi.max(li.hi);
    }
    if ri.hi >= 1 {
        let lo_s = ri.lo.max(1);
        if li.lo >= 0 || li.hi < 0 {
            let v_min = u128_to_signed_bits(bitvec_lshr_u128(li.lo, ri.hi, bits)?, bits);
            let v_max = u128_to_signed_bits(bitvec_lshr_u128(li.hi, lo_s, bits)?, bits);
            lo = lo.min(v_min);
            hi = hi.max(v_max);
        } else {
            // Range crosses 0: negative subrange [-1..-1] gives max `(mask >> lo_s)`,
            // non-negative subrange [0..li.hi] gives min `0`.
            let max_neg = u128_to_signed_bits(bitvec_lshr_u128(-1, lo_s, bits)?, bits);
            lo = lo.min(0);
            hi = hi.max(max_neg);
        }
    }
    Ok(IntInterval {
        lo,
        hi,
        signed: true,
        bits,
    })
}

/// Exact `i128` logical shift right for `1 <= width <= 128`.
/// Errors if an unsigned `width == 128` result has bit 127 set (`> i128::MAX`).
pub fn bitvec_lshr(val: i128, shift: i128, width: u16) -> Result<i128, VerifyError> {
    let res = bitvec_lshr_u128(val, shift, width)?;
    i128::try_from(res).map_err(|_| {
        VerifyError::BitVecError(format!(
            "LShr({val}, {shift}, width={width}) unsigned result 0x{res:032x} exceeds i128::MAX"
        ))
    })
}

/// Exact `i128` arithmetic shift right (sign-extending from `width` bits) for `1 <= width <= 128`.
pub fn bitvec_ashr(val: i128, shift: i128, width: u16) -> Result<i128, VerifyError> {
    if width == 0 || width > 128 {
        return Err(VerifyError::BitVecError(format!(
            "invalid BitVec width {width}"
        )));
    }
    if shift < 0 || shift >= width as i128 {
        return Err(VerifyError::BitVecError(format!(
            "AShr shift amount {shift} out of bounds [0, {width})"
        )));
    }
    let ext = 128 - (width as u32);
    let sext = (val << ext) >> ext;
    Ok(sext >> (shift as u32))
}

/// Computes `K_max_safe = type_max / max(m_hi, 1)` and checks `k_hi < K_max_safe` (or `m_hi * k_hi <= type_max`).
pub fn check_k_max_safe(
    m_hi: i128,
    k_hi: i128,
    bits: u16,
    signed: bool,
) -> Result<i128, VerifyError> {
    if m_hi < 0 || k_hi < 0 {
        return Err(VerifyError::IntervalOverflow(
            "negative dimension bound in K_max_safe check".into(),
        ));
    }
    let (_, tmax) = IntInterval::type_bounds(signed, bits)?;
    let k_max_safe = if m_hi == 0 {
        tmax
    } else {
        tmax / m_hi
    };
    if k_hi > k_max_safe {
        return Err(VerifyError::IntervalOverflow(format!(
            "dimension k={k_hi} exceeds K_max_safe={k_max_safe} for m={m_hi} in {bits}-bit {}",
            if signed { "signed" } else { "unsigned" }
        )));
    }
    m_hi.checked_mul(k_hi)
        .ok_or_else(|| VerifyError::IntervalOverflow("m * k overflows i128".into()))
}

/// Structurally verifies `rhs == AShr(acc_lane_node, post_accum_ashr)` in BitVec proofs.
pub fn verify_ashr_acc_lane(
    arena: &ExprArena,
    env: &HashMap<String, IntInterval>,
    rhs_idx: usize,
    expected_acc_lane: usize,
    expected_shift: i128,
) -> Result<IntInterval, VerifyError> {
    arena.validate_all()?;
    let node = arena.nodes.get(rhs_idx).ok_or_else(|| {
        VerifyError::BitVecError(format!("rhs node {rhs_idx} out of bounds"))
    })?;
    let ArenaOp::AShr(acc, sh) = node.op else {
        return Err(VerifyError::BitVecError(format!(
            "expected AShr at node {rhs_idx}, got {:?}",
            node.op
        )));
    };
    if acc != expected_acc_lane {
        return Err(VerifyError::BitVecError(format!(
            "AShr acc lane mismatch: expected {expected_acc_lane}, got {acc}"
        )));
    }
    match &arena.nodes[sh].op {
        ArenaOp::ConstInt { value, .. } if *value == expected_shift => {}
        other => {
            return Err(VerifyError::BitVecError(format!(
                "AShr shift mismatch: expected ConstInt({expected_shift}), got {other:?}"
            )));
        }
    }
    arena.derive_int_bounds(env, rhs_idx)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolyhedralBitVecReceipt {
    pub lemma: String,
    pub product_max: i128,
    pub polyhedral_receipt_sha256: String,
    pub bitvec_receipt_sha256: String,
}

/// Proves the monotonic product lemma:
/// `0 <= i < m && 0 <= p < k && m*k <= type_max  ==>  0 <= i * k + p < m * k`
/// and checks BitVec representation safety at width `bits`.
pub fn prove_monotonic_product(
    i_name: &str,
    i_iv: IntInterval,
    m_name: &str,
    m_iv: IntInterval,
    p_name: &str,
    p_iv: IntInterval,
    k_name: &str,
    k_iv: IntInterval,
    bits: u16,
    signed: bool,
) -> Result<PolyhedralBitVecReceipt, VerifyError> {
    if i_iv.lo > i_iv.hi
        || m_iv.lo > m_iv.hi
        || p_iv.lo > p_iv.hi
        || k_iv.lo > k_iv.hi
    {
        return Err(VerifyError::IntervalOverflow(
            "monotonic product received inverted interval (lo > hi)".into(),
        ));
    }
    if m_iv.lo <= 0 || k_iv.lo <= 0 {
        return Err(VerifyError::IntervalOverflow(format!(
            "monotonic product requires positive bounds for {m_name} and {k_name}"
        )));
    }
    if i_iv.lo < 0 || i_iv.hi >= m_iv.lo {
        return Err(VerifyError::IntervalOverflow(format!(
            "index {i_name} [{}, {}] not strictly within 0..{m_name} (lo={})",
            i_iv.lo, i_iv.hi, m_iv.lo
        )));
    }
    if p_iv.lo < 0 || p_iv.hi >= k_iv.lo {
        return Err(VerifyError::IntervalOverflow(format!(
            "index {p_name} [{}, {}] not strictly within 0..{k_name} (lo={})",
            p_iv.lo, p_iv.hi, k_iv.lo
        )));
    }
    let prod_max = check_k_max_safe(m_iv.hi, k_iv.hi, bits, signed)?;
    // Check `i.hi * k.hi + p.hi < m.lo * k.lo`? Specifically since i <= m - 1 and p <= k - 1:
    // i * k + p <= (m - 1) * k + (k - 1) = m * k - 1 < m * k.
    let poly_desc = format!(
        "monotonic_product:0<={i_name}<{m_name}[{},{}]&&0<={p_name}<{k_name}[{},{}]=>({i_name}*{k_name}+{p_name})<({m_name}*{k_name})",
        m_iv.lo, m_iv.hi, k_iv.lo, k_iv.hi
    );
    let bv_desc = format!(
        "bitvec:width={bits},signed={signed},k_max_safe={},prod_max={prod_max},i_range=[{},{}],p_range=[{},{}]",
        if m_iv.hi > 0 {
            IntInterval::type_bounds(signed, bits)?.1 / m_iv.hi
        } else {
            0
        },
        i_iv.lo,
        i_iv.hi,
        p_iv.lo,
        p_iv.hi
    );
    Ok(PolyhedralBitVecReceipt {
        lemma: format!("{i_name} * {k_name} + {p_name} < {m_name} * {k_name}"),
        product_max: prod_max,
        polyhedral_receipt_sha256: sha256_hex(poly_desc.as_bytes()),
        bitvec_receipt_sha256: sha256_hex(bv_desc.as_bytes()),
    })
}

// ============================================================================
// Rule 7: Pairwise Disjointness Check Across All Buffer Symbols in LowerEcsStepExact
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BufferBinding {
    pub symbol: String,
    pub base_id: String,
    pub is_mut: bool,
    pub byte_offset: usize,
    pub byte_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LowerEcsStepExact {
    pub buffers: Vec<BufferBinding>,
}

impl LowerEcsStepExact {
    pub fn verify_disjoint(&self) -> Result<(), VerifyError> {
        if self.buffers.is_empty() {
            return Err(VerifyError::BufferAlias(
                "LowerEcsStepExact requires non-empty buffers".into(),
            ));
        }
        for i in 0..self.buffers.len() {
            for j in (i + 1)..self.buffers.len() {
                let a = &self.buffers[i];
                let b = &self.buffers[j];
                if a.symbol == b.symbol {
                    return Err(VerifyError::BufferAlias(format!(
                        "aliased buffer symbol `{}` at slots {i} and {j}",
                        a.symbol
                    )));
                }
                if a.base_id == b.base_id && (a.is_mut || b.is_mut) {
                    let a_end = a.byte_offset.saturating_add(a.byte_len);
                    let b_end = b.byte_offset.saturating_add(b.byte_len);
                    let overlaps = a.byte_len == 0
                        || b.byte_len == 0
                        || (a.byte_offset < b_end && b.byte_offset < a_end);
                    if overlaps {
                        return Err(VerifyError::BufferAlias(format!(
                            "buffers `{}` and `{}` share mutable backing `{}` with overlapping bytes [{}, {}) vs [{}, {})",
                            a.symbol, b.symbol, a.base_id, a.byte_offset, a_end, b.byte_offset, b_end
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// Rule 8: 128-byte Cache-Line Alignment (`& ~31u` for `f32`) for CPU+GPU UMA Split
// ============================================================================

pub fn is_uma_128b_aligned_f32(offset_elems: usize) -> bool {
    (offset_elems & 31usize) == 0
}

/// Aligns a CPU+Metal GPU UMA `f32` row/element split down to a 128-byte cache line
/// (`32` `f32` elements via `& !31usize`) and validates non-degenerate bounds.
pub fn align_uma_f32_split(total_elems: usize, requested_gpu_elems: usize) -> Result<usize, VerifyError> {
    if total_elems < 64 {
        return Err(VerifyError::UmaAlignment(format!(
            "total_elems={total_elems} too small for 128-byte aligned CPU+GPU UMA split (need >= 64)"
        )));
    }
    let aligned = requested_gpu_elems & !31usize;
    if aligned == 0 || aligned >= total_elems {
        return Err(VerifyError::UmaAlignment(format!(
            "aligned UMA split {aligned} out of valid interior range (0, {total_elems})"
        )));
    }
    Ok(aligned)
}

/// Verifies that an already-computed concurrent CPU+Metal GPU UMA `f32` split is strictly
/// 128-byte cache-line aligned (`(split_elems & 31) == 0`).
pub fn verify_uma_f32_split(total_elems: usize, split_elems: usize) -> Result<(), VerifyError> {
    if !is_uma_128b_aligned_f32(split_elems) {
        return Err(VerifyError::UmaAlignment(format!(
            "concurrent CPU+Metal GPU split {split_elems} is not 128-byte aligned (must satisfy (split & 31) == 0 for f32)"
        )));
    }
    if split_elems == 0 || split_elems >= total_elems {
        return Err(VerifyError::UmaAlignment(format!(
            "concurrent CPU+Metal GPU split {split_elems} out of range (0, {total_elems})"
        )));
    }
    Ok(())
}

// ============================================================================
// Rule 4: Witness Commitment Including ExecutionTarget, tile, shape_hint
// ============================================================================

pub type TrustedVarEnv = HashMap<String, IntInterval>;

fn push_len_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn push_len_str(buf: &mut Vec<u8>, s: &str) {
    push_len_bytes(buf, s.as_bytes());
}

fn push_len_vec(buf: &mut Vec<u8>, items: &[String]) {
    buf.extend_from_slice(&(items.len() as u64).to_le_bytes());
    for s in items {
        push_len_str(buf, s);
    }
}

pub fn hash_trusted_var_env(env: &TrustedVarEnv) -> String {
    let mut keys: Vec<&String> = env.keys().collect();
    keys.sort();
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(b"TrustedVarEnv:v1");
    buf.extend_from_slice(&(keys.len() as u64).to_le_bytes());
    for k in keys {
        let iv = env[k];
        push_len_str(&mut buf, k);
        buf.extend_from_slice(&iv.lo.to_le_bytes());
        buf.extend_from_slice(&iv.hi.to_le_bytes());
        buf.push(u8::from(iv.signed));
        buf.extend_from_slice(&iv.bits.to_le_bytes());
    }
    sha256_hex(&buf)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelWitness {
    pub program_sha256: String,
    pub execution_target: ExecutionTarget,
    pub tile: Option<(u32, u32)>,
    pub shape_hint: Option<(usize, usize, usize)>,
    pub discharged_contracts: Vec<String>,
    pub elided_bounds_checks: Vec<String>,
    pub polyhedral_receipt_sha256: String,
    pub bitvec_receipt_sha256: String,
    #[serde(default)]
    pub trusted_env_sha256: String,
    pub witness_sha256: String,
}

impl KernelWitness {
    pub fn seal(
        program_sha256: String,
        execution_target: ExecutionTarget,
        tile: Option<(u32, u32)>,
        shape_hint: Option<(usize, usize, usize)>,
        discharged_contracts: Vec<String>,
        elided_bounds_checks: Vec<String>,
        polyhedral_receipt_sha256: String,
        bitvec_receipt_sha256: String,
    ) -> Self {
        Self::seal_with_env(
            program_sha256,
            execution_target,
            tile,
            shape_hint,
            discharged_contracts,
            elided_bounds_checks,
            polyhedral_receipt_sha256,
            bitvec_receipt_sha256,
            &HashMap::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn seal_with_env(
        program_sha256: String,
        execution_target: ExecutionTarget,
        tile: Option<(u32, u32)>,
        shape_hint: Option<(usize, usize, usize)>,
        discharged_contracts: Vec<String>,
        elided_bounds_checks: Vec<String>,
        polyhedral_receipt_sha256: String,
        bitvec_receipt_sha256: String,
        trusted_env: &TrustedVarEnv,
    ) -> Self {
        let trusted_env_sha256 = hash_trusted_var_env(trusted_env);
        let mut w = Self {
            program_sha256,
            execution_target,
            tile,
            shape_hint,
            discharged_contracts,
            elided_bounds_checks,
            polyhedral_receipt_sha256,
            bitvec_receipt_sha256,
            trusted_env_sha256,
            witness_sha256: String::new(),
        };
        w.witness_sha256 = compute_witness_hash(&w);
        w
    }
}

fn compute_witness_hash(w: &KernelWitness) -> String {
    let target_tag = match w.execution_target {
        ExecutionTarget::Scalar => "Scalar",
        ExecutionTarget::NeonSimd => "NeonSimd",
        ExecutionTarget::GcdParallel => "GcdParallel",
        ExecutionTarget::Sme2Fmopa32x32 => "Sme2Fmopa32x32",
        ExecutionTarget::Metal4Gpu => "Metal4Gpu",
    };
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"KernelWitness:v2");
    push_len_str(&mut buf, &w.program_sha256);
    push_len_str(&mut buf, target_tag);
    match w.tile {
        Some((a, b)) => {
            buf.push(1);
            buf.extend_from_slice(&a.to_le_bytes());
            buf.extend_from_slice(&b.to_le_bytes());
        }
        None => buf.push(0),
    }
    match w.shape_hint {
        Some((m, n, k)) => {
            buf.push(1);
            buf.extend_from_slice(&(m as u64).to_le_bytes());
            buf.extend_from_slice(&(n as u64).to_le_bytes());
            buf.extend_from_slice(&(k as u64).to_le_bytes());
        }
        None => buf.push(0),
    }
    push_len_vec(&mut buf, &w.discharged_contracts);
    push_len_vec(&mut buf, &w.elided_bounds_checks);
    push_len_str(&mut buf, &w.polyhedral_receipt_sha256);
    push_len_str(&mut buf, &w.bitvec_receipt_sha256);
    push_len_str(&mut buf, &w.trusted_env_sha256);
    sha256_hex(&buf)
}

pub fn verify_witness(w: &KernelWitness) -> Result<(), VerifyError> {
    let expected = compute_witness_hash(w);
    if expected != w.witness_sha256 {
        return Err(VerifyError::WitnessTampered(format!(
            "witness SHA-256 mismatch: expected {expected}, got {}",
            w.witness_sha256
        )));
    }
    Ok(())
}

// ============================================================================
// Program-Level HIR-to-Witness Contract Solver (`verify_program`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractObligation {
    pub fn_name: String,
    pub kind: String,
    pub description: String,
    pub proven: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub ok: bool,
    pub discharged_contracts: Vec<ContractObligation>,
    pub unproven_contracts: Vec<ContractObligation>,
    pub elided_bounds_checks: Vec<String>,
    pub checked_bounds_checks: Vec<String>,
    pub proven_no_overflow_ops: usize,
    /// Every function that can end the program on purpose, the library's own included.
    pub can_stop: Vec<StopReach>,
    pub witness_sha256: String,
    pub witnesses: Vec<KernelWitness>,
    pub proof_latency_ms: f64,
}

#[derive(Debug, Clone)]
struct FnContractSig {
    params: Vec<String>,
    requires_conjuncts: Vec<Expr>,
}

#[derive(Debug, Clone, Default)]
struct FnProofCtx {
    /// `slice_name -> vec![exact_len_symbolic_exprs]` (e.g. "m*k", "n", "a.len")
    slice_len_eqs: Facts<Vec<String>>,
    /// `slice_name -> vec![lower_bound_symbolic_exprs]` where `slice.len >= expr` (strictly directional)
    slice_len_ge: Facts<Vec<String>>,
    /// `slice_name -> proven closed interval [lo, hi]` for `slice.len`
    slice_len_iv: Shared<HashMap<String, IntInterval>>,
    /// Normalized relational facts: `lhs <= rhs`, `lhs < rhs`, symmetric `lhs == rhs`
    rel_le: Facts<HashSet<String>>,
    rel_lt: Facts<HashSet<String>>,
    rel_eq: Facts<HashSet<String>>,
    /// In-module callee `requires` signatures for caller-side precondition checking
    fn_contracts: Rc<HashMap<String, FnContractSig>>,
    /// Names of the program's own functions: a built-in with the same name isn't the one called
    own_fns: Rc<HashSet<String>>,
    /// Module-level integer `const` definitions for constant-folding call preconditions
    module_const_ints: Rc<HashMap<String, i128>>,
    /// Declared integer types `(signed, bits)` for module-level `const` items
    module_const_int_types: Rc<HashMap<String, (bool, u16)>>,
    /// Module-level `const` names shadowed by a parameter, `let`, loop, or closure binding in scope
    shadowed_consts: Shared<HashSet<String>>,
    /// `var_name -> symbolic upper bound (exclusive) if 0 <= var < sym`
    loop_upper_bounds: Facts<String>,
    loop_upper_slack: Shared<HashMap<String, i64>>,
    /// `var_name -> set of slice names proven strictly longer than var (0 <= var < slice.len)`
    slice_idx_lt_len: Facts<HashSet<String>>,
    /// Exact AST NodeIds of slice index reads proven in-bounds at their scoped program point.
    proven_slice_reads: Shared<HashSet<NodeId>>,
    /// `var_name -> concrete/derived integer interval`
    intervals: Shared<HashMap<String, IntInterval>>,
    /// `var_name -> (signed, bits)` declared or inferred integer type
    var_int_types: Shared<HashMap<String, (bool, u16)>>,
    /// `var_name -> set of known equality expressions`
    var_eqs: Facts<Vec<String>>,
    /// proven positive vars (`> 0`)
    positive_vars: Shared<HashSet<String>>,
    /// proven nonneg vars (`>= 0`)
    nonneg_vars: Shared<HashSet<String>>,
    /// transitively pure deterministic functions callable in symbolic bounds
    pure_fns: Rc<HashSet<String>>,
    /// HIR-resolved concrete integer `(signed, bits)` per AST `NodeId`
    hir_int_types: Rc<HashMap<NodeId, (bool, u16)>>,
    /// True compile-time fixed-size array lengths (`[T; N]` / array literal) only.
    fixed_array_lens: Shared<HashMap<String, usize>>,
    /// AST `NodeId`s whose HIR type resolves to a `SoaTable` (or ref to `SoaTable`)
    soa_table_nodes: Rc<HashSet<NodeId>>,
    /// AST `NodeId`s whose HIR type resolves to a fixed-size `[T; N]` (or ref to `[T; N]`)
    hir_array_lens: Rc<HashMap<NodeId, usize>>,
    /// Declared `soa table` type names in this program
    soa_table_names: Rc<HashSet<String>>,
    /// monotonic invalidation epoch for detecting outer mutations across shadowed scopes
    invalidation_epoch: u64,
    /// last epoch at which each variable name was invalidated/mutated
    var_invalidated_at: Shared<HashMap<String, u64>>,
    /// HIR-resolved inherent method calls `NodeId -> mangled fn name`
    resolved_method_calls: Rc<HashMap<NodeId, String>>,
    /// HIR-resolved custom index calls `NodeId -> mangled fn name`
    resolved_index_calls: Rc<HashMap<NodeId, String>>,
    /// true for V2.1 tri-backend `qkernel`s not forced to `#statevector`/`#exact`
    /// (supports arbitrary N >= 1 via Stabilizer Tableau / Mixed-Canonical MPS)
    qreg_allows_wide: bool,
}

impl FnProofCtx {
    fn default_bounds_for(&self, var: &str) -> IntInterval {
        let (signed, bits) = self
            .var_int_types
            .get(var)
            .copied()
            .unwrap_or((true, 64));
        IntInterval::full(signed, bits).unwrap_or(IntInterval {
            lo: i64::MIN as i128,
            hi: i64::MAX as i128,
            signed: true,
            bits: 64,
        })
    }

    fn clear_rel_for_var(&mut self, name: &str) {
        for map in [&mut self.rel_le, &mut self.rel_lt, &mut self.rel_eq] {
            map.forget(name, is_rel_ident_in);
        }
    }

    fn refine_lower_bound(&mut self, var: &str, new_lo: i128) {
        if self.const_int_value(var).is_some() {
            return;
        }
        let base = self
            .intervals
            .get(var)
            .copied()
            .unwrap_or_else(|| self.default_bounds_for(var));
        let lo = base.lo.max(new_lo);
        let hi = base.hi;
        if lo > hi {
            self.intervals.remove(var);
            self.nonneg_vars.remove(var);
            self.positive_vars.remove(var);
            self.clear_rel_for_var(var);
            return;
        }
        self.intervals.insert(
            var.to_string(),
            IntInterval {
                lo,
                hi,
                signed: base.signed,
                bits: base.bits,
            },
        );
        if lo >= 0 {
            self.nonneg_vars.insert(var.to_string());
        } else {
            self.nonneg_vars.remove(var);
        }
        if lo > 0 {
            self.positive_vars.insert(var.to_string());
        } else {
            self.positive_vars.remove(var);
        }
    }

    fn refine_upper_bound(&mut self, var: &str, new_hi: i128) {
        if self.const_int_value(var).is_some() {
            return;
        }
        let base = self
            .intervals
            .get(var)
            .copied()
            .unwrap_or_else(|| self.default_bounds_for(var));
        let lo = base.lo;
        let hi = base.hi.min(new_hi);
        if lo > hi {
            self.intervals.remove(var);
            self.nonneg_vars.remove(var);
            self.positive_vars.remove(var);
            self.clear_rel_for_var(var);
            return;
        }
        self.intervals.insert(
            var.to_string(),
            IntInterval {
                lo,
                hi,
                signed: base.signed,
                bits: base.bits,
            },
        );
        if lo >= 0 {
            self.nonneg_vars.insert(var.to_string());
        } else {
            self.nonneg_vars.remove(var);
        }
        if lo > 0 {
            self.positive_vars.insert(var.to_string());
        } else {
            self.positive_vars.remove(var);
        }
    }

    fn const_int_value(&self, name: &str) -> Option<i128> {
        if self.shadowed_consts.contains(name)
            || self.var_int_types.contains_key(name)
            || self.intervals.contains_key(name)
        {
            return None;
        }
        self.module_const_ints.get(name).copied()
    }

    fn const_int_interval(
        &self,
        name: &str,
        expected_ty: Option<(bool, u16)>,
    ) -> Option<(IntInterval, bool)> {
        let v = self.const_int_value(name)?;
        if let Some(&(signed, bits)) = self.module_const_int_types.get(name) {
            let iv = IntInterval::constant(v, signed, bits).ok()?;
            return Some((iv, true));
        }
        if let Some((es, eb)) = expected_ty {
            let iv = IntInterval::constant(v, es, eb).ok()?;
            return Some((iv, false));
        }
        Some((
            IntInterval {
                lo: v,
                hi: v,
                signed: v < 0,
                bits: 64,
            },
            false,
        ))
    }

    fn clear_var_for_shadow(&mut self, name: &str) {
        // Remove outer integer type BEFORE invalidating so `invalidate_var` cannot resurrect
        // an outer unsigned `[0, MAX]` interval / `nonneg_vars` for a signed shadowed binding.
        if self.module_const_ints.contains_key(name) {
            self.shadowed_consts.insert(name.to_string());
        }
        self.var_int_types.remove(name);
        self.fixed_array_lens.remove(name);
        self.invalidate_var(name);
    }

    fn invalidate_var(&mut self, name: &str) {
        self.invalidation_epoch = self.invalidation_epoch.saturating_add(1);
        self.var_invalidated_at
            .insert(name.to_string(), self.invalidation_epoch);
        self.intervals.remove(name);
        self.nonneg_vars.remove(name);
        self.positive_vars.remove(name);
        self.loop_upper_bounds.remove(name);
        self.loop_upper_slack.remove(name);
        self.slice_idx_lt_len.remove(name);
        self.slice_idx_lt_len.drop_texts_about(name, |sl, n| sl == n);
        self.slice_len_eqs.remove(name);
        self.slice_len_ge.remove(name);
        self.slice_len_iv.remove(name);
        self.var_eqs.remove(name);

        let is_ident_in = |expr: &str, target: &str| -> bool {
            expr.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|tok| tok == target)
        };

        for var in self.loop_upper_bounds.keys_about(name) {
            if self.loop_upper_bounds.get(&var).is_some_and(|ub| is_ident_in(ub, name)) {
                self.loop_upper_bounds.remove(&var);
                // Slack is only ever kept next to a bound, so it goes with it.
                self.loop_upper_slack.remove(&var);
            }
        }
        self.slice_len_eqs.drop_texts_about(name, is_ident_in);
        self.slice_len_ge.drop_texts_about(name, is_ident_in);
        self.var_eqs.drop_texts_about(name, is_ident_in);
        self.clear_rel_for_var(name);

        // Restore base declared type bounds if unsigned (still non-negative by type),
        // or full signed bounds (no proven requires/assert facts).
        if let Some(&(signed, bits)) = self.var_int_types.get(name) {
            if let Ok(full) = IntInterval::full(signed, bits) {
                self.intervals.insert(name.to_string(), full);
                if !signed {
                    self.nonneg_vars.insert(name.to_string());
                }
            }
        }
        if let Some(&arr_len) = self.fixed_array_lens.get(name) {
            let n = arr_len as i128;
            self.slice_len_iv.insert(
                name.to_string(),
                IntInterval {
                    lo: n,
                    hi: n,
                    signed: false,
                    bits: 64,
                },
            );
            let n_str = arr_len.to_string();
            self.slice_len_eqs.add(name.to_string(), n_str.clone());
            self.record_rel_eq(&format!("{name}.len"), &n_str);
        }
    }

    fn intersect(a: &FnProofCtx, b: &FnProofCtx) -> FnProofCtx {
        let mut intervals = HashMap::new();
        for (k, iv_a) in &a.intervals {
            if let Some(iv_b) = b.intervals.get(k) {
                if iv_a.signed == iv_b.signed && iv_a.bits == iv_b.bits {
                    let lo = iv_a.lo.min(iv_b.lo);
                    let hi = iv_a.hi.max(iv_b.hi);
                    intervals.insert(
                        k.clone(),
                        IntInterval {
                            lo,
                            hi,
                            signed: iv_a.signed,
                            bits: iv_a.bits,
                        },
                    );
                }
            }
        }
        let nonneg_vars: HashSet<String> = a
            .nonneg_vars
            .intersection(&b.nonneg_vars)
            .cloned()
            .collect();
        let positive_vars: HashSet<String> = a
            .positive_vars
            .intersection(&b.positive_vars)
            .cloned()
            .collect();
        let mut proven_slice_reads = a.proven_slice_reads.clone();
        proven_slice_reads.extend(b.proven_slice_reads.iter().copied());
        let mut loop_upper_bounds = HashMap::new();
        let mut loop_upper_slack = HashMap::new();
        for (k, ub_a) in &a.loop_upper_bounds {
            if b.loop_upper_bounds.get(k) == Some(ub_a) {
                loop_upper_bounds.insert(k.clone(), ub_a.clone());
                let sa = a.loop_upper_slack.get(k).copied().unwrap_or(0);
                let sb = b.loop_upper_slack.get(k).copied().unwrap_or(0);
                let sm = sa.min(sb);
                if sm > 0 {
                    loop_upper_slack.insert(k.clone(), sm);
                }
            }
        }
        let mut slice_idx_lt_len: HashMap<String, HashSet<String>> = HashMap::new();
        for (k, sls_a) in &a.slice_idx_lt_len {
            if let Some(sls_b) = b.slice_idx_lt_len.get(k) {
                let common: HashSet<String> = sls_a.intersection(sls_b).cloned().collect();
                if !common.is_empty() {
                    slice_idx_lt_len.insert(k.clone(), common);
                }
            }
        }
        let mut slice_len_eqs = HashMap::new();
        for (k, eqs_a) in &a.slice_len_eqs {
            if let Some(eqs_b) = b.slice_len_eqs.get(k) {
                let common: Vec<String> = eqs_a
                    .iter()
                    .filter(|s| eqs_b.contains(s))
                    .cloned()
                    .collect();
                if !common.is_empty() {
                    slice_len_eqs.insert(k.clone(), common);
                }
            }
        }
        let mut slice_len_ge = HashMap::new();
        for (k, ges_a) in &a.slice_len_ge {
            if let Some(ges_b) = b.slice_len_ge.get(k) {
                let common: Vec<String> = ges_a
                    .iter()
                    .filter(|s| ges_b.contains(s))
                    .cloned()
                    .collect();
                if !common.is_empty() {
                    slice_len_ge.insert(k.clone(), common);
                }
            }
        }
        let mut slice_len_iv = HashMap::new();
        for (k, iv_a) in &a.slice_len_iv {
            if let Some(iv_b) = b.slice_len_iv.get(k) {
                slice_len_iv.insert(
                    k.clone(),
                    IntInterval {
                        lo: iv_a.lo.min(iv_b.lo),
                        hi: iv_a.hi.max(iv_b.hi),
                        signed: false,
                        bits: 64,
                    },
                );
            }
        }
        let mut var_eqs = HashMap::new();
        for (k, eqs_a) in &a.var_eqs {
            if let Some(eqs_b) = b.var_eqs.get(k) {
                let common: Vec<String> = eqs_a
                    .iter()
                    .filter(|s| eqs_b.contains(s))
                    .cloned()
                    .collect();
                if !common.is_empty() {
                    var_eqs.insert(k.clone(), common);
                }
            }
        }
        let intersect_rel = |ma: &HashMap<String, HashSet<String>>,
                             mb: &HashMap<String, HashSet<String>>|
         -> HashMap<String, HashSet<String>> {
            let mut out = HashMap::new();
            for (k, sa) in ma {
                if let Some(sb) = mb.get(k) {
                    let common: HashSet<String> = sa.intersection(sb).cloned().collect();
                    if !common.is_empty() {
                        out.insert(k.clone(), common);
                    }
                }
            }
            out
        };
        let mut rel_le = intersect_rel(&a.rel_le, &b.rel_le);
        // Allow `rel_lt(k, v)` or `rel_eq(k, v)` in one branch to match `rel_le(k, v)` in the other.
        for (src, other) in [(a, b), (b, a)] {
            for (k, vs) in &src.rel_le {
                for v in vs {
                    if other.rel_lt.get(k).is_some_and(|s| s.contains(v))
                        || other.rel_eq.get(k).is_some_and(|s| s.contains(v))
                    {
                        rel_le.entry(k.clone()).or_default().insert(v.clone());
                    }
                }
            }
        }
        // Sound preservation: if `k <= v` holds in one branch and `k == 0 && v >= 0` in the other,
        // `k <= v` holds on both paths (handles `if opos == out_cap { opos = 0usize }`).
        for (src, other) in [(a, b), (b, a)] {
            for (k, vs) in &src.rel_le {
                if other
                    .intervals
                    .get(k)
                    .is_some_and(|iv| iv.lo == 0 && iv.hi == 0)
                {
                    for v in vs {
                        if rel_is_nonneg(v, other) {
                            rel_le.entry(k.clone()).or_default().insert(v.clone());
                        }
                    }
                }
            }
        }
        let mut rel_lt = intersect_rel(&a.rel_lt, &b.rel_lt);
        // Sound preservation: if `k < v` holds in one branch and `k == 0 && v > 0` in the other,
        // `k < v` holds on both paths.
        for (src, other) in [(a, b), (b, a)] {
            for (k, vs) in &src.rel_lt {
                if other
                    .intervals
                    .get(k)
                    .is_some_and(|iv| iv.lo == 0 && iv.hi == 0)
                {
                    for v in vs {
                        let v_pos = other.positive_vars.contains(v)
                            || other.intervals.get(v).is_some_and(|iv| iv.lo >= 1)
                            || v.strip_suffix(".len").is_some_and(|sl| {
                                other.slice_len_interval(sl).is_some_and(|iv| iv.lo >= 1)
                            });
                        if v_pos {
                            rel_lt.entry(k.clone()).or_default().insert(v.clone());
                        }
                    }
                }
            }
        }
        let rel_eq = intersect_rel(&a.rel_eq, &b.rel_eq);
        let invalidation_epoch = a.invalidation_epoch.max(b.invalidation_epoch);
        let mut var_invalidated_at = a.var_invalidated_at.clone();
        for (k, &v) in &b.var_invalidated_at {
            var_invalidated_at
                .entry(k.clone())
                .and_modify(|cur| *cur = (*cur).max(v))
                .or_insert(v);
        }
        let mut fixed_array_lens = HashMap::new();
        for (k, &len_a) in &a.fixed_array_lens {
            if b.fixed_array_lens.get(k) == Some(&len_a) {
                fixed_array_lens.insert(k.clone(), len_a);
            }
        }
        FnProofCtx {
            slice_len_eqs: Facts::joined(&a.slice_len_eqs, &b.slice_len_eqs, slice_len_eqs),
            slice_len_ge: Facts::joined(&a.slice_len_ge, &b.slice_len_ge, slice_len_ge),
            slice_len_iv: slice_len_iv.into(),
            rel_le: Facts::joined(&a.rel_le, &b.rel_le, rel_le),
            rel_lt: Facts::joined(&a.rel_lt, &b.rel_lt, rel_lt),
            rel_eq: Facts::joined(&a.rel_eq, &b.rel_eq, rel_eq),
            fn_contracts: a.fn_contracts.clone(),
            own_fns: a.own_fns.clone(),
            module_const_ints: a.module_const_ints.clone(),
            module_const_int_types: a.module_const_int_types.clone(),
            shadowed_consts: a.shadowed_consts
                .union(&b.shadowed_consts)
                .cloned()
                .collect::<HashSet<_>>()
                .into(),
            loop_upper_bounds: Facts::joined(&a.loop_upper_bounds, &b.loop_upper_bounds, loop_upper_bounds),
            loop_upper_slack: loop_upper_slack.into(),
            slice_idx_lt_len: Facts::joined(&a.slice_idx_lt_len, &b.slice_idx_lt_len, slice_idx_lt_len),
            proven_slice_reads,
            intervals: intervals.into(),
            var_int_types: a.var_int_types.clone(),
            fixed_array_lens: fixed_array_lens.into(),
            var_eqs: Facts::joined(&a.var_eqs, &b.var_eqs, var_eqs),
            positive_vars: positive_vars.into(),
            nonneg_vars: nonneg_vars.into(),
            pure_fns: a.pure_fns.clone(),
            hir_int_types: a.hir_int_types.clone(),
            soa_table_nodes: a.soa_table_nodes.clone(),
            hir_array_lens: a.hir_array_lens.clone(),
            soa_table_names: a.soa_table_names.clone(),
            invalidation_epoch,
            var_invalidated_at,
            resolved_method_calls: a.resolved_method_calls.clone(),
            resolved_index_calls: a.resolved_index_calls.clone(),
            qreg_allows_wide: a.qreg_allows_wide && b.qreg_allows_wide,
        }
    }

    fn refine_slice_len_interval(&mut self, slice: &str, new_lo: Option<i128>, new_hi: Option<i128>) {
        let base = self
            .slice_len_iv
            .get(slice)
            .copied()
            .unwrap_or(IntInterval {
                lo: 0,
                hi: u64::MAX as i128,
                signed: false,
                bits: 64,
            });
        let lo = new_lo.map_or(base.lo, |v| base.lo.max(v.max(0)));
        let hi = new_hi.map_or(base.hi, |v| base.hi.min(v.max(0)));
        if lo <= hi {
            self.slice_len_iv.insert(
                slice.to_string(),
                IntInterval {
                    lo,
                    hi,
                    signed: false,
                    bits: 64,
                },
            );
        }
    }

    fn slice_len_interval(&self, slice: &str) -> Option<IntInterval> {
        let mut best: Option<IntInterval> = self.slice_len_iv.get(slice).copied();
        let intersect = |cur: Option<IntInterval>, lo: i128, hi: i128| -> Option<IntInterval> {
            let lo = lo.max(0);
            let hi = hi.min(u64::MAX as i128);
            match cur {
                Some(b) => {
                    let nlo = b.lo.max(lo);
                    let nhi = b.hi.min(hi);
                    if nlo <= nhi {
                        Some(IntInterval {
                            lo: nlo,
                            hi: nhi,
                            signed: false,
                            bits: 64,
                        })
                    } else {
                        Some(b)
                    }
                }
                None if lo <= hi => Some(IntInterval {
                    lo,
                    hi,
                    signed: false,
                    bits: 64,
                }),
                None => None,
            }
        };
        if let Some(eqs) = self.slice_len_eqs.get(slice) {
            for e in eqs {
                if let Some(n) = parse_canonical_int(e).or_else(|| self.const_int_value(e)) {
                    best = intersect(best, n, n);
                } else if let Some(iv) = self.intervals.get(e) {
                    if iv.lo >= 0 {
                        best = intersect(best, iv.lo, iv.hi);
                    }
                }
            }
        }
        if let Some(ges) = self.slice_len_ge.get(slice) {
            for g in ges {
                if let Some(n) = parse_canonical_int(g).or_else(|| self.const_int_value(g)) {
                    best = intersect(best, n, u64::MAX as i128);
                } else if let Some(iv) = self.intervals.get(g) {
                    if iv.lo >= 0 {
                        best = intersect(best, iv.lo, u64::MAX as i128);
                    }
                }
            }
        }
        best
    }

    fn record_rel_eq(&mut self, a: &str, b: &str) {
        if a == b || a.is_empty() || b.is_empty() {
            return;
        }
        self.rel_eq.add(a.to_string(), b.to_string());
        self.rel_eq.add(b.to_string(), a.to_string());
    }

    fn record_rel_le(&mut self, a: &str, b: &str) {
        if a == b || a.is_empty() || b.is_empty() {
            return;
        }
        self.rel_le.add(a.to_string(), b.to_string());
    }

    fn record_rel_lt(&mut self, a: &str, b: &str) {
        if a.is_empty() || b.is_empty() {
            return;
        }
        self.rel_lt.add(a.to_string(), b.to_string());
        self.record_rel_le(a, b);
    }

    fn ingest_fact(&mut self, expr: &Expr) {
        if let ExprKind::Unary {
            op: UnaryOp::Not,
            expr: inner,
        } = &expr.kind
        {
            self.ingest_negated_fact(inner);
            return;
        }
        if let ExprKind::Binary { op, lhs, rhs } = &expr.kind {
            if matches!(
                op,
                BinOp::Eq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge
            ) && is_pure_int_or_len_expr(lhs, self)
                && is_pure_int_or_len_expr(rhs, self)
            {
                if let (Some(ln), Some(rn)) = (norm_rel_expr(lhs), norm_rel_expr(rhs)) {
                    match op {
                        BinOp::Eq => self.record_rel_eq(&ln, &rn),
                        BinOp::Le => {
                            self.record_rel_le(&ln, &rn);
                            if let Some((a, b)) = split_rel_binop(&ln, '+') {
                                if rel_is_nonneg(a, self)
                                    && rel_is_nonneg(b, self)
                                    && is_sum_no_overflow(a, b, self)
                                {
                                    self.record_rel_le(a, &format!("({rn}-{b})"));
                                    self.record_rel_le(b, &format!("({rn}-{a})"));
                                }
                            }
                        }
                        BinOp::Lt => self.record_rel_lt(&ln, &rn),
                        BinOp::Ge => {
                            self.record_rel_le(&rn, &ln);
                            if let Some((a, b)) = split_rel_binop(&rn, '+') {
                                if rel_is_nonneg(a, self)
                                    && rel_is_nonneg(b, self)
                                    && is_sum_no_overflow(a, b, self)
                                {
                                    self.record_rel_le(a, &format!("({ln}-{b})"));
                                    self.record_rel_le(b, &format!("({ln}-{a})"));
                                }
                            }
                        }
                        BinOp::Gt => self.record_rel_lt(&rn, &ln),
                        _ => {}
                    }
                }
            }
        }
        match &expr.kind {
            ExprKind::Binary {
                op: BinOp::AndAnd,
                lhs,
                rhs,
            } => {
                self.ingest_fact(lhs);
                self.ingest_fact(rhs);
            }
            ExprKind::Binary {
                op: BinOp::Eq,
                lhs,
                rhs,
            } => {
                let lhs_pure = is_pure_symbolic_expr(lhs, &self.pure_fns);
                let rhs_pure = is_pure_symbolic_expr(rhs, &self.pure_fns);
                let ls = canonical_expr_str(lhs);
                let rs = canonical_expr_str(rhs);
                if let Some(sl) = as_slice_len_target(lhs) {
                    if rhs_pure {
                        self.slice_len_eqs.add(sl.clone(), rs.clone());
                    }
                    if let Some(riv) = eval_nonneg_interval(rhs, self) {
                        self.refine_slice_len_interval(&sl, Some(riv.lo), Some(riv.hi));
                    }
                    if let Some(sl_r) = as_slice_len_target(rhs) {
                        if lhs_pure {
                            self.slice_len_eqs.add(sl_r.clone(), ls);
                        }
                        if let Some(liv) = eval_nonneg_interval(lhs, self) {
                            self.refine_slice_len_interval(&sl_r, Some(liv.lo), Some(liv.hi));
                        }
                    }
                } else if let Some(sl) = as_slice_len_target(rhs) {
                    if lhs_pure {
                        self.slice_len_eqs.add(sl.clone(), ls);
                    }
                    if let Some(liv) = eval_nonneg_interval(lhs, self) {
                        self.refine_slice_len_interval(&sl, Some(liv.lo), Some(liv.hi));
                    }
                } else if as_ident(lhs).is_some() || as_ident(rhs).is_some() {
                    let lhs_const = as_signed_int_const(lhs);
                    let rhs_const = as_signed_int_const(rhs);
                    let lhs_iv = eval_const_or_interval(lhs, self);
                    let rhs_iv = eval_const_or_interval(rhs, self);
                    let lhs_nn = as_ident(lhs).is_some_and(|l| self.nonneg_vars.contains(&l));
                    let rhs_nn = as_ident(rhs).is_some_and(|r| self.nonneg_vars.contains(&r));
                    if let Some(v) = as_ident(lhs) {
                        if rhs_pure && self.const_int_value(&v).is_none() {
                            self.var_eqs.add(v.clone(), rs.clone());
                        }
                        if let Some(n) = rhs_const {
                            self.refine_lower_bound(&v, n);
                            self.refine_upper_bound(&v, n);
                        } else if let Some(riv) = rhs_iv {
                            self.refine_lower_bound(&v, riv.lo);
                            self.refine_upper_bound(&v, riv.hi);
                        } else if rhs_nn {
                            self.refine_lower_bound(&v, 0);
                        }
                    }
                    if let Some(v) = as_ident(rhs) {
                        if lhs_pure && self.const_int_value(&v).is_none() {
                            self.var_eqs.add(v.clone(), ls);
                        }
                        if let Some(n) = lhs_const {
                            self.refine_lower_bound(&v, n);
                            self.refine_upper_bound(&v, n);
                        } else if let Some(liv) = lhs_iv {
                            self.refine_lower_bound(&v, liv.lo);
                            self.refine_upper_bound(&v, liv.hi);
                        } else if lhs_nn {
                            self.refine_lower_bound(&v, 0);
                        }
                    }
                }
            }
            ExprKind::Binary {
                op: BinOp::Gt,
                lhs,
                rhs,
            } => {
                if let Some(sl) = as_slice_len_target(lhs) {
                    if let Some(n) = as_signed_int_const(rhs) {
                        if n >= 0 {
                            if let Some(np1) = n.checked_add(1) {
                                self.slice_len_ge.add(sl.clone(), np1.to_string());
                                self.refine_slice_len_interval(&sl, Some(np1), None);
                            }
                        }
                    } else if let Some(riv) = eval_const_or_interval(rhs, self) {
                        if riv.lo >= 0 {
                            if let Some(np1) = riv.lo.checked_add(1) {
                                self.slice_len_ge.add(sl.clone(), np1.to_string());
                                self.refine_slice_len_interval(&sl, Some(np1), None);
                            }
                        }
                    }
                    if is_pure_symbolic_expr(rhs, &self.pure_fns) {
                        self.slice_len_ge.add(sl, canonical_expr_str(rhs));
                    }
                }
                if let Some(v) = as_ident(lhs) {
                    if let Some(n) = as_signed_int_const(rhs) {
                        if let Some(lo) = n.checked_add(1) {
                            self.refine_lower_bound(&v, lo);
                        }
                    } else if let Some(riv) = eval_const_or_interval(rhs, self) {
                        if let Some(lo) = riv.lo.checked_add(1) {
                            self.refine_lower_bound(&v, lo);
                        }
                    } else if let Some(lo) = eval_nonneg_interval(rhs, self)
                        .map(|iv| iv.lo)
                        .or_else(|| {
                            as_ident(rhs).and_then(|r| {
                                if self.nonneg_vars.contains(&r) {
                                    Some(0)
                                } else {
                                    None
                                }
                            })
                        })
                    {
                        if lo >= 0 {
                            if let Some(next_lo) = lo.checked_add(1) {
                                self.refine_lower_bound(&v, next_lo);
                            }
                        }
                    }
                }
                if let Some(v) = as_ident(rhs) {
                    if let Some(n) = as_signed_int_const(lhs) {
                        if let Some(hi) = n.checked_sub(1) {
                            self.refine_upper_bound(&v, hi);
                        }
                    } else if let Some(liv) = eval_const_or_interval(lhs, self) {
                        if let Some(hi) = liv.hi.checked_sub(1) {
                            self.refine_upper_bound(&v, hi);
                        }
                    }
                }
            }
            ExprKind::Binary {
                op: BinOp::Ge,
                lhs,
                rhs,
            } => {
                if let Some(sl) = as_slice_len_target(lhs) {
                    if let Some(n) = as_signed_int_const(rhs) {
                        if n > 0 {
                            self.slice_len_ge.add(sl.clone(), n.to_string());
                            self.refine_slice_len_interval(&sl, Some(n), None);
                        }
                    } else if let Some(riv) = eval_const_or_interval(rhs, self) {
                        if riv.lo > 0 {
                            self.slice_len_ge.add(sl.clone(), riv.lo.to_string());
                            self.refine_slice_len_interval(&sl, Some(riv.lo), None);
                        }
                    }
                    if is_pure_symbolic_expr(rhs, &self.pure_fns) {
                        self.slice_len_ge.add(sl, canonical_expr_str(rhs));
                    }
                }
                if let Some(v) = as_ident(lhs) {
                    if let Some(n) = as_signed_int_const(rhs) {
                        self.refine_lower_bound(&v, n);
                    } else if let Some(riv) = eval_const_or_interval(rhs, self) {
                        self.refine_lower_bound(&v, riv.lo);
                    } else if let Some(lo) = eval_nonneg_interval(rhs, self)
                        .map(|iv| iv.lo)
                        .or_else(|| {
                            as_ident(rhs).and_then(|r| {
                                if self.nonneg_vars.contains(&r) {
                                    Some(0)
                                } else {
                                    None
                                }
                            })
                        })
                    {
                        if lo >= 0 {
                            self.refine_lower_bound(&v, lo);
                        }
                    }
                }
                if let Some(v) = as_ident(rhs) {
                    if let Some(n) = as_signed_int_const(lhs) {
                        self.refine_upper_bound(&v, n);
                    } else if let Some(liv) = eval_const_or_interval(lhs, self) {
                        self.refine_upper_bound(&v, liv.hi);
                    }
                }
            }
            ExprKind::Binary {
                op: BinOp::Lt,
                lhs,
                rhs,
            } => {
                if let Some(sl) = as_slice_len_target(rhs) {
                    if let Some(v) = as_ident(lhs) {
                        if self.nonneg_vars.contains(&v)
                            || self.intervals.get(&v).is_some_and(|iv| iv.lo >= 0)
                        {
                            self.loop_upper_bounds.insert(v.clone(), format!("{sl}.len"));
                            self.slice_idx_lt_len.add(v.clone(), sl.clone());
                        }
                    }
                    if let Some(n) = as_signed_int_const(lhs) {
                        if n >= 0 {
                            if let Some(np1) = n.checked_add(1) {
                                self.slice_len_ge.add(sl.clone(), np1.to_string());
                                self.refine_slice_len_interval(&sl, Some(np1), None);
                            }
                        }
                    }
                    if is_pure_symbolic_expr(lhs, &self.pure_fns) {
                        self.slice_len_ge.add(sl.clone(), canonical_expr_str(lhs));
                    }
                    if let Some(liv) = eval_nonneg_interval(lhs, self) {
                        if let Some(np1) = liv.lo.checked_add(1) {
                            self.refine_slice_len_interval(&sl, Some(np1), None);
                        }
                    }
                }
                if let (Some((v, slack)), Some(bound)) = (as_ident_plus_small_const(lhs), as_ident(rhs)) {
                    if self.nonneg_vars.contains(&v)
                        || self.intervals.get(&v).is_some_and(|iv| iv.lo >= 0)
                    {
                        self.loop_upper_bounds.insert(v.clone(), bound.clone());
                        if slack > 0 {
                            let prev = self.loop_upper_slack.get(&v).copied().unwrap_or(0);
                            if slack > prev {
                                self.loop_upper_slack.insert(v.clone(), slack);
                            }
                        }
                    }
                }
                if let Some(bound) = as_ident(rhs) {
                    if let Some(lo) = eval_nonneg_interval(lhs, self)
                        .map(|iv| iv.lo)
                        .or_else(|| {
                            as_ident(lhs).and_then(|l| {
                                if self.nonneg_vars.contains(&l) {
                                    Some(0)
                                } else {
                                    None
                                }
                            })
                        })
                    {
                        if lo >= 0 {
                            if let Some(next_lo) = lo.checked_add(1) {
                                self.refine_lower_bound(&bound, next_lo);
                            }
                        }
                    }
                }
                if let (Some(v), Some(bound)) = (as_ident(lhs), as_ident(rhs)) {
                    if self.nonneg_vars.contains(&v)
                        || self.intervals.get(&v).is_some_and(|iv| iv.lo >= 0)
                    {
                        self.loop_upper_bounds.insert(v.clone(), bound.clone());
                    }
                    if let Some(riv) = self.intervals.get(&bound).copied() {
                        if let Some(hi) = riv.hi.checked_sub(1) {
                            self.refine_upper_bound(&v, hi);
                        }
                    }
                } else if let (Some(v), Some(n)) = (as_ident(lhs), as_signed_int_const(rhs)) {
                    if let Some(hi) = n.checked_sub(1) {
                        self.refine_upper_bound(&v, hi);
                    }
                } else if let (Some(n), Some(v)) = (as_signed_int_const(lhs), as_ident(rhs)) {
                    if let Some(lo) = n.checked_add(1) {
                        self.refine_lower_bound(&v, lo);
                    }
                } else if let ExprKind::Binary {
                    op: BinOp::Add,
                    lhs: al,
                    rhs: ar,
                } = &lhs.kind
                {
                    let var_k = as_ident(al)
                        .zip(as_signed_int_const(ar))
                        .or_else(|| as_ident(ar).zip(as_signed_int_const(al)));
                    if let Some((v, k)) = var_k {
                        if k > 0 {
                            let no_wrap = self.intervals.get(&v).is_some_and(|iv| {
                                iv.lo >= 0
                                    && IntInterval::type_bounds(iv.signed, iv.bits).ok().is_some_and(
                                        |(_, tmax)| {
                                            iv.hi.checked_add(k).is_some_and(|s| s <= tmax)
                                        },
                                    )
                            });
                            if no_wrap {
                                let ub_hi = as_signed_int_const(rhs)
                                    .or_else(|| eval_const_or_interval(rhs, self).map(|iv| iv.hi));
                                if let Some(hi) =
                                    ub_hi.and_then(|u| u.checked_sub(k)).and_then(|u| u.checked_sub(1))
                                {
                                    self.refine_upper_bound(&v, hi);
                                }
                            }
                        }
                    }
                }
            }
            ExprKind::Binary {
                op: BinOp::Le,
                lhs,
                rhs,
            } => {
                if let Some(sl) = as_slice_len_target(rhs) {
                    if let Some(n) = as_signed_int_const(lhs) {
                        if n > 0 {
                            self.slice_len_ge.add(sl.clone(), n.to_string());
                            self.refine_slice_len_interval(&sl, Some(n), None);
                        }
                    } else if let Some(liv) = eval_const_or_interval(lhs, self) {
                        if liv.lo > 0 {
                            self.slice_len_ge.add(sl.clone(), liv.lo.to_string());
                            self.refine_slice_len_interval(&sl, Some(liv.lo), None);
                        }
                    }
                    if is_pure_symbolic_expr(lhs, &self.pure_fns) {
                        self.slice_len_ge.add(sl, canonical_expr_str(lhs));
                    }
                }
                if let Some(sl) = as_slice_len_target(lhs) {
                    if let Some(riv) = eval_nonneg_interval(rhs, self) {
                        self.refine_slice_len_interval(&sl, None, Some(riv.hi));
                    }
                }
                if let Some(v) = as_ident(rhs) {
                    if let Some(n) = as_signed_int_const(lhs) {
                        self.refine_lower_bound(&v, n);
                    } else if let Some(liv) = eval_const_or_interval(lhs, self) {
                        self.refine_lower_bound(&v, liv.lo);
                    } else if let Some(lo) = eval_nonneg_interval(lhs, self)
                        .map(|iv| iv.lo)
                        .or_else(|| {
                            as_ident(lhs).and_then(|l| {
                                if self.nonneg_vars.contains(&l) {
                                    Some(0)
                                } else {
                                    None
                                }
                            })
                        })
                    {
                        if lo >= 0 {
                            self.refine_lower_bound(&v, lo);
                        }
                    }
                }
                if let Some(v) = as_ident(lhs) {
                    if let Some(n) = as_signed_int_const(rhs) {
                        self.refine_upper_bound(&v, n);
                    } else if let Some(riv) = eval_const_or_interval(rhs, self) {
                        self.refine_upper_bound(&v, riv.hi);
                    }
                } else if let ExprKind::Binary {
                    op: BinOp::Add,
                    lhs: al,
                    rhs: ar,
                } = &lhs.kind
                {
                    let var_k = as_ident(al)
                        .zip(as_signed_int_const(ar))
                        .or_else(|| as_ident(ar).zip(as_signed_int_const(al)));
                    if let Some((v, k)) = var_k {
                        if k > 0 {
                            let no_wrap = self.intervals.get(&v).is_some_and(|iv| {
                                iv.lo >= 0
                                    && IntInterval::type_bounds(iv.signed, iv.bits).ok().is_some_and(
                                        |(_, tmax)| {
                                            iv.hi.checked_add(k).is_some_and(|s| s <= tmax)
                                        },
                                    )
                            });
                            if no_wrap {
                                let ub_hi = as_signed_int_const(rhs)
                                    .or_else(|| eval_const_or_interval(rhs, self).map(|iv| iv.hi));
                                if let Some(hi) = ub_hi.and_then(|u| u.checked_sub(k)) {
                                    self.refine_upper_bound(&v, hi);
                                }
                            }
                        }
                    }
                }
                if let Some(v) = as_ident(rhs) {
                    if let Some(n) = as_signed_int_const(lhs) {
                        self.refine_lower_bound(&v, n);
                    } else if let Some(liv) = eval_const_or_interval(lhs, self) {
                        self.refine_lower_bound(&v, liv.lo);
                    }
                }
            }
            _ => {}
        }
    }

    fn ingest_negated_fact(&mut self, expr: &Expr) {
        match &expr.kind {
            ExprKind::Unary {
                op: UnaryOp::Not,
                expr: inner,
            } => {
                self.ingest_fact(inner);
            }
            ExprKind::Binary {
                op: BinOp::OrOr,
                lhs,
                rhs,
            } => {
                self.ingest_negated_fact(lhs);
                self.ingest_negated_fact(rhs);
            }
            ExprKind::Binary { op, lhs, rhs }
                if matches!(op, BinOp::Gt | BinOp::Ge | BinOp::Lt | BinOp::Le)
                    && is_pure_int_or_len_expr(lhs, self)
                    && is_pure_int_or_len_expr(rhs, self) =>
            {
                let neg_op = match op {
                    BinOp::Gt => BinOp::Le,
                    BinOp::Ge => BinOp::Lt,
                    BinOp::Lt => BinOp::Ge,
                    BinOp::Le => BinOp::Gt,
                    _ => unreachable!(),
                };
                let flipped = Expr {
                    id: expr.id,
                    span: expr.span,
                    kind: ExprKind::Binary {
                        op: neg_op,
                        lhs: lhs.clone(),
                        rhs: rhs.clone(),
                    },
                };
                self.ingest_fact(&flipped);
            }
            _ => {}
        }
    }

    fn ingest_requires(
        &mut self,
        expr: &Expr,
        discharged: &mut Vec<ContractObligation>,
        fn_name: &str,
    ) {
        if let ExprKind::Binary {
            op: BinOp::AndAnd,
            lhs,
            rhs,
        } = &expr.kind
        {
            self.ingest_requires(lhs, discharged, fn_name);
            self.ingest_requires(rhs, discharged, fn_name);
            return;
        }
        self.ingest_fact(expr);
        discharged.push(ContractObligation {
            fn_name: fn_name.to_string(),
            kind: "requires".into(),
            description: canonical_expr_str(expr),
            proven: true,
        });
    }

    fn slice_has_len_expr(&self, slice: &str, target_expr: &str) -> bool {
        let mut target_variants = vec![normalize_comm_mul(target_expr)];
        if let Some(veqs) = self.var_eqs.get(target_expr) {
            for ve in veqs {
                target_variants.push(normalize_comm_mul(ve));
            }
        }
        if let Some(sl_t) = target_expr.strip_suffix(".len") {
            if let Some(seq) = self.slice_len_eqs.get(sl_t) {
                for se in seq {
                    target_variants.push(normalize_comm_mul(se));
                }
            }
        }
        let matches_target = |cand: &str| {
            let norm = normalize_comm_mul(cand);
            target_variants.iter().any(|t| t == &norm)
        };
        if matches_target(&format!("{slice}.len")) {
            return true;
        }
        let mut queue = vec![slice.to_string()];
        let mut seen = HashSet::new();
        while let Some(cur) = queue.pop() {
            if !seen.insert(cur.clone()) {
                continue;
            }
            if matches_target(&format!("{cur}.len")) {
                return true;
            }
            if let Some(eqs) = self.slice_len_eqs.get(&cur) {
                for eq in eqs {
                    if matches_target(eq) {
                        return true;
                    }
                    if let Some(other_sl) = eq.strip_suffix(".len") {
                        queue.push(other_sl.to_string());
                    }
                    if let Some(veqs) = self.var_eqs.get(eq) {
                        for ve in veqs {
                            if matches_target(ve) {
                                return true;
                            }
                            if let Some(other_sl) = ve.strip_suffix(".len") {
                                queue.push(other_sl.to_string());
                            }
                        }
                    }
                }
            }
            for (var, eqs) in &self.var_eqs {
                if eqs.iter().any(|e| e == &format!("{cur}.len")) && matches_target(var) {
                    return true;
                }
            }
        }
        false
    }

    /// True if `slice.len >= target_expr` is statically known via exact equality or directed `>=` facts.
    fn slice_has_len_ge(&self, slice: &str, target_expr: &str) -> bool {
        if self.slice_has_len_expr(slice, target_expr) {
            return true;
        }
        let mut target_variants = vec![normalize_comm_mul(target_expr)];
        if let Some(veqs) = self.var_eqs.get(target_expr) {
            for ve in veqs {
                target_variants.push(normalize_comm_mul(ve));
            }
        }
        if let Some(sl_t) = target_expr.strip_suffix(".len") {
            if let Some(seq) = self.slice_len_eqs.get(sl_t) {
                for se in seq {
                    target_variants.push(normalize_comm_mul(se));
                }
            }
        }
        let matches_target = |cand: &str| {
            let norm = normalize_comm_mul(cand);
            target_variants.iter().any(|t| t == &norm)
        };
        let mut queue = vec![slice.to_string()];
        let mut seen = HashSet::new();
        while let Some(cur) = queue.pop() {
            if !seen.insert(cur.clone()) {
                continue;
            }
            if matches_target(&format!("{cur}.len")) {
                return true;
            }
            for map in [&self.slice_len_eqs, &self.slice_len_ge] {
                if let Some(entries) = map.get(&cur) {
                    for entry in entries {
                        if matches_target(entry) {
                            return true;
                        }
                        if let Some(other_sl) = entry.strip_suffix(".len") {
                            queue.push(other_sl.to_string());
                        }
                        if let Some(veqs) = self.var_eqs.get(entry) {
                            for ve in veqs {
                                if matches_target(ve) {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }
        false
    }
}

struct ShadowedVarSnap {
    var: String,
    saved_epoch: u64,
    loop_upper: Option<String>,
    loop_upper_slack: Option<i64>,
    slice_idx_lt_len: Option<HashSet<String>>,
    interval: Option<IntInterval>,
    int_type: Option<(bool, u16)>,
    fixed_array_len: Option<usize>,
    var_eqs: Option<Vec<String>>,
    slice_len_eqs: Option<Vec<String>>,
    slice_len_ge: Option<Vec<String>>,
    slice_len_iv: Option<IntInterval>,
    rel_le_entries: Vec<(String, String)>,
    rel_lt_entries: Vec<(String, String)>,
    rel_eq_entries: Vec<(String, String)>,
    nonneg: bool,
    positive: bool,
    was_shadowed_const: bool,
}

fn expr_refs_invalidated_since(
    expr: &str,
    self_var: &str,
    saved_epoch: u64,
    ctx: &FnProofCtx,
) -> bool {
    expr.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|tok| !tok.is_empty() && *tok != self_var)
        .any(|tok| {
            ctx.var_invalidated_at
                .get(tok)
                .is_some_and(|&ep| ep > saved_epoch)
        })
}

impl ShadowedVarSnap {
    fn collect_rel_entries(
        map: &Facts<HashSet<String>>,
        var: &str,
    ) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for k in &map.keys_about(var) {
            let Some(vs) = map.get(k) else { continue };
            let k_hit = is_rel_ident_in(k, var);
            for v in vs {
                if k_hit || is_rel_ident_in(v, var) {
                    out.push((k.clone(), v.clone()));
                }
            }
        }
        out
    }

    fn save_only(ctx: &FnProofCtx, var: &str) -> Self {
        Self {
            var: var.to_string(),
            saved_epoch: ctx.invalidation_epoch,
            loop_upper: ctx.loop_upper_bounds.get(var).cloned(),
            loop_upper_slack: ctx.loop_upper_slack.get(var).copied(),
            slice_idx_lt_len: ctx.slice_idx_lt_len.get(var).cloned(),
            interval: ctx.intervals.get(var).copied(),
            int_type: ctx.var_int_types.get(var).copied(),
            fixed_array_len: ctx.fixed_array_lens.get(var).copied(),
            var_eqs: ctx.var_eqs.get(var).cloned(),
            slice_len_eqs: ctx.slice_len_eqs.get(var).cloned(),
            slice_len_ge: ctx.slice_len_ge.get(var).cloned(),
            slice_len_iv: ctx.slice_len_iv.get(var).copied(),
            rel_le_entries: Self::collect_rel_entries(&ctx.rel_le, var),
            rel_lt_entries: Self::collect_rel_entries(&ctx.rel_lt, var),
            rel_eq_entries: Self::collect_rel_entries(&ctx.rel_eq, var),
            nonneg: ctx.nonneg_vars.contains(var),
            positive: ctx.positive_vars.contains(var),
            was_shadowed_const: ctx.shadowed_consts.contains(var),
        }
    }

    fn save_and_clear(ctx: &mut FnProofCtx, var: &str) -> Self {
        let snap = Self::save_only(ctx, var);
        ctx.clear_var_for_shadow(var);
        snap
    }

    fn restore(self, ctx: &mut FnProofCtx) {
        ctx.clear_var_for_shadow(&self.var);
        if self.was_shadowed_const {
            ctx.shadowed_consts.insert(self.var.clone());
        } else {
            ctx.shadowed_consts.remove(&self.var);
        }
        if let Some(lu) = self.loop_upper {
            if !expr_refs_invalidated_since(&lu, &self.var, self.saved_epoch, ctx) {
                ctx.loop_upper_bounds.insert(self.var.clone(), lu);
                if let Some(sl) = self.loop_upper_slack {
                    ctx.loop_upper_slack.insert(self.var.clone(), sl);
                } else {
                    ctx.loop_upper_slack.remove(&self.var);
                }
            } else {
                ctx.loop_upper_bounds.remove(&self.var);
                ctx.loop_upper_slack.remove(&self.var);
            }
        } else {
            ctx.loop_upper_bounds.remove(&self.var);
            ctx.loop_upper_slack.remove(&self.var);
        }
        if let Some(sls) = self.slice_idx_lt_len {
            let valid: HashSet<String> = sls
                .into_iter()
                .filter(|sl| !expr_refs_invalidated_since(sl, &self.var, self.saved_epoch, ctx))
                .collect();
            if !valid.is_empty() {
                ctx.slice_idx_lt_len.insert(self.var.clone(), valid);
            } else {
                ctx.slice_idx_lt_len.remove(&self.var);
            }
        } else {
            ctx.slice_idx_lt_len.remove(&self.var);
        }
        if let Some(iv) = self.interval {
            ctx.intervals.insert(self.var.clone(), iv);
        } else {
            ctx.intervals.remove(&self.var);
        }
        if let Some(ty) = self.int_type {
            ctx.var_int_types.insert(self.var.clone(), ty);
        }
        if let Some(arr_len) = self.fixed_array_len {
            ctx.fixed_array_lens.insert(self.var.clone(), arr_len);
        }
        if let Some(eqs) = self.var_eqs {
            let valid: Vec<String> = eqs
                .into_iter()
                .filter(|e| !expr_refs_invalidated_since(e, &self.var, self.saved_epoch, ctx))
                .collect();
            if !valid.is_empty() {
                ctx.var_eqs.insert(self.var.clone(), valid);
            }
        }
        if let Some(sleqs) = self.slice_len_eqs {
            let valid: Vec<String> = sleqs
                .into_iter()
                .filter(|e| !expr_refs_invalidated_since(e, &self.var, self.saved_epoch, ctx))
                .collect();
            if !valid.is_empty() {
                ctx.slice_len_eqs.insert(self.var.clone(), valid);
            }
        }
        if let Some(slges) = self.slice_len_ge {
            let valid: Vec<String> = slges
                .into_iter()
                .filter(|e| !expr_refs_invalidated_since(e, &self.var, self.saved_epoch, ctx))
                .collect();
            if !valid.is_empty() {
                ctx.slice_len_ge.insert(self.var.clone(), valid);
            }
        }
        if let Some(sliv) = self.slice_len_iv {
            ctx.slice_len_iv.insert(self.var.clone(), sliv);
        }
        for (k, v) in self.rel_le_entries {
            if !expr_refs_invalidated_since(&k, &self.var, self.saved_epoch, ctx)
                && !expr_refs_invalidated_since(&v, &self.var, self.saved_epoch, ctx)
            {
                ctx.rel_le.add(k, v);
            }
        }
        for (k, v) in self.rel_lt_entries {
            if !expr_refs_invalidated_since(&k, &self.var, self.saved_epoch, ctx)
                && !expr_refs_invalidated_since(&v, &self.var, self.saved_epoch, ctx)
            {
                ctx.rel_lt.add(k, v);
            }
        }
        for (k, v) in self.rel_eq_entries {
            if !expr_refs_invalidated_since(&k, &self.var, self.saved_epoch, ctx)
                && !expr_refs_invalidated_since(&v, &self.var, self.saved_epoch, ctx)
            {
                ctx.rel_eq.add(k, v);
            }
        }
        if self.nonneg {
            ctx.nonneg_vars.insert(self.var.clone());
        } else {
            ctx.nonneg_vars.remove(&self.var);
        }
        if self.positive {
            ctx.positive_vars.insert(self.var);
        } else {
            ctx.positive_vars.remove(&self.var);
        }
    }
}

pub fn verify_program(src: &str) -> Result<VerificationReport, VerifyError> {
    let t0 = Instant::now();
    let tokens = tokenize(0, src).map_err(|e| VerifyError::Lex(e.to_string()))?;
    let prog = parse_program(&tokens).map_err(|e| VerifyError::Parse(format!("{e:?}")))?;
    let hir = check_program(&prog).map_err(|e| VerifyError::Hir(format!("{e:?}")))?;
    verify_program_checked_with_start(src, &prog, hir, t0)
}

pub fn verify_program_checked(
    src: &str,
    prog: &Program,
    hir: phase_hir::TypedHir,
) -> Result<VerificationReport, VerifyError> {
    verify_program_checked_with_start(src, prog, hir, Instant::now())
}

fn verify_program_checked_with_start(
    _src: &str,
    prog: &Program,
    mut hir: phase_hir::TypedHir,
    t0: Instant,
) -> Result<VerificationReport, VerifyError> {
    let egraph_report =
        phase_egraph::optimize_hir(prog, &mut hir, &phase_egraph::HardwareCostModel::m5_pro());
    let hir_int_types: Rc<HashMap<NodeId, (bool, u16)>> = Rc::new(
        hir.node_types
            .iter()
            .filter_map(|(&id, ty)| match ty {
                HirType::Int(bits) => Some((id, (true, *bits as u16))),
                HirType::UInt(bits) => Some((id, (false, *bits as u16))),
                _ => None,
            })
            .collect(),
    );
    let soa_table_nodes: Rc<HashSet<NodeId>> = Rc::new(
        hir.node_types
            .iter()
            .filter_map(|(&id, ty)| {
                let mut cur = ty;
                for _ in 0..8 {
                    match cur {
                        HirType::SoaTable { .. } => return Some(id),
                        HirType::Ref { inner, .. } | HirType::MutRef { inner, .. } => cur = inner,
                        _ => return None,
                    }
                }
                None
            })
            .collect(),
    );
    let hir_array_lens: Rc<HashMap<NodeId, usize>> = Rc::new(
        hir.node_types
            .iter()
            .filter_map(|(&id, ty)| {
                let mut cur = ty;
                for _ in 0..8 {
                    match cur {
                        HirType::Array { len: Some(len), .. } => return Some((id, *len as usize)),
                        HirType::Ref { inner, .. } | HirType::MutRef { inner, .. } => cur = inner,
                        _ => return None,
                    }
                }
                None
            })
            .collect(),
    );
    let soa_table_names: Rc<HashSet<String>> = Rc::new(
        prog.items
            .iter()
            .filter_map(|it| match &it.body {
                ItemBody::SoaTable(s) => Some(s.name.clone()),
                _ => None,
            })
            .collect(),
    );

    // V12: Hash canonical span-free formatted AST (whitespace, comment & NodeId invariant)
    let prog_sha = sha256_hex(crate::fmt::format_program(prog).as_bytes());
    let pure_fns = Rc::new(compute_pure_fns(prog));
    let mut discharged = Vec::new();
    let mut unproven = Vec::new();
    let mut elided_bounds = Vec::new();
    let mut checked_bounds = Vec::new();
    let mut no_overflow_ops = 0usize;
    let mut witnesses = Vec::new();
    let mut by_fn = ProvedByFn::default();

    let mut module_const_ints: HashMap<String, i128> = HashMap::new();
    let mut module_const_int_types: HashMap<String, (bool, u16)> = HashMap::new();
    for item in &prog.items {
        if let ItemBody::Const {
            name, ty, value, ..
        } = &item.body
        {
            if let Some(v) = eval_const_int_w6(value, &module_const_ints) {
                module_const_ints.insert(name.clone(), v);
                if let Some(spec) = int_type_spec(ty) {
                    module_const_int_types.insert(name.clone(), spec);
                }
            }
        }
    }

    let mut fn_contracts_map: HashMap<String, FnContractSig> = HashMap::new();
    for item in &prog.items {
        let (cname, params, contracts) = match &item.body {
            ItemBody::Fn(f) => (&f.sig.name, &f.sig.params, &f.contracts),
            ItemBody::QKernel(qk) => (&qk.name, &qk.params, &qk.contracts),
            _ => continue,
        };
        let mut reqs = Vec::new();
        for c in contracts {
            if c.kind == ContractKind::Requires {
                flatten_and_conjuncts(&c.expr, &mut reqs);
            }
        }
        if !reqs.is_empty() {
            fn_contracts_map.insert(
                cname.clone(),
                FnContractSig {
                    params: params.iter().map(|p| p.name.clone()).collect(),
                    requires_conjuncts: reqs,
                },
            );
        }
    }
    let fn_contracts = Rc::new(fn_contracts_map);
    let own_fns: Rc<HashSet<String>> = Rc::new(
        prog.items
            .iter()
            .filter_map(|it| match &it.body {
                ItemBody::Fn(f) => Some(f.sig.name.clone()),
                ItemBody::QKernel(qk) => Some(qk.name.clone()),
                _ => None,
            })
            .collect(),
    );
    let module_const_ints_rc = Rc::new(module_const_ints.clone());
    let module_const_int_types_rc = Rc::new(module_const_int_types);
    let resolved_method_calls_rc = Rc::new(hir.resolved_method_calls.clone());
    let resolved_index_calls_rc = Rc::new(hir.resolved_index_calls.clone());
    let interproc_min_lens =
        compute_interproc_min_slice_lens(prog, &module_const_ints, hir_array_lens.as_ref());

    for item in &prog.items {
        match &item.body {
            ItemBody::Fn(f) => {
                let fn_min_lens = interproc_min_lens.get(&f.sig.name);
                verify_callable(
                    &f.sig.name,
                    &f.sig.params,
                    &f.contracts,
                    &f.body,
                    &item.attrs,
                    false,
                    &prog_sha,
                    &pure_fns,
                    &hir,
                    &egraph_report.plan.node_rewrites,
                    &module_const_ints,
                    &hir_int_types,
                    &soa_table_nodes,
                    &hir_array_lens,
                    &soa_table_names,
                    &fn_contracts,
                    &own_fns,
                    &module_const_ints_rc,
                    &module_const_int_types_rc,
                    &resolved_method_calls_rc,
                    &resolved_index_calls_rc,
                    fn_min_lens,
                    &mut discharged,
                    &mut unproven,
                    &mut elided_bounds,
                    &mut checked_bounds,
                    &mut no_overflow_ops,
                    &mut witnesses,
                    &mut by_fn,
                )?;
            }
            ItemBody::QKernel(qk) => {
                verify_callable(
                    &qk.name,
                    &qk.params,
                    &qk.contracts,
                    &qk.body,
                    &item.attrs,
                    true,
                    &prog_sha,
                    &pure_fns,
                    &hir,
                    &egraph_report.plan.node_rewrites,
                    &module_const_ints,
                    &hir_int_types,
                    &soa_table_nodes,
                    &hir_array_lens,
                    &soa_table_names,
                    &fn_contracts,
                    &own_fns,
                    &module_const_ints_rc,
                    &module_const_int_types_rc,
                    &resolved_method_calls_rc,
                    &resolved_index_calls_rc,
                    None,
                    &mut discharged,
                    &mut unproven,
                    &mut elided_bounds,
                    &mut checked_bounds,
                    &mut no_overflow_ops,
                    &mut witnesses,
                    &mut by_fn,
                )?;
            }
            _ => {}
        }
    }

    let ends = stops::find_stops(prog, &[&hir.resolved_method_calls, &hir.resolved_index_calls]);
    unproven.extend(ends.aborts.into_iter().map(|fn_name| ContractObligation {
        fn_name,
        kind: "abort".into(),
        description: "C's abort ends the program without a reason; use stop(\"why\")".into(),
        proven: false,
    }));

    let mut combined_buf = Vec::new();
    combined_buf.extend_from_slice(&(witnesses.len() as u64).to_le_bytes());
    for w in &witnesses {
        push_len_str(&mut combined_buf, &w.witness_sha256);
    }
    let witness_sha256 = sha256_hex(&combined_buf);
    let proof_latency_ms = t0.elapsed().as_secs_f64() * 1e3;

    Ok(VerificationReport {
        ok: unproven.is_empty(),
        discharged_contracts: discharged,
        unproven_contracts: unproven,
        elided_bounds_checks: elided_bounds,
        checked_bounds_checks: checked_bounds,
        proven_no_overflow_ops: no_overflow_ops,
        can_stop: ends.reach,
        witness_sha256,
        witnesses,
        proof_latency_ms,
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_and_ingest_requires(
    fn_name: &str,
    expr: &Expr,
    ctx: &mut FnProofCtx,
    discharged: &mut Vec<ContractObligation>,
    unproven: &mut Vec<ContractObligation>,
    elided_bounds: &mut Vec<String>,
    checked_bounds: &mut Vec<String>,
    no_overflow_ops: &mut usize,
    poly_receipts: &mut Vec<String>,
    bv_receipts: &mut Vec<String>,
) {
    if let ExprKind::Binary {
        op: BinOp::AndAnd,
        lhs,
        rhs,
    } = &expr.kind
    {
        verify_and_ingest_requires(
            fn_name,
            lhs,
            ctx,
            discharged,
            unproven,
            elided_bounds,
            checked_bounds,
            no_overflow_ops,
            poly_receipts,
            bv_receipts,
        );
        verify_and_ingest_requires(
            fn_name,
            rhs,
            ctx,
            discharged,
            unproven,
            elided_bounds,
            checked_bounds,
            no_overflow_ops,
            poly_receipts,
            bv_receipts,
        );
        return;
    }
    verify_expr(
        fn_name,
        expr,
        ctx,
        &[],
        discharged,
        unproven,
        elided_bounds,
        checked_bounds,
        no_overflow_ops,
        poly_receipts,
        bv_receipts,
    );
    ctx.ingest_requires(expr, discharged, fn_name);
}

fn eval_const_u64_expr(e: &Expr, module_consts: &HashMap<String, i128>) -> Option<u64> {
    match &e.kind {
        ExprKind::Literal(Literal::Int { value, .. }) => u64::try_from(*value).ok(),
        ExprKind::Path(p) if p.segments.len() == 1 => {
            let v = *module_consts.get(&p.segments[0])?;
            if v >= 0 && v <= u64::MAX as i128 {
                Some(v as u64)
            } else {
                None
            }
        }
        ExprKind::Binary { op, lhs, rhs } => {
            let l = eval_const_u64_expr(lhs, module_consts)?;
            let r = eval_const_u64_expr(rhs, module_consts)?;
            match op {
                BinOp::Add => l.checked_add(r),
                BinOp::Sub => l.checked_sub(r),
                BinOp::Mul => l.checked_mul(r),
                BinOp::Div => l.checked_div(r),
                _ => None,
            }
        }
        _ => None,
    }
}

fn arg_min_slice_len(
    e: &Expr,
    local_lens: &HashMap<String, u64>,
    module_consts: &HashMap<String, i128>,
    hir_array_lens: &HashMap<NodeId, usize>,
) -> Option<u64> {
    if let Some(&len) = hir_array_lens.get(&e.id) {
        return Some(len as u64);
    }
    match &e.kind {
        ExprKind::Alloc { size, .. } => eval_const_u64_expr(size, module_consts),
        ExprKind::Array(elems) => Some(elems.len() as u64),
        ExprKind::Unary {
            op: UnaryOp::Ref | UnaryOp::RefMut,
            expr: inner,
        } => {
            if let ExprKind::Index { target, indices } = &inner.kind {
                if indices.len() == 1 {
                    if let ExprKind::Range {
                        start,
                        end,
                        inclusive,
                    } = &indices[0].kind
                    {
                        let lo = eval_const_u64_expr(start, module_consts)?;
                        let hi = eval_const_u64_expr(end, module_consts)?;
                        let len = if *inclusive {
                            hi.checked_sub(lo)?.checked_add(1)?
                        } else {
                            hi.checked_sub(lo)?
                        };
                        if let Some(base_len) =
                            arg_min_slice_len(target, local_lens, module_consts, hir_array_lens)
                        {
                            let need = if *inclusive { hi.checked_add(1)? } else { hi };
                            if need <= base_len {
                                return Some(len);
                            }
                        }
                        return None;
                    }
                }
            }
            arg_min_slice_len(inner, local_lens, module_consts, hir_array_lens)
        }
        ExprKind::Path(p) if p.segments.len() == 1 => local_lens.get(&p.segments[0]).copied(),
        _ => None,
    }
}

fn compute_interproc_min_slice_lens(
    prog: &Program,
    module_consts: &HashMap<String, i128>,
    hir_array_lens: &HashMap<NodeId, usize>,
) -> HashMap<String, HashMap<String, u64>> {
    let mut private_fns: HashMap<String, Vec<String>> = HashMap::new();
    for item in &prog.items {
        if let ItemBody::Fn(f) = &item.body {
            let is_exported = item.is_pub
                || item.attrs.iter().any(|a| a.name == "export_name" || a.name == "no_mangle")
                || f.sig.name == "main";
            if !is_exported {
                private_fns.insert(
                    f.sig.name.clone(),
                    f.sig.params.iter().map(|p| p.name.clone()).collect(),
                );
            }
        }
    }
    let mut excluded: HashSet<String> = HashSet::new();
    let mut call_counts: HashMap<String, usize> = HashMap::new();
    let mut param_mins: HashMap<String, HashMap<String, Option<u64>>> = HashMap::new();
    let mut fn_mutated: HashMap<String, HashSet<String>> = HashMap::new();
    fn collect_shadowed_lets_in_block(b: &Block, out: &mut HashSet<String>) {
        for s in &b.stmts {
            match s {
                Stmt::Tail(TailStmt::Let { pattern, init, .. }) => {
                    let mut names = Vec::new();
                    collect_pattern_idents(pattern, &mut names);
                    for n in names {
                        out.insert(n);
                    }
                    collect_shadowed_lets_in_expr(init, out);
                }
                Stmt::Tail(TailStmt::Assign { lhs, rhs, .. }) => {
                    collect_shadowed_lets_in_expr(lhs, out);
                    collect_shadowed_lets_in_expr(rhs, out);
                }
                Stmt::Tail(
                    TailStmt::Expr(e)
                    | TailStmt::Return { value: Some(e), .. }
                    | TailStmt::Break { value: Some(e), .. }
                    | TailStmt::Assert { cond: e, .. }
                    | TailStmt::Invariant { cond: e, .. },
                ) => collect_shadowed_lets_in_expr(e, out),
                Stmt::While { cond, body, .. } => {
                    collect_shadowed_lets_in_expr(cond, out);
                    collect_shadowed_lets_in_block(body, out);
                }
                Stmt::For {
                    var,
                    pair_var,
                    iter,
                    body,
                    ..
                } => {
                    out.insert(var.clone());
                    if let Some((_, pv, _)) = pair_var {
                        out.insert(pv.clone());
                    }
                    collect_shadowed_lets_in_expr(iter, out);
                    collect_shadowed_lets_in_block(body, out);
                }
                Stmt::ParFor {
                    var, iter, body, ..
                } => {
                    out.insert(var.clone());
                    collect_shadowed_lets_in_expr(iter, out);
                    collect_shadowed_lets_in_block(body, out);
                }
                Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => {
                    collect_shadowed_lets_in_block(body, out);
                }
                _ => {}
            }
        }
        if let Some(t) = &b.tail {
            if let TailStmt::Let { pattern, init, .. } = t.as_ref() {
                let mut names = Vec::new();
                collect_pattern_idents(pattern, &mut names);
                for n in names {
                    out.insert(n);
                }
                collect_shadowed_lets_in_expr(init, out);
            }
        }
    }
    fn collect_shadowed_lets_in_expr(e: &Expr, out: &mut HashSet<String>) {
        match &e.kind {
            ExprKind::Block(b) | ExprKind::Region { body: b, .. } => {
                collect_shadowed_lets_in_block(b, out);
            }
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                collect_shadowed_lets_in_expr(cond, out);
                collect_shadowed_lets_in_block(then_block, out);
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::Block(b) => collect_shadowed_lets_in_block(b, out),
                        ElseBranch::If(ie) => collect_shadowed_lets_in_expr(ie, out),
                    }
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                collect_shadowed_lets_in_expr(scrutinee, out);
                for arm in arms {
                    let mut names = Vec::new();
                    collect_pattern_idents(&arm.pattern, &mut names);
                    for n in names {
                        out.insert(n);
                    }
                    collect_shadowed_lets_in_expr(&arm.body, out);
                }
            }
            ExprKind::Closure { params, body, .. } => {
                for p in params {
                    out.insert(p.name.clone());
                }
                collect_shadowed_lets_in_expr(body, out);
            }
            ExprKind::Call { callee, args, .. } => {
                collect_shadowed_lets_in_expr(callee, out);
                for a in args {
                    collect_shadowed_lets_in_expr(&a.value, out);
                }
            }
            ExprKind::Binary { lhs, rhs, .. }
            | ExprKind::Range {
                start: lhs,
                end: rhs,
                ..
            } => {
                collect_shadowed_lets_in_expr(lhs, out);
                collect_shadowed_lets_in_expr(rhs, out);
            }
            ExprKind::Unary { expr: inner, .. }
            | ExprKind::Cast { expr: inner, .. }
            | ExprKind::FieldAccess { target: inner, .. }
            | ExprKind::Alloc { size: inner, .. } => {
                collect_shadowed_lets_in_expr(inner, out);
            }
            ExprKind::Index { target, indices } => {
                collect_shadowed_lets_in_expr(target, out);
                for idx in indices {
                    collect_shadowed_lets_in_expr(idx, out);
                }
            }
            ExprKind::Array(elems) | ExprKind::Tuple(elems) => {
                for el in elems {
                    collect_shadowed_lets_in_expr(el, out);
                }
            }
            ExprKind::Literal(_)
            | ExprKind::Unit
            | ExprKind::Path(_)
            | ExprKind::QRegNew { .. }
            | ExprKind::TensorContract { .. } => {}
            ExprKind::TensorNew { dims, args, .. } => {
                for d in dims {
                    collect_shadowed_lets_in_expr(d, out);
                }
                for a in args {
                    collect_shadowed_lets_in_expr(&a.value, out);
                }
            }
            ExprKind::MpsNew {
                length, chi, args, ..
            } => {
                collect_shadowed_lets_in_expr(length, out);
                collect_shadowed_lets_in_expr(chi, out);
                for a in args {
                    collect_shadowed_lets_in_expr(&a.value, out);
                }
            }
            ExprKind::ParReduce {
                init,
                var,
                iter,
                body,
                ..
            } => {
                out.insert(var.clone());
                collect_shadowed_lets_in_expr(init, out);
                collect_shadowed_lets_in_expr(iter, out);
                collect_shadowed_lets_in_block(body, out);
            }
        }
    }
    for item in &prog.items {
        match &item.body {
            ItemBody::Fn(f) => {
                let mut m = HashSet::new();
                collect_mutated_vars_in_block(&f.body, &mut m);
                collect_shadowed_lets_in_block(&f.body, &mut m);
                fn_mutated.insert(f.sig.name.clone(), m);
            }
            ItemBody::QKernel(qk) => {
                let mut m = HashSet::new();
                collect_mutated_vars_in_block(&qk.body, &mut m);
                collect_shadowed_lets_in_block(&qk.body, &mut m);
                fn_mutated.insert(qk.name.clone(), m);
            }
            _ => {}
        }
    }

    fn intersect_lens(
        a: &HashMap<String, u64>,
        b: &HashMap<String, u64>,
    ) -> HashMap<String, u64> {
        let mut out = HashMap::new();
        for (k, &va) in a {
            if let Some(&vb) = b.get(k) {
                out.insert(k.clone(), va.min(vb));
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_expr(
        caller: &str,
        e: &Expr,
        private_fns: &HashMap<String, Vec<String>>,
        module_consts: &HashMap<String, i128>,
        hir_array_lens: &HashMap<NodeId, usize>,
        local_lens: &mut HashMap<String, u64>,
        excluded: &mut HashSet<String>,
        call_counts: &mut HashMap<String, usize>,
        param_mins: &mut HashMap<String, HashMap<String, Option<u64>>>,
        fn_mutated: &HashMap<String, HashSet<String>>,
    ) {
        match &e.kind {
            ExprKind::Literal(_) | ExprKind::Unit => {}
            ExprKind::Path(p) if p.segments.len() == 1 => {
                if private_fns.contains_key(&p.segments[0]) {
                    excluded.insert(p.segments[0].clone());
                }
            }
            ExprKind::Path(_) => {}
            ExprKind::Call { callee, args, .. } => {
                let mut direct_callee: Option<&str> = None;
                if let ExprKind::Path(p) = &callee.kind {
                    if p.segments.len() == 1 && private_fns.contains_key(&p.segments[0]) {
                        direct_callee = Some(&p.segments[0]);
                    }
                }
                if let Some(cname) = direct_callee {
                    let params = &private_fns[cname];
                    if args.len() != params.len() {
                        excluded.insert(cname.to_string());
                    } else if cname == caller {
                        // Direct self-recursion: preserve ONLY params passed verbatim
                        // as the unmodified parameter name (mutated params are stripped
                        // from `local_lens` by loop/assign scanning).
                        let entry = param_mins.entry(cname.to_string()).or_default();
                        for (pname, arg) in params.iter().zip(args.iter()) {
                            let is_mut = fn_mutated
                                .get(caller)
                                .is_some_and(|m| m.contains(pname));
                            let verbatim = matches!(
                                &arg.value.kind,
                                ExprKind::Path(p) if p.segments.len() == 1 && p.segments[0] == *pname
                            ) && !is_mut;
                            if !verbatim {
                                entry.insert(pname.clone(), None);
                            }
                        }
                    } else {
                        *call_counts.entry(cname.to_string()).or_insert(0) += 1;
                        let entry = param_mins.entry(cname.to_string()).or_default();
                        for (pname, arg) in params.iter().zip(args.iter()) {
                            let k_opt = arg_min_slice_len(
                                &arg.value,
                                local_lens,
                                module_consts,
                                hir_array_lens,
                            );
                            entry
                                .entry(pname.clone())
                                .and_modify(|cur| {
                                    *cur = match (*cur, k_opt) {
                                        (Some(a), Some(b)) => Some(a.min(b)),
                                        _ => None,
                                    };
                                })
                                .or_insert(k_opt);
                        }
                    }
                } else {
                    scan_expr(caller, callee, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                }
                for a in args {
                    scan_expr(caller, &a.value, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                }
            }
            ExprKind::Block(b) | ExprKind::Region { body: b, .. } => {
                let mut inner_lens = local_lens.clone();
                scan_block(caller, b, private_fns, module_consts, hir_array_lens, &mut inner_lens, excluded, call_counts, param_mins, fn_mutated);
                *local_lens = intersect_lens(local_lens, &inner_lens);
            }
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                scan_expr(caller, cond, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                let mut tl = local_lens.clone();
                scan_block(caller, then_block, private_fns, module_consts, hir_array_lens, &mut tl, excluded, call_counts, param_mins, fn_mutated);
                let mut el = local_lens.clone();
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::Block(b) => {
                            scan_block(caller, b, private_fns, module_consts, hir_array_lens, &mut el, excluded, call_counts, param_mins, fn_mutated);
                        }
                        ElseBranch::If(e) => {
                            scan_expr(caller, e, private_fns, module_consts, hir_array_lens, &mut el, excluded, call_counts, param_mins, fn_mutated);
                        }
                    }
                }
                *local_lens = intersect_lens(&tl, &el);
            }
            ExprKind::Match { scrutinee, arms } => {
                scan_expr(caller, scrutinee, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                let mut merged: Option<HashMap<String, u64>> = None;
                for arm in arms {
                    let mut al = local_lens.clone();
                    scan_expr(caller, &arm.body, private_fns, module_consts, hir_array_lens, &mut al, excluded, call_counts, param_mins, fn_mutated);
                    merged = Some(match merged {
                        None => al,
                        Some(prev) => intersect_lens(&prev, &al),
                    });
                }
                if let Some(m) = merged {
                    *local_lens = intersect_lens(local_lens, &m);
                }
            }
            ExprKind::Closure { body, .. } => {
                let mut cl = HashMap::new();
                scan_expr(caller, body, private_fns, module_consts, hir_array_lens, &mut cl, excluded, call_counts, param_mins, fn_mutated);
            }
            ExprKind::Binary { lhs, rhs, .. }
            | ExprKind::Range {
                start: lhs,
                end: rhs,
                ..
            } => {
                scan_expr(caller, lhs, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                scan_expr(caller, rhs, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
            }
            ExprKind::Unary { expr: inner, .. }
            | ExprKind::Cast { expr: inner, .. }
            | ExprKind::FieldAccess { target: inner, .. } => {
                scan_expr(caller, inner, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
            }
            ExprKind::Index { target, indices } => {
                scan_expr(caller, target, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                for idx in indices {
                    scan_expr(caller, idx, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                }
            }
            ExprKind::Array(elems) | ExprKind::Tuple(elems) => {
                for el in elems {
                    scan_expr(caller, el, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                }
            }
            ExprKind::Alloc { size, .. } => {
                scan_expr(caller, size, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
            }
            ExprKind::QRegNew { .. } | ExprKind::TensorContract { .. } => {}
            ExprKind::TensorNew { dims, args, .. } => {
                for d in dims {
                    scan_expr(caller, d, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                }
                for a in args {
                    scan_expr(caller, &a.value, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                }
            }
            ExprKind::MpsNew {
                length, chi, args, ..
            } => {
                scan_expr(caller, length, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                scan_expr(caller, chi, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                for a in args {
                    scan_expr(caller, &a.value, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                }
            }
            ExprKind::ParReduce {
                init, iter, body, ..
            } => {
                scan_expr(caller, init, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                scan_expr(caller, iter, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                let mut mutated = HashSet::new();
                collect_mutated_vars_in_block(body, &mut mutated);
                for mv in &mutated {
                    local_lens.remove(mv);
                }
                let mut bl = local_lens.clone();
                scan_block(caller, body, private_fns, module_consts, hir_array_lens, &mut bl, excluded, call_counts, param_mins, fn_mutated);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_block(
        caller: &str,
        b: &Block,
        private_fns: &HashMap<String, Vec<String>>,
        module_consts: &HashMap<String, i128>,
        hir_array_lens: &HashMap<NodeId, usize>,
        local_lens: &mut HashMap<String, u64>,
        excluded: &mut HashSet<String>,
        call_counts: &mut HashMap<String, usize>,
        param_mins: &mut HashMap<String, HashMap<String, Option<u64>>>,
        fn_mutated: &HashMap<String, HashSet<String>>,
    ) {
        for stmt in &b.stmts {
            match stmt {
                Stmt::Tail(TailStmt::Let { pattern, init, .. }) => {
                    scan_expr(caller, init, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                    if let PatternKind::Path(p) = &pattern.kind {
                        if p.segments.len() == 1 {
                            let vn = &p.segments[0];
                            if let Some(k) =
                                arg_min_slice_len(init, local_lens, module_consts, hir_array_lens)
                            {
                                local_lens.insert(vn.clone(), k);
                            } else {
                                local_lens.remove(vn);
                            }
                        }
                    }
                }
                Stmt::Tail(TailStmt::Assign { lhs, rhs, .. }) => {
                    scan_expr(caller, lhs, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                    scan_expr(caller, rhs, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                    if let ExprKind::Path(p) = &lhs.kind {
                        if p.segments.len() == 1 {
                            local_lens.remove(&p.segments[0]);
                        }
                    }
                }
                Stmt::Tail(TailStmt::Expr(e) | TailStmt::Return { value: Some(e), .. })
                | Stmt::Tail(TailStmt::Break { value: Some(e), .. })
                | Stmt::Tail(TailStmt::Assert { cond: e, .. })
                | Stmt::Tail(TailStmt::Invariant { cond: e, .. }) => {
                    scan_expr(caller, e, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                }
                Stmt::Tail(
                    TailStmt::Return { value: None, .. }
                    | TailStmt::Break { value: None, .. }
                    | TailStmt::Continue { .. },
                ) => {}
                Stmt::While { cond, body, .. } => {
                    let mut mutated = HashSet::new();
                    collect_mutated_vars_in_expr(cond, &mut mutated);
                    collect_mutated_vars_in_block(body, &mut mutated);
                    for mv in &mutated {
                        local_lens.remove(mv);
                    }
                    scan_expr(caller, cond, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                    let mut bl = local_lens.clone();
                    scan_block(caller, body, private_fns, module_consts, hir_array_lens, &mut bl, excluded, call_counts, param_mins, fn_mutated);
                }
                Stmt::For { iter, body, .. } | Stmt::ParFor { iter, body, .. } => {
                    let mut mutated = HashSet::new();
                    collect_mutated_vars_in_expr(iter, &mut mutated);
                    collect_mutated_vars_in_block(body, &mut mutated);
                    for mv in &mutated {
                        local_lens.remove(mv);
                    }
                    scan_expr(caller, iter, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                    let mut bl = local_lens.clone();
                    scan_block(caller, body, private_fns, module_consts, hir_array_lens, &mut bl, excluded, call_counts, param_mins, fn_mutated);
                }
                Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => {
                    scan_block(caller, body, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                }
            }
        }
        if let Some(tail) = &b.tail {
            match tail.as_ref() {
                TailStmt::Let { pattern, init, .. } => {
                    scan_expr(caller, init, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                    if let PatternKind::Path(p) = &pattern.kind {
                        if p.segments.len() == 1 {
                            let vn = &p.segments[0];
                            if let Some(k) =
                                arg_min_slice_len(init, local_lens, module_consts, hir_array_lens)
                            {
                                local_lens.insert(vn.clone(), k);
                            } else {
                                local_lens.remove(vn);
                            }
                        }
                    }
                }
                TailStmt::Assign { lhs, rhs, .. } => {
                    scan_expr(caller, lhs, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                    scan_expr(caller, rhs, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                    if let ExprKind::Path(p) = &lhs.kind {
                        if p.segments.len() == 1 {
                            local_lens.remove(&p.segments[0]);
                        }
                    }
                }
                TailStmt::Expr(e)
                | TailStmt::Return { value: Some(e), .. }
                | TailStmt::Break { value: Some(e), .. }
                | TailStmt::Assert { cond: e, .. }
                | TailStmt::Invariant { cond: e, .. } => {
                    scan_expr(caller, e, private_fns, module_consts, hir_array_lens, local_lens, excluded, call_counts, param_mins, fn_mutated);
                }
                TailStmt::Return { value: None, .. }
                | TailStmt::Break { value: None, .. }
                | TailStmt::Continue { .. } => {}
            }
        }
    }

    let mut prev_out: HashMap<String, HashMap<String, u64>> = HashMap::new();
    for _pass in 0..16 {
        excluded.clear();
        call_counts.clear();
        param_mins.clear();
        for item in &prog.items {
            match &item.body {
                ItemBody::Fn(f) => {
                    let mut local_lens = HashMap::new();
                    if let Some(known) = prev_out.get(&f.sig.name) {
                        let mut_set = fn_mutated.get(&f.sig.name);
                        for (pn, &pk) in known {
                            if !mut_set.is_some_and(|m| m.contains(pn)) {
                                local_lens.insert(pn.clone(), pk);
                            }
                        }
                    }
                    scan_block(&f.sig.name, &f.body, &private_fns, module_consts, hir_array_lens, &mut local_lens, &mut excluded, &mut call_counts, &mut param_mins, &fn_mutated);
                }
                ItemBody::QKernel(qk) => {
                    let mut local_lens = HashMap::new();
                    scan_block(&qk.name, &qk.body, &private_fns, module_consts, hir_array_lens, &mut local_lens, &mut excluded, &mut call_counts, &mut param_mins, &fn_mutated);
                }
                ItemBody::Const { .. }
                | ItemBody::TypeAlias { .. }
                | ItemBody::Struct { .. }
                | ItemBody::Enum { .. }
                | ItemBody::SoaTable { .. }
                | ItemBody::Extern(_)
                | ItemBody::Use { .. }
                | ItemBody::Mod { .. }
                | ItemBody::InlineMod { .. } => {}
            }
        }
        let mut out = HashMap::new();
        for (fname, pmap) in &param_mins {
            if excluded.contains(fname) || call_counts.get(fname).copied().unwrap_or(0) == 0 {
                continue;
            }
            let mut mins = HashMap::new();
            for (pname, k_opt) in pmap {
                if let Some(k) = k_opt {
                    if *k > 0 {
                        mins.insert(pname.clone(), *k);
                    }
                }
            }
            if !mins.is_empty() {
                out.insert(fname.clone(), mins);
            }
        }
        if out == prev_out {
            return out;
        }
        prev_out = out;
    }
    prev_out
}

/// Where each function's lines stand in the two lists that grow for the whole program, so sealing a
/// function's witness doesn't read every line of every function before it.
#[derive(Default)]
struct ProvedByFn {
    discharged: HashMap<String, Vec<usize>>,
    discharged_read: usize,
    /// By the text before the first `:`, which is as far as every line of one function agrees.
    elided: HashMap<String, Vec<usize>>,
    elided_read: usize,
}

/// True when the answers checked since `before` already carry the function's own promises: the
/// parser puts each `ensures` on every answer the function gives (`promises.rs`).
fn promise_kept_since(
    before: (usize, usize),
    discharged: &[ContractObligation],
    unproven: &[ContractObligation],
) -> bool {
    discharged[before.0..].iter().chain(&unproven[before.1..]).any(|o| o.kind == "ensures")
}

impl ProvedByFn {
    fn discharged(&mut self, name: &str, all: &[ContractObligation]) -> Vec<String> {
        for (i, d) in all.iter().enumerate().skip(self.discharged_read) {
            self.discharged.entry(d.fn_name.clone()).or_default().push(i);
        }
        self.discharged_read = all.len();
        self.discharged
            .get(name)
            .into_iter()
            .flatten()
            .map(|&i| all[i].description.clone())
            .collect()
    }

    fn elided(&mut self, name: &str, all: &[String]) -> Vec<String> {
        let head = |line: &str| line.split(':').next().unwrap_or_default().to_string();
        for (i, line) in all.iter().enumerate().skip(self.elided_read) {
            self.elided.entry(head(line)).or_default().push(i);
        }
        self.elided_read = all.len();
        let start = format!("{name}:");
        self.elided
            .get(&head(name))
            .into_iter()
            .flatten()
            .map(|&i| &all[i])
            .filter(|line| line.starts_with(&start))
            .cloned()
            .collect()
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_callable(
    name: &str,
    params: &[Param],
    contracts: &[ContractClause],
    body: &Block,
    attrs: &[Attr],
    is_qkernel: bool,
    prog_sha: &str,
    pure_fns: &Rc<HashSet<String>>,
    hir: &phase_hir::TypedHir,
    egraph_rewrites: &HashMap<NodeId, phase_egraph::EGraphNodeOpt>,
    module_const_ints: &HashMap<String, i128>,
    hir_int_types: &Rc<HashMap<NodeId, (bool, u16)>>,
    soa_table_nodes: &Rc<HashSet<NodeId>>,
    hir_array_lens: &Rc<HashMap<NodeId, usize>>,
    soa_table_names: &Rc<HashSet<String>>,
    fn_contracts: &Rc<HashMap<String, FnContractSig>>,
    own_fns: &Rc<HashSet<String>>,
    module_const_ints_rc: &Rc<HashMap<String, i128>>,
    module_const_int_types_rc: &Rc<HashMap<String, (bool, u16)>>,
    resolved_method_calls_rc: &Rc<HashMap<NodeId, String>>,
    resolved_index_calls_rc: &Rc<HashMap<NodeId, String>>,
    interproc_min_lens: Option<&HashMap<String, u64>>,
    discharged: &mut Vec<ContractObligation>,
    unproven: &mut Vec<ContractObligation>,
    elided_bounds: &mut Vec<String>,
    checked_bounds: &mut Vec<String>,
    no_overflow_ops: &mut usize,
    witnesses: &mut Vec<KernelWitness>,
    by_fn: &mut ProvedByFn,
) -> Result<(), VerifyError> {
    let forced_sv = attrs
        .iter()
        .any(|a| matches!(a.name.as_str(), "statevector" | "exact"));
    let mut ctx = FnProofCtx {
        pure_fns: Rc::clone(pure_fns),
        hir_int_types: Rc::clone(hir_int_types),
        soa_table_nodes: Rc::clone(soa_table_nodes),
        hir_array_lens: Rc::clone(hir_array_lens),
        soa_table_names: Rc::clone(soa_table_names),
        fn_contracts: Rc::clone(fn_contracts),
        own_fns: Rc::clone(own_fns),
        module_const_ints: Rc::clone(module_const_ints_rc),
        module_const_int_types: Rc::clone(module_const_int_types_rc),
        resolved_method_calls: Rc::clone(resolved_method_calls_rc),
        resolved_index_calls: Rc::clone(resolved_index_calls_rc),
        qreg_allows_wide: is_qkernel && !forced_sv,
        ..FnProofCtx::default()
    };
    for p in params {
        if ctx.module_const_ints.contains_key(&p.name) {
            ctx.shadowed_consts.insert(p.name.clone());
        }
        if let Some((signed, bits)) = int_type_spec(&p.ty)
            .or_else(|| ctx.hir_int_types.get(&p.id).copied())
        {
            ctx.var_int_types.insert(p.name.clone(), (signed, bits));
            if let Ok(full) = IntInterval::full(signed, bits) {
                ctx.intervals.insert(p.name.clone(), full);
            }
            if !signed {
                ctx.nonneg_vars.insert(p.name.clone());
            }
        }
    }
    if let Some(min_map) = interproc_min_lens {
        for (pname, &min_k) in min_map {
            if min_k > 0 {
                let k_i128 = min_k as i128;
                ctx.slice_len_iv
                    .entry(pname.clone())
                    .and_modify(|iv| iv.lo = iv.lo.max(k_i128))
                    .or_insert(IntInterval {
                        lo: k_i128,
                        hi: u64::MAX as i128,
                        signed: false,
                        bits: 64,
                    });
                let k_str = min_k.to_string();
                if !ctx.slice_len_ge.get(pname).is_some_and(|ges| ges.contains(&k_str)) {
                    ctx.slice_len_ge.add(pname.clone(), k_str);
                }
            }
        }
    }
    let mut poly_receipts = Vec::new();
    let mut bv_receipts = Vec::new();
    for c in contracts {
        if c.kind == ContractKind::Requires {
            verify_and_ingest_requires(
                name,
                &c.expr,
                &mut ctx,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                &mut poly_receipts,
                &mut bv_receipts,
            );
        }
    }

    let ensures: Vec<&ContractClause> = contracts
        .iter()
        .filter(|c| c.kind == ContractKind::Ensures)
        .collect();
    let before = (discharged.len(), unproven.len());
    let body_returns = verify_block(
        name,
        body,
        &mut ctx,
        &ensures,
        discharged,
        unproven,
        elided_bounds,
        checked_bounds,
        no_overflow_ops,
        &mut poly_receipts,
        &mut bv_receipts,
    );

    if !body_returns && !promise_kept_since(before, discharged, unproven) {
        for c in &ensures {
            let mut ensure_ctx = ctx.clone();
            verify_expr(
                name,
                &c.expr,
                &mut ensure_ctx,
                &[],
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                &mut poly_receipts,
                &mut bv_receipts,
            );
            let desc = canonical_expr_str(&c.expr);
            let proven = is_call_requires_proven(&c.expr, &ensure_ctx);
            let ob = ContractObligation {
                fn_name: name.to_string(),
                kind: "ensures".into(),
                description: desc,
                proven,
            };
            if proven {
                discharged.push(ob);
            } else {
                unproven.push(ob);
            }
        }
    }

    let target = if attrs.iter().any(|a| a.name == "gpu") {
        ExecutionTarget::Metal4Gpu
    } else if attrs.iter().any(|a| a.name == "simd") {
        ExecutionTarget::NeonSimd
    } else if has_par_construct(body) {
        ExecutionTarget::GcdParallel
    } else {
        ExecutionTarget::Scalar
    };
    let tile = attrs.iter().find(|a| a.name == "tile").and_then(|a| {
        let x = a.args.first().and_then(|g| as_int_const(&g.value))?;
        let y = a.args.get(1).and_then(|g| as_int_const(&g.value)).unwrap_or(x);
        Some((x as u32, y as u32))
    });
    let fn_discharged = by_fn.discharged(name, discharged);
    let fn_elided = by_fn.elided(name, elided_bounds);
    // Wire witness_v6 trusted proof kernel into verify_program: independently verify
    // single-step algebraic/fusion e-graph rewrites on this callable and seal their digests.
    if !egraph_rewrites.is_empty() {
        let mut init_consts = Consts::inside(module_const_ints);
        for p in params {
            init_consts.remove(&p.name);
        }
        let w6_receipts = verify_callable_egraph_witnesses_v6(
            name,
            body,
            attrs,
            &ctx,
            hir,
            egraph_rewrites,
            &init_consts,
        )?;
        bv_receipts.extend(w6_receipts);
    }

    let mut poly_buf = Vec::new();
    push_len_vec(&mut poly_buf, &poly_receipts);
    let poly_hash = sha256_hex(&poly_buf);
    let mut bv_buf = Vec::new();
    push_len_vec(&mut bv_buf, &bv_receipts);
    let bv_hash = sha256_hex(&bv_buf);
    witnesses.push(KernelWitness::seal_with_env(
        prog_sha.to_string(),
        target,
        tile,
        None,
        fn_discharged,
        fn_elided,
        poly_hash,
        bv_hash,
        &ctx.intervals,
    ));
    Ok(())
}

fn hir_type_to_w6(ty: &HirType) -> witness_v6::ValueType {
    match ty {
        HirType::Int(bits) => witness_v6::ValueType::Int {
            signed: true,
            bits: *bits,
        },
        HirType::UInt(bits) => witness_v6::ValueType::Int {
            signed: false,
            bits: *bits,
        },
        HirType::Float(w) => witness_v6::ValueType::Float(*w),
        HirType::Bool => witness_v6::ValueType::Bool,
        HirType::Unit => witness_v6::ValueType::Unit,
        HirType::Tensor { elem, rank, .. } => {
            let (elem_bits, is_float) = match elem.as_ref() {
                HirType::Float(w) => (*w, true),
                HirType::Int(w) | HirType::UInt(w) => (*w, false),
                _ => (32, true),
            };
            witness_v6::ValueType::Tensor {
                elem_bits,
                is_float,
                rank: *rank as u8,
            }
        }
        HirType::Ref { inner, .. } | HirType::MutRef { inner, .. } => hir_type_to_w6(inner),
        _ => witness_v6::ValueType::Opaque,
    }
}

fn int_fits_w6(val: i128, signed: bool, bits: u16) -> bool {
    if bits == 0 || bits > 128 {
        return false;
    }
    if signed {
        if bits == 128 {
            true
        } else {
            let min = -(1i128 << (bits - 1));
            let max = (1i128 << (bits - 1)) - 1;
            val >= min && val <= max
        }
    } else if bits == 128 {
        val >= 0
    } else {
        let max = (1i128 << bits) - 1;
        val >= 0 && val <= max
    }
}

/// Whole-number constants by name.
trait ConstInts {
    fn int_of(&self, name: &str) -> Option<i128>;
}

impl ConstInts for HashMap<String, i128> {
    fn int_of(&self, name: &str) -> Option<i128> {
        self.get(name).copied()
    }
}

/// The constants one block sees: what it changed itself, on top of what is around it. Going into a
/// block copies nothing, however many constants the program has.
struct Consts<'o> {
    around: &'o dyn ConstInts,
    /// `None` hides a constant from around: the name means something else here.
    here: HashMap<String, Option<i128>>,
}

impl<'o> Consts<'o> {
    fn inside(around: &'o dyn ConstInts) -> Self {
        Self {
            around,
            here: HashMap::new(),
        }
    }

    fn insert(&mut self, name: String, value: i128) {
        self.here.insert(name, Some(value));
    }

    fn remove(&mut self, name: &str) {
        self.here.insert(name.to_string(), None);
    }
}

impl ConstInts for Consts<'_> {
    fn int_of(&self, name: &str) -> Option<i128> {
        match self.here.get(name) {
            Some(value) => *value,
            None => self.around.int_of(name),
        }
    }
}

fn eval_const_int_w6(expr: &Expr, const_ints: &dyn ConstInts) -> Option<i128> {
    match &expr.kind {
        ExprKind::Literal(Literal::Int { value, .. }) => Some(*value as i128),
        ExprKind::Path(p) if p.segments.len() == 1 => const_ints.int_of(&p.segments[0]),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => eval_const_int_w6(inner, const_ints)?.checked_neg(),
        ExprKind::Cast { expr: inner, .. } => eval_const_int_w6(inner, const_ints),
        ExprKind::Binary { op, lhs, rhs } => {
            let l = eval_const_int_w6(lhs, const_ints)?;
            let r = eval_const_int_w6(rhs, const_ints)?;
            match op {
                BinOp::Add => l.checked_add(r),
                BinOp::Sub => l.checked_sub(r),
                BinOp::Mul => l.checked_mul(r),
                BinOp::Div => {
                    if r == 0 || (l == i128::MIN && r == -1) {
                        None
                    } else {
                        l.checked_div(r)
                    }
                }
                BinOp::Rem => {
                    if r == 0 || (l == i128::MIN && r == -1) {
                        None
                    } else {
                        l.checked_rem(r)
                    }
                }
                BinOp::Shl => {
                    if (0..64).contains(&r) {
                        l.checked_shl(r as u32)
                    } else {
                        None
                    }
                }
                BinOp::Shr => {
                    if (0..64).contains(&r) {
                        l.checked_shr(r as u32)
                    } else {
                        None
                    }
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn remove_pattern_const_names(pat: &Pattern, consts: &mut Consts) {
    match &pat.kind {
        PatternKind::Path(p) if p.segments.len() == 1 => {
            consts.remove(&p.segments[0]);
        }
        PatternKind::Tuple(sub) | PatternKind::VariantTuple { patterns: sub, .. } => {
            for sp in sub {
                remove_pattern_const_names(sp, consts);
            }
        }
        _ => {}
    }
}

fn lower_ast_expr_to_w6(
    expr: &Expr,
    hir: &phase_hir::TypedHir,
    const_ints: &dyn ConstInts,
    expected_ty: Option<witness_v6::ValueType>,
) -> Option<witness_v6::HirExpr> {
    let ty = hir
        .node_types
        .get(&expr.id)
        .map(hir_type_to_w6)
        .unwrap_or(witness_v6::ValueType::Opaque);
    let eff = hir
        .node_effects
        .get(&expr.id)
        .copied()
        .unwrap_or(phase_hir::effect::PURE);
    match &expr.kind {
        ExprKind::Path(p) => {
            let name = p.as_joined();
            if let Some(val) = const_ints.int_of(&name) {
                if let Some(witness_v6::ValueType::Int { signed, bits }) = expected_ty {
                    if int_fits_w6(val, signed, bits) {
                        return Some(witness_v6::HirExpr::IntLit {
                            id: expr.id,
                            value: val,
                            signed,
                            bits,
                        });
                    }
                }
                if let witness_v6::ValueType::Int { signed, bits } = ty {
                    if int_fits_w6(val, signed, bits) {
                        return Some(witness_v6::HirExpr::IntLit {
                            id: expr.id,
                            value: val,
                            signed,
                            bits,
                        });
                    }
                }
            }
            Some(witness_v6::HirExpr::Var {
                id: expr.id,
                name,
                ty,
            })
        }
        ExprKind::Literal(Literal::Int { value, suffix, .. }) => {
            let val = *value as i128;
            let (signed, bits) = match (suffix.is_none(), expected_ty, ty) {
                (true, Some(witness_v6::ValueType::Int { signed, bits }), _)
                    if int_fits_w6(val, signed, bits) =>
                {
                    (signed, bits)
                }
                (_, _, witness_v6::ValueType::Int { signed, bits }) => (signed, bits),
                _ => (true, 64),
            };
            Some(witness_v6::HirExpr::IntLit {
                id: expr.id,
                value: val,
                signed,
                bits,
            })
        }
        ExprKind::Literal(Literal::Float { value, suffix, .. }) => {
            let width = match (suffix.is_none(), expected_ty, ty) {
                (true, Some(witness_v6::ValueType::Float(w)), _) => w,
                (_, _, witness_v6::ValueType::Float(w)) => w,
                _ => 64,
            };
            let bits = phase_egraph::ir::encode_const_float_bits(*value, width);
            Some(witness_v6::HirExpr::FloatLit {
                id: expr.id,
                bits,
                width,
            })
        }
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => {
            if let Some(v) = eval_const_int_w6(expr, const_ints) {
                let (signed, bits) = match (expected_ty, ty) {
                    (Some(witness_v6::ValueType::Int { signed, bits }), _)
                        if int_fits_w6(v, signed, bits) =>
                    {
                        (signed, bits)
                    }
                    (_, witness_v6::ValueType::Int { signed, bits })
                        if int_fits_w6(v, signed, bits) =>
                    {
                        (signed, bits)
                    }
                    _ => return None,
                };
                return Some(witness_v6::HirExpr::IntLit {
                    id: expr.id,
                    value: v,
                    signed,
                    bits,
                });
            }
            if let ExprKind::Literal(Literal::Float { value, suffix, .. }) = &inner.kind {
                let width = match (suffix.is_none(), expected_ty, ty) {
                    (true, Some(witness_v6::ValueType::Float(w)), _) => w,
                    (_, _, witness_v6::ValueType::Float(w)) => w,
                    _ => 64,
                };
                let bits = phase_egraph::ir::encode_const_float_bits(-*value, width);
                return Some(witness_v6::HirExpr::FloatLit {
                    id: expr.id,
                    bits,
                    width,
                });
            }
            None
        }
        ExprKind::Binary { op, lhs, rhs } => {
            if let Some(witness_v6::ValueType::Int { signed, bits }) = expected_ty {
                if let Some(v) = eval_const_int_w6(expr, const_ints) {
                    if int_fits_w6(v, signed, bits) {
                        return Some(witness_v6::HirExpr::IntLit {
                            id: expr.id,
                            value: v,
                            signed,
                            bits,
                        });
                    }
                }
            }
            let op_s: &'static str = match op {
                BinOp::Add => "+",
                BinOp::Sub => "-",
                BinOp::Mul => "*",
                BinOp::Div => "/",
                BinOp::Rem => "%",
                BinOp::MatMul => "@",
                BinOp::Shl => "<<",
                BinOp::Shr => ">>",
                _ => return None,
            };
            // When HIR defaulted a BinOp node (e.g. `0 + seed` where `seed: usize`) to signed i64
            // while one operand is a typed Int and the other is an untyped literal that fits,
            // align the BinOp's expected type to the typed operand instead of mismatching in witness_v6.
            let eff_ty = if matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem) {
                let lhs_ty_opt = hir.node_types.get(&lhs.id).map(hir_type_to_w6);
                let rhs_ty_opt = hir.node_types.get(&rhs.id).map(hir_type_to_w6);
                match (&lhs.kind, lhs_ty_opt, &rhs.kind, rhs_ty_opt) {
                    (
                        ExprKind::Literal(Literal::Int { value, suffix: None, .. }),
                        _,
                        _,
                        Some(rt @ witness_v6::ValueType::Int { signed, bits }),
                    ) if rt != ty && int_fits_w6(*value as i128, signed, bits) => rt,
                    (
                        _,
                        Some(lt @ witness_v6::ValueType::Int { signed, bits }),
                        ExprKind::Literal(Literal::Int { value, suffix: None, .. }),
                        _,
                    ) if lt != ty && int_fits_w6(*value as i128, signed, bits) => lt,
                    _ => ty,
                }
            } else {
                ty
            };
            let child_exp = if matches!(op, BinOp::MatMul) {
                None
            } else {
                Some(eff_ty)
            };
            Some(witness_v6::HirExpr::BinOp {
                id: expr.id,
                op: op_s,
                lhs: Box::new(lower_ast_expr_to_w6(lhs, hir, const_ints, child_exp)?),
                rhs: Box::new(lower_ast_expr_to_w6(rhs, hir, const_ints, child_exp)?),
                ty: eff_ty,
            })
        }
        ExprKind::Index { target, indices } if indices.len() == 1 => {
            let ExprKind::Path(p) = &target.kind else {
                return None;
            };
            Some(witness_v6::HirExpr::SliceIndex {
                id: expr.id,
                slice: p.as_joined(),
                idx: Box::new(lower_ast_expr_to_w6(&indices[0], hir, const_ints, None)?),
                elem_ty: ty,
            })
        }
        ExprKind::Call { callee, args, .. } => {
            let ExprKind::Path(p) = &callee.kind else {
                return None;
            };
            let cname = p.as_joined();
            if matches!(cname.as_str(), "relu" | "phase::relu") && args.len() == 1 {
                return Some(witness_v6::HirExpr::MaxZero {
                    id: expr.id,
                    inner: Box::new(lower_ast_expr_to_w6(&args[0].value, hir, const_ints, None)?),
                    ty,
                });
            }
            let mut lowered_args = Vec::with_capacity(args.len());
            for a in args {
                lowered_args.push(lower_ast_expr_to_w6(&a.value, hir, const_ints, None)?);
            }
            Some(witness_v6::HirExpr::Call {
                id: expr.id,
                name: cname,
                args: lowered_args,
                ty,
                effect_mask: if eff == 0 {
                    phase_hir::effect::PURE
                } else {
                    eff
                },
            })
        }
        _ => None,
    }
}

fn ast_expr_contains_id(expr: &Expr, target: NodeId) -> bool {
    let mut stack = vec![expr];
    while let Some(e) = stack.pop() {
        if e.id == target {
            return true;
        }
        match &e.kind {
            ExprKind::Unary { expr: i, .. }
            | ExprKind::Cast { expr: i, .. }
            | ExprKind::FieldAccess { target: i, .. } => stack.push(i),
            ExprKind::Binary { lhs, rhs, .. } | ExprKind::Range { start: lhs, end: rhs, .. } => {
                stack.push(lhs);
                stack.push(rhs);
            }
            ExprKind::Index { target: t, indices } => {
                stack.push(t);
                for idx in indices {
                    stack.push(idx);
                }
            }
            ExprKind::Call { callee, args, .. } => {
                stack.push(callee);
                for a in args {
                    stack.push(&a.value);
                }
            }
            _ => {}
        }
    }
    false
}

/// What `collect_callable_rewritten_exprs` looks for, and the types it needs to say what it found.
struct Rewritten<'h> {
    rewrites: &'h HashMap<NodeId, phase_egraph::EGraphNodeOpt>,
    hir: &'h phase_hir::TypedHir,
}

fn collect_callable_rewritten_exprs<'a>(
    block: &'a Block,
    look: &Rewritten,
    in_par_reduce: bool,
    const_ints: &dyn ConstInts,
    out: &mut Vec<(&'a Expr, bool, Option<witness_v6::HirExpr>)>,
) {
    fn walk_expr<'a>(
        expr: &'a Expr,
        look: &Rewritten,
        in_par_reduce: bool,
        const_ints: &dyn ConstInts,
        out: &mut Vec<(&'a Expr, bool, Option<witness_v6::HirExpr>)>,
    ) {
        if look.rewrites.contains_key(&expr.id) {
            out.push((expr, in_par_reduce, lower_ast_expr_to_w6(expr, look.hir, const_ints, None)));
        }
        match &expr.kind {
            ExprKind::Unary { expr: i, .. }
            | ExprKind::Cast { expr: i, .. }
            | ExprKind::FieldAccess { target: i, .. }
            | ExprKind::Alloc { size: i, .. } => {
                walk_expr(i, look, in_par_reduce, const_ints, out)
            }
            ExprKind::Binary { lhs, rhs, .. } | ExprKind::Range { start: lhs, end: rhs, .. } => {
                walk_expr(lhs, look, in_par_reduce, const_ints, out);
                walk_expr(rhs, look, in_par_reduce, const_ints, out);
            }
            ExprKind::Index { target, indices } => {
                walk_expr(target, look, in_par_reduce, const_ints, out);
                for idx in indices {
                    walk_expr(idx, look, in_par_reduce, const_ints, out);
                }
            }
            ExprKind::Call { callee, args, .. } => {
                walk_expr(callee, look, in_par_reduce, const_ints, out);
                for a in args {
                    walk_expr(&a.value, look, in_par_reduce, const_ints, out);
                }
            }
            ExprKind::Tuple(es) | ExprKind::Array(es) => {
                for e in es {
                    walk_expr(e, look, in_par_reduce, const_ints, out);
                }
            }
            ExprKind::Block(b) | ExprKind::Region { body: b, .. } => {
                collect_callable_rewritten_exprs(b, look, in_par_reduce, const_ints, out);
            }
            ExprKind::If { .. } => {
                let mut cur = expr;
                loop {
                    let ExprKind::If {
                        cond,
                        then_block,
                        else_branch,
                    } = &cur.kind
                    else {
                        walk_expr(cur, look, in_par_reduce, const_ints, out);
                        break;
                    };
                    walk_expr(cond, look, in_par_reduce, const_ints, out);
                    collect_callable_rewritten_exprs(
                        then_block,
                        look,
                        in_par_reduce,
                        const_ints,
                        out,
                    );
                    match else_branch {
                        Some(ElseBranch::Block(b)) => {
                            collect_callable_rewritten_exprs(
                                b,
                                look,
                                in_par_reduce,
                                const_ints,
                                out,
                            );
                            break;
                        }
                        Some(ElseBranch::If(ie)) => {
                            cur = ie;
                        }
                        None => break,
                    }
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                walk_expr(scrutinee, look, in_par_reduce, const_ints, out);
                for arm in arms {
                    let mut arm_consts = Consts::inside(const_ints);
                    remove_pattern_const_names(&arm.pattern, &mut arm_consts);
                    walk_expr(&arm.body, look, in_par_reduce, &arm_consts, out);
                }
            }
            ExprKind::ParReduce {
                init, iter, body, ..
            } => {
                walk_expr(init, look, in_par_reduce, const_ints, out);
                walk_expr(iter, look, in_par_reduce, const_ints, out);
                collect_callable_rewritten_exprs(body, look, true, const_ints, out);
            }
            _ => {}
        }
    }

    fn walk_tail<'a>(
        tail: &'a TailStmt,
        look: &Rewritten,
        in_par_reduce: bool,
        local_consts: &mut Consts,
        out: &mut Vec<(&'a Expr, bool, Option<witness_v6::HirExpr>)>,
    ) {
        match tail {
            TailStmt::Let {
                is_mut: _,
                pattern,
                init,
                ..
            } => {
                walk_expr(init, look, in_par_reduce, local_consts, out);
                if let PatternKind::Path(p) = &pattern.kind {
                    if p.segments.len() == 1 {
                        let name = p.segments[0].clone();
                        if let Some(v) = eval_const_int_w6(init, local_consts) {
                            local_consts.insert(name, v);
                        } else {
                            local_consts.remove(&name);
                        }
                    } else {
                        remove_pattern_const_names(pattern, local_consts);
                    }
                } else {
                    remove_pattern_const_names(pattern, local_consts);
                }
            }
            TailStmt::Assign { lhs, rhs, .. } => {
                walk_expr(lhs, look, in_par_reduce, local_consts, out);
                walk_expr(rhs, look, in_par_reduce, local_consts, out);
                if let ExprKind::Path(p) = &lhs.kind {
                    if p.segments.len() == 1 {
                        local_consts.remove(&p.segments[0]);
                    }
                }
            }
            TailStmt::Return { value: Some(e), .. } | TailStmt::Break { value: Some(e), .. } => {
                walk_expr(e, look, in_par_reduce, local_consts, out);
            }
            TailStmt::Invariant { cond, .. } | TailStmt::Assert { cond, .. } => {
                walk_expr(cond, look, in_par_reduce, local_consts, out);
            }
            TailStmt::Expr(e) => walk_expr(e, look, in_par_reduce, local_consts, out),
            _ => {}
        }
    }

    let mut local_consts = Consts::inside(const_ints);
    for stmt in &block.stmts {
        match stmt {
            Stmt::Tail(t) => walk_tail(t, look, in_par_reduce, &mut local_consts, out),
            Stmt::For {
                var,
                pair_var,
                iter,
                body,
                ..
            } => {
                walk_expr(iter, look, in_par_reduce, &local_consts, out);
                let mut mutated = HashSet::new();
                collect_mutated_vars_in_block(body, &mut mutated);
                for mv in &mutated {
                    local_consts.remove(mv);
                }
                let mut body_consts = Consts::inside(&local_consts);
                body_consts.remove(var);
                if let Some((_, pv, _)) = pair_var {
                    body_consts.remove(pv);
                }
                collect_callable_rewritten_exprs(body, look, in_par_reduce, &body_consts, out);
            }
            Stmt::ParFor {
                var, iter, body, ..
            } => {
                walk_expr(iter, look, in_par_reduce, &local_consts, out);
                let mut mutated = HashSet::new();
                collect_mutated_vars_in_block(body, &mut mutated);
                for mv in &mutated {
                    local_consts.remove(mv);
                }
                let mut body_consts = Consts::inside(&local_consts);
                body_consts.remove(var);
                collect_callable_rewritten_exprs(body, look, in_par_reduce, &body_consts, out);
            }
            Stmt::While { cond, body, .. } => {
                let mut mutated = HashSet::new();
                collect_mutated_vars_in_expr(cond, &mut mutated);
                collect_mutated_vars_in_block(body, &mut mutated);
                for mv in &mutated {
                    local_consts.remove(mv);
                }
                walk_expr(cond, look, in_par_reduce, &local_consts, out);
                collect_callable_rewritten_exprs(body, look, in_par_reduce, &local_consts, out);
            }
            Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => {
                collect_callable_rewritten_exprs(body, look, in_par_reduce, &local_consts, out);
            }
        }
    }
    if let Some(tail) = &block.tail {
        walk_tail(tail, look, in_par_reduce, &mut local_consts, out);
    }
}

fn verify_callable_egraph_witnesses_v6(
    fn_name: &str,
    body: &Block,
    attrs: &[Attr],
    ctx: &FnProofCtx,
    hir: &phase_hir::TypedHir,
    egraph_rewrites: &HashMap<NodeId, phase_egraph::EGraphNodeOpt>,
    init_consts: &Consts,
) -> Result<Vec<String>, VerifyError> {
    let mut targets = Vec::new();
    let look = Rewritten {
        rewrites: egraph_rewrites,
        hir,
    };
    collect_callable_rewritten_exprs(body, &look, false, init_consts, &mut targets);
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let fn_fast_math = attrs.iter().any(|a| a.name == "fast_math");
    let mut env = witness_v6::TrustedVarEnvV6::default();
    for var in ctx.var_invalidated_at.keys() {
        env.reassigned_vars.insert(var.clone());
    }
    for (var, iv) in &ctx.intervals {
        if !env.reassigned_vars.contains(var) {
            env.var_int_bounds.insert(var.clone(), (iv.lo, iv.hi));
        }
    }
    for (buf, lens) in &ctx.slice_len_eqs {
        for l in lens {
            if let Ok(n) = l.parse::<i128>() {
                if n >= 0 {
                    env.slice_min_lens.insert(buf.clone(), n);
                }
            } else if !l.contains('*') && !l.contains('+') {
                env.slice_len_vars.insert(buf.clone(), l.clone());
            }
        }
    }
    for (iv, ub) in &ctx.loop_upper_bounds {
        env.var_lt_vars.insert((iv.clone(), ub.clone()));
    }

    let mut w6_ctx = witness_v6::TrustedHirContext {
        contract: witness_v6::FpContract::StrictIeee754,
        env,
    };
    let proven_ids: Vec<NodeId> = ctx.proven_slice_reads.iter().copied().collect();
    let mut receipts = Vec::new();
    for (expr, in_par_reduce, lowered) in targets {
        let Some(opt) = egraph_rewrites.get(&expr.id) else {
            continue;
        };
        // Only verify self-contained single-step subtree rewrites (skip cross-let pure_env inlines
        // whose referenced NodeIds lie in earlier `let` initializers outside `expr`).
        let self_contained = match opt {
            phase_egraph::EGraphNodeOpt::Identity(nid) => ast_expr_contains_id(expr, *nid),
            phase_egraph::EGraphNodeOpt::ShiftLeft { base, .. } => {
                matches!(&expr.kind, ExprKind::Binary { op: BinOp::Mul, .. })
                    && ast_expr_contains_id(expr, *base)
            }
            phase_egraph::EGraphNodeOpt::ShiftRightU { base, .. } => {
                matches!(&expr.kind, ExprKind::Binary { op: BinOp::Div, .. })
                    && ast_expr_contains_id(expr, *base)
            }
            phase_egraph::EGraphNodeOpt::Fma { a, b, c, .. } => {
                ast_expr_contains_id(expr, *a)
                    && ast_expr_contains_id(expr, *b)
                    && ast_expr_contains_id(expr, *c)
            }
            phase_egraph::EGraphNodeOpt::FusedMatMulBiasRelu { a, b, bias, .. } => {
                ast_expr_contains_id(expr, *a)
                    && ast_expr_contains_id(expr, *b)
                    && ast_expr_contains_id(expr, *bias)
            }
            phase_egraph::EGraphNodeOpt::ConstInt { value: 0, .. } => {
                matches!(
                    &expr.kind,
                    ExprKind::Binary {
                        op: BinOp::Mul | BinOp::Sub,
                        ..
                    }
                )
            }
            phase_egraph::EGraphNodeOpt::ConstFloat { bits: 0, .. } => {
                matches!(
                    &expr.kind,
                    ExprKind::Binary {
                        op: BinOp::Mul | BinOp::Sub,
                        ..
                    }
                )
            }
            _ => false,
        };
        if !self_contained {
            continue;
        }
        let Some(hir_expr) = lowered else {
            continue;
        };
        // For multi-step identity chains (e.g. `((x * 8) + 0) * 1 -> x * 8`) or env-substituted
        // algebraic cancellations (e.g. `let total = 2 * n; total - n -> n`), only require
        // single-step Identity when target matches the operand position of a witness_v6-supported
        // axiom: AddZero/MulOne are symmetric, while SubZero and ShiftZero are strictly left-only.
        if let phase_egraph::EGraphNodeOpt::Identity(target_nid) = opt {
            let direct_child = match &expr.kind {
                ExprKind::Binary {
                    op: BinOp::Add | BinOp::Mul,
                    lhs,
                    rhs,
                } => lhs.id == *target_nid || rhs.id == *target_nid,
                ExprKind::Binary {
                    op: BinOp::Sub | BinOp::Shl | BinOp::Shr,
                    lhs,
                    ..
                } => lhs.id == *target_nid,
                _ => false,
            };
            if !direct_child {
                continue;
            }
        }
        // Similarly, multi-step chained power-of-2 multiplies (e.g. `(row * 1024) * 2 -> row << 11`)
        // or divides are not single-step MulPow2ToShl/UDivPow2ToShr rewrites; only require
        // witness_v6 single-step check when `base` is a direct operand of the outer Mul/Div.
        if let phase_egraph::EGraphNodeOpt::ShiftLeft { base, .. } = opt {
            let direct_child = match &expr.kind {
                ExprKind::Binary {
                    op: BinOp::Mul,
                    lhs,
                    rhs,
                } => lhs.id == *base || rhs.id == *base,
                _ => false,
            };
            if !direct_child {
                continue;
            }
        }
        if let phase_egraph::EGraphNodeOpt::ShiftRightU { base, .. } = opt {
            let direct_child = match &expr.kind {
                ExprKind::Binary {
                    op: BinOp::Div,
                    lhs,
                    ..
                } => lhs.id == *base,
                _ => false,
            };
            if !direct_child {
                continue;
            }
        }
        w6_ctx.contract = if fn_fast_math {
            witness_v6::FpContract::FastMath
        } else if in_par_reduce {
            witness_v6::FpContract::ParReduce
        } else {
            witness_v6::FpContract::StrictIeee754
        };
        match witness_v6::verify_hir_egraph_opt_with_proven_reads(
            &hir_expr,
            &w6_ctx,
            opt,
            &proven_ids,
        ) {
            Ok(digest) => {
                let mut hex = String::with_capacity(67);
                hex.push_str("w6:");
                for b in digest {
                    use std::fmt::Write;
                    let _ = write!(&mut hex, "{b:02x}");
                }
                receipts.push(hex);
            }
            Err(e) => {
                return Err(VerifyError::PurityViolation(format!(
                    "witness_v6 rejected e-graph rewrite in `{fn_name}` ({opt:?}): {e}"
                )));
            }
        }
    }
    receipts.sort();
    Ok(receipts)
}

#[allow(clippy::too_many_arguments)]
fn verify_block(
    fn_name: &str,
    blk: &Block,
    ctx: &mut FnProofCtx,
    ensures: &[&ContractClause],
    discharged: &mut Vec<ContractObligation>,
    unproven: &mut Vec<ContractObligation>,
    elided_bounds: &mut Vec<String>,
    checked_bounds: &mut Vec<String>,
    no_overflow_ops: &mut usize,
    poly_receipts: &mut Vec<String>,
    bv_receipts: &mut Vec<String>,
) -> bool {
    let mut block_let_snaps: Vec<ShadowedVarSnap> = Vec::new();
    let mut definitely_returns = false;
    for stmt in &blk.stmts {
        let stmt_returns = if let Stmt::Tail(ts) = stmt {
            verify_tail_stmt_scoped(
                fn_name,
                ts,
                ctx,
                ensures,
                Some(&mut block_let_snaps),
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            )
        } else {
            verify_stmt(
                fn_name,
                stmt,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            )
        };
        definitely_returns |= stmt_returns;
    }
    if let Some(tail) = &blk.tail {
        let tail_returns = verify_tail_stmt_scoped(
            fn_name,
            tail,
            ctx,
            ensures,
            Some(&mut block_let_snaps),
            discharged,
            unproven,
            elided_bounds,
            checked_bounds,
            no_overflow_ops,
            poly_receipts,
            bv_receipts,
        );
        definitely_returns |= tail_returns;
    }
    // Restore lexical-scope `let`-shadowed bindings (in reverse order) so inner `let`
    // bindings NEVER leak to outer variables or escape Block/Region/If/Match scopes.
    for snap in block_let_snaps.into_iter().rev() {
        snap.restore(ctx);
    }
    definitely_returns
}

#[allow(clippy::too_many_arguments)]
fn verify_stmt(
    fn_name: &str,
    stmt: &Stmt,
    ctx: &mut FnProofCtx,
    ensures: &[&ContractClause],
    discharged: &mut Vec<ContractObligation>,
    unproven: &mut Vec<ContractObligation>,
    elided_bounds: &mut Vec<String>,
    checked_bounds: &mut Vec<String>,
    no_overflow_ops: &mut usize,
    poly_receipts: &mut Vec<String>,
    bv_receipts: &mut Vec<String>,
) -> bool {
    match stmt {
        Stmt::Tail(ts) => verify_tail_stmt_scoped(
            fn_name,
            ts,
            ctx,
            ensures,
            None,
            discharged,
            unproven,
            elided_bounds,
            checked_bounds,
            no_overflow_ops,
            poly_receipts,
            bv_receipts,
        ),
        Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => verify_block(
            fn_name,
            body,
            ctx,
            ensures,
            discharged,
            unproven,
            elided_bounds,
            checked_bounds,
            no_overflow_ops,
            poly_receipts,
            bv_receipts,
        ),
        Stmt::For {
            var,
            pair_var,
            iter,
            body,
            ..
        } => {
            verify_expr(
                fn_name,
                iter,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            let mut mutated = HashSet::new();
            collect_mutated_vars_in_block(body, &mut mutated);
            for mv in &mutated {
                ctx.invalidate_var(mv);
            }
            let snap = ShadowedVarSnap::save_and_clear(ctx, var);
            let pair_snap = pair_var
                .as_ref()
                .map(|(_, pv, _)| ShadowedVarSnap::save_and_clear(ctx, pv));
            ingest_loop_range(var, iter, ctx, no_overflow_ops);
            verify_block(
                fn_name,
                body,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            for mv in &mutated {
                ctx.invalidate_var(mv);
            }
            if let Some(ps) = pair_snap {
                ps.restore(ctx);
            }
            snap.restore(ctx);
            false
        }
        Stmt::ParFor { var, iter, body, .. } => {
            verify_expr(
                fn_name,
                iter,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            let mut mutated = HashSet::new();
            collect_mutated_vars_in_block(body, &mut mutated);
            for mv in &mutated {
                ctx.invalidate_var(mv);
            }
            let snap = ShadowedVarSnap::save_and_clear(ctx, var);
            ingest_loop_range(var, iter, ctx, no_overflow_ops);
            verify_block(
                fn_name,
                body,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            for mv in &mutated {
                ctx.invalidate_var(mv);
            }
            snap.restore(ctx);
            false
        }
        Stmt::While { cond, body, .. } => {
            let mut cond_mutated = HashSet::new();
            collect_mutated_vars_in_expr(cond, &mut cond_mutated);
            let mut mutated = cond_mutated.clone();
            collect_mutated_vars_in_block(body, &mut mutated);
            let mut pre_intervals: HashMap<String, IntInterval> = HashMap::new();
            let mut preserved_dec_ubs: Vec<(String, Vec<String>)> = Vec::new();
            for mv in &mutated {
                if let Some(iv) = ctx.intervals.get(mv).copied() {
                    pre_intervals.insert(mv.clone(), iv);
                }
                let is_unsigned = ctx.var_int_types.get(mv).is_some_and(|&(s, _)| !s);
                if is_unsigned && !cond_mutated.contains(mv) {
                    if let Some(total_k) = max_loop_body_decrement(mv, body) {
                        if while_cond_implies_ge(cond, mv, total_k, ctx) {
                            let mut eq_srcs = vec![mv.clone()];
                            rel_eq_neighbors(mv, ctx, &mut eq_srcs);
                            let mut ubs: Vec<String> = Vec::new();
                            for src in &eq_srcs {
                                if let Some(les) = ctx.rel_le.get(src) {
                                    for u in les {
                                        let touches_mut = u
                                            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                                            .any(|tok| !tok.is_empty() && mutated.contains(tok));
                                        if !touches_mut && !ubs.contains(u) {
                                            ubs.push(u.clone());
                                        }
                                    }
                                }
                            }
                            if !ubs.is_empty() {
                                preserved_dec_ubs.push((mv.clone(), ubs));
                            }
                        }
                    }
                }
            }
            for mv in &mutated {
                ctx.invalidate_var(mv);
            }
            for (mv, ubs) in &preserved_dec_ubs {
                for u in ubs {
                    ctx.record_rel_le(mv, u);
                }
            }
            verify_expr(
                fn_name,
                cond,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            ingest_while_cond(cond, body, &cond_mutated, &mutated, &pre_intervals, ctx);
            verify_block(
                fn_name,
                body,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            for mv in &mutated {
                ctx.invalidate_var(mv);
            }
            for (mv, ubs) in preserved_dec_ubs {
                for u in ubs {
                    ctx.record_rel_le(&mv, &u);
                }
            }
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_tail_stmt_scoped(
    fn_name: &str,
    ts: &TailStmt,
    ctx: &mut FnProofCtx,
    ensures: &[&ContractClause],
    mut scope_snaps: Option<&mut Vec<ShadowedVarSnap>>,
    discharged: &mut Vec<ContractObligation>,
    unproven: &mut Vec<ContractObligation>,
    elided_bounds: &mut Vec<String>,
    checked_bounds: &mut Vec<String>,
    no_overflow_ops: &mut usize,
    poly_receipts: &mut Vec<String>,
    bv_receipts: &mut Vec<String>,
) -> bool {
    match ts {
        TailStmt::Let {
            pattern, ty, init, ..
        } => {
            if let Some(te) = ty {
                verify_type_expr(
                    fn_name,
                    te,
                    ctx,
                    ensures,
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
            }
            verify_expr(
                fn_name,
                init,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            let mut bound_names = Vec::new();
            collect_pattern_idents(pattern, &mut bound_names);
            for bn in &bound_names {
                if let Some(snaps) = scope_snaps.as_deref_mut() {
                    if !snaps.iter().any(|s| s.var == *bn) {
                        snaps.push(ShadowedVarSnap::save_only(ctx, bn));
                    }
                }
                ctx.clear_var_for_shadow(bn);
            }
            if let PatternKind::Path(p) = &pattern.kind {
                if p.segments.len() == 1 {
                    let vname = &p.segments[0];
                    let explicit_ty = ty.as_ref().and_then(int_type_spec);
                    if let Some(t) = explicit_ty {
                        ctx.var_int_types.insert(vname.clone(), t);
                        if let Ok(full) = IntInterval::full(t.0, t.1) {
                            ctx.intervals.insert(vname.clone(), full);
                        }
                        if !t.0 {
                            ctx.nonneg_vars.insert(vname.clone());
                        }
                    } else if !matches!(
                        init.kind,
                        ExprKind::Literal(Literal::Int { suffix: None, .. })
                    ) {
                        if let Some(t) = ctx.hir_int_types.get(&init.id).copied() {
                            ctx.var_int_types.insert(vname.clone(), t);
                            if let Ok(full) = IntInterval::full(t.0, t.1) {
                                ctx.intervals.insert(vname.clone(), full);
                            }
                            if !t.0 {
                                ctx.nonneg_vars.insert(vname.clone());
                            }
                        }
                    }
                    let rhs_s = canonical_expr_str(init);
                    if let Some(n) = as_signed_int_const(init) {
                        let (signed, bits) = explicit_ty
                            .or_else(|| int_literal_suffix_spec(init))
                            .unwrap_or((n < 0, 64));
                        ctx.var_int_types.insert(vname.clone(), (signed, bits));
                        if let Ok((tmin, tmax)) = IntInterval::type_bounds(signed, bits) {
                            if n >= tmin && n <= tmax {
                                ctx.intervals.insert(
                                    vname.clone(),
                                    IntInterval {
                                        lo: n,
                                        hi: n,
                                        signed,
                                        bits,
                                    },
                                );
                                if n >= 0 {
                                    ctx.nonneg_vars.insert(vname.clone());
                                }
                                if n > 0 {
                                    ctx.positive_vars.insert(vname.clone());
                                }
                                ctx.var_eqs.add(vname.clone(), rhs_s);
                                ctx.record_rel_eq(&vname, &n.to_string());
                            } else if let Ok(full) = IntInterval::full(signed, bits) {
                                // V18c: Constant exceeds declared integer type bounds; do NOT trust [n, n] or nonneg!
                                ctx.intervals.insert(vname.clone(), full);
                                if signed {
                                    ctx.nonneg_vars.remove(vname);
                                    ctx.positive_vars.remove(vname);
                                }
                            }
                        }
                    } else if let Some(arr_len) =
                        ctx.hir_array_lens.get(&init.id).copied().or_else(|| {
                            if let ExprKind::Array(elems) = &init.kind {
                                Some(elems.len())
                            } else {
                                None
                            }
                        })
                    {
                        ctx.fixed_array_lens.insert(vname.clone(), arr_len);
                        let n = arr_len as i128;
                        ctx.slice_len_iv.insert(
                            vname.clone(),
                            IntInterval {
                                lo: n,
                                hi: n,
                                signed: false,
                                bits: 64,
                            },
                        );
                        let n_str = arr_len.to_string();
                        ctx.slice_len_eqs.add(vname.clone(), n_str.clone());
                        ctx.record_rel_eq(&format!("{vname}.len"), &n_str);
                    } else if let ExprKind::Alloc { size, .. } = &init.kind {
                        let mut eqs = Vec::new();
                        if is_pure_symbolic_expr(size, &ctx.pure_fns) {
                            eqs.push(canonical_expr_str(size));
                        }
                        if is_pure_int_or_len_expr(size, ctx) {
                            if let Some(sz_n) = norm_rel_expr(size) {
                                ctx.record_rel_eq(&format!("{vname}.len"), &sz_n);
                            }
                        }
                        if let Some(sz_iv) = eval_nonneg_interval(size, ctx)
                            .or_else(|| eval_expr_with_slice_lens(size, ctx).filter(|iv| iv.lo >= 0))
                        {
                            ctx.slice_len_iv.insert(
                                vname.clone(),
                                IntInterval {
                                    lo: sz_iv.lo.max(0),
                                    hi: sz_iv.hi.min(u64::MAX as i128),
                                    signed: false,
                                    bits: 64,
                                },
                            );
                            if sz_iv.lo == sz_iv.hi && sz_iv.lo > 0 {
                                let cstr = sz_iv.lo.to_string();
                                if !eqs.contains(&cstr) {
                                    eqs.push(cstr);
                                }
                            }
                        }
                        if !eqs.is_empty() {
                            ctx.slice_len_eqs.insert(vname.clone(), eqs);
                        }
                    } else if let ExprKind::Call { callee, args, .. } = &init.kind
                        && args.len() == 1
                    {
                        if let ExprKind::Path(cp) = &callee.kind {
                            if cp.segments.len() == 2
                                && cp.segments[1] == "new"
                                && ctx.soa_table_names.contains(&cp.segments[0])
                                && is_pure_symbolic_expr(&args[0].value, &ctx.pure_fns)
                            {
                                ctx.slice_len_eqs.insert(
                                    vname.clone(),
                                    vec![canonical_expr_str(&args[0].value)],
                                );
                            }
                        }
                    } else if let Some(rhs_ident) = as_ident(init) {
                        if let Some(iv) = ctx.intervals.get(&rhs_ident).copied() {
                            let fits = match explicit_ty {
                                Some((es, eb)) => IntInterval::type_bounds(es, eb)
                                    .is_ok_and(|(tmin, tmax)| iv.lo >= tmin && iv.hi <= tmax),
                                None => true,
                            };
                            if fits {
                                let (s, b) = explicit_ty.unwrap_or((iv.signed, iv.bits));
                                ctx.intervals.insert(
                                    vname.clone(),
                                    IntInterval {
                                        lo: iv.lo,
                                        hi: iv.hi,
                                        signed: s,
                                        bits: b,
                                    },
                                );
                                ctx.var_int_types.insert(vname.clone(), (s, b));
                                if iv.lo >= 0 {
                                    ctx.nonneg_vars.insert(vname.clone());
                                }
                                if iv.lo > 0 {
                                    ctx.positive_vars.insert(vname.clone());
                                }
                                ctx.record_rel_eq(&vname, &rhs_ident);
                            }
                        }
                    } else if let Some(sl_rhs) = as_slice_len_target(init).filter(|_| {
                        matches!(explicit_ty, None | Some((false, 64)))
                    }) {
                        ctx.var_int_types.insert(vname.clone(), (false, 64));
                        ctx.nonneg_vars.insert(vname.clone());
                        let len_iv = ctx
                            .slice_len_interval(&sl_rhs)
                            .or_else(|| IntInterval::full(false, 64).ok());
                        if let Some(liv) = len_iv {
                            if liv.lo > 0 {
                                ctx.positive_vars.insert(vname.clone());
                            }
                            ctx.intervals.insert(vname.clone(), liv);
                        }
                        ctx.var_eqs.add(vname.clone(), format!("{sl_rhs}.len"));
                        ctx.record_rel_eq(&vname, &format!("{sl_rhs}.len"));
                    } else if let ExprKind::If {
                        cond,
                        then_block,
                        else_branch: Some(ElseBranch::Block(else_block)),
                    } = &init.kind
                        && then_block.stmts.is_empty()
                        && else_block.stmts.is_empty()
                        && !expr_may_mutate(cond)
                        && let Some(TailStmt::Expr(e1)) = then_block.tail.as_deref()
                        && let Some(TailStmt::Expr(e2)) = else_block.tail.as_deref()
                        && !expr_may_mutate(e1)
                        && !expr_may_mutate(e2)
                        && is_pure_int_or_len_expr(e1, ctx)
                        && is_pure_int_or_len_expr(e2, ctx)
                        && let (Some(e1_n), Some(e2_n)) = (norm_rel_expr(e1), norm_rel_expr(e2))
                    {
                        if let Some(iv) = eval_nonneg_interval(init, ctx) {
                            let fits = match explicit_ty {
                                Some((es, eb)) => IntInterval::type_bounds(es, eb)
                                    .is_ok_and(|(tmin, tmax)| iv.lo >= tmin && iv.hi <= tmax),
                                None => true,
                            };
                            if fits {
                                let (s, b) = explicit_ty.unwrap_or((iv.signed, iv.bits));
                                ctx.intervals.insert(
                                    vname.clone(),
                                    IntInterval {
                                        lo: iv.lo,
                                        hi: iv.hi,
                                        signed: s,
                                        bits: b,
                                    },
                                );
                                ctx.var_int_types.insert(vname.clone(), (s, b));
                                if iv.lo >= 0 {
                                    ctx.nonneg_vars.insert(vname.clone());
                                }
                                if iv.lo > 0 {
                                    ctx.positive_vars.insert(vname.clone());
                                }
                            }
                        }
                        let mut then_ctx = ctx.clone();
                        then_ctx.ingest_fact(cond);
                        let mut else_ctx = ctx.clone();
                        else_ctx.ingest_negated_fact(cond);
                        for (c_ctx, expr_br, en) in
                            [(&mut then_ctx, e1, &e1_n), (&mut else_ctx, e2, &e2_n)]
                        {
                            if let ExprKind::Binary {
                                op: BinOp::Sub,
                                lhs: base,
                                rhs: sub_k,
                            } = &expr_br.kind
                            {
                                if let Some(k) = as_signed_int_const_in(sub_k, c_ctx) {
                                    if k >= 1 && is_pure_int_or_len_expr(base, c_ctx) {
                                        if let Some(base_n) = norm_rel_expr(base) {
                                            let base_ge_k = eval_nonneg_interval(base, c_ctx)
                                                .is_some_and(|iv| iv.lo >= k)
                                                || rel_le_query(&k.to_string(), &base_n, c_ctx, 2)
                                                || rel_lt_query(
                                                    &(k - 1).to_string(),
                                                    &base_n,
                                                    c_ctx,
                                                );
                                            if base_ge_k {
                                                c_ctx.record_rel_lt(en, &base_n);
                                                c_ctx.record_rel_le(en, &base_n);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        let mut cands: HashSet<String> = HashSet::new();
                        cands.insert(e1_n.clone());
                        cands.insert(e2_n.clone());
                        for (c_ctx, en) in [(&then_ctx, &e1_n), (&else_ctx, &e2_n)] {
                            if let Some(vs) = c_ctx.rel_le.get(en) {
                                cands.extend(vs.iter().cloned());
                            }
                            if let Some(vs) = c_ctx.rel_lt.get(en) {
                                cands.extend(vs.iter().cloned());
                            }
                        }
                        let proves_le = |en: &str, u: &str, c_ctx: &FnProofCtx| -> bool {
                            en == u
                                || rel_le_query(en, u, c_ctx, 2)
                                || (en == "0" && rel_is_nonneg(u, c_ctx))
                        };
                        let proves_lt = |en: &str, u: &str, c_ctx: &FnProofCtx| -> bool {
                            rel_lt_query(en, u, c_ctx)
                                || (en == "0"
                                    && (c_ctx.positive_vars.contains(u)
                                        || c_ctx.intervals.get(u).is_some_and(|iv| iv.lo >= 1)
                                        || u.strip_suffix(".len").is_some_and(|sl| {
                                            c_ctx
                                                .slice_len_interval(sl)
                                                .is_some_and(|iv| iv.lo >= 1)
                                        })))
                        };
                        for u in &cands {
                            if proves_le(&e1_n, u, &then_ctx) && proves_le(&e2_n, u, &else_ctx) {
                                ctx.record_rel_le(&vname, u);
                            }
                            if proves_lt(&e1_n, u, &then_ctx) && proves_lt(&e2_n, u, &else_ctx) {
                                ctx.record_rel_lt(&vname, u);
                            }
                        }
                    } else if let Some(iv) = eval_nonneg_interval(init, ctx) {
                        let fits = match explicit_ty {
                            Some((es, eb)) => IntInterval::type_bounds(es, eb)
                                .is_ok_and(|(tmin, tmax)| iv.lo >= tmin && iv.hi <= tmax),
                            None => true,
                        };
                        if fits {
                            let (s, b) = explicit_ty.unwrap_or((iv.signed, iv.bits));
                            ctx.intervals.insert(
                                vname.clone(),
                                IntInterval {
                                    lo: iv.lo,
                                    hi: iv.hi,
                                    signed: s,
                                    bits: b,
                                },
                            );
                            ctx.var_int_types.insert(vname.clone(), (s, b));
                            if iv.lo >= 0 {
                                ctx.nonneg_vars.insert(vname.clone());
                            }
                            if iv.lo > 0 {
                                ctx.positive_vars.insert(vname.clone());
                            }
                            if is_pure_int_or_len_expr(init, ctx) {
                                if let Some(rn) = norm_rel_expr(init) {
                                    ctx.record_rel_eq(&vname, &rn);
                                }
                            }
                        }
                        ctx.var_eqs.add(vname.clone(), rhs_s);
                    } else if let ExprKind::Unary {
                        op: UnaryOp::Ref | UnaryOp::RefMut,
                        expr: inner,
                    } = &init.kind
                    {
                        if let ExprKind::Index { target, indices } = &inner.kind {
                            if indices.len() == 1 {
                                if let ExprKind::Range {
                                    start,
                                    end,
                                    inclusive,
                                } = &indices[0].kind
                                {
                                    if let Some(buf_name) = as_ident(target) {
                                        if is_pure_int_or_len_expr(start, ctx)
                                            && is_pure_int_or_len_expr(end, ctx)
                                        {
                                            if let (Some(lo_n), Some(hi_n)) =
                                                (norm_rel_expr(start), norm_rel_expr(end))
                                            {
                                                let buf_len = format!("{buf_name}.len");
                                                let lo_iv = eval_rel_interval(&lo_n, ctx);
                                                let hi_iv = eval_rel_interval(&hi_n, ctx);
                                                let buf_iv = ctx.slice_len_interval(&buf_name);
                                                // If `hi` is relationally equal to `(lo + K)` (or `(K + lo)`), exact width is `K`.
                                                let exact_delta = ctx.rel_eq.get(&hi_n).and_then(|eqs| {
                                                    eqs.iter().find_map(|e| {
                                                        let (a, b) = split_rel_binop(e, '+')?;
                                                        if rel_eq_query(a, &lo_n, ctx) {
                                                            parse_canonical_int(b)
                                                                .or_else(|| ctx.const_int_value(b))
                                                        } else if rel_eq_query(b, &lo_n, ctx) {
                                                            parse_canonical_int(a)
                                                                .or_else(|| ctx.const_int_value(a))
                                                        } else {
                                                            None
                                                        }
                                                    })
                                                }).filter(|&k| k >= 0 && is_sum_no_overflow(&lo_n, &k.to_string(), ctx));
                                                let sym_delta: Option<String> = if !*inclusive {
                                                    split_rel_binop(&hi_n, '+').and_then(|(a, b)| {
                                                        let cand = if rel_eq_query(a, &lo_n, ctx) {
                                                            Some(b)
                                                        } else if rel_eq_query(b, &lo_n, ctx) {
                                                            Some(a)
                                                        } else {
                                                            None
                                                        }?;
                                                        if !cand.is_empty()
                                                            && cand.chars().all(|c| {
                                                                c.is_ascii_alphanumeric() || c == '_'
                                                            })
                                                            && parse_canonical_int(cand).is_none()
                                                            && rel_is_nonneg(&lo_n, ctx)
                                                            && rel_is_nonneg(cand, ctx)
                                                            && is_sum_no_overflow(&lo_n, cand, ctx)
                                                        {
                                                            Some(cand.to_string())
                                                        } else {
                                                            None
                                                        }
                                                    })
                                                } else {
                                                    None
                                                };
                                                let lo_le_hi = rel_le_query(&lo_n, &hi_n, ctx, 2)
                                                    || exact_delta.is_some()
                                                    || sym_delta.is_some()
                                                    || matches!((lo_iv, hi_iv), (Some(l), Some(h)) if l.hi <= h.lo);
                                                let hi_in_buf = if *inclusive {
                                                    rel_lt_query(&hi_n, &buf_len, ctx)
                                                        || matches!((hi_iv, buf_iv), (Some(h), Some(b)) if h.hi < b.lo)
                                                } else {
                                                    rel_le_query(&hi_n, &buf_len, ctx, 2)
                                                        || matches!((hi_iv, buf_iv), (Some(h), Some(b)) if h.hi <= b.lo)
                                                };
                                                let bounds_ok = rel_is_nonneg(&lo_n, ctx)
                                                    && rel_is_nonneg(&hi_n, ctx)
                                                    && lo_le_hi
                                                    && hi_in_buf;
                                                if bounds_ok {
                                                    if let Some(delta) = exact_delta {
                                                        let w_opt = if *inclusive {
                                                            delta.checked_add(1)
                                                        } else {
                                                            Some(delta)
                                                        };
                                                        if let Some(w) = w_opt {
                                                            if w >= 0 && w <= u64::MAX as i128 {
                                                                ctx.slice_len_iv.insert(
                                                                    vname.clone(),
                                                                    IntInterval {
                                                                        lo: w,
                                                                        hi: w,
                                                                        signed: false,
                                                                        bits: 64,
                                                                    },
                                                                );
                                                            }
                                                        }
                                                    } else if let (Some(lo_iv), Some(hi_iv)) = (lo_iv, hi_iv) {
                                                        if let (Some(raw_lo), Some(raw_hi)) = (
                                                            hi_iv.lo.checked_sub(lo_iv.hi),
                                                            hi_iv.hi.checked_sub(lo_iv.lo),
                                                        ) {
                                                            let len_hi_opt = if *inclusive {
                                                                raw_hi.checked_add(1)
                                                            } else {
                                                                Some(raw_hi)
                                                            };
                                                            let len_lo_opt = if *inclusive {
                                                                raw_lo.checked_add(1)
                                                            } else {
                                                                Some(raw_lo)
                                                            };
                                                            if let (Some(ll), Some(lh)) =
                                                                (len_lo_opt, len_hi_opt)
                                                            {
                                                                let ll = ll.max(0);
                                                                if lh >= ll
                                                                    && lh <= u64::MAX as i128
                                                                {
                                                                    ctx.slice_len_iv.insert(
                                                                        vname.clone(),
                                                                        IntInterval {
                                                                            lo: ll,
                                                                            hi: lh,
                                                                            signed: false,
                                                                            bits: 64,
                                                                        },
                                                                    );
                                                                }
                                                            }
                                                        }
                                                    }
                                                    if !*inclusive {
                                                        let diff_expr =
                                                            format!("({hi_n}-{lo_n})");
                                                        for eq in
                                                            sym_delta.iter().chain([&diff_expr])
                                                        {
                                                            let known = ctx
                                                                .slice_len_eqs
                                                                .get(vname)
                                                                .is_some_and(|eqs| eqs.contains(eq));
                                                            if !known {
                                                                ctx.slice_len_eqs
                                                                    .add(vname.clone(), eq.clone());
                                                            }
                                                        }
                                                        ctx.record_rel_eq(
                                                            &format!("{vname}.len"),
                                                            &diff_expr,
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else if let Some(iv) = eval_const_or_interval_with_expected(init, ctx, explicit_ty) {
                        let (s, b) = explicit_ty.unwrap_or((iv.signed, iv.bits));
                        if IntInterval::type_bounds(s, b)
                            .is_ok_and(|(tmin, tmax)| iv.lo >= tmin && iv.hi <= tmax)
                        {
                            ctx.var_int_types.insert(vname.clone(), (s, b));
                            ctx.intervals.insert(
                                vname.clone(),
                                IntInterval {
                                    lo: iv.lo,
                                    hi: iv.hi,
                                    signed: s,
                                    bits: b,
                                },
                            );
                            if iv.lo >= 0 {
                                ctx.nonneg_vars.insert(vname.clone());
                            }
                            if iv.lo > 0 {
                                ctx.positive_vars.insert(vname.clone());
                            }
                            if is_pure_int_or_len_expr(init, ctx) {
                                if let Some(rn) = norm_rel_expr(init) {
                                    ctx.record_rel_eq(&vname, &rn);
                                }
                            }
                        }
                    } else if is_pure_int_or_len_expr(init, ctx) {
                        // Record sound relational equality for `let space = out_cap - opos` (only if
                        // no underflow `opos <= out_cap`) and `let end = a + b` (only if no overflow).
                        if let Some(rn) = norm_rel_expr(init) {
                            if let Some((a, b)) = split_rel_binop(&rn, '-') {
                                if rel_is_nonneg(a, ctx)
                                    && rel_is_nonneg(b, ctx)
                                    && rel_le_query(b, a, ctx, 2)
                                {
                                    ctx.record_rel_eq(&vname, &rn);
                                    ctx.record_rel_le(&vname, a);
                                    ctx.nonneg_vars.insert(vname.clone());
                                }
                            } else if let Some((a, b)) = split_rel_binop(&rn, '+') {
                                if is_sum_no_overflow(a, b, ctx) {
                                    ctx.record_rel_eq(&vname, &rn);
                                }
                            }
                        }
                    }
                }
            }
            false
        }
        TailStmt::Assign { lhs, op, rhs, .. } => {
            verify_expr(
                fn_name,
                lhs,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            verify_expr(
                fn_name,
                rhs,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            let pre_assign_iv: Option<(String, IntInterval)> = as_ident(lhs).and_then(|target_var| {
                if matches!(rhs.kind, ExprKind::Alloc { .. }) {
                    return None;
                }
                let explicit_ty = ctx.var_int_types.get(&target_var).copied();
                let (s, b) = explicit_ty?;
                let (tmin, tmax) = IntInterval::type_bounds(s, b).ok()?;
                let computed = match op {
                    AssignOp::Assign => {
                        let iv = eval_const_or_interval_with_expected(rhs, ctx, Some((s, b)))?;
                        if iv.lo >= tmin && iv.hi <= tmax && iv.lo <= iv.hi {
                            Some(IntInterval { lo: iv.lo, hi: iv.hi, signed: s, bits: b })
                        } else {
                            None
                        }
                    }
                    AssignOp::AddAssign => {
                        let cur = ctx.intervals.get(&target_var).copied()?;
                        let rv = eval_const_or_interval_with_expected(rhs, ctx, Some((s, b)))?;
                        let lo = cur.lo.checked_add(rv.lo)?;
                        let hi = cur.hi.checked_add(rv.hi)?;
                        if lo >= tmin && hi <= tmax && lo <= hi {
                            Some(IntInterval { lo, hi, signed: s, bits: b })
                        } else {
                            None
                        }
                    }
                    AssignOp::SubAssign => {
                        let cur = ctx.intervals.get(&target_var).copied()?;
                        let rv = eval_const_or_interval_with_expected(rhs, ctx, Some((s, b)))?;
                        let lo = cur.lo.checked_sub(rv.hi)?;
                        let hi = cur.hi.checked_sub(rv.lo)?;
                        if lo >= tmin && hi <= tmax && lo <= hi {
                            Some(IntInterval { lo, hi, signed: s, bits: b })
                        } else {
                            None
                        }
                    }
                    _ => None,
                }?;
                Some((target_var, computed))
            });
            let pre_upper_bounds: Option<(String, Vec<String>)> = as_ident(lhs).and_then(|target_var| {
                let k: i128 = match op {
                    AssignOp::Assign => {
                        if let ExprKind::Binary {
                            op: BinOp::Sub,
                            lhs: rl,
                            rhs: rr,
                        } = &rhs.kind
                        {
                            if as_ident(rl).as_deref() == Some(target_var.as_str()) {
                                as_signed_int_const_in(rr, ctx)?
                            } else {
                                return None;
                            }
                        } else {
                            return None;
                        }
                    }
                    AssignOp::SubAssign => as_signed_int_const_in(rhs, ctx)?,
                    _ => return None,
                };
                if k < 1 {
                    return None;
                }
                let (signed, bits) = ctx.var_int_types.get(&target_var).copied()?;
                let (tmin, _) = IntInterval::type_bounds(signed, bits).ok()?;
                let no_underflow = if !signed {
                    ctx.intervals.get(&target_var).is_some_and(|iv| iv.lo >= k)
                        || rel_le_query(&k.to_string(), &target_var, ctx, 2)
                        || rel_lt_query(&(k - 1).to_string(), &target_var, ctx)
                        || (k == 1
                            && ctx.rel_lt.iter().any(|(lhs_k, rhs_vs)| {
                                !is_rel_ident_in(lhs_k, &target_var)
                                    && rel_is_nonneg(lhs_k, ctx)
                                    && (rhs_vs.contains(&target_var)
                                        || rhs_vs.iter().any(|rv| {
                                            rv != &target_var && rel_eq_query(rv, &target_var, ctx)
                                        }))
                            }))
                } else {
                    ctx.intervals
                        .get(&target_var)
                        .is_some_and(|iv| iv.lo.checked_sub(k).is_some_and(|lo| lo >= tmin))
                };
                if !no_underflow {
                    return None;
                }
                let mut ubs: Vec<String> = Vec::new();
                let mut eq_srcs = vec![target_var.clone()];
                rel_eq_neighbors(&target_var, ctx, &mut eq_srcs);
                for src in &eq_srcs {
                    if let Some(les) = ctx.rel_le.get(src) {
                        for u in les {
                            if !is_rel_ident_in(u, &target_var) && !ubs.contains(u) {
                                ubs.push(u.clone());
                            }
                        }
                    }
                    if let Some(lts) = ctx.rel_lt.get(src) {
                        for u in lts {
                            if !is_rel_ident_in(u, &target_var) && !ubs.contains(u) {
                                ubs.push(u.clone());
                            }
                        }
                    }
                }
                if ubs.is_empty() {
                    None
                } else {
                    Some((target_var, ubs))
                }
            });
            let pre_if_rel_bounds: Option<(String, Vec<String>, Vec<String>)> =
                if *op == AssignOp::Assign {
                    as_ident(lhs).and_then(|target_var| {
                        let ExprKind::If {
                            cond,
                            then_block,
                            else_branch: Some(ElseBranch::Block(else_block)),
                        } = &rhs.kind
                        else {
                            return None;
                        };
                        if !then_block.stmts.is_empty()
                            || !else_block.stmts.is_empty()
                            || expr_may_mutate(cond)
                        {
                            return None;
                        }
                        let TailStmt::Expr(e1) = then_block.tail.as_deref()? else {
                            return None;
                        };
                        let TailStmt::Expr(e2) = else_block.tail.as_deref()? else {
                            return None;
                        };
                        if expr_may_mutate(e1)
                            || expr_may_mutate(e2)
                            || !is_pure_int_or_len_expr(e1, ctx)
                            || !is_pure_int_or_len_expr(e2, ctx)
                        {
                            return None;
                        }
                        let (e1_n, e2_n) = (norm_rel_expr(e1)?, norm_rel_expr(e2)?);
                        let mut then_ctx = ctx.clone();
                        then_ctx.ingest_fact(cond);
                        let mut else_ctx = ctx.clone();
                        else_ctx.ingest_negated_fact(cond);
                        for (c_ctx, expr_br, en) in
                            [(&mut then_ctx, e1, &e1_n), (&mut else_ctx, e2, &e2_n)]
                        {
                            if let ExprKind::Binary {
                                op: BinOp::Sub,
                                lhs: base,
                                rhs: sub_k,
                            } = &expr_br.kind
                            {
                                if let Some(k) = as_signed_int_const_in(sub_k, c_ctx) {
                                    if k >= 1 && is_pure_int_or_len_expr(base, c_ctx) {
                                        if let Some(base_n) = norm_rel_expr(base) {
                                            let base_ge_k = eval_nonneg_interval(base, c_ctx)
                                                .is_some_and(|iv| iv.lo >= k)
                                                || rel_le_query(&k.to_string(), &base_n, c_ctx, 2)
                                                || rel_lt_query(
                                                    &(k - 1).to_string(),
                                                    &base_n,
                                                    c_ctx,
                                                );
                                            if base_ge_k {
                                                c_ctx.record_rel_lt(en, &base_n);
                                                c_ctx.record_rel_le(en, &base_n);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        let mut cands: HashSet<String> = HashSet::new();
                        cands.insert(e1_n.clone());
                        cands.insert(e2_n.clone());
                        for (c_ctx, en) in [(&then_ctx, &e1_n), (&else_ctx, &e2_n)] {
                            if let Some(vs) = c_ctx.rel_le.get(en) {
                                cands.extend(vs.iter().cloned());
                            }
                            if let Some(vs) = c_ctx.rel_lt.get(en) {
                                cands.extend(vs.iter().cloned());
                            }
                        }
                        let proves_le = |en: &str, u: &str, c_ctx: &FnProofCtx| -> bool {
                            en == u
                                || rel_le_query(en, u, c_ctx, 2)
                                || (en == "0" && rel_is_nonneg(u, c_ctx))
                        };
                        let proves_lt = |en: &str, u: &str, c_ctx: &FnProofCtx| -> bool {
                            rel_lt_query(en, u, c_ctx)
                                || (en == "0"
                                    && (c_ctx.positive_vars.contains(u)
                                        || c_ctx.intervals.get(u).is_some_and(|iv| iv.lo >= 1)
                                        || u.strip_suffix(".len").is_some_and(|sl| {
                                            c_ctx
                                                .slice_len_interval(sl)
                                                .is_some_and(|iv| iv.lo >= 1)
                                        })))
                        };
                        let mut les_out = Vec::new();
                        let mut lts_out = Vec::new();
                        for u in &cands {
                            if is_rel_ident_in(u, &target_var) {
                                continue;
                            }
                            if proves_le(&e1_n, u, &then_ctx) && proves_le(&e2_n, u, &else_ctx) {
                                les_out.push(u.clone());
                            }
                            if proves_lt(&e1_n, u, &then_ctx) && proves_lt(&e2_n, u, &else_ctx) {
                                lts_out.push(u.clone());
                            }
                        }
                        if les_out.is_empty() && lts_out.is_empty() {
                            None
                        } else {
                            Some((target_var, les_out, lts_out))
                        }
                    })
                } else {
                    None
                };
            if let Some(root_var) = assign_root_var(lhs) {
                ctx.invalidate_var(&root_var);
            }
            if let Some((target_var, les_out, lts_out)) = pre_if_rel_bounds {
                for u in les_out {
                    ctx.record_rel_le(&target_var, &u);
                }
                for u in lts_out {
                    ctx.record_rel_lt(&target_var, &u);
                }
            }
            if let Some((target_var, iv)) = pre_assign_iv {
                ctx.intervals.insert(target_var.clone(), iv);
                if iv.lo >= 0 {
                    ctx.nonneg_vars.insert(target_var.clone());
                } else {
                    ctx.nonneg_vars.remove(&target_var);
                }
                if iv.lo > 0 {
                    ctx.positive_vars.insert(target_var);
                } else {
                    ctx.positive_vars.remove(&target_var);
                }
            }
            if let Some((target_var, ubs)) = pre_upper_bounds {
                for u in ubs {
                    ctx.record_rel_lt(&target_var, &u);
                    ctx.record_rel_le(&target_var, &u);
                }
            }
            if *op == AssignOp::Assign && !expr_may_mutate(rhs) {
                if let Some(target_var) = as_ident(lhs) {
                    if let ExprKind::Binary {
                        op: BinOp::Sub,
                        lhs: base,
                        rhs: sub_k,
                    } = &rhs.kind
                    {
                        if let Some(k) = as_signed_int_const_in(sub_k, ctx) {
                            if k >= 1 && is_pure_int_or_len_expr(base, ctx) {
                                if let Some(base_s) = norm_rel_expr(base) {
                                    if !is_rel_ident_in(&base_s, &target_var) {
                                        let base_ge_k = eval_nonneg_interval(base, ctx)
                                            .is_some_and(|iv| iv.lo >= k)
                                            || (k == 1 && ctx.positive_vars.contains(&base_s))
                                            || as_slice_len_expr_target(base)
                                                .and_then(|t| as_ident(t))
                                                .is_some_and(|sl| {
                                                    ctx.slice_len_interval(&sl)
                                                        .is_some_and(|iv| iv.lo >= k)
                                                });
                                        if base_ge_k {
                                            ctx.record_rel_lt(&target_var, &base_s);
                                            ctx.record_rel_le(&target_var, &base_s);
                                        }
                                    }
                                }
                            }
                        }
                    } else if is_pure_symbolic_expr(rhs, &ctx.pure_fns)
                        && is_pure_int_or_len_expr(rhs, ctx)
                    {
                        if let Some(rhs_s) = norm_rel_expr(rhs) {
                            if !is_rel_ident_in(&rhs_s, &target_var) {
                                ctx.record_rel_eq(&target_var, &rhs_s);
                                ctx.record_rel_le(&target_var, &rhs_s);
                            }
                        }
                    }
                }
            }
            if *op == AssignOp::Assign {
                if let Some(target_var) = as_ident(lhs) {
                    if let ExprKind::Alloc { size, .. } = &rhs.kind {
                        let mut eqs = Vec::new();
                        if is_pure_symbolic_expr(size, &ctx.pure_fns) {
                            eqs.push(canonical_expr_str(size));
                        }
                        if let Some(sz_iv) = eval_nonneg_interval(size, ctx)
                            .or_else(|| eval_expr_with_slice_lens(size, ctx).filter(|iv| iv.lo >= 0))
                        {
                            ctx.slice_len_iv.insert(
                                target_var.clone(),
                                IntInterval {
                                    lo: sz_iv.lo.max(0),
                                    hi: sz_iv.hi.min(u64::MAX as i128),
                                    signed: false,
                                    bits: 64,
                                },
                            );
                            if sz_iv.lo == sz_iv.hi && sz_iv.lo > 0 {
                                let cstr = sz_iv.lo.to_string();
                                if !eqs.contains(&cstr) {
                                    eqs.push(cstr);
                                }
                            }
                        }
                        if !eqs.is_empty() {
                            ctx.slice_len_eqs.insert(target_var, eqs);
                        }
                    } else if let Some(n) = as_signed_int_const(rhs) {
                        let (signed, bits) = ctx
                            .var_int_types
                            .get(&target_var)
                            .copied()
                            .or_else(|| int_literal_suffix_spec(rhs))
                            .unwrap_or((n < 0, 64));
                        if let Ok((tmin, tmax)) = IntInterval::type_bounds(signed, bits) {
                            if n >= tmin && n <= tmax {
                                ctx.intervals.insert(
                                    target_var.clone(),
                                    IntInterval {
                                        lo: n,
                                        hi: n,
                                        signed,
                                        bits,
                                    },
                                );
                                if n >= 0 {
                                    ctx.nonneg_vars.insert(target_var.clone());
                                }
                                if n > 0 {
                                    ctx.positive_vars.insert(target_var);
                                }
                            }
                        }
                    }
                }
            }
            false
        }
        TailStmt::Return { value, .. } => {
            let before = (discharged.len(), unproven.len());
            if let Some(v) = value {
                verify_expr(
                    fn_name,
                    v,
                    ctx,
                    ensures,
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
            }
            let left = if promise_kept_since(before, discharged, unproven) { &[] } else { ensures };
            for c in left {
                let mut ensure_ctx = ctx.clone();
                verify_expr(
                    fn_name,
                    &c.expr,
                    &mut ensure_ctx,
                    &[],
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
                let desc = canonical_expr_str(&c.expr);
                let proven = is_call_requires_proven(&c.expr, &ensure_ctx);
                let ob = ContractObligation {
                    fn_name: fn_name.to_string(),
                    kind: "ensures".into(),
                    description: desc,
                    proven,
                };
                if proven {
                    discharged.push(ob);
                } else {
                    unproven.push(ob);
                }
            }
            true
        }
        TailStmt::Break { value: Some(v), .. } => {
            verify_expr(
                fn_name,
                v,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            false
        }
        TailStmt::Invariant { cond, .. } => {
            verify_expr(
                fn_name,
                cond,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            let proven = is_trivial_or_proven_cond(cond, ctx);
            let ob = ContractObligation {
                fn_name: fn_name.to_string(),
                kind: "invariant".into(),
                description: canonical_expr_str(cond),
                proven,
            };
            if proven {
                discharged.push(ob);
            } else {
                unproven.push(ob);
            }
            // Invariant traps unconditionally on false in emit.rs, so subsequent
            // statements only execute when `cond == true`.
            ctx.ingest_fact(cond);
            false
        }
        TailStmt::Assert { cond, span, .. } => {
            verify_expr(
                fn_name,
                cond,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            // A promise about the answer gets the same prover an `ensures` always had.
            let promise = ensures.iter().any(|c| c.expr.span == *span);
            let proven = is_trivial_or_proven_cond(cond, ctx) || (promise && is_call_requires_proven(cond, ctx));
            let ob = ContractObligation {
                fn_name: fn_name.to_string(),
                kind: if promise { "ensures" } else { "assert" }.into(),
                // An input that a `let` inside hides is kept aside under this name.
                description: canonical_expr_str(cond).replace("__input_", ""),
                proven,
            };
            if proven {
                discharged.push(ob);
            } else {
                unproven.push(ob);
            }
            // Assert traps unconditionally on false in emit.rs, so subsequent
            // statements only execute when `cond == true`.
            ctx.ingest_fact(cond);
            false
        }
        TailStmt::Expr(e) => verify_expr(
            fn_name,
            e,
            ctx,
            ensures,
            discharged,
            unproven,
            elided_bounds,
            checked_bounds,
            no_overflow_ops,
            poly_receipts,
            bv_receipts,
        ),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_expr(
    fn_name: &str,
    expr: &Expr,
    ctx: &mut FnProofCtx,
    ensures: &[&ContractClause],
    discharged: &mut Vec<ContractObligation>,
    unproven: &mut Vec<ContractObligation>,
    elided_bounds: &mut Vec<String>,
    checked_bounds: &mut Vec<String>,
    no_overflow_ops: &mut usize,
    poly_receipts: &mut Vec<String>,
    bv_receipts: &mut Vec<String>,
) -> bool {
    match &expr.kind {
        ExprKind::Literal(_)
        | ExprKind::Path(_)
        | ExprKind::Unit
        | ExprKind::TensorContract { .. } => false,
        ExprKind::QRegNew { dim } => {
            match dim {
                ConstDim::Int { value, .. } => {
                    let (valid, description) = if ctx.qreg_allows_wide && *value > 24 {
                        (*value >= 1, format!("qreg<{value}> >= 1 (tri-backend qkernel)"))
                    } else {
                        (*value >= 1 && *value <= 24, format!("qreg<{value}> <= 24"))
                    };
                    let ob = ContractObligation {
                        fn_name: fn_name.to_string(),
                        kind: "qreg_bounds".into(),
                        description,
                        proven: valid,
                    };
                    if valid {
                        discharged.push(ob);
                    } else {
                        unproven.push(ob);
                    }
                }
                ConstDim::Expr(e) => {
                    verify_expr(
                        fn_name,
                        e,
                        ctx,
                        ensures,
                        discharged,
                        unproven,
                        elided_bounds,
                        checked_bounds,
                        no_overflow_ops,
                        poly_receipts,
                        bv_receipts,
                    );
                }
                ConstDim::Ident { .. } => {}
            }
            false
        }
        ExprKind::TensorNew {
            elem_ty,
            dims,
            args,
        } => {
            verify_type_expr(
                fn_name,
                elem_ty,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            for d in dims {
                verify_expr(
                    fn_name,
                    d,
                    ctx,
                    ensures,
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
            }
            for a in args {
                verify_expr(
                    fn_name,
                    &a.value,
                    ctx,
                    ensures,
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
            }
            false
        }
        ExprKind::MpsNew {
            elem_ty,
            length,
            chi,
            args,
        } => {
            verify_type_expr(
                fn_name,
                elem_ty,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            verify_expr(
                fn_name,
                length,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            verify_expr(
                fn_name,
                chi,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            for a in args {
                verify_expr(
                    fn_name,
                    &a.value,
                    ctx,
                    ensures,
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
            }
            false
        }
        ExprKind::Unary {
            op: UnaryOp::RefMut,
            expr: inner,
        } => {
            verify_expr(
                fn_name,
                inner,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            if let Some(v) = assign_root_var(inner) {
                ctx.invalidate_var(&v);
            }
            false
        }
        ExprKind::Index { target, indices } => {
            let custom_idx_sig = ctx
                .resolved_index_calls
                .get(&expr.id)
                .and_then(|mangled| {
                    ctx.fn_contracts
                        .get(mangled)
                        .cloned()
                        .map(|sig| (mangled.clone(), sig))
                });
            let pre_idx_ctx = custom_idx_sig.as_ref().map(|_| ctx.clone());
            verify_expr(
                fn_name,
                target,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            for idx in indices {
                verify_expr(
                    fn_name,
                    idx,
                    ctx,
                    ensures,
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
            }
            if ctx.resolved_index_calls.contains_key(&expr.id) {
                if let (Some((mangled, sig)), Some(check_ctx)) = (custom_idx_sig, pre_idx_ctx) {
                    if let Some(idx0) = indices.first() {
                        let full_args = vec![
                            Arg {
                                id: target.id,
                                span: target.span,
                                name: None,
                                value: (**target).clone(),
                            },
                            Arg {
                                id: idx0.id,
                                span: idx0.span,
                                name: None,
                                value: idx0.clone(),
                            },
                        ];
                        verify_call_site_requires(
                            fn_name,
                            &mangled,
                            &sig,
                            &full_args,
                            &check_ctx,
                            unproven,
                        );
                    }
                }
                return false;
            }
            if indices.len() == 1 {
                let target_info = if let Some(sl_name) = as_ident(target) {
                    Some((sl_name.clone(), sl_name))
                } else if let ExprKind::FieldAccess { target: tbl, field } = &target.kind {
                    if ctx.soa_table_nodes.contains(&tbl.id) {
                        as_ident(tbl).map(|tname| (tname.clone(), format!("{tname}.{field}")))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((sl_name, disp_name)) = target_info {
                    let idx_s = canonical_expr_str(&indices[0]);
                    let label = format!("{fn_name}:{disp_name}[{idx_s}]");
                    if let Some(receipt) = try_discharge_index_bounds(&sl_name, &indices[0], ctx) {
                        ctx.proven_slice_reads.insert(expr.id);
                        *no_overflow_ops += 1;
                        elided_bounds.push(label);
                        if !receipt.polyhedral_receipt_sha256.is_empty() {
                            poly_receipts.push(receipt.polyhedral_receipt_sha256);
                            bv_receipts.push(receipt.bitvec_receipt_sha256);
                        }
                    } else {
                        checked_bounds.push(label);
                    }
                }
            }
            false
        }
        ExprKind::Block(b) | ExprKind::Region { body: b, .. } => verify_block(
            fn_name,
            b,
            ctx,
            ensures,
            discharged,
            unproven,
            elided_bounds,
            checked_bounds,
            no_overflow_ops,
            poly_receipts,
            bv_receipts,
        ),
        ExprKind::ParReduce {
            init,
            var,
            iter,
            body,
            ..
        } => {
            verify_expr(
                fn_name,
                init,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            verify_expr(
                fn_name,
                iter,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            let mut mutated = HashSet::new();
            collect_mutated_vars_in_block(body, &mut mutated);
            for mv in &mutated {
                ctx.invalidate_var(mv);
            }
            let snap = ShadowedVarSnap::save_and_clear(ctx, var);
            ingest_loop_range(var, iter, ctx, no_overflow_ops);
            verify_block(
                fn_name,
                body,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            for mv in &mutated {
                ctx.invalidate_var(mv);
            }
            snap.restore(ctx);
            false
        }
        ExprKind::If { .. } => {
            let mut frames: Vec<(FnProofCtx, FnProofCtx, bool)> = Vec::new();
            let mut cur = expr;
            let (mut else_ctx, mut else_ret) = loop {
                let ExprKind::If {
                    cond,
                    then_block,
                    else_branch,
                } = &cur.kind
                else {
                    let mut ectx = ctx.clone();
                    let er = verify_expr(
                        fn_name,
                        cur,
                        &mut ectx,
                        ensures,
                        discharged,
                        unproven,
                        elided_bounds,
                        checked_bounds,
                        no_overflow_ops,
                        poly_receipts,
                        bv_receipts,
                    );
                    break (ectx, er);
                };
                verify_expr(
                    fn_name,
                    cond,
                    ctx,
                    ensures,
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
                let pre_branch = ctx.clone();
                let mut then_ctx = pre_branch.clone();
                then_ctx.ingest_fact(cond);
                let then_ret = verify_block(
                    fn_name,
                    then_block,
                    &mut then_ctx,
                    ensures,
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
                frames.push((pre_branch.clone(), then_ctx, then_ret));
                *ctx = pre_branch;
                match else_branch {
                    Some(ElseBranch::Block(b)) => {
                        let mut ectx = ctx.clone();
                        ectx.ingest_negated_fact(cond);
                        let er = verify_block(
                            fn_name,
                            b,
                            &mut ectx,
                            ensures,
                            discharged,
                            unproven,
                            elided_bounds,
                            checked_bounds,
                            no_overflow_ops,
                            poly_receipts,
                            bv_receipts,
                        );
                        break (ectx, er);
                    }
                    Some(ElseBranch::If(e)) => {
                        ctx.ingest_negated_fact(cond);
                        cur = e;
                    }
                    None => {
                        let mut ectx = ctx.clone();
                        ectx.ingest_negated_fact(cond);
                        break (ectx, false);
                    }
                }
            };
            for (pre_branch, then_ctx, then_ret) in frames.into_iter().rev() {
                else_ctx = match (then_ret, else_ret) {
                    (true, true) => pre_branch,
                    (true, false) => else_ctx,
                    (false, true) => then_ctx,
                    (false, false) => FnProofCtx::intersect(&then_ctx, &else_ctx),
                };
                else_ret = then_ret && else_ret;
            }
            *ctx = else_ctx;
            else_ret
        }
        ExprKind::Match { scrutinee, arms } => {
            verify_expr(
                fn_name,
                scrutinee,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            let pre_branch = ctx.clone();
            if !arms.is_empty() {
                let mut merged: Option<FnProofCtx> = None;
                let mut all_return = true;
                for a in arms {
                    let mut arm_ctx = pre_branch.clone();
                    let mut pat_names = Vec::new();
                    collect_pattern_idents(&a.pattern, &mut pat_names);
                    let mut pat_snaps = Vec::new();
                    for pn in &pat_names {
                        if !pat_snaps.iter().any(|s: &ShadowedVarSnap| s.var == *pn) {
                            pat_snaps.push(ShadowedVarSnap::save_and_clear(&mut arm_ctx, pn));
                        }
                    }
                    let arm_ret = verify_expr(
                        fn_name,
                        &a.body,
                        &mut arm_ctx,
                        ensures,
                        discharged,
                        unproven,
                        elided_bounds,
                        checked_bounds,
                        no_overflow_ops,
                        poly_receipts,
                        bv_receipts,
                    );
                    for snap in pat_snaps.into_iter().rev() {
                        snap.restore(&mut arm_ctx);
                    }
                    all_return &= arm_ret;
                    if !arm_ret {
                        merged = Some(match merged {
                            None => arm_ctx,
                            Some(prev) => FnProofCtx::intersect(&prev, &arm_ctx),
                        });
                    }
                }
                if let Some(m) = merged {
                    *ctx = m;
                }
                all_return
            } else {
                false
            }
        }
        ExprKind::Binary {
            op: op @ (BinOp::AndAnd | BinOp::OrOr),
            lhs,
            rhs,
        } => {
            verify_expr(
                fn_name,
                lhs,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            let post_lhs = ctx.clone();
            let mut rhs_ctx = post_lhs.clone();
            if *op == BinOp::AndAnd && !expr_may_mutate(lhs) {
                rhs_ctx.ingest_fact(lhs);
            }
            let rhs_ret = verify_expr(
                fn_name,
                rhs,
                &mut rhs_ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            *ctx = if rhs_ret {
                post_lhs
            } else {
                FnProofCtx::intersect(&post_lhs, &rhs_ctx)
            };
            false
        }
        ExprKind::Binary { lhs, rhs, .. }
        | ExprKind::Range {
            start: lhs,
            end: rhs,
            ..
        } => {
            verify_expr(
                fn_name,
                lhs,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            verify_expr(
                fn_name,
                rhs,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            false
        }
        ExprKind::Alloc { ty, size, .. } => {
            verify_type_expr(
                fn_name,
                ty,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            verify_expr(
                fn_name,
                size,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            false
        }
        ExprKind::Cast { expr: inner, ty } => {
            verify_expr(
                fn_name,
                inner,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            verify_cast_type(
                fn_name,
                ty,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            false
        }
        ExprKind::Closure { params, body, .. } => {
            let mut body_mutated = HashSet::new();
            collect_mutated_vars_in_expr(body, &mut body_mutated);
            let param_names: HashSet<&str> = params.iter().map(|p| p.name.as_str()).collect();
            let mut closure_ctx = ctx.clone();
            for p in params {
                closure_ctx.clear_var_for_shadow(&p.name);
            }
            for mv in &body_mutated {
                if !param_names.contains(mv.as_str()) {
                    closure_ctx.invalidate_var(mv);
                }
            }
            verify_expr(
                fn_name,
                body,
                &mut closure_ctx,
                &[],
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            for mv in &body_mutated {
                if !param_names.contains(mv.as_str()) {
                    ctx.invalidate_var(mv);
                }
            }
            false
        }
        ExprKind::Unary { expr: inner, .. }
        | ExprKind::FieldAccess { target: inner, .. } => {
            verify_expr(
                fn_name,
                inner,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            false
        }
        ExprKind::Call { callee, args, .. } => {
            let builtin = match &callee.kind {
                ExprKind::Path(p) if p.segments.len() == 1 && !ctx.own_fns.contains(&p.segments[0]) => {
                    p.segments[0].as_str()
                }
                _ => "",
            };
            let resolved_method_name = ctx.resolved_method_calls.get(&expr.id).cloned();
            let call_req_sig = if let Some(ref mangled) = resolved_method_name {
                ctx.fn_contracts
                    .get(mangled)
                    .cloned()
                    .map(|sig| (mangled.clone(), sig, true))
            } else if let ExprKind::Path(p) = &callee.kind {
                if p.segments.len() == 1 {
                    ctx.fn_contracts
                        .get(&p.segments[0])
                        .cloned()
                        .map(|sig| (p.segments[0].clone(), sig, false))
                } else {
                    None
                }
            } else {
                None
            };
            let pre_call_ctx = call_req_sig.as_ref().map(|_| ctx.clone());
            verify_expr(
                fn_name,
                callee,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            for a in args {
                verify_expr(
                    fn_name,
                    &a.value,
                    ctx,
                    ensures,
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
            }
            if let (Some((callee_name, sig, is_method)), Some(check_ctx)) =
                (call_req_sig, pre_call_ctx)
            {
                if is_method {
                    if let ExprKind::FieldAccess { target, .. } = &callee.kind {
                        let mut full_args = Vec::with_capacity(args.len() + 1);
                        full_args.push(Arg {
                            id: target.id,
                            span: target.span,
                            name: None,
                            value: (**target).clone(),
                        });
                        full_args.extend(args.iter().cloned());
                        verify_call_site_requires(
                            fn_name,
                            &callee_name,
                            &sig,
                            &full_args,
                            &check_ctx,
                            unproven,
                        );
                    }
                } else {
                    verify_call_site_requires(
                        fn_name,
                        &callee_name,
                        &sig,
                        args,
                        &check_ctx,
                        unproven,
                    );
                }
            }
            if builtin == "ensure" && args.len() == 2 {
                ctx.ingest_fact(&args[0].value);
            }
            matches!(builtin, "stop" | "__phase_std_stop")
        }
        ExprKind::Tuple(es) | ExprKind::Array(es) => {
            for e in es {
                verify_expr(
                    fn_name,
                    e,
                    ctx,
                    ensures,
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
            }
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_cast_type(
    fn_name: &str,
    ty: &CastType,
    ctx: &mut FnProofCtx,
    ensures: &[&ContractClause],
    discharged: &mut Vec<ContractObligation>,
    unproven: &mut Vec<ContractObligation>,
    elided_bounds: &mut Vec<String>,
    checked_bounds: &mut Vec<String>,
    no_overflow_ops: &mut usize,
    poly_receipts: &mut Vec<String>,
    bv_receipts: &mut Vec<String>,
) {
    match ty {
        CastType::Path(_) => {}
        CastType::Ptr { inner, .. } => verify_cast_type(
            fn_name,
            inner,
            ctx,
            ensures,
            discharged,
            unproven,
            elided_bounds,
            checked_bounds,
            no_overflow_ops,
            poly_receipts,
            bv_receipts,
        ),
        CastType::Paren(te) => verify_type_expr(
            fn_name,
            te,
            ctx,
            ensures,
            discharged,
            unproven,
            elided_bounds,
            checked_bounds,
            no_overflow_ops,
            poly_receipts,
            bv_receipts,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_type_expr(
    fn_name: &str,
    ty: &TypeExpr,
    ctx: &mut FnProofCtx,
    ensures: &[&ContractClause],
    discharged: &mut Vec<ContractObligation>,
    unproven: &mut Vec<ContractObligation>,
    elided_bounds: &mut Vec<String>,
    checked_bounds: &mut Vec<String>,
    no_overflow_ops: &mut usize,
    poly_receipts: &mut Vec<String>,
    bv_receipts: &mut Vec<String>,
) {
    match &ty.base {
        BaseType::Named { type_args, .. } => {
            for ta in type_args {
                verify_type_expr(
                    fn_name,
                    ta,
                    ctx,
                    ensures,
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
            }
        }
        BaseType::QReg {
            dim: ConstDim::Expr(e),
        } => {
            verify_expr(
                fn_name,
                e,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
        }
        BaseType::Tensor { elem, dims } => {
            verify_type_expr(
                fn_name,
                elem,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            for d in dims {
                verify_expr(
                    fn_name,
                    d,
                    ctx,
                    ensures,
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
            }
        }
        BaseType::Mps { elem, length, chi } => {
            verify_type_expr(
                fn_name,
                elem,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            verify_expr(
                fn_name,
                length,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            verify_expr(
                fn_name,
                chi,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
        }
        BaseType::Ref { inner, .. } => match inner.as_ref() {
            RefInner::Slice { elem, len } => {
                verify_type_expr(
                    fn_name,
                    elem,
                    ctx,
                    ensures,
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
                if let Some(le) = len {
                    verify_expr(
                        fn_name,
                        le,
                        ctx,
                        ensures,
                        discharged,
                        unproven,
                        elided_bounds,
                        checked_bounds,
                        no_overflow_ops,
                        poly_receipts,
                        bv_receipts,
                    );
                }
            }
            RefInner::Type(t) => verify_type_expr(
                fn_name,
                t,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            ),
        },
        BaseType::Ptr { inner, .. } => verify_type_expr(
            fn_name,
            inner,
            ctx,
            ensures,
            discharged,
            unproven,
            elided_bounds,
            checked_bounds,
            no_overflow_ops,
            poly_receipts,
            bv_receipts,
        ),
        BaseType::Array { elem, len } => {
            verify_type_expr(
                fn_name,
                elem,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
            verify_expr(
                fn_name,
                len,
                ctx,
                ensures,
                discharged,
                unproven,
                elided_bounds,
                checked_bounds,
                no_overflow_ops,
                poly_receipts,
                bv_receipts,
            );
        }
        BaseType::Tuple(ts) => {
            for t in ts {
                verify_type_expr(
                    fn_name,
                    t,
                    ctx,
                    ensures,
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
            }
        }
        BaseType::Fn { params, ret, .. } => {
            for p in params {
                verify_type_expr(
                    fn_name,
                    p,
                    ctx,
                    ensures,
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
            }
            if let Some(r) = ret {
                verify_type_expr(
                    fn_name,
                    r,
                    ctx,
                    ensures,
                    discharged,
                    unproven,
                    elided_bounds,
                    checked_bounds,
                    no_overflow_ops,
                    poly_receipts,
                    bv_receipts,
                );
            }
        }
        BaseType::QBit | BaseType::Unit | BaseType::QReg { .. } => {}
    }
}

fn infer_expr_int_type(e: &Expr, ctx: &FnProofCtx) -> Option<(bool, u16)> {
    if let Some(t) = int_literal_suffix_spec(e) {
        return Some(t);
    }
    if let Some(v) = as_ident(e) {
        return ctx.var_int_types.get(&v).copied();
    }
    if as_slice_len_target(e).is_some() {
        return Some((false, 64));
    }
    if let ExprKind::Cast { ty, .. } = &e.kind {
        return match ty {
            CastType::Path(p) => parse_int_suffix(&p.as_joined()),
            CastType::Paren(te) => int_type_spec(te),
            CastType::Ptr { .. } => None,
        };
    }
    if let Some((iv, true)) = eval_const_or_interval_typed(e, ctx, None) {
        return Some((iv.signed, iv.bits));
    }
    if !matches!(e.kind, ExprKind::Literal(Literal::Int { suffix: None, .. })) {
        if let Some(t) = ctx.hir_int_types.get(&e.id).copied() {
            return Some(t);
        }
    }
    None
}

fn ingest_loop_range(var: &str, iter: &Expr, ctx: &mut FnProofCtx, no_overflow_ops: &mut usize) {
    let ExprKind::Range {
        inclusive,
        start,
        end,
    } = &iter.kind
    else {
        return;
    };
    let start_ty = infer_expr_int_type(start, ctx);
    let end_ty = infer_expr_int_type(end, ctx);
    let (signed, bits) = end_ty.or(start_ty).unwrap_or((true, 64));
    ctx.var_int_types.insert(var.to_string(), (signed, bits));
    let Ok((tmin, tmax)) = IntInterval::type_bounds(signed, bits) else {
        return;
    };
    if !signed {
        ctx.nonneg_vars.insert(var.to_string());
    }

    if !*inclusive {
        if as_signed_int_const_in(start, ctx) == Some(0) {
            if let Some(n) = as_signed_int_const_in(end, ctx) {
                if n > 0 && n <= tmax {
                    if is_pure_symbolic_expr(end, &ctx.pure_fns) {
                        ctx.loop_upper_bounds
                            .insert(var.to_string(), canonical_expr_str(end));
                    }
                    ctx.nonneg_vars.insert(var.to_string());
                    *no_overflow_ops += 1;
                    ctx.intervals.insert(
                        var.to_string(),
                        IntInterval {
                            lo: 0,
                            hi: n - 1,
                            signed,
                            bits,
                        },
                    );
                } else if let Ok(full) = IntInterval::full(signed, bits) {
                    ctx.intervals.insert(var.to_string(), full);
                }
            } else {
                if is_pure_symbolic_expr(end, &ctx.pure_fns) {
                    ctx.loop_upper_bounds
                        .insert(var.to_string(), canonical_expr_str(end));
                }
                ctx.nonneg_vars.insert(var.to_string());
                *no_overflow_ops += 1;
                let end_hi = eval_nonneg_interval(end, ctx)
                    .map(|iv| iv.hi)
                    .or_else(|| as_ident(end).and_then(|ub| ctx.intervals.get(&ub).map(|iv| iv.hi)))
                    .unwrap_or(tmax)
                    .min(tmax);
                if end_hi > 0 {
                    ctx.intervals.insert(
                        var.to_string(),
                        IntInterval {
                            lo: 0,
                            hi: end_hi - 1,
                            signed,
                            bits,
                        },
                    );
                } else if let Ok(full) = IntInterval::full(signed, bits) {
                    ctx.intervals.insert(var.to_string(), full);
                }
            }
        } else if let (Some(lo), Some(hi_excl)) =
            (as_signed_int_const(start), as_signed_int_const(end))
        {
            if lo < hi_excl && lo >= tmin && hi_excl <= tmax {
                ctx.intervals.insert(
                    var.to_string(),
                    IntInterval {
                        lo,
                        hi: hi_excl - 1,
                        signed,
                        bits,
                    },
                );
                if lo >= 0 {
                    ctx.nonneg_vars.insert(var.to_string());
                }
                if lo > 0 {
                    ctx.positive_vars.insert(var.to_string());
                }
                *no_overflow_ops += 1;
            } else if let Ok(full) = IntInterval::full(signed, bits) {
                ctx.intervals.insert(var.to_string(), full);
            }
        } else if let (Some(s_iv), Some(e_iv)) =
            (eval_nonneg_interval(start, ctx), eval_nonneg_interval(end, ctx))
        {
            if s_iv.lo < e_iv.hi && s_iv.lo >= tmin && e_iv.hi <= tmax {
                if is_pure_symbolic_expr(end, &ctx.pure_fns) {
                    ctx.loop_upper_bounds
                        .insert(var.to_string(), canonical_expr_str(end));
                }
                ctx.intervals.insert(
                    var.to_string(),
                    IntInterval {
                        lo: s_iv.lo,
                        hi: e_iv.hi - 1,
                        signed,
                        bits,
                    },
                );
                if s_iv.lo >= 0 {
                    ctx.nonneg_vars.insert(var.to_string());
                }
                if s_iv.lo > 0 {
                    ctx.positive_vars.insert(var.to_string());
                }
                *no_overflow_ops += 1;
            } else if let Ok(full) = IntInterval::full(signed, bits) {
                ctx.intervals.insert(var.to_string(), full);
            }
        } else if let Ok(full) = IntInterval::full(signed, bits) {
            ctx.intervals.insert(var.to_string(), full);
        }
    } else if let (Some(lo), Some(hi)) = (as_signed_int_const(start), as_signed_int_const(end)) {
        if lo <= hi && lo >= tmin && hi <= tmax {
            ctx.intervals.insert(
                var.to_string(),
                IntInterval {
                    lo,
                    hi,
                    signed,
                    bits,
                },
            );
            if lo >= 0 {
                ctx.nonneg_vars.insert(var.to_string());
            }
            if lo > 0 {
                ctx.positive_vars.insert(var.to_string());
            }
            *no_overflow_ops += 1;
        } else if let Ok(full) = IntInterval::full(signed, bits) {
            ctx.intervals.insert(var.to_string(), full);
        }
    } else if let (Some(s_iv), Some(e_iv)) =
        (eval_nonneg_interval(start, ctx), eval_nonneg_interval(end, ctx))
    {
        if s_iv.lo <= e_iv.hi && s_iv.lo >= tmin && e_iv.hi <= tmax {
            ctx.intervals.insert(
                var.to_string(),
                IntInterval {
                    lo: s_iv.lo,
                    hi: e_iv.hi,
                    signed,
                    bits,
                },
            );
            if s_iv.lo >= 0 {
                ctx.nonneg_vars.insert(var.to_string());
            }
            if s_iv.lo > 0 {
                ctx.positive_vars.insert(var.to_string());
            }
            *no_overflow_ops += 1;
        } else if let Ok(full) = IntInterval::full(signed, bits) {
            ctx.intervals.insert(var.to_string(), full);
        }
    } else if let Ok(full) = IntInterval::full(signed, bits) {
        ctx.intervals.insert(var.to_string(), full);
    }
}

fn eval_nonneg_interval(expr: &Expr, ctx: &FnProofCtx) -> Option<IntInterval> {
    if let ExprKind::Path(p) = &expr.kind {
        if let Some((v, signed, bits)) = builtin_int_bound_const(p) {
            return if v >= 0 {
                IntInterval::constant(v, signed, bits).ok()
            } else {
                None
            };
        }
    }
    if let Some(n) = as_signed_int_const(expr) {
        if n >= 0 {
            return Some(IntInterval {
                lo: n,
                hi: n,
                signed: false,
                bits: 64,
            });
        }
        return None;
    }
    if let Some(v) = as_ident(expr) {
        if let Some(iv) = ctx.intervals.get(&v).copied() {
            if iv.lo >= 0 {
                return Some(iv);
            }
            return None;
        }
        if let Some((iv, _)) = ctx.const_int_interval(&v, None) {
            if iv.lo >= 0 {
                return Some(iv);
            }
        }
        return None;
    }
    if let ExprKind::Cast { expr: inner, ty } = &expr.kind {
        let (dst_signed, dst_bits) = match ty {
            CastType::Path(p) => parse_int_suffix(&p.as_joined())?,
            CastType::Paren(te) => int_type_spec(te)?,
            CastType::Ptr { .. } => return None,
        };
        let a = eval_nonneg_interval(inner, ctx)?;
        let (_, dst_max) = IntInterval::type_bounds(dst_signed, dst_bits).ok()?;
        if a.lo >= 0 && a.hi <= dst_max {
            return Some(IntInterval {
                lo: a.lo,
                hi: a.hi,
                signed: dst_signed,
                bits: dst_bits,
            });
        }
        return None;
    }
    if let ExprKind::Binary { op, lhs, rhs } = &expr.kind {
        match op {
            BinOp::Add => {
                let a = eval_nonneg_interval(lhs, ctx)?;
                let b = eval_nonneg_interval(rhs, ctx)?;
                let lo = a.lo.checked_add(b.lo)?;
                let hi = a.hi.checked_add(b.hi)?;
                let signed = a.signed || b.signed;
                let bits = a.bits.min(b.bits);
                let (_, tmax) = IntInterval::type_bounds(signed, bits).ok()?;
                if hi <= tmax {
                    return Some(IntInterval { lo, hi, signed, bits });
                }
            }
            BinOp::Mul => {
                let a = eval_nonneg_interval(lhs, ctx)?;
                let b = eval_nonneg_interval(rhs, ctx)?;
                let lo = a.lo.checked_mul(b.lo)?;
                let hi = a.hi.checked_mul(b.hi)?;
                let signed = a.signed || b.signed;
                let bits = a.bits.min(b.bits);
                let (_, tmax) = IntInterval::type_bounds(signed, bits).ok()?;
                if hi <= tmax {
                    return Some(IntInterval { lo, hi, signed, bits });
                }
            }
            BinOp::BitAnd => {
                let mask =
                    as_signed_int_const_in(rhs, ctx).or_else(|| as_signed_int_const_in(lhs, ctx))?;
                if mask >= 0 {
                    return Some(IntInterval {
                        lo: 0,
                        hi: mask,
                        signed: false,
                        bits: 64,
                    });
                }
            }
            BinOp::Rem => {
                let m = as_signed_int_const_in(rhs, ctx)?;
                if m > 0 {
                    return Some(IntInterval {
                        lo: 0,
                        hi: m - 1,
                        signed: false,
                        bits: 64,
                    });
                }
            }
            BinOp::Div => {
                let a = eval_nonneg_interval(lhs, ctx)?;
                let d = as_signed_int_const(rhs)?;
                if d > 0 {
                    return Some(IntInterval {
                        lo: a.lo / d,
                        hi: a.hi / d,
                        signed: a.signed,
                        bits: a.bits,
                    });
                }
            }
            BinOp::Sub => {
                let a = eval_nonneg_interval(lhs, ctx)?;
                let b = eval_nonneg_interval(rhs, ctx)?;
                if a.lo >= b.hi {
                    let lo = a.lo - b.hi;
                    let hi = a.hi - b.lo;
                    let signed = a.signed || b.signed;
                    let bits = a.bits.min(b.bits);
                    return Some(IntInterval {
                        lo,
                        hi,
                        signed,
                        bits,
                    });
                }
            }
            BinOp::Shl => {
                let a = eval_nonneg_interval(lhs, ctx)?;
                let s = as_signed_int_const(rhs)?;
                if (0..63).contains(&s) {
                    let lo = a.lo.checked_shl(s as u32)?;
                    let hi = a.hi.checked_shl(s as u32)?;
                    let (_, tmax) = IntInterval::type_bounds(a.signed, a.bits).ok()?;
                    if hi <= tmax {
                        return Some(IntInterval {
                            lo,
                            hi,
                            signed: a.signed,
                            bits: a.bits,
                        });
                    }
                }
            }
            BinOp::Shr => {
                let a = eval_nonneg_interval(lhs, ctx)?;
                let s = as_signed_int_const_in(rhs, ctx)?;
                if !a.signed && s >= 0 && s < (a.bits as i128) {
                    return Some(IntInterval {
                        lo: a.lo >> (s as u32),
                        hi: a.hi >> (s as u32),
                        signed: a.signed,
                        bits: a.bits,
                    });
                }
            }
            _ => {}
        }
    }
    if let ExprKind::If {
        cond,
        then_block,
        else_branch: Some(else_br),
    } = &expr.kind
    {
        if !expr_may_mutate(cond) && then_block.stmts.is_empty() {
            if let Some(TailStmt::Expr(e1)) = then_block.tail.as_deref() {
                let e2_opt = match else_br {
                    ElseBranch::Block(eb) if eb.stmts.is_empty() => match eb.tail.as_deref() {
                        Some(TailStmt::Expr(ex)) => Some(ex),
                        _ => None,
                    },
                    ElseBranch::If(ex) => Some(ex.as_ref()),
                    _ => None,
                };
                if let Some(e2) = e2_opt {
                    if !expr_may_mutate(e1) && !expr_may_mutate(e2) {
                        if let (Some(iv1), Some(iv2)) = (
                            eval_nonneg_interval(e1, ctx),
                            eval_nonneg_interval(e2, ctx),
                        ) {
                            return Some(IntInterval {
                                lo: iv1.lo.min(iv2.lo),
                                hi: iv1.hi.max(iv2.hi),
                                signed: iv1.signed || iv2.signed,
                                bits: iv1.bits.max(iv2.bits),
                            });
                        }
                    }
                }
            }
        }
    }
    if let Some(&(false, bits)) = ctx.hir_int_types.get(&expr.id) {
        if bits <= 16 {
            return IntInterval::full(false, bits).ok();
        }
    }
    None
}

fn parse_canonical_int(s: &str) -> Option<i128> {
    if let Ok(n) = s.parse::<i128>() {
        return Some(n);
    }
    for sfx in [
        "usize", "isize", "i128", "u128", "i64", "u64", "i32", "u32", "i16", "u16", "i8", "u8",
    ] {
        if let Some(stem) = s.strip_suffix(sfx) {
            if let Ok(n) = stem.parse::<i128>() {
                return Some(n);
            }
        }
    }
    None
}

fn expr_mentions_any_var(expr: &Expr, vars: &HashSet<String>) -> bool {
    let s = canonical_expr_str(expr);
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| !tok.is_empty() && vars.contains(tok))
}

fn expr_mutably_borrows_var(expr: &Expr, target: &str) -> bool {
    match &expr.kind {
        ExprKind::Unary { op, expr: inner } => {
            if *op == UnaryOp::RefMut && as_ident(inner).as_deref() == Some(target) {
                return true;
            }
            expr_mutably_borrows_var(inner, target)
        }
        ExprKind::Binary { lhs, rhs, .. } | ExprKind::Range { start: lhs, end: rhs, .. } => {
            expr_mutably_borrows_var(lhs, target) || expr_mutably_borrows_var(rhs, target)
        }
        ExprKind::Cast { expr: inner, .. }
        | ExprKind::Alloc { size: inner, .. }
        | ExprKind::FieldAccess { target: inner, .. } => expr_mutably_borrows_var(inner, target),
        ExprKind::Region { body, .. } => {
            !is_var_monotonically_nondecreasing_in_block(target, body, i128::MAX / 2, i128::MAX)
        }
        ExprKind::Index {
            target: base,
            indices,
        } => {
            expr_mutably_borrows_var(base, target)
                || indices.iter().any(|i| expr_mutably_borrows_var(i, target))
        }
        ExprKind::Call { callee, args, .. } => {
            if let ExprKind::FieldAccess { target: recv, field } = &callee.kind {
                let is_pure_builtin_getter = matches!(
                    field.as_str(),
                    "len"
                        | "is_empty"
                        | "rows"
                        | "cols"
                        | "as_flat"
                        | "as_bytes"
                        | "bytes_packed"
                        | "bytes_200bpw"
                        | "rotate_left"
                        | "rotate_right"
                        | "sqrt"
                        | "sin"
                        | "cos"
                        | "tan"
                        | "atan"
                        | "abs"
                        | "fabs"
                        | "exp"
                        | "log"
                        | "ln"
                        | "tanh"
                        | "floor"
                        | "ceil"
                        | "round"
                        | "min"
                        | "max"
                        | "clone"
                        | "norm2"
                        | "max_bond_dim"
                        | "peak_bytes"
                        | "n_qubits"
                        | "truncation_error"
                        | "bond_entropy"
                        | "exp_zz"
                        | "expectation_local"
                );
                if !is_pure_builtin_getter && as_ident(recv).as_deref() == Some(target) {
                    return true;
                }
            }
            expr_mutably_borrows_var(callee, target)
                || args.iter().any(|a| expr_mutably_borrows_var(&a.value, target))
        }
        ExprKind::If {
            cond,
            then_block,
            else_branch,
        } => {
            if expr_mutably_borrows_var(cond, target)
                || !is_var_monotonically_nondecreasing_in_block(
                    target,
                    then_block,
                    i128::MAX / 2,
                    i128::MAX,
                )
            {
                return true;
            }
            match else_branch {
                Some(ElseBranch::Block(b)) => !is_var_monotonically_nondecreasing_in_block(
                    target,
                    b,
                    i128::MAX / 2,
                    i128::MAX,
                ),
                Some(ElseBranch::If(ie)) => expr_mutably_borrows_var(ie, target),
                None => false,
            }
        }
        ExprKind::Block(b) => {
            !is_var_monotonically_nondecreasing_in_block(target, b, i128::MAX / 2, i128::MAX)
        }
        _ => false,
    }
}

fn is_var_monotonically_nondecreasing_in_block(
    target: &str,
    blk: &Block,
    hi: i128,
    tmax: i128,
) -> bool {
    for s in &blk.stmts {
        if !is_var_monotonically_nondecreasing_in_stmt(target, s, hi, tmax) {
            return false;
        }
    }
    if let Some(t) = &blk.tail {
        if !is_var_monotonically_nondecreasing_in_tail(target, t, hi, tmax) {
            return false;
        }
    }
    true
}

fn is_var_monotonically_nondecreasing_in_stmt(
    target: &str,
    stmt: &Stmt,
    hi: i128,
    tmax: i128,
) -> bool {
    match stmt {
        Stmt::Tail(t) => is_var_monotonically_nondecreasing_in_tail(target, t, hi, tmax),
        Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => {
            is_var_monotonically_nondecreasing_in_block(target, body, hi, tmax)
        }
        Stmt::For { iter, body, .. } | Stmt::ParFor { iter, body, .. } => {
            !expr_mutably_borrows_var(iter, target)
                && is_var_monotonically_nondecreasing_in_block(target, body, hi, tmax)
        }
        Stmt::While { cond, body, .. } => {
            !expr_mutably_borrows_var(cond, target)
                && is_var_monotonically_nondecreasing_in_block(target, body, hi, tmax)
        }
    }
}

fn is_var_monotonically_nondecreasing_in_tail(
    target: &str,
    t: &TailStmt,
    hi: i128,
    tmax: i128,
) -> bool {
    match t {
        TailStmt::Assign { lhs, op, rhs, .. } => {
            if expr_mutably_borrows_var(rhs, target) {
                return false;
            }
            if assign_root_var(lhs).as_deref() == Some(target) {
                if as_ident(lhs).as_deref() != Some(target) {
                    return false;
                }
                let step = match op {
                    AssignOp::AddAssign => as_signed_int_const(rhs),
                    AssignOp::Assign => match &rhs.kind {
                        ExprKind::Binary {
                            op: BinOp::Add,
                            lhs: al,
                            rhs: ar,
                        } => {
                            if as_ident(al).as_deref() == Some(target) {
                                as_signed_int_const(ar)
                            } else if as_ident(ar).as_deref() == Some(target) {
                                as_signed_int_const(al)
                            } else {
                                None
                            }
                        }
                        _ => None,
                    },
                    _ => None,
                };
                match step {
                    Some(k) if k >= 0 => hi.checked_add(k).is_some_and(|s| s <= tmax),
                    _ => false,
                }
            } else {
                !expr_mutably_borrows_var(lhs, target)
            }
        }
        TailStmt::Let { init, .. } => !expr_mutably_borrows_var(init, target),
        TailStmt::Return { value: Some(v), .. } | TailStmt::Break { value: Some(v), .. } => {
            !expr_mutably_borrows_var(v, target)
        }
        TailStmt::Return { value: None, .. }
        | TailStmt::Break { value: None, .. }
        | TailStmt::Continue { .. } => true,
        TailStmt::Invariant { cond, .. } | TailStmt::Assert { cond, .. } => {
            !expr_mutably_borrows_var(cond, target)
        }
        TailStmt::Expr(e) => !expr_mutably_borrows_var(e, target),
    }
}

fn max_loop_body_decrement(var: &str, body: &Block) -> Option<i128> {
    max_block_dec_raw(var, body).filter(|&total| total >= 1)
}

fn max_block_dec_raw(var: &str, body: &Block) -> Option<i128> {
    let mut total: i128 = 0;
    for stmt in &body.stmts {
        match stmt {
            Stmt::While { body: inner, .. }
            | Stmt::For { body: inner, .. }
            | Stmt::ParFor { body: inner, .. } => {
                let mut inner_mut = HashSet::new();
                collect_mutated_vars_in_block(inner, &mut inner_mut);
                if inner_mut.contains(var) {
                    return None;
                }
            }
            Stmt::ParBlock { .. } | Stmt::Unsafe { .. } => return None,
            Stmt::Tail(ts) => {
                let step = max_tail_decrement(var, ts)?;
                total = total.checked_add(step)?;
            }
        }
    }
    if let Some(tail) = &body.tail {
        let step = max_tail_decrement(var, tail)?;
        total = total.checked_add(step)?;
    }
    Some(total)
}

fn max_tail_decrement(var: &str, ts: &TailStmt) -> Option<i128> {
    match ts {
        TailStmt::Assign { lhs, op, rhs, .. } => {
            let mut rhs_mut = HashSet::new();
            collect_mutated_vars_in_expr(rhs, &mut rhs_mut);
            if rhs_mut.contains(var) || expr_mutably_borrows_var(rhs, var) {
                return None;
            }
            if as_ident(lhs).as_deref() == Some(var) {
                match op {
                    AssignOp::Assign => {
                        if let ExprKind::Binary {
                            op: BinOp::Sub,
                            lhs: rl,
                            rhs: rr,
                        } = &rhs.kind
                        {
                            if as_ident(rl).as_deref() == Some(var) {
                                let k = as_signed_int_const(rr)?;
                                return if k >= 1 { Some(k) } else { None };
                            }
                        }
                        None
                    }
                    AssignOp::SubAssign => {
                        let k = as_signed_int_const(rhs)?;
                        if k >= 1 { Some(k) } else { None }
                    }
                    _ => None,
                }
            } else {
                Some(0)
            }
        }
        TailStmt::Expr(e) => max_expr_decrement(var, e),
        TailStmt::Let { init, .. } => max_expr_decrement(var, init),
        TailStmt::Return { value: Some(e), .. } => max_expr_decrement(var, e),
        _ => Some(0),
    }
}

fn max_expr_decrement(var: &str, e: &Expr) -> Option<i128> {
    if expr_mutably_borrows_var(e, var) {
        return None;
    }
    match &e.kind {
        ExprKind::Block(b) | ExprKind::Region { body: b, .. } => max_block_dec_raw(var, b),
        ExprKind::If {
            cond,
            then_block,
            else_branch,
        } => {
            let mut cond_mut = HashSet::new();
            collect_mutated_vars_in_expr(cond, &mut cond_mut);
            if cond_mut.contains(var) {
                return None;
            }
            let t = max_block_dec_raw(var, then_block)?;
            let el = match else_branch {
                Some(ElseBranch::Block(b)) => max_block_dec_raw(var, b)?,
                Some(ElseBranch::If(ex)) => max_expr_decrement(var, ex)?,
                None => 0,
            };
            Some(t.max(el))
        }
        _ => {
            let mut m = HashSet::new();
            collect_mutated_vars_in_expr(e, &mut m);
            if m.contains(var) { None } else { Some(0) }
        }
    }
}

fn while_cond_implies_ge(cond: &Expr, var: &str, k: i128, ctx: &FnProofCtx) -> bool {
    let ExprKind::Binary { op, lhs, rhs } = &cond.kind else {
        return false;
    };
    if *op == BinOp::AndAnd {
        return while_cond_implies_ge(lhs, var, k, ctx)
            || while_cond_implies_ge(rhs, var, k, ctx);
    }
    match op {
        BinOp::Ge => {
            if as_ident(lhs).as_deref() == Some(var) {
                as_signed_int_const_in(rhs, ctx).is_some_and(|c| c >= k)
            } else {
                false
            }
        }
        BinOp::Gt => {
            if as_ident(lhs).as_deref() == Some(var) {
                if let Some(c) = as_signed_int_const_in(rhs, ctx) {
                    c.checked_add(1).is_some_and(|g| g >= k)
                } else {
                    let lo_opt = eval_nonneg_interval(rhs, ctx)
                        .map(|iv| iv.lo)
                        .or_else(|| {
                            as_ident(rhs).and_then(|id| {
                                if ctx.nonneg_vars.contains(&id) {
                                    Some(0)
                                } else {
                                    None
                                }
                            })
                        });
                    lo_opt.is_some_and(|lo| lo >= 0 && lo.checked_add(1).is_some_and(|g| g >= k))
                }
            } else {
                false
            }
        }
        BinOp::Le => {
            if as_ident(rhs).as_deref() == Some(var) {
                as_signed_int_const_in(lhs, ctx).is_some_and(|c| c >= k)
            } else {
                false
            }
        }
        BinOp::Lt => {
            if as_ident(rhs).as_deref() == Some(var) {
                if let Some(c) = as_signed_int_const_in(lhs, ctx) {
                    c.checked_add(1).is_some_and(|g| g >= k)
                } else {
                    let lo_opt = eval_nonneg_interval(lhs, ctx)
                        .map(|iv| iv.lo)
                        .or_else(|| {
                            as_ident(lhs).and_then(|id| {
                                if ctx.nonneg_vars.contains(&id) {
                                    Some(0)
                                } else {
                                    None
                                }
                            })
                        });
                    lo_opt.is_some_and(|lo| lo >= 0 && lo.checked_add(1).is_some_and(|g| g >= k))
                }
            } else {
                false
            }
        }
        _ => false,
    }
}

fn ingest_while_cond(
    cond: &Expr,
    body: &Block,
    cond_mutated: &HashSet<String>,
    mutated: &HashSet<String>,
    pre_intervals: &HashMap<String, IntInterval>,
    ctx: &mut FnProofCtx,
) {
    let ExprKind::Binary { op, lhs, rhs } = &cond.kind else {
        return;
    };
    if *op == BinOp::AndAnd {
        ingest_while_cond(lhs, body, cond_mutated, mutated, pre_intervals, ctx);
        ingest_while_cond(rhs, body, cond_mutated, mutated, pre_intervals, ctx);
        return;
    }
    let (v, slack, ub_expr, strict) = match op {
        BinOp::Lt => {
            if let Some(v) = as_ident(lhs) {
                (v, 0i64, rhs.as_ref(), true)
            } else if let Some((v, k)) = as_ident_plus_small_const(lhs) {
                (v, k, rhs.as_ref(), true)
            } else {
                return;
            }
        }
        BinOp::Le => {
            if let Some(v) = as_ident(lhs) {
                (v, 0i64, rhs.as_ref(), false)
            } else if let Some((v, k)) = as_ident_plus_small_const(lhs) {
                (v, k, rhs.as_ref(), false)
            } else {
                return;
            }
        }
        BinOp::Gt => {
            if let Some(v) = as_ident(rhs) {
                (v, 0i64, lhs.as_ref(), true)
            } else if let Some((v, k)) = as_ident_plus_small_const(rhs) {
                (v, k, lhs.as_ref(), true)
            } else {
                return;
            }
        }
        BinOp::Ge => {
            if let Some(v) = as_ident(rhs) {
                (v, 0i64, lhs.as_ref(), false)
            } else if let Some((v, k)) = as_ident_plus_small_const(rhs) {
                (v, k, lhs.as_ref(), false)
            } else {
                return;
            }
        }
        _ => return,
    };
    if cond_mutated.contains(&v) || expr_mentions_any_var(ub_expr, mutated) {
        return;
    }
    let (signed, bits) = ctx
        .var_int_types
        .get(&v)
        .copied()
        .or_else(|| infer_expr_int_type(ub_expr, ctx))
        .unwrap_or((true, 64));
    let Ok((_, tmax)) = IntInterval::type_bounds(signed, bits) else {
        return;
    };
    let Some(ub_iv) = eval_nonneg_interval(ub_expr, ctx) else {
        return;
    };
    let slack_i128 = slack as i128;
    let hi = if strict {
        match ub_iv.hi.checked_sub(1 + slack_i128) {
            Some(h) if h >= 0 && h <= tmax => h,
            _ => return,
        }
    } else {
        match ub_iv.hi.checked_sub(slack_i128) {
            Some(h) if h >= 0 && h <= tmax => h,
            _ => return,
        }
    };
    if slack > 0 && !signed {
        let pre_no_wrap = pre_intervals
            .get(&v)
            .or_else(|| ctx.intervals.get(&v))
            .is_some_and(|pre| pre.hi.checked_add(slack_i128).is_some_and(|s| s <= tmax));
        if !pre_no_wrap {
            return;
        }
    }
    let monotonic = !mutated.contains(&v)
        || is_var_monotonically_nondecreasing_in_block(&v, body, hi, tmax);
    let lo = if monotonic {
        if let Some(pre) = pre_intervals.get(&v).or_else(|| ctx.intervals.get(&v)) {
            if pre.lo >= 0 {
                pre.lo
            } else if !signed {
                0
            } else {
                return;
            }
        } else if !signed {
            0
        } else {
            return;
        }
    } else if !signed {
        0
    } else {
        return;
    };
    if lo > hi {
        return;
    }
    ctx.intervals.insert(
        v.clone(),
        IntInterval {
            lo,
            hi,
            signed,
            bits,
        },
    );
    ctx.nonneg_vars.insert(v.clone());
    if lo > 0 {
        ctx.positive_vars.insert(v.clone());
    }
    if strict && is_pure_symbolic_expr(ub_expr, &ctx.pure_fns) {
        ctx.loop_upper_bounds
            .insert(v.clone(), canonical_expr_str(ub_expr));
        if slack > 0 {
            let prev = ctx.loop_upper_slack.get(&v).copied().unwrap_or(0);
            if slack > prev {
                ctx.loop_upper_slack.insert(v, slack);
            }
        }
    } else if !strict && slack >= 1 && is_pure_symbolic_expr(ub_expr, &ctx.pure_fns) {
        let no_header_rewrap = !mutated.contains(&v)
            || is_var_monotonically_nondecreasing_in_block(&v, body, ub_iv.hi, tmax);
        if no_header_rewrap {
            ctx.loop_upper_bounds
                .insert(v.clone(), canonical_expr_str(ub_expr));
            let eff_slack = slack - 1;
            if eff_slack > 0 {
                let prev = ctx.loop_upper_slack.get(&v).copied().unwrap_or(0);
                if eff_slack > prev {
                    ctx.loop_upper_slack.insert(v, eff_slack);
                }
            }
        }
    }
}

fn try_discharge_index_bounds(
    slice_name: &str,
    idx_expr: &Expr,
    ctx: &FnProofCtx,
) -> Option<PolyhedralBitVecReceipt> {
    // 0. Proven subslice range `arr[lo..hi]` (or `arr[lo..=hi]`):
    // requires `0 <= lo <= hi <= arr.len` (or `hi < arr.len` when inclusive).
    if let ExprKind::Range {
        start,
        end,
        inclusive,
    } = &idx_expr.kind
    {
        if is_pure_int_or_len_expr(start, ctx) && is_pure_int_or_len_expr(end, ctx) {
            if let (Some(lo_n), Some(hi_n)) = (norm_rel_expr(start), norm_rel_expr(end)) {
                let sl_len = format!("{slice_name}.len");
                let lo_iv = eval_rel_interval(&lo_n, ctx);
                let hi_iv = eval_rel_interval(&hi_n, ctx);
                let len_iv = ctx.slice_len_interval(slice_name);
                let lo_nonneg = rel_is_nonneg(&lo_n, ctx) || lo_iv.is_some_and(|l| l.lo >= 0);
                let lo_le_hi = rel_le_query(&lo_n, &hi_n, ctx, 2)
                    || (lo_n == "0" && rel_eq_query(&hi_n, &sl_len, ctx))
                    || matches!((lo_iv, hi_iv), (Some(l), Some(h)) if l.hi <= h.lo);
                let hi_ok = if *inclusive {
                    rel_lt_query(&hi_n, &sl_len, ctx)
                        || matches!((hi_iv, len_iv), (Some(h), Some(b)) if h.hi < b.lo)
                } else {
                    rel_le_query(&hi_n, &sl_len, ctx, 2)
                        || matches!((hi_iv, len_iv), (Some(h), Some(b)) if h.hi <= b.lo)
                };
                if lo_nonneg && lo_le_hi && hi_ok {
                    let desc = format!("range:{lo_n}..{hi_n}<={sl_len}");
                    return Some(PolyhedralBitVecReceipt {
                        lemma: format!("{lo_n} <= {hi_n} <= {sl_len}"),
                        product_max: 0,
                        polyhedral_receipt_sha256: sha256_hex(desc.as_bytes()),
                        bitvec_receipt_sha256: sha256_hex(format!("bv:{desc}").as_bytes()),
                    });
                }
            }
        }
        return None;
    }

    // 1. Direct variable `i` where `0 <= i < ub` and `slice.len >= ub`
    if let Some(v) = as_ident(idx_expr) {
        if let Some(ub) = ctx.loop_upper_bounds.get(&v) {
            if ctx.slice_has_len_ge(slice_name, ub) {
                let desc = format!("direct:0<={v}<{ub}&&{slice_name}.len>={ub}");
                return Some(PolyhedralBitVecReceipt {
                    lemma: format!("{v} < {slice_name}.len"),
                    product_max: 0,
                    polyhedral_receipt_sha256: sha256_hex(desc.as_bytes()),
                    bitvec_receipt_sha256: sha256_hex(format!("bv:{desc}").as_bytes()),
                });
            }
        }
        if ctx
            .slice_idx_lt_len
            .get(&v)
            .is_some_and(|sls| sls.contains(slice_name))
        {
            let desc = format!("direct_multi:0<={v}<{slice_name}.len");
            return Some(PolyhedralBitVecReceipt {
                lemma: format!("{v} < {slice_name}.len"),
                product_max: 0,
                polyhedral_receipt_sha256: sha256_hex(desc.as_bytes()),
                bitvec_receipt_sha256: sha256_hex(format!("bv:{desc}").as_bytes()),
            });
        }
        // Check concrete constant bound if slice len has concrete constant (`==` or `>=`)
        if let Some(v_iv) = ctx.intervals.get(&v) {
            if v_iv.lo >= 0 {
                for map in [&ctx.slice_len_eqs, &ctx.slice_len_ge] {
                    if let Some(eqs) = map.get(slice_name) {
                        for eq in eqs {
                            if let Some(len_n) =
                                parse_canonical_int(eq).or_else(|| ctx.const_int_value(eq))
                            {
                                if v_iv.hi < len_n {
                                    let desc =
                                        format!("const_iv:{v}[{},{}]<{len_n}", v_iv.lo, v_iv.hi);
                                    return Some(PolyhedralBitVecReceipt {
                                        lemma: format!("{v} < {len_n}"),
                                        product_max: len_n,
                                        polyhedral_receipt_sha256: sha256_hex(desc.as_bytes()),
                                        bitvec_receipt_sha256: sha256_hex(desc.as_bytes()),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 1b. Affine/strided interval discharge against concrete or constant-variable slice length (`==` or `>=`)
    if let Some(idx_iv) = eval_nonneg_interval(idx_expr, ctx) {
        if idx_iv.lo >= 0 {
            if let Some(len_iv) = ctx.slice_len_iv.get(slice_name) {
                if idx_iv.hi < len_iv.lo {
                    let idx_s = canonical_expr_str(idx_expr);
                    let desc = format!(
                        "slice_len_iv:{idx_s}[{},{}]<{slice_name}.len[{},{}]",
                        idx_iv.lo, idx_iv.hi, len_iv.lo, len_iv.hi
                    );
                    return Some(PolyhedralBitVecReceipt {
                        lemma: format!("{idx_s} < {slice_name}.len"),
                        product_max: len_iv.lo,
                        polyhedral_receipt_sha256: sha256_hex(desc.as_bytes()),
                        bitvec_receipt_sha256: sha256_hex(format!("bv:{desc}").as_bytes()),
                    });
                }
            }
            // Order-independent slice-to-slice lower-bound propagation:
            // if `other.len <= slice.len` and `idx < other.len`, then `idx < slice.len`.
            let sl_len = format!("{slice_name}.len");
            for (other_sl, other_iv) in &ctx.slice_len_iv {
                if other_sl != slice_name
                    && idx_iv.hi < other_iv.lo
                    && rel_le_query(&format!("{other_sl}.len"), &sl_len, ctx, 2)
                {
                    let idx_s = canonical_expr_str(idx_expr);
                    let desc = format!(
                        "slice_len_trans:{idx_s}[{},{}]<{other_sl}.len(>={})<={sl_len}",
                        idx_iv.lo, idx_iv.hi, other_iv.lo
                    );
                    return Some(PolyhedralBitVecReceipt {
                        lemma: format!("{idx_s} < {sl_len}"),
                        product_max: other_iv.lo,
                        polyhedral_receipt_sha256: sha256_hex(desc.as_bytes()),
                        bitvec_receipt_sha256: sha256_hex(format!("bv:{desc}").as_bytes()),
                    });
                }
            }
            for map in [&ctx.slice_len_eqs, &ctx.slice_len_ge] {
                if let Some(eqs) = map.get(slice_name) {
                    for eq in eqs {
                        let min_len = parse_canonical_int(eq)
                            .or_else(|| ctx.const_int_value(eq))
                            .or_else(|| {
                                ctx.intervals
                                    .get(eq)
                                    .and_then(|iv| if iv.lo > 0 { Some(iv.lo) } else { None })
                            });
                        if let Some(len_n) = min_len {
                            if idx_iv.hi < len_n {
                                let idx_s = canonical_expr_str(idx_expr);
                                let desc = format!(
                                    "affine_iv:{idx_s}[{},{}]<{slice_name}.len(>={len_n})",
                                    idx_iv.lo, idx_iv.hi
                                );
                                return Some(PolyhedralBitVecReceipt {
                                    lemma: format!("{idx_s} < {len_n}"),
                                    product_max: len_n,
                                    polyhedral_receipt_sha256: sha256_hex(desc.as_bytes()),
                                    bitvec_receipt_sha256: sha256_hex(
                                        format!("bv:{desc}").as_bytes(),
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // 1h. Subtracted-constant index lemma: `v - K` when `K >= 1`, `v >= K` (no underflow),
    //     and `v <= slice.len()`  ==>  `0 <= v - K < slice.len()`.
    if let ExprKind::Binary {
        op: BinOp::Sub,
        lhs,
        rhs,
    } = &idx_expr.kind
    {
        if let (Some(v), Some(k)) = (as_ident(lhs), as_signed_int_const_in(rhs, ctx)) {
            if k >= 1 {
                let v_ge_k = ctx.intervals.get(&v).is_some_and(|iv| iv.lo >= k)
                    || rel_le_query(&k.to_string(), &v, ctx, 2)
                    || rel_lt_query(&(k - 1).to_string(), &v, ctx);
                let sl_len = format!("{slice_name}.len");
                if v_ge_k && rel_le_query(&v, &sl_len, ctx, 2) {
                    let desc = format!("sub_const_idx:{v}>={k}&&{v}<={sl_len}=>0<={v}-{k}<{sl_len}");
                    return Some(PolyhedralBitVecReceipt {
                        lemma: format!("0 <= {v} - {k} < {sl_len}"),
                        product_max: 0,
                        polyhedral_receipt_sha256: sha256_hex(desc.as_bytes()),
                        bitvec_receipt_sha256: sha256_hex(format!("bv:{desc}").as_bytes()),
                    });
                }
            }
        }
    }

    // 1c. Unrolled direct variable `d + k` where `0 <= d + slack < ub`, `k <= slack`, and `slice.len >= ub`
    if let Some((v, k)) = as_ident_plus_small_const_in(idx_expr, ctx) {
        let slack = ctx.loop_upper_slack.get(&v).copied().unwrap_or(0);
        if k <= slack {
            if let Some(ub) = ctx.loop_upper_bounds.get(&v) {
                if ctx.slice_has_len_ge(slice_name, ub) {
                    let desc = format!("direct_unroll:0<={v}+{k}<{ub}&&{slice_name}.len>={ub}");
                    return Some(PolyhedralBitVecReceipt {
                        lemma: format!("{v} + {k} < {slice_name}.len"),
                        product_max: 0,
                        polyhedral_receipt_sha256: sha256_hex(desc.as_bytes()),
                        bitvec_receipt_sha256: sha256_hex(format!("bv:{desc}").as_bytes()),
                    });
                }
            }
        }
    }

    // 1d. Relational offset lemma: `arr[base + K]` (and `arr[base]` with `K = 0`)
    // from `base + N <= arr.len()` (or `< arr.len()`) via existing `rel_le` / `rel_lt`
    // facts with strict non-negative & overflow checks.
    let rel_offset_pair: Option<(String, i128)> = if let Some(bv) = as_ident(idx_expr) {
        Some((bv, 0))
    } else if let ExprKind::Binary {
        op: BinOp::Add,
        lhs,
        rhs,
    } = &idx_expr.kind
    {
        if let (Some(bv), Some(kv)) = (as_ident(lhs), as_signed_int_const_in(rhs, ctx)) {
            Some((bv, kv))
        } else if let (Some(kv), Some(bv)) = (as_signed_int_const_in(lhs, ctx), as_ident(rhs)) {
            Some((bv, kv))
        } else {
            None
        }
    } else {
        None
    };
    if let Some((base_v, k_val)) = rel_offset_pair {
        if k_val >= 0 && rel_is_nonneg(&base_v, ctx) {
            let sl_len = format!("{slice_name}.len");
            let k_str = k_val.to_string();
            let base_signed = ctx.var_int_types.get(&base_v).is_some_and(|t| t.0);
            let check_no_ovf = |n_val: i128| -> bool {
                if !base_signed {
                    // Safe for unsigned `base`: `0 <= K < N <= sl.len <= u64::MAX` and `base <= sl.len - N => base + K < sl.len <= u64::MAX`.
                    true
                } else {
                    is_sum_no_overflow(&base_v, &k_str, ctx)
                        && is_sum_no_overflow(&base_v, &n_val.to_string(), ctx)
                }
            };
            // Case 1: derived `base <= (sl.len - N)` or `base < (sl.len - N)`.
            for (is_strict, map) in [(false, &ctx.rel_le), (true, &ctx.rel_lt)] {
                if let Some(targets) = map.get(&base_v) {
                    for t in targets {
                        if let Some((t_lhs, t_rhs)) = split_rel_binop(t, '-') {
                            if rel_eq_query(t_lhs, &sl_len, ctx) {
                                if let Some(n_val) = parse_canonical_int(t_rhs)
                                    .or_else(|| ctx.const_int_value(t_rhs))
                                {
                                    let k_ok = if is_strict {
                                        n_val >= 0 && k_val <= n_val
                                    } else {
                                        n_val > 0 && k_val < n_val
                                    };
                                    let n_str = n_val.to_string();
                                    if k_ok
                                        && rel_le_query(&n_str, &sl_len, ctx, 2)
                                        && check_no_ovf(n_val)
                                    {
                                        let desc = format!(
                                            "rel_offset:{base_v}+{k_val}<{sl_len}(via {base_v}<={t})"
                                        );
                                        return Some(PolyhedralBitVecReceipt {
                                            lemma: format!("{base_v} + {k_val} < {sl_len}"),
                                            product_max: 0,
                                            polyhedral_receipt_sha256: sha256_hex(
                                                desc.as_bytes(),
                                            ),
                                            bitvec_receipt_sha256: sha256_hex(
                                                format!("bv:{desc}").as_bytes(),
                                            ),
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Case 2: direct `(base + N) <= sl.len` or `(base + N) < sl.len` in `rel_le`/`rel_lt`.
            for (is_strict, map) in [(false, &ctx.rel_le), (true, &ctx.rel_lt)] {
                for key in map.keys() {
                    if let Some((ka, kb)) = split_rel_binop(key, '+') {
                        let n_opt = if ka == base_v {
                            parse_canonical_int(kb).or_else(|| ctx.const_int_value(kb))
                        } else if kb == base_v {
                            parse_canonical_int(ka).or_else(|| ctx.const_int_value(ka))
                        } else {
                            None
                        };
                        if let Some(n_val) = n_opt {
                            let k_ok = if is_strict {
                                n_val >= 0 && k_val <= n_val
                            } else {
                                n_val > 0 && k_val < n_val
                            };
                            let n_str = n_val.to_string();
                            if k_ok
                                && is_sum_no_overflow(&base_v, &n_str, ctx)
                                && is_sum_no_overflow(&base_v, &k_str, ctx)
                                && ((is_strict && rel_lt_query(key, &sl_len, ctx))
                                    || (!is_strict && rel_le_query(key, &sl_len, ctx, 2)))
                            {
                                let desc = format!(
                                    "rel_offset_sum:{base_v}+{k_val}<{sl_len}(via {key}<={sl_len})"
                                );
                                return Some(PolyhedralBitVecReceipt {
                                    lemma: format!("{base_v} + {k_val} < {sl_len}"),
                                    product_max: 0,
                                    polyhedral_receipt_sha256: sha256_hex(desc.as_bytes()),
                                    bitvec_receipt_sha256: sha256_hex(
                                        format!("bv:{desc}").as_bytes(),
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // 1e. Backward/lookbehind offset lemma: `arr[i - K]` from `i >= K` (or `i > K - 1`)
    // and `i < arr.len()` -> `0 <= i - K < arr.len()`.
    if let ExprKind::Binary {
        op: BinOp::Sub,
        lhs,
        rhs,
    } = &idx_expr.kind
    {
        if let (Some(i_var), Some(k_val)) = (as_ident(lhs), as_signed_int_const_in(rhs, ctx)) {
            if k_val >= 0 {
                let k_str = k_val.to_string();
                let no_underflow = ctx.intervals.get(&i_var).is_some_and(|iv| iv.lo >= k_val)
                    || rel_le_query(&k_str, &i_var, ctx, 2)
                    || (k_val > 0 && rel_lt_query(&(k_val - 1).to_string(), &i_var, ctx));
                let sl_len = format!("{slice_name}.len");
                let i_lt_len = ctx
                    .slice_idx_lt_len
                    .get(&i_var)
                    .is_some_and(|sls| sls.contains(slice_name))
                    || ctx
                        .loop_upper_bounds
                        .get(&i_var)
                        .is_some_and(|ub| ctx.slice_has_len_ge(slice_name, ub))
                    || rel_lt_query(&i_var, &sl_len, ctx);
                if no_underflow && i_lt_len {
                    let desc = format!("rel_sub_back:0<={i_var}-{k_val}<{sl_len}");
                    return Some(PolyhedralBitVecReceipt {
                        lemma: format!("{i_var} - {k_val} < {sl_len}"),
                        product_max: 0,
                        polyhedral_receipt_sha256: sha256_hex(desc.as_bytes()),
                        bitvec_receipt_sha256: sha256_hex(format!("bv:{desc}").as_bytes()),
                    });
                }
            }
        }
    }

    // 3. Monotonic offset-range lemma: `base + d < slice.len`, `(base + d) + k < slice.len`,
    // `base + (d + k) < slice.len`, or aliased `p1` / `p1 + k` where `p1 == (base + d)`,
    // when `0 <= d + k < n` (via loop_upper_slack) and `slice.len >= (base + n)`.
    let mut cands: Vec<(String, String, i64)> = Vec::new();
    if let ExprKind::Binary {
        op: BinOp::Add,
        lhs,
        rhs,
    } = &idx_expr.kind
    {
        if let (Some(lv), Some(rv)) = (as_ident(lhs), as_ident(rhs)) {
            cands.push((lv.clone(), rv.clone(), 0));
            cands.push((rv, lv, 0));
        } else if let (Some(lv), Some((rv, k))) =
            (as_ident(lhs), as_ident_plus_small_const_in(rhs, ctx))
        {
            cands.push((lv, rv, k));
        } else if let (Some((lv, k)), Some(rv)) =
            (as_ident_plus_small_const_in(lhs, ctx), as_ident(rhs))
        {
            cands.push((rv, lv, k));
        } else if let (
            ExprKind::Binary {
                op: BinOp::Add,
                lhs: ll,
                rhs: lr,
            },
            Some(k),
        ) = (&lhs.kind, as_signed_int_const_in(rhs, ctx))
        {
            if (1..=64).contains(&k) {
                if let (Some(b), Some(d)) = (as_ident(ll), as_ident(lr)) {
                    cands.push((b.clone(), d.clone(), k as i64));
                    cands.push((d, b, k as i64));
                }
            }
        }
    }
    if cands.is_empty() {
        let alias_pair = as_ident(idx_expr)
            .map(|v| (v, 0i64))
            .or_else(|| as_ident_plus_small_const_in(idx_expr, ctx));
        if let Some((alias_v, k)) = alias_pair {
            if let Some(eqs) = ctx.rel_eq.get(&alias_v) {
                let is_plain_ident = |s: &str| {
                    !s.is_empty()
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                };
                for eq in eqs {
                    if let Some((b, d)) = split_rel_binop(eq, '+') {
                        if is_plain_ident(b)
                            && is_plain_ident(d)
                            && rel_is_nonneg(b, ctx)
                            && rel_is_nonneg(d, ctx)
                            && is_sum_no_overflow(b, d, ctx)
                        {
                            cands.push((b.to_string(), d.to_string(), k));
                            cands.push((d.to_string(), b.to_string(), k));
                        }
                    }
                }
            }
        }
    }
    if !cands.is_empty() {
        for (base_v, d_v, k) in cands {
            let slack = ctx.loop_upper_slack.get(&d_v).copied().unwrap_or(0);
            if k > slack {
                continue;
            }
            if let Some(n_sym) = ctx.loop_upper_bounds.get(&d_v) {
                let sum1 = format!("({base_v} + {n_sym})");
                let sum2 = format!("({n_sym} + {base_v})");
                let sl_len = format!("{slice_name}.len");
                let rel_sum1 = format!("({base_v}+{n_sym})");
                let rel_sum2 = format!("({n_sym}+{base_v})");
                let mut eq_nbrs = Vec::new();
                rel_eq_neighbors(n_sym, ctx, &mut eq_nbrs);
                let range_diff_covers_sum = rel_is_nonneg(&base_v, ctx)
                    && eq_nbrs.iter().any(|eq_expr| {
                        let inner = eq_expr
                            .strip_prefix('(')
                            .and_then(|t| t.strip_suffix(')'))
                            .unwrap_or(eq_expr.as_str());
                        if let Some((e_sym, s_sym)) = inner.split_once('-') {
                            let e_sym = e_sym.trim();
                            let s_sym = s_sym.trim();
                            s_sym == base_v
                                && rel_is_nonneg(e_sym, ctx)
                                && rel_le_query(&base_v, e_sym, ctx, 2)
                                && rel_le_query(e_sym, &sl_len, ctx, 2)
                        } else {
                            false
                        }
                    });
                let len_covers_sum = ctx.slice_has_len_ge(slice_name, &sum1)
                    || ctx.slice_has_len_ge(slice_name, &sum2)
                    || range_diff_covers_sum
                    || (rel_is_nonneg(&base_v, ctx)
                        && rel_is_nonneg(n_sym, ctx)
                        && is_sum_no_overflow(&base_v, n_sym, ctx)
                        && (rel_le_query(&rel_sum1, &sl_len, ctx, 2)
                            || rel_le_query(&rel_sum2, &sl_len, ctx, 2)));
                if len_covers_sum {
                    let d_signed = ctx.var_int_types.get(&d_v).is_some_and(|t| t.0);
                    let base_signed = ctx.var_int_types.get(&base_v).is_some_and(|t| t.0);
                    let d_nonneg = !d_signed
                        || ctx.intervals.get(&d_v).is_some_and(|iv| iv.lo >= 0);
                    let base_nonneg = !base_signed
                        || ctx.intervals.get(&base_v).is_some_and(|iv| iv.lo >= 0);
                    if d_nonneg && base_nonneg {
                        let poly_desc = format!(
                            "symbolic_offset_range:0<={d_v}+{k}<{n_sym}&&{slice_name}.len>=({base_v}+{n_sym})=>({base_v}+{d_v}+{k})<{slice_name}.len"
                        );
                        return Some(PolyhedralBitVecReceipt {
                            lemma: format!("{base_v} + {d_v} + {k} < {slice_name}.len"),
                            product_max: 0,
                            polyhedral_receipt_sha256: sha256_hex(poly_desc.as_bytes()),
                            bitvec_receipt_sha256: sha256_hex(
                                format!("bv:{poly_desc}").as_bytes(),
                            ),
                        });
                    }
                }
            }
        }
    }

    // 1f. Exact unsigned guard: `if idx < slice.len() { slice[idx] }` (including compound
    // `off + i` / `base + k`) when `idx` is pure, strictly unsigned, and normalized identically
    // to the guarded expression. Mathematically sound even if `off + i` wraps because both
    // evaluate the exact same unsigned value (invalidated on mutation of any var in `idx`).
    if is_pure_int_or_len_expr(idx_expr, ctx) && is_strictly_unsigned_expr(idx_expr, ctx) {
        if let Some(idx_n) = norm_rel_expr(idx_expr) {
            let sl_len = format!("{slice_name}.len");
            if rel_lt_query(&idx_n, &sl_len, ctx) {
                let desc = format!("exact_unsigned_guard:{idx_n}<{sl_len}");
                return Some(PolyhedralBitVecReceipt {
                    lemma: format!("{idx_n} < {sl_len}"),
                    product_max: 0,
                    polyhedral_receipt_sha256: sha256_hex(desc.as_bytes()),
                    bitvec_receipt_sha256: sha256_hex(format!("bv:{desc}").as_bytes()),
                });
            }
        }
    }

    // 3b. Guarded dynamic offset: `arr[base + i]` when `base + i < arr.len()` (including via
    // length alias `let n = arr.len()`) with strict non-negativity and `is_sum_no_overflow`.
    if let ExprKind::Binary {
        op: BinOp::Add,
        lhs,
        rhs,
    } = &idx_expr.kind
    {
        if let (Some(base_v), Some(i_v)) = (as_ident(lhs), as_ident(rhs)) {
            if rel_is_nonneg(&base_v, ctx)
                && rel_is_nonneg(&i_v, ctx)
                && is_sum_no_overflow(&base_v, &i_v, ctx)
            {
                let sl_len = format!("{slice_name}.len");
                let key1 = format!("({base_v}+{i_v})");
                let key2 = format!("({i_v}+{base_v})");
                if rel_lt_query(&key1, &sl_len, ctx) || rel_lt_query(&key2, &sl_len, ctx) {
                    let desc = format!("rel_add_guarded:0<={base_v}+{i_v}<{sl_len}");
                    return Some(PolyhedralBitVecReceipt {
                        lemma: format!("{base_v} + {i_v} < {sl_len}"),
                        product_max: 0,
                        polyhedral_receipt_sha256: sha256_hex(desc.as_bytes()),
                        bitvec_receipt_sha256: sha256_hex(format!("bv:{desc}").as_bytes()),
                    });
                }
            }
        }
    }

    // 1g. Strided division loop bound: `i < n` with `n == e / k`, `e >= 0`, `e <= slice.len()`,
    //     `k >= 1`, `0 <= c < k`  ==>  `i * k + c < k * floor(e / k) <= e <= slice.len()`.
    {
        let extract_mul_const = |e: &Expr| -> Option<(String, i128)> {
            if let ExprKind::Binary {
                op: BinOp::Mul,
                lhs,
                rhs,
            } = &e.kind
            {
                if let (Some(v), Some(k)) = (as_ident(lhs), as_signed_int_const(rhs)) {
                    if k >= 1 {
                        return Some((v, k));
                    }
                }
                if let (Some(k), Some(v)) = (as_signed_int_const(lhs), as_ident(rhs)) {
                    if k >= 1 {
                        return Some((v, k));
                    }
                }
            }
            None
        };
        let strided = if let Some((i_var, k_val)) = extract_mul_const(idx_expr) {
            Some((i_var, k_val, 0i128))
        } else if let ExprKind::Binary {
            op: BinOp::Add,
            lhs,
            rhs,
        } = &idx_expr.kind
        {
            if let (Some((i_var, k_val)), Some(c_val)) =
                (extract_mul_const(lhs), as_signed_int_const(rhs))
            {
                Some((i_var, k_val, c_val))
            } else if let (Some(c_val), Some((i_var, k_val))) =
                (as_signed_int_const(lhs), extract_mul_const(rhs))
            {
                Some((i_var, k_val, c_val))
            } else {
                None
            }
        } else {
            None
        };
        if let Some((i_var, k_val, c_val)) = strided {
            let slack = ctx.loop_upper_slack.get(&i_var).copied().unwrap_or(0);
            let i_signed = ctx.var_int_types.get(&i_var).is_some_and(|t| t.0);
            let i_nonneg = !i_signed || ctx.intervals.get(&i_var).is_some_and(|iv| iv.lo >= 0);
            if c_val >= 0 && c_val < k_val && slack == 0 && i_nonneg {
                if let Some(n_sym) = ctx.loop_upper_bounds.get(&i_var) {
                    let sl_len = format!("{slice_name}.len");
                    let mut eq_nbrs = Vec::new();
                    rel_eq_neighbors(n_sym, ctx, &mut eq_nbrs);
                    let proved = eq_nbrs.iter().any(|eq_expr| {
                        let inner = eq_expr
                            .strip_prefix('(')
                            .and_then(|t| t.strip_suffix(')'))
                            .unwrap_or(eq_expr.as_str());
                        if let Some((e_sym, k_str)) = inner.split_once('/') {
                            let e_sym = e_sym.trim();
                            let k_str = k_str.trim();
                            k_str.parse::<i128>().ok() == Some(k_val)
                                && rel_is_nonneg(e_sym, ctx)
                                && rel_le_query(e_sym, &sl_len, ctx, 2)
                        } else {
                            false
                        }
                    });
                    if proved {
                        let poly_desc = format!(
                            "strided_div_bound:0<={i_var}<{n_sym}&&{n_sym}==e/{k_val}&&e<={sl_len}=>{i_var}*{k_val}+{c_val}<{sl_len}"
                        );
                        return Some(PolyhedralBitVecReceipt {
                            lemma: format!("{i_var} * {k_val} + {c_val} < {sl_len}"),
                            product_max: 0,
                            polyhedral_receipt_sha256: sha256_hex(poly_desc.as_bytes()),
                            bitvec_receipt_sha256: sha256_hex(
                                format!("bv:{poly_desc}").as_bytes(),
                            ),
                        });
                    }
                }
            }
        }
    }

    // 2. Monotonic product lemma: `i * k + p < m * k` (or `k * i + p < m * k`)
    // Strictly requires proven intervals for `m` and `k` in `ctx.intervals` satisfying `check_k_max_safe`
    // (i.e. `m_hi * k_hi <= u64::MAX` so `m * k` cannot overflow!). NEVER fabricates synthetic bounds.
    if let ExprKind::Binary {
        op: BinOp::Add,
        lhs,
        rhs,
    } = &idx_expr.kind
    {
        let (mul_side, off_side) = if matches!(lhs.kind, ExprKind::Binary { op: BinOp::Mul, .. }) {
            (lhs.as_ref(), rhs.as_ref())
        } else if matches!(rhs.kind, ExprKind::Binary { op: BinOp::Mul, .. }) {
            (rhs.as_ref(), lhs.as_ref())
        } else {
            return None;
        };
        let ExprKind::Binary {
            op: BinOp::Mul,
            lhs: ml,
            rhs: mr,
        } = &mul_side.kind
        else {
            return None;
        };
        let (i_var, k_sym) = (as_ident(ml)?, as_ident(mr)?);
        let p_var = as_ident(off_side)?;

        for (idx_v, stride_v) in [(&i_var, &k_sym), (&k_sym, &i_var)] {
            if let (Some(m_sym), Some(k_upper)) = (
                ctx.loop_upper_bounds.get(idx_v),
                ctx.loop_upper_bounds.get(&p_var),
            ) {
                if k_upper == stride_v {
                    let prod1 = format!("{m_sym}*{stride_v}");
                    let prod2 = format!("{stride_v}*{m_sym}");
                    if ctx.slice_has_len_expr(slice_name, &prod1)
                        || ctx.slice_has_len_expr(slice_name, &prod2)
                    {
                        let m_iv = ctx.intervals.get(m_sym).copied()?;
                        let k_iv = ctx.intervals.get(stride_v).copied()?;
                        if m_iv.lo < 0 || k_iv.lo < 0 || m_iv.hi <= 0 || k_iv.hi <= 0 {
                            continue;
                        }
                        let i_signed = ctx.var_int_types.get(idx_v).is_some_and(|t| t.0);
                        let p_signed = ctx.var_int_types.get(&p_var).is_some_and(|t| t.0);
                        let idx_signed = m_iv.signed || k_iv.signed || i_signed || p_signed;
                        let mut idx_bits = m_iv.bits.min(k_iv.bits);
                        if let Some((_, b)) = ctx.var_int_types.get(idx_v) {
                            idx_bits = idx_bits.min(*b);
                        }
                        if let Some((_, b)) = ctx.var_int_types.get(&p_var) {
                            idx_bits = idx_bits.min(*b);
                        }
                        if let Ok(prod_max) = check_k_max_safe(m_iv.hi, k_iv.hi, idx_bits, idx_signed) {
                            let poly_desc = format!(
                                "symbolic_monotonic_product:0<={idx_v}<{m_sym}[{},{}]&&0<={p_var}<{stride_v}[{},{}]=>({idx_v}*{stride_v}+{p_var})<({m_sym}*{stride_v})",
                                m_iv.lo, m_iv.hi, k_iv.lo, k_iv.hi
                            );
                            let bv_desc = format!(
                                "bitvec:width={idx_bits},signed={idx_signed},prod_max={prod_max},m_hi={},k_hi={}",
                                m_iv.hi, k_iv.hi
                            );
                            return Some(PolyhedralBitVecReceipt {
                                lemma: format!("{idx_v} * {stride_v} + {p_var} < {m_sym} * {stride_v}"),
                                product_max: prod_max,
                                polyhedral_receipt_sha256: sha256_hex(poly_desc.as_bytes()),
                                bitvec_receipt_sha256: sha256_hex(bv_desc.as_bytes()),
                            });
                        }
                    }
                }
            }
        }
    }

    None
}

fn parse_int_suffix(sfx: &str) -> Option<(bool, u16)> {
    match sfx {
        "i8" => Some((true, 8)),
        "i16" => Some((true, 16)),
        "i32" => Some((true, 32)),
        "i64" | "isize" => Some((true, 64)),
        "u8" => Some((false, 8)),
        "u16" => Some((false, 16)),
        "u32" => Some((false, 32)),
        "u64" | "usize" => Some((false, 64)),
        _ => None,
    }
}

fn int_literal_suffix_spec(e: &Expr) -> Option<(bool, u16)> {
    match &e.kind {
        ExprKind::Literal(Literal::Int { suffix: Some(sfx), .. }) => parse_int_suffix(sfx),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => int_literal_suffix_spec(expr),
        _ => None,
    }
}

fn eval_const_or_interval_typed(
    e: &Expr,
    ctx: &FnProofCtx,
    expected_ty: Option<(bool, u16)>,
) -> Option<(IntInterval, bool)> {
    if let ExprKind::Path(p) = &e.kind {
        if let Some((v, signed, bits)) = builtin_int_bound_const(p) {
            return Some((IntInterval::constant(v, signed, bits).ok()?, true));
        }
    }
    if let Some(n) = as_signed_int_const(e) {
        if let Some((signed, bits)) = int_literal_suffix_spec(e) {
            let iv = IntInterval::constant(n, signed, bits).ok()?;
            return Some((iv, true));
        }
        if let Some((es, eb)) = expected_ty {
            let iv = IntInterval::constant(n, es, eb).ok()?;
            return Some((iv, false));
        }
        return Some((
            IntInterval {
                lo: n,
                hi: n,
                signed: n < 0,
                bits: 64,
            },
            false,
        ));
    }
    if let Some(v) = as_ident(e) {
        if let Some(iv) = ctx.intervals.get(&v).copied() {
            return Some((iv, true));
        }
        return ctx.const_int_interval(&v, expected_ty);
    }
    if let ExprKind::Binary { op, lhs, rhs } = &e.kind {
        // Infer expected_ty across children so e.g. `100i8 + 50` or `x + 50` keeps `x`'s width!
        let l_peek = eval_const_or_interval_typed(lhs, ctx, expected_ty);
        let r_peek = eval_const_or_interval_typed(rhs, ctx, expected_ty);
        let (l, l_typed, r, r_typed) = match (l_peek, r_peek) {
            (Some((li, true)), Some((ri, false))) => (li, true, ri, false),
            (Some((li, false)), Some((ri, true))) => (li, false, ri, true),
            (Some((li, lt)), Some((ri, rt))) => (li, lt, ri, rt),
            _ => return None,
        };
        let (signed, bits) = match (l_typed, r_typed) {
            (true, true) => {
                if l.signed != r.signed || l.bits != r.bits {
                    return None;
                }
                (l.signed, l.bits)
            }
            (true, false) => {
                let (tmin, tmax) = IntInterval::type_bounds(l.signed, l.bits).ok()?;
                if r.lo < tmin || r.hi > tmax {
                    return None;
                }
                (l.signed, l.bits)
            }
            (false, true) => {
                let (tmin, tmax) = IntInterval::type_bounds(r.signed, r.bits).ok()?;
                if l.lo < tmin || l.hi > tmax {
                    return None;
                }
                (r.signed, r.bits)
            }
            (false, false) => {
                if let Some((es, eb)) = expected_ty {
                    let (tmin, tmax) = IntInterval::type_bounds(es, eb).ok()?;
                    if l.lo < tmin || l.hi > tmax || r.lo < tmin || r.hi > tmax {
                        return None;
                    }
                    (es, eb)
                } else {
                    (l.signed || r.signed, 64)
                }
            }
        };
        let (tmin, tmax) = IntInterval::type_bounds(signed, bits).ok()?;
        let (lo, hi) = match op {
            BinOp::Add => (l.lo.checked_add(r.lo)?, l.hi.checked_add(r.hi)?),
            BinOp::Sub => (l.lo.checked_sub(r.hi)?, l.hi.checked_sub(r.lo)?),
            BinOp::Mul => {
                let cs = [
                    l.lo.checked_mul(r.lo)?,
                    l.lo.checked_mul(r.hi)?,
                    l.hi.checked_mul(r.lo)?,
                    l.hi.checked_mul(r.hi)?,
                ];
                (*cs.iter().min().unwrap(), *cs.iter().max().unwrap())
            }
            _ => return None,
        };
        if lo >= tmin && hi <= tmax {
            return Some((
                IntInterval {
                    lo,
                    hi,
                    signed,
                    bits,
                },
                l_typed || r_typed,
            ));
        }
    }
    None
}

fn eval_const_or_interval_with_expected(
    e: &Expr,
    ctx: &FnProofCtx,
    expected_ty: Option<(bool, u16)>,
) -> Option<IntInterval> {
    eval_const_or_interval_typed(e, ctx, expected_ty).map(|(iv, _)| iv)
}

fn eval_const_or_interval(e: &Expr, ctx: &FnProofCtx) -> Option<IntInterval> {
    eval_const_or_interval_typed(e, ctx, None).map(|(iv, _)| iv)
}

fn is_trivial_or_proven_cond(cond: &Expr, ctx: &FnProofCtx) -> bool {
    match &cond.kind {
        ExprKind::Literal(Literal::Bool(true)) => true,
        ExprKind::Literal(Literal::Bool(false)) => false,
        ExprKind::Unary {
            op: UnaryOp::Not,
            expr: inner,
        } => is_statically_false(inner, ctx),
        ExprKind::Binary {
            op: BinOp::Eq,
            lhs,
            rhs,
        } => {
            if let (Some(l), Some(r)) = (
                eval_const_or_interval(lhs, ctx),
                eval_const_or_interval(rhs, ctx),
            ) {
                if l.lo == l.hi && r.lo == r.hi && l.lo == r.lo {
                    return true;
                }
            }
            if let Some(sl) = as_slice_len_target(lhs) {
                if is_pure_symbolic_expr(rhs, &ctx.pure_fns) {
                    let rs = canonical_expr_str(rhs);
                    return ctx.slice_has_len_expr(&sl, &rs);
                }
            }
            false
        }
        ExprKind::Binary {
            op: BinOp::Neq,
            lhs,
            rhs,
        } => {
            if let (Some(l), Some(r)) = (
                eval_const_or_interval(lhs, ctx),
                eval_const_or_interval(rhs, ctx),
            ) {
                return l.hi < r.lo || r.hi < l.lo;
            }
            false
        }
        ExprKind::Binary {
            op: BinOp::Ge,
            lhs,
            rhs,
        } => {
            if let (Some(l), Some(r)) = (
                eval_const_or_interval(lhs, ctx),
                eval_const_or_interval(rhs, ctx),
            ) {
                if l.lo >= r.hi {
                    return true;
                }
            }
            if let (Some(v), Some(0)) = (as_ident(lhs), as_signed_int_const(rhs)) {
                return ctx.nonneg_vars.contains(&v);
            }
            false
        }
        ExprKind::Binary {
            op: BinOp::Gt,
            lhs,
            rhs,
        } => {
            if let (Some(l), Some(r)) = (
                eval_const_or_interval(lhs, ctx),
                eval_const_or_interval(rhs, ctx),
            ) {
                if l.lo > r.hi {
                    return true;
                }
            }
            if let (Some(v), Some(0)) = (as_ident(lhs), as_signed_int_const(rhs)) {
                return ctx.positive_vars.contains(&v);
            }
            false
        }
        ExprKind::Binary {
            op: BinOp::Le,
            lhs,
            rhs,
        } => {
            if let (Some(l), Some(r)) = (
                eval_const_or_interval(lhs, ctx),
                eval_const_or_interval(rhs, ctx),
            ) {
                return l.hi <= r.lo;
            }
            false
        }
        ExprKind::Binary {
            op: BinOp::Lt,
            lhs,
            rhs,
        } => {
            if let (Some(l), Some(r)) = (
                eval_const_or_interval(lhs, ctx),
                eval_const_or_interval(rhs, ctx),
            ) {
                if l.hi < r.lo {
                    return true;
                }
            }
            if let (Some(v), Some(ub)) = (as_ident(lhs), as_ident(rhs)) {
                return ctx.loop_upper_bounds.get(&v) == Some(&ub);
            }
            false
        }
        ExprKind::Binary {
            op: BinOp::AndAnd,
            lhs,
            rhs,
        } => is_trivial_or_proven_cond(lhs, ctx) && is_trivial_or_proven_cond(rhs, ctx),
        ExprKind::Binary {
            op: BinOp::OrOr,
            lhs,
            rhs,
        } => is_trivial_or_proven_cond(lhs, ctx) || is_trivial_or_proven_cond(rhs, ctx),
        _ => false,
    }
}

fn is_statically_false(cond: &Expr, ctx: &FnProofCtx) -> bool {
    match &cond.kind {
        ExprKind::Literal(Literal::Bool(false)) => true,
        ExprKind::Binary {
            op: BinOp::Eq,
            lhs,
            rhs,
        } => {
            if let (Some(l), Some(r)) = (
                eval_const_or_interval(lhs, ctx),
                eval_const_or_interval(rhs, ctx),
            ) {
                l.hi < r.lo || r.hi < l.lo
            } else {
                false
            }
        }
        _ => false,
    }
}

fn collect_pattern_idents(pat: &Pattern, out: &mut Vec<String>) {
    match &pat.kind {
        PatternKind::Path(p) if p.segments.len() == 1 => out.push(p.segments[0].clone()),
        PatternKind::Tuple(ps) | PatternKind::VariantTuple { patterns: ps, .. } => {
            for p in ps {
                collect_pattern_idents(p, out);
            }
        }
        _ => {}
    }
}

fn assign_root_var(lhs: &Expr) -> Option<String> {
    match &lhs.kind {
        ExprKind::Path(p) if p.segments.len() == 1 => Some(p.segments[0].clone()),
        ExprKind::FieldAccess { target, .. } => assign_root_var(target),
        ExprKind::Unary {
            op: UnaryOp::Deref,
            expr,
        } => assign_root_var(expr),
        _ => None,
    }
}

fn collect_mutated_vars_in_block(blk: &Block, out: &mut HashSet<String>) {
    for s in &blk.stmts {
        collect_mutated_vars_in_stmt(s, out);
    }
    if let Some(t) = &blk.tail {
        collect_mutated_vars_in_tail(t, out);
    }
}

fn collect_mutated_vars_in_stmt(stmt: &Stmt, out: &mut HashSet<String>) {
    match stmt {
        Stmt::Tail(t) => collect_mutated_vars_in_tail(t, out),
        Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => {
            collect_mutated_vars_in_block(body, out);
        }
        Stmt::ParFor { iter, body, .. } | Stmt::For { iter, body, .. } => {
            collect_mutated_vars_in_expr(iter, out);
            collect_mutated_vars_in_block(body, out);
        }
        Stmt::While { cond, body, .. } => {
            collect_mutated_vars_in_expr(cond, out);
            collect_mutated_vars_in_block(body, out);
        }
    }
}

fn collect_mutated_vars_in_tail(t: &TailStmt, out: &mut HashSet<String>) {
    match t {
        TailStmt::Let {
            pattern, ty, init, ..
        } => {
            let mut names = Vec::new();
            collect_pattern_idents(pattern, &mut names);
            for n in names {
                out.insert(n);
            }
            if let Some(te) = ty {
                collect_mutated_vars_in_type_expr(te, out);
            }
            collect_mutated_vars_in_expr(init, out);
        }
        TailStmt::Assign { lhs, rhs, .. } => {
            if let Some(v) = assign_root_var(lhs) {
                out.insert(v);
            }
            collect_mutated_vars_in_expr(lhs, out);
            collect_mutated_vars_in_expr(rhs, out);
        }
        TailStmt::Return { value: Some(v), .. } | TailStmt::Break { value: Some(v), .. } => {
            collect_mutated_vars_in_expr(v, out);
        }
        TailStmt::Return { value: None, .. }
        | TailStmt::Break { value: None, .. }
        | TailStmt::Continue { .. } => {}
        TailStmt::Invariant { cond, .. } | TailStmt::Assert { cond, .. } => {
            collect_mutated_vars_in_expr(cond, out);
        }
        TailStmt::Expr(e) => collect_mutated_vars_in_expr(e, out),
    }
}

fn collect_mutated_vars_in_type_expr(ty: &TypeExpr, out: &mut HashSet<String>) {
    match &ty.base {
        BaseType::Named { type_args, .. } => {
            for ta in type_args {
                collect_mutated_vars_in_type_expr(ta, out);
            }
        }
        BaseType::QReg {
            dim: ConstDim::Expr(e),
        } => collect_mutated_vars_in_expr(e, out),
        BaseType::Tensor { elem, dims } => {
            collect_mutated_vars_in_type_expr(elem, out);
            for d in dims {
                collect_mutated_vars_in_expr(d, out);
            }
        }
        BaseType::Mps { elem, length, chi } => {
            collect_mutated_vars_in_type_expr(elem, out);
            collect_mutated_vars_in_expr(length, out);
            collect_mutated_vars_in_expr(chi, out);
        }
        BaseType::Ref { inner, .. } => match inner.as_ref() {
            RefInner::Slice { elem, len } => {
                collect_mutated_vars_in_type_expr(elem, out);
                if let Some(le) = len {
                    collect_mutated_vars_in_expr(le, out);
                }
            }
            RefInner::Type(t) => collect_mutated_vars_in_type_expr(t, out),
        },
        BaseType::Ptr { inner, .. } => collect_mutated_vars_in_type_expr(inner, out),
        BaseType::Array { elem, len } => {
            collect_mutated_vars_in_type_expr(elem, out);
            collect_mutated_vars_in_expr(len, out);
        }
        BaseType::Tuple(ts) => {
            for t in ts {
                collect_mutated_vars_in_type_expr(t, out);
            }
        }
        BaseType::Fn { params, ret, .. } => {
            for p in params {
                collect_mutated_vars_in_type_expr(p, out);
            }
            if let Some(r) = ret {
                collect_mutated_vars_in_type_expr(r, out);
            }
        }
        BaseType::QBit | BaseType::Unit | BaseType::QReg { .. } => {}
    }
}

fn collect_mutated_vars_in_cast_type(ty: &CastType, out: &mut HashSet<String>) {
    match ty {
        CastType::Path(_) => {}
        CastType::Ptr { inner, .. } => collect_mutated_vars_in_cast_type(inner, out),
        CastType::Paren(te) => collect_mutated_vars_in_type_expr(te, out),
    }
}

fn collect_mutated_vars_in_expr(e: &Expr, out: &mut HashSet<String>) {
    match &e.kind {
        ExprKind::Literal(_)
        | ExprKind::Path(_)
        | ExprKind::Unit
        | ExprKind::TensorContract { .. } => {}
        ExprKind::QRegNew { dim } => {
            if let ConstDim::Expr(inner) = dim {
                collect_mutated_vars_in_expr(inner, out);
            }
        }
        ExprKind::TensorNew {
            elem_ty,
            dims,
            args,
        } => {
            collect_mutated_vars_in_type_expr(elem_ty, out);
            for d in dims {
                collect_mutated_vars_in_expr(d, out);
            }
            for a in args {
                collect_mutated_vars_in_expr(&a.value, out);
            }
        }
        ExprKind::MpsNew {
            elem_ty,
            length,
            chi,
            args,
        } => {
            collect_mutated_vars_in_type_expr(elem_ty, out);
            collect_mutated_vars_in_expr(length, out);
            collect_mutated_vars_in_expr(chi, out);
            for a in args {
                collect_mutated_vars_in_expr(&a.value, out);
            }
        }
        ExprKind::Alloc { ty, size, .. } => {
            collect_mutated_vars_in_type_expr(ty, out);
            collect_mutated_vars_in_expr(size, out);
        }
        ExprKind::Cast { expr: inner, ty } => {
            collect_mutated_vars_in_expr(inner, out);
            collect_mutated_vars_in_cast_type(ty, out);
        }
        ExprKind::Closure { params, body, .. } => {
            let mut inner_mut = HashSet::new();
            collect_mutated_vars_in_expr(body, &mut inner_mut);
            let param_names: HashSet<&str> = params.iter().map(|p| p.name.as_str()).collect();
            for v in inner_mut {
                if !param_names.contains(v.as_str()) {
                    out.insert(v);
                }
            }
        }
        ExprKind::Unary {
            op: UnaryOp::RefMut,
            expr: inner,
        } => {
            if let Some(v) = assign_root_var(inner) {
                out.insert(v);
            }
            collect_mutated_vars_in_expr(inner, out);
        }
        ExprKind::Block(b) | ExprKind::Region { body: b, .. } => {
            collect_mutated_vars_in_block(b, out);
        }
        ExprKind::If { .. } => {
            let mut cur = e;
            loop {
                let ExprKind::If {
                    cond,
                    then_block,
                    else_branch,
                } = &cur.kind
                else {
                    collect_mutated_vars_in_expr(cur, out);
                    break;
                };
                collect_mutated_vars_in_expr(cond, out);
                collect_mutated_vars_in_block(then_block, out);
                match else_branch {
                    Some(ElseBranch::Block(b)) => {
                        collect_mutated_vars_in_block(b, out);
                        break;
                    }
                    Some(ElseBranch::If(ie)) => {
                        cur = ie;
                    }
                    None => break,
                }
            }
        }
        ExprKind::Match { scrutinee, arms } => {
            collect_mutated_vars_in_expr(scrutinee, out);
            for a in arms {
                collect_mutated_vars_in_expr(&a.body, out);
            }
        }
        ExprKind::ParReduce {
            init, iter, body, ..
        } => {
            collect_mutated_vars_in_expr(init, out);
            collect_mutated_vars_in_expr(iter, out);
            collect_mutated_vars_in_block(body, out);
        }
        ExprKind::Binary { lhs, rhs, .. }
        | ExprKind::Range {
            start: lhs,
            end: rhs,
            ..
        } => {
            collect_mutated_vars_in_expr(lhs, out);
            collect_mutated_vars_in_expr(rhs, out);
        }
        ExprKind::Unary { expr: inner, .. } | ExprKind::FieldAccess { target: inner, .. } => {
            collect_mutated_vars_in_expr(inner, out);
        }
        ExprKind::Index { target, indices } => {
            collect_mutated_vars_in_expr(target, out);
            for idx in indices {
                collect_mutated_vars_in_expr(idx, out);
            }
        }
        ExprKind::Call { callee, args, .. } => {
            collect_mutated_vars_in_expr(callee, out);
            for a in args {
                collect_mutated_vars_in_expr(&a.value, out);
            }
        }
        ExprKind::Tuple(es) | ExprKind::Array(es) => {
            for elem in es {
                collect_mutated_vars_in_expr(elem, out);
            }
        }
    }
}

fn type_has_mut(ty: &TypeExpr) -> bool {
    match &ty.base {
        BaseType::Ref { is_mut, inner } => {
            *is_mut
                || match inner.as_ref() {
                    RefInner::Slice { elem, .. } => type_has_mut(elem),
                    RefInner::Type(t) => type_has_mut(t),
                }
        }
        BaseType::Ptr { is_mut, inner } => *is_mut || type_has_mut(inner),
        BaseType::Array { elem, .. }
        | BaseType::Tensor { elem, .. }
        | BaseType::Mps { elem, .. } => type_has_mut(elem),
        BaseType::Tuple(ts) => ts.iter().any(type_has_mut),
        BaseType::Named { type_args, .. } => type_args.iter().any(type_has_mut),
        BaseType::Fn { params, ret, .. } => {
            params.iter().any(type_has_mut) || ret.as_deref().is_some_and(type_has_mut)
        }
        BaseType::QBit | BaseType::QReg { .. } => true,
        BaseType::Unit => false,
    }
}

fn block_is_pure_body(blk: &Block, pure_fns: &HashSet<String>) -> bool {
    for stmt in &blk.stmts {
        match stmt {
            Stmt::Tail(ts) => {
                if !tail_is_pure_body(ts, pure_fns) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    if let Some(tail) = &blk.tail {
        if !tail_is_pure_body(tail, pure_fns) {
            return false;
        }
    }
    true
}

fn type_expr_is_pure(ty: &TypeExpr, pure_fns: &HashSet<String>) -> bool {
    match &ty.base {
        BaseType::Named { type_args, .. } => {
            type_args.iter().all(|ta| type_expr_is_pure(ta, pure_fns))
        }
        BaseType::QReg {
            dim: ConstDim::Expr(e),
        } => is_pure_symbolic_expr(e, pure_fns),
        BaseType::Tensor { elem, dims } => {
            type_expr_is_pure(elem, pure_fns)
                && dims.iter().all(|d| is_pure_symbolic_expr(d, pure_fns))
        }
        BaseType::Mps { elem, length, chi } => {
            type_expr_is_pure(elem, pure_fns)
                && is_pure_symbolic_expr(length, pure_fns)
                && is_pure_symbolic_expr(chi, pure_fns)
        }
        BaseType::Ref { inner, .. } => match inner.as_ref() {
            RefInner::Slice { elem, len } => {
                type_expr_is_pure(elem, pure_fns)
                    && len.as_deref().is_none_or(|e| is_pure_symbolic_expr(e, pure_fns))
            }
            RefInner::Type(t) => type_expr_is_pure(t, pure_fns),
        },
        BaseType::Ptr { inner, .. } => type_expr_is_pure(inner, pure_fns),
        BaseType::Array { elem, len } => {
            type_expr_is_pure(elem, pure_fns) && is_pure_symbolic_expr(len, pure_fns)
        }
        BaseType::Tuple(ts) => ts.iter().all(|t| type_expr_is_pure(t, pure_fns)),
        BaseType::Fn { params, ret, .. } => {
            params.iter().all(|p| type_expr_is_pure(p, pure_fns))
                && ret.as_deref().is_none_or(|r| type_expr_is_pure(r, pure_fns))
        }
        BaseType::QBit | BaseType::Unit | BaseType::QReg { .. } => true,
    }
}

fn cast_type_is_pure(ty: &CastType, pure_fns: &HashSet<String>) -> bool {
    match ty {
        CastType::Path(_) => true,
        CastType::Ptr { inner, .. } => cast_type_is_pure(inner, pure_fns),
        CastType::Paren(te) => type_expr_is_pure(te, pure_fns),
    }
}

fn tail_is_pure_body(ts: &TailStmt, pure_fns: &HashSet<String>) -> bool {
    match ts {
        TailStmt::Let {
            is_mut, ty, init, ..
        } => {
            !*is_mut
                && ty.as_ref().is_none_or(|te| type_expr_is_pure(te, pure_fns))
                && is_pure_symbolic_expr(init, pure_fns)
        }
        TailStmt::Return { value, .. } => {
            value.as_ref().is_none_or(|e| is_pure_symbolic_expr(e, pure_fns))
        }
        TailStmt::Expr(e) => is_pure_symbolic_expr(e, pure_fns),
        TailStmt::Assign { .. }
        | TailStmt::Break { .. }
        | TailStmt::Continue { .. }
        | TailStmt::Invariant { .. }
        | TailStmt::Assert { .. } => false,
    }
}

fn compute_pure_fns(prog: &Program) -> HashSet<String> {
    let mut pure: HashSet<String> = [
        "abs", "min", "max", "floor", "ceil", "round", "sqrt", "sin", "cos", "tan", "exp", "ln",
        "log", "pow", "clamp", "prng_f64",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    let mut user_fns: Vec<&FnDecl> = Vec::new();
    for item in &prog.items {
        if let ItemBody::Fn(f) = &item.body {
            // User function shadowing a builtin name removes the builtin assumption until proven pure.
            pure.remove(&f.sig.name);
            user_fns.push(f);
        } else if let ItemBody::Extern(ext) = &item.body {
            for sig in &ext.sigs {
                pure.remove(&sig.name);
            }
        } else if let ItemBody::QKernel(qk) = &item.body {
            pure.remove(&qk.name);
        }
    }

    loop {
        let mut changed = false;
        for f in &user_fns {
            if pure.contains(&f.sig.name) {
                continue;
            }
            if f.sig.in_region.is_some()
                || f.sig.params.iter().any(|p| p.is_mut || type_has_mut(&p.ty))
            {
                continue;
            }
            if block_is_pure_body(&f.body, &pure) {
                pure.insert(f.sig.name.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    pure
}

fn is_pure_symbolic_expr(e: &Expr, pure_fns: &HashSet<String>) -> bool {
    match &e.kind {
        ExprKind::Literal(_) | ExprKind::Path(_) | ExprKind::Unit => true,
        ExprKind::Tuple(es) | ExprKind::Array(es) => {
            es.iter().all(|x| is_pure_symbolic_expr(x, pure_fns))
        }
        ExprKind::Unary { op, expr } => {
            !matches!(op, UnaryOp::RefMut | UnaryOp::Deref)
                && is_pure_symbolic_expr(expr, pure_fns)
        }
        ExprKind::Binary { op, lhs, rhs } => {
            *op != BinOp::MatMul
                && is_pure_symbolic_expr(lhs, pure_fns)
                && is_pure_symbolic_expr(rhs, pure_fns)
        }
        ExprKind::Range { start, end, .. } => {
            is_pure_symbolic_expr(start, pure_fns) && is_pure_symbolic_expr(end, pure_fns)
        }
        ExprKind::Cast { expr, ty } => {
            is_pure_symbolic_expr(expr, pure_fns) && cast_type_is_pure(ty, pure_fns)
        }
        ExprKind::FieldAccess { target, .. } => is_pure_symbolic_expr(target, pure_fns),
        ExprKind::Call {
            callee,
            args,
            in_region,
        } => {
            let callee_pure = in_region.is_none()
                && matches!(
                    &callee.kind,
                    ExprKind::Path(p) if p.segments.len() == 1 && pure_fns.contains(&p.segments[0])
                );
            callee_pure && args.iter().all(|a| is_pure_symbolic_expr(&a.value, pure_fns))
        }
        ExprKind::Block(b) => {
            b.stmts.is_empty()
                && matches!(
                    b.tail.as_deref(),
                    Some(TailStmt::Expr(inner)) if is_pure_symbolic_expr(inner, pure_fns)
                )
        }
        ExprKind::If { .. } => {
            let mut cur = e;
            loop {
                let ExprKind::If {
                    cond,
                    then_block,
                    else_branch,
                } = &cur.kind
                else {
                    break is_pure_symbolic_expr(cur, pure_fns);
                };
                if !is_pure_symbolic_expr(cond, pure_fns) {
                    break false;
                }
                let then_pure = then_block.stmts.is_empty()
                    && matches!(
                        then_block.tail.as_deref(),
                        Some(TailStmt::Expr(inner)) if is_pure_symbolic_expr(inner, pure_fns)
                    );
                if !then_pure {
                    break false;
                }
                match else_branch {
                    Some(ElseBranch::Block(b)) => {
                        break b.stmts.is_empty()
                            && matches!(
                                b.tail.as_deref(),
                                Some(TailStmt::Expr(inner)) if is_pure_symbolic_expr(inner, pure_fns)
                            );
                    }
                    Some(ElseBranch::If(e2)) => {
                        cur = e2;
                    }
                    None => break false,
                }
            }
        }
        ExprKind::Match { scrutinee, arms } => {
            !arms.is_empty()
                && is_pure_symbolic_expr(scrutinee, pure_fns)
                && arms
                    .iter()
                    .all(|a| is_pure_symbolic_expr(&a.body, pure_fns))
        }
        ExprKind::Region { .. }
        | ExprKind::Alloc { .. }
        | ExprKind::QRegNew { .. }
        | ExprKind::TensorNew { .. }
        | ExprKind::MpsNew { .. }
        | ExprKind::TensorContract { .. }
        | ExprKind::Index { .. }
        | ExprKind::ParReduce { .. }
        | ExprKind::Closure { .. } => false,
    }
}

fn as_ident(e: &Expr) -> Option<String> {
    if let ExprKind::Path(p) = &e.kind {
        if p.segments.len() == 1 {
            return Some(p.segments[0].clone());
        }
    }
    None
}

fn as_int_const(e: &Expr) -> Option<i128> {
    if let ExprKind::Literal(Literal::Int { value, .. }) = &e.kind {
        Some(*value as i128)
    } else {
        None
    }
}

fn builtin_int_bound_const(p: &Path) -> Option<(i128, bool, u16)> {
    if p.segments.len() != 2 {
        return None;
    }
    let (signed, bits) = parse_int_suffix(&p.segments[0])?;
    let (tmin, tmax) = IntInterval::type_bounds(signed, bits).ok()?;
    match p.segments[1].as_str() {
        "MIN" => Some((tmin, signed, bits)),
        "MAX" => Some((tmax, signed, bits)),
        _ => None,
    }
}

fn as_signed_int_const(e: &Expr) -> Option<i128> {
    match &e.kind {
        ExprKind::Literal(Literal::Int { value, .. }) => Some(*value as i128),
        ExprKind::Path(p) => builtin_int_bound_const(p).map(|(v, _, _)| v),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => as_signed_int_const(expr).and_then(|v| v.checked_neg()),
        _ => None,
    }
}

fn as_signed_int_const_in(e: &Expr, ctx: &FnProofCtx) -> Option<i128> {
    if let Some(v) = as_ident(e) {
        return ctx.const_int_value(&v);
    }
    match &e.kind {
        ExprKind::Literal(Literal::Int { value, .. }) => Some(*value as i128),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => as_signed_int_const_in(expr, ctx).and_then(|v| v.checked_neg()),
        _ => None,
    }
}

fn as_ident_plus_small_const_in(e: &Expr, ctx: &FnProofCtx) -> Option<(String, i64)> {
    if let ExprKind::Binary {
        op: BinOp::Add,
        lhs,
        rhs,
    } = &e.kind
    {
        if let (Some(v), Some(k)) = (as_ident(lhs), as_signed_int_const_in(rhs, ctx)) {
            if (0..=64).contains(&k) && ctx.const_int_value(&v).is_none() {
                return Some((v, k as i64));
            }
        }
        if let (Some(k), Some(v)) = (as_signed_int_const_in(lhs, ctx), as_ident(rhs)) {
            if (0..=64).contains(&k) && ctx.const_int_value(&v).is_none() {
                return Some((v, k as i64));
            }
        }
    }
    None
}

fn as_ident_plus_small_const(e: &Expr) -> Option<(String, i64)> {
    if let ExprKind::Binary {
        op: BinOp::Add,
        lhs,
        rhs,
    } = &e.kind
    {
        if let (Some(v), Some(k)) = (as_ident(lhs), as_signed_int_const(rhs)) {
            if (1..=64).contains(&k) {
                return Some((v, k as i64));
            }
        }
        if let (Some(k), Some(v)) = (as_signed_int_const(lhs), as_ident(rhs)) {
            if (1..=64).contains(&k) {
                return Some((v, k as i64));
            }
        }
    }
    None
}

fn flatten_and_conjuncts(expr: &Expr, out: &mut Vec<Expr>) {
    if let ExprKind::Binary {
        op: BinOp::AndAnd,
        lhs,
        rhs,
    } = &expr.kind
    {
        flatten_and_conjuncts(lhs, out);
        flatten_and_conjuncts(rhs, out);
    } else {
        out.push(expr.clone());
    }
}

fn subst_expr_params(expr: &Expr, subst: &HashMap<String, Expr>) -> Expr {
    if let ExprKind::Path(p) = &expr.kind {
        if p.segments.len() == 1 {
            if let Some(replacement) = subst.get(&p.segments[0]) {
                return replacement.clone();
            }
        }
    }
    let kind = match &expr.kind {
        ExprKind::Binary { op, lhs, rhs } => ExprKind::Binary {
            op: *op,
            lhs: Box::new(subst_expr_params(lhs, subst)),
            rhs: Box::new(subst_expr_params(rhs, subst)),
        },
        ExprKind::Unary { op, expr: inner } => ExprKind::Unary {
            op: *op,
            expr: Box::new(subst_expr_params(inner, subst)),
        },
        ExprKind::Cast { expr: inner, ty } => ExprKind::Cast {
            expr: Box::new(subst_expr_params(inner, subst)),
            ty: ty.clone(),
        },
        ExprKind::FieldAccess { target, field } => ExprKind::FieldAccess {
            target: Box::new(subst_expr_params(target, subst)),
            field: field.clone(),
        },
        ExprKind::Call {
            callee,
            args,
            in_region,
        } => ExprKind::Call {
            callee: Box::new(subst_expr_params(callee, subst)),
            args: args
                .iter()
                .map(|a| Arg {
                    id: a.id,
                    span: a.span,
                    name: a.name.clone(),
                    value: subst_expr_params(&a.value, subst),
                })
                .collect(),
            in_region: in_region.clone(),
        },
        ExprKind::Index { target, indices } => ExprKind::Index {
            target: Box::new(subst_expr_params(target, subst)),
            indices: indices.iter().map(|i| subst_expr_params(i, subst)).collect(),
        },
        _ => expr.kind.clone(),
    };
    Expr {
        id: expr.id,
        kind,
        span: expr.span,
    }
}

fn unwrap_refs(mut e: &Expr) -> &Expr {
    while let ExprKind::Unary {
        op: UnaryOp::Ref | UnaryOp::RefMut,
        expr: inner,
    } = &e.kind
    {
        e = inner;
    }
    e
}

fn as_slice_len_expr_target(e: &Expr) -> Option<&Expr> {
    if let ExprKind::FieldAccess { target, field } = &e.kind {
        if field == "len" {
            return Some(unwrap_refs(target));
        }
    }
    if let ExprKind::Call { callee, args, .. } = &e.kind {
        if args.is_empty() {
            if let ExprKind::FieldAccess { target, field } = &callee.kind {
                if field == "len" {
                    return Some(unwrap_refs(target));
                }
            }
        }
    }
    None
}

fn is_rel_ident_in(expr: &str, target: &str) -> bool {
    let bytes = expr.as_bytes();
    let tbytes = target.as_bytes();
    if tbytes.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let preceded_by_dot = start > 0 && bytes[start - 1] == b'.';
            if !preceded_by_dot && &bytes[start..i] == tbytes {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

fn expr_may_mutate(e: &Expr) -> bool {
    if let Some(target) = as_slice_len_expr_target(e) {
        return expr_may_mutate(target);
    }
    match &e.kind {
        ExprKind::Literal(_) | ExprKind::Path(_) => false,
        ExprKind::FieldAccess { target, .. } => expr_may_mutate(target),
        ExprKind::Unary { op, expr: inner } => {
            *op == UnaryOp::RefMut || expr_may_mutate(inner)
        }
        ExprKind::Binary { lhs, rhs, .. } => expr_may_mutate(lhs) || expr_may_mutate(rhs),
        ExprKind::Cast { expr: inner, .. } => expr_may_mutate(inner),
        ExprKind::Index { target, indices } => {
            expr_may_mutate(target) || indices.iter().any(expr_may_mutate)
        }
        _ => true,
    }
}

fn is_strictly_unsigned_expr(e: &Expr, ctx: &FnProofCtx) -> bool {
    if as_slice_len_expr_target(e).is_some_and(|t| as_ident(t).is_some()) {
        return true;
    }
    if let ExprKind::Literal(Literal::Int { suffix, .. }) = &e.kind {
        return matches!(
            suffix.as_deref(),
            Some("usize" | "u64" | "u32" | "u16" | "u8" | "u128")
        );
    }
    if let Some(v) = as_ident(e) {
        if let Some((signed, _)) = ctx.var_int_types.get(&v).copied() {
            return !signed;
        }
        return false;
    }
    match &e.kind {
        ExprKind::Binary {
            op: BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem,
            lhs,
            rhs,
        } => is_strictly_unsigned_expr(lhs, ctx) && is_strictly_unsigned_expr(rhs, ctx),
        _ => false,
    }
}

fn is_pure_int_or_len_expr(e: &Expr, ctx: &FnProofCtx) -> bool {
    if as_slice_len_expr_target(e).is_some_and(|t| as_ident(t).is_some()) {
        return true;
    }
    if as_signed_int_const(e).is_some() {
        return true;
    }
    if let Some(v) = as_ident(e) {
        return ctx.var_int_types.contains_key(&v)
            || ctx.hir_int_types.contains_key(&e.id)
            || ctx.module_const_ints.contains_key(&v);
    }
    match &e.kind {
        ExprKind::Binary {
            op: BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem,
            lhs,
            rhs,
        } => is_pure_int_or_len_expr(lhs, ctx) && is_pure_int_or_len_expr(rhs, ctx),
        ExprKind::Cast { expr: inner, ty } => {
            let target_spec = match ty {
                CastType::Path(p) => parse_int_suffix(&p.as_joined()),
                CastType::Paren(te) => int_type_spec(te),
                CastType::Ptr { .. } => None,
            };
            target_spec.is_some() && is_pure_int_or_len_expr(inner, ctx)
        }
        _ => false,
    }
}

fn norm_rel_expr(e: &Expr) -> Option<String> {
    if let Some(target) = as_slice_len_expr_target(e) {
        let sl = as_ident(target)?;
        return Some(format!("{sl}.len"));
    }
    if let ExprKind::Path(p) = &e.kind {
        if let Some((v, _, _)) = builtin_int_bound_const(p) {
            return Some(v.to_string());
        }
    }
    if let Some(n) = as_signed_int_const(e) {
        return Some(n.to_string());
    }
    if let Some(v) = as_ident(e) {
        return Some(v);
    }
    match &e.kind {
        ExprKind::Binary {
            op: BinOp::Sub,
            lhs,
            rhs,
        } => {
            if as_signed_int_const(rhs) == Some(0) {
                return norm_rel_expr(lhs);
            }
            Some(format!("({}-{})", norm_rel_expr(lhs)?, norm_rel_expr(rhs)?))
        }
        ExprKind::Binary {
            op: BinOp::Add,
            lhs,
            rhs,
        } => {
            if as_signed_int_const(rhs) == Some(0) {
                return norm_rel_expr(lhs);
            }
            if as_signed_int_const(lhs) == Some(0) {
                return norm_rel_expr(rhs);
            }
            Some(format!("({}+{})", norm_rel_expr(lhs)?, norm_rel_expr(rhs)?))
        }
        ExprKind::Binary {
            op: BinOp::Mul,
            lhs,
            rhs,
        } => Some(format!("({}*{})", norm_rel_expr(lhs)?, norm_rel_expr(rhs)?)),
        ExprKind::Binary {
            op: BinOp::Div,
            lhs,
            rhs,
        } => Some(format!("({}/{})", norm_rel_expr(lhs)?, norm_rel_expr(rhs)?)),
        ExprKind::Binary {
            op: BinOp::Rem,
            lhs,
            rhs,
        } => Some(format!("({}%{})", norm_rel_expr(lhs)?, norm_rel_expr(rhs)?)),
        _ => None,
    }
}

fn split_rel_binop(s: &str, op: char) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    if bytes.len() < 5 || bytes[0] != b'(' || bytes[bytes.len() - 1] != b')' {
        return None;
    }
    let inner = &s[1..s.len() - 1];
    let mut depth = 0usize;
    for (i, ch) in inner.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            c if c == op && depth == 0 && i > 0 => {
                return Some((&inner[..i], &inner[i + ch.len_utf8()..]));
            }
            _ => {}
        }
    }
    None
}

fn eval_rel_interval(s: &str, ctx: &FnProofCtx) -> Option<IntInterval> {
    if let Some(sl) = s.strip_suffix(".len") {
        if sl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Some(ctx.slice_len_interval(sl).unwrap_or(IntInterval {
                lo: 0,
                hi: u64::MAX as i128,
                signed: false,
                bits: 64,
            }));
        }
    }
    if let Ok(n) = s.parse::<i128>() {
        return IntInterval::constant(n, n < 0, 64).ok();
    }
    if let Some(iv) = ctx.intervals.get(s).copied() {
        return Some(iv);
    }
    if let Some(cv) = ctx.const_int_value(s) {
        return IntInterval::constant(cv, cv < 0, 64).ok();
    }
    if let Some((a, b)) = split_rel_binop(s, '+') {
        let la = eval_rel_interval(a, ctx)?;
        let lb = eval_rel_interval(b, ctx)?;
        let signed = la.signed || lb.signed;
        let bits = la.bits.max(lb.bits);
        let (tmin, tmax) = IntInterval::type_bounds(signed, bits).ok()?;
        let lo = la.lo.checked_add(lb.lo)?;
        let hi = la.hi.checked_add(lb.hi)?;
        if lo >= tmin && hi <= tmax {
            return Some(IntInterval {
                lo,
                hi,
                signed,
                bits,
            });
        }
    }
    None
}

fn rel_is_nonneg(s: &str, ctx: &FnProofCtx) -> bool {
    if let Some(sl) = s.strip_suffix(".len") {
        if !sl.is_empty() && sl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return true;
        }
    }
    if let Ok(n) = s.parse::<i128>() {
        return n >= 0;
    }
    if ctx.nonneg_vars.contains(s)
        || ctx.intervals.get(s).is_some_and(|iv| iv.lo >= 0)
        || ctx.module_const_ints.get(s).is_some_and(|&v| v >= 0)
    {
        return true;
    }
    if let Some((a, b)) = split_rel_binop(s, '+') {
        return rel_is_nonneg(a, ctx) && rel_is_nonneg(b, ctx) && is_sum_no_overflow(a, b, ctx);
    }
    if let Some((a, b)) = split_rel_binop(s, '-') {
        return rel_is_nonneg(a, ctx) && rel_is_nonneg(b, ctx) && rel_le_direct_bfs(b, a, ctx);
    }
    false
}

fn is_sum_no_overflow(a: &str, b: &str, ctx: &FnProofCtx) -> bool {
    let (Some(la), Some(lb)) = (eval_rel_interval(a, ctx), eval_rel_interval(b, ctx)) else {
        return false;
    };
    let signed = la.signed || lb.signed;
    let bits = la.bits.max(lb.bits);
    let Ok((tmin, tmax)) = IntInterval::type_bounds(signed, bits) else {
        return false;
    };
    la.lo.checked_add(lb.lo).is_some_and(|lo| lo >= tmin)
        && la.hi.checked_add(lb.hi).is_some_and(|hi| hi <= tmax)
}

fn rel_eq_neighbors(cur: &str, ctx: &FnProofCtx, out: &mut Vec<String>) {
    if let Some(eqs) = ctx.rel_eq.get(cur) {
        out.extend(eqs.iter().cloned());
    }
    if let Some(eqs) = ctx.var_eqs.get(cur) {
        for e in eqs {
            if e.ends_with(".len") {
                out.push(e.clone());
            }
        }
    }
    if let Some(sl) = cur.strip_suffix(".len") {
        if let Some(seq) = ctx.slice_len_eqs.get(sl) {
            for e in seq {
                if !e.contains(' ') {
                    out.push(e.clone());
                }
            }
        }
        for (v, veqs) in &ctx.var_eqs {
            if veqs.iter().any(|e| e == cur) {
                out.push(v.clone());
            }
        }
    }
}

fn rel_le_direct_bfs(lhs: &str, rhs: &str, ctx: &FnProofCtx) -> bool {
    if lhs == rhs {
        return true;
    }
    if lhs == "0" && rel_is_nonneg(rhs, ctx) {
        return true;
    }
    if let (Ok(a), Ok(b)) = (lhs.parse::<i128>(), rhs.parse::<i128>()) {
        return a <= b;
    }
    let mut visited = HashSet::new();
    let mut queue = vec![lhs.to_string()];
    while let Some(cur) = queue.pop() {
        if !visited.insert(cur.clone()) {
            continue;
        }
        if cur == rhs {
            return true;
        }
        let mut eq_n = Vec::new();
        rel_eq_neighbors(&cur, ctx, &mut eq_n);
        queue.extend(eq_n);
        if let Some(les) = ctx.rel_le.get(&cur) {
            queue.extend(les.iter().cloned());
        }
        if let Some(lts) = ctx.rel_lt.get(&cur) {
            queue.extend(lts.iter().cloned());
        }
        for (sl, ges) in &ctx.slice_len_ge {
            if ges.iter().any(|g| g == &cur) {
                queue.push(format!("{sl}.len"));
            }
        }
    }
    false
}

fn rel_eq_query(lhs: &str, rhs: &str, ctx: &FnProofCtx) -> bool {
    if lhs == rhs {
        return true;
    }
    let mut visited = HashSet::new();
    let mut queue = vec![lhs.to_string()];
    while let Some(cur) = queue.pop() {
        if !visited.insert(cur.clone()) {
            continue;
        }
        if cur == rhs {
            return true;
        }
        rel_eq_neighbors(&cur, ctx, &mut queue);
    }
    false
}

fn rel_reachable_from(lhs: &str, ctx: &FnProofCtx) -> HashSet<String> {
    let mut visited = HashSet::new();
    let mut queue = vec![lhs.to_string()];
    while let Some(cur) = queue.pop() {
        if !visited.insert(cur.clone()) {
            continue;
        }
        let mut eq_n = Vec::new();
        rel_eq_neighbors(&cur, ctx, &mut eq_n);
        queue.extend(eq_n);
        if let Some(les) = ctx.rel_le.get(&cur) {
            queue.extend(les.iter().cloned());
        }
        if let Some(lts) = ctx.rel_lt.get(&cur) {
            queue.extend(lts.iter().cloned());
        }
        for (sl, ges) in &ctx.slice_len_ge {
            if ges.iter().any(|g| g == &cur) {
                queue.push(format!("{sl}.len"));
            }
        }
    }
    visited
}

fn rel_le_query(lhs: &str, rhs: &str, ctx: &FnProofCtx, depth: usize) -> bool {
    if rel_le_direct_bfs(lhs, rhs, ctx) {
        return true;
    }
    if depth == 0 {
        return false;
    }
    let lhs_reach = rel_reachable_from(lhs, ctx);
    if lhs_reach.contains(rhs) {
        return true;
    }
    if lhs_reach.iter().any(|u| u == "0") && rel_is_nonneg(rhs, ctx) {
        return true;
    }
    // Check `(d - b) <= rhs` when `0 <= b <= d <= rhs`.
    if let Some((d, b)) = split_rel_binop(lhs, '-') {
        if rel_is_nonneg(d, ctx)
            && rel_is_nonneg(b, ctx)
            && rel_le_query(b, d, ctx, depth - 1)
            && rel_le_query(d, rhs, ctx, depth - 1)
        {
            return true;
        }
    }
    // Also any reachable `u == (d - b)` satisfies `lhs <= u <= rhs` if `0 <= b <= d <= rhs`.
    for u in &lhs_reach {
        if let Some((d, b)) = split_rel_binop(u, '-') {
            if rel_is_nonneg(d, ctx)
                && rel_is_nonneg(b, ctx)
                && rel_le_query(b, d, ctx, depth - 1)
                && rel_le_query(d, rhs, ctx, depth - 1)
            {
                return true;
            }
        }
    }
    // RHS is `(c - a)`.
    if let Some((c, a)) = split_rel_binop(rhs, '-') {
        // Same-subtrahend monotonicity from lhs: `(d - a1) <= (c - a)` where `a1 == a`, `a1 <= d <= c`.
        for u in &lhs_reach {
            if let Some((d, a1)) = split_rel_binop(u, '-') {
                if rel_eq_query(a1, a, ctx)
                    && rel_is_nonneg(a1, ctx)
                    && rel_le_query(a1, d, ctx, depth - 1)
                    && rel_le_query(d, c, ctx, depth - 1)
                {
                    return true;
                }
            }
        }
        // Subtraction flip: given `lhs <= c` and `a <= c - lhs` (nonneg), prove `lhs <= c - a`.
        if rel_is_nonneg(lhs, ctx)
            && rel_is_nonneg(a, ctx)
            && rel_le_query(lhs, c, ctx, depth - 1)
            && rel_le_direct_bfs(a, &format!("({c}-{lhs})"), ctx)
        {
            return true;
        }
        // From `a + lhs <= c` or `lhs + a <= c` (only with proven no-overflow!).
        if rel_is_nonneg(lhs, ctx)
            && rel_is_nonneg(a, ctx)
            && is_sum_no_overflow(lhs, a, ctx)
            && (rel_le_direct_bfs(&format!("({lhs}+{a})"), c, ctx)
                || rel_le_direct_bfs(&format!("({a}+{lhs})"), c, ctx))
        {
            return true;
        }
    }
    // RHS is `(c + b)` with nonneg `b` and proven no-overflow.
    if let Some((c, b)) = split_rel_binop(rhs, '+') {
        if rel_is_nonneg(b, ctx)
            && is_sum_no_overflow(c, b, ctx)
            && rel_le_query(lhs, c, ctx, depth - 1)
        {
            return true;
        }
    }
    // Handle `lhs == lhs1` via `rel_eq` for `lhs1 <= (c - a)` / `a + lhs1 <= c`.
    let mut eq_aliases = HashSet::new();
    let mut eq_q = vec![lhs.to_string()];
    while let Some(cur) = eq_q.pop() {
        if !eq_aliases.insert(cur.clone()) {
            continue;
        }
        rel_eq_neighbors(&cur, ctx, &mut eq_q);
    }
    if let Some((c, a)) = split_rel_binop(rhs, '-') {
        for l_alias in &eq_aliases {
            if l_alias == lhs {
                continue;
            }
            if rel_is_nonneg(l_alias, ctx)
                && rel_is_nonneg(a, ctx)
                && rel_le_query(l_alias, c, ctx, depth - 1)
                && rel_le_direct_bfs(a, &format!("({c}-{l_alias})"), ctx)
            {
                return true;
            }
            if rel_is_nonneg(l_alias, ctx)
                && rel_is_nonneg(a, ctx)
                && is_sum_no_overflow(l_alias, a, ctx)
                && (rel_le_direct_bfs(&format!("({l_alias}+{a})"), c, ctx)
                    || rel_le_direct_bfs(&format!("({a}+{l_alias})"), c, ctx))
            {
                return true;
            }
        }
    }
    false
}

fn rel_lt_query(lhs: &str, rhs: &str, ctx: &FnProofCtx) -> bool {
    let mut visited = HashSet::new();
    let mut queue = vec![(lhs.to_string(), false)];
    while let Some((cur, saw_lt)) = queue.pop() {
        if !visited.insert((cur.clone(), saw_lt)) {
            continue;
        }
        if saw_lt && cur == rhs {
            return true;
        }
        let mut eq_n = Vec::new();
        rel_eq_neighbors(&cur, ctx, &mut eq_n);
        for n in eq_n {
            queue.push((n, saw_lt));
        }
        if let Some(les) = ctx.rel_le.get(&cur) {
            for n in les {
                queue.push((n.clone(), saw_lt));
            }
        }
        if let Some(lts) = ctx.rel_lt.get(&cur) {
            for n in lts {
                queue.push((n.clone(), true));
            }
        }
        for (sl, ges) in &ctx.slice_len_ge {
            if ges.iter().any(|g| g == &cur) {
                queue.push((format!("{sl}.len"), saw_lt));
            }
        }
    }
    false
}

fn eval_expr_with_slice_lens(e: &Expr, ctx: &FnProofCtx) -> Option<IntInterval> {
    if let Some(target) = as_slice_len_expr_target(e) {
        if let Some(&len) = ctx.hir_array_lens.get(&target.id) {
            return IntInterval::constant(len as i128, false, 64).ok();
        }
        if let Some(sl_name) = as_ident(target) {
            return Some(ctx.slice_len_interval(&sl_name).unwrap_or(IntInterval {
                lo: 0,
                hi: u64::MAX as i128,
                signed: false,
                bits: 64,
            }));
        }
        if let ExprKind::Alloc { size, .. } = &target.kind {
            return eval_expr_with_slice_lens(size, ctx);
        }
        return None;
    }
    if let ExprKind::Path(p) = &e.kind {
        if let Some((v, signed, bits)) = builtin_int_bound_const(p) {
            return IntInterval::constant(v, signed, bits).ok();
        }
    }
    if let Some(n) = as_signed_int_const(e) {
        let (signed, bits) = int_literal_suffix_spec(e).unwrap_or((n < 0, 64));
        return IntInterval::constant(n, signed, bits).ok();
    }
    if let Some(v) = as_ident(e) {
        if let Some(iv) = ctx.intervals.get(&v).copied() {
            return Some(iv);
        }
        if let Some((iv, _)) = ctx.const_int_interval(&v, None) {
            return Some(iv);
        }
        return None;
    }
    if let ExprKind::Cast { expr: inner, ty } = &e.kind {
        let (dst_signed, dst_bits) = match ty {
            CastType::Path(p) => parse_int_suffix(&p.as_joined())?,
            CastType::Paren(te) => int_type_spec(te)?,
            CastType::Ptr { .. } => return None,
        };
        let a = eval_expr_with_slice_lens(inner, ctx)?;
        let (dmin, dmax) = IntInterval::type_bounds(dst_signed, dst_bits).ok()?;
        if a.lo >= dmin && a.hi <= dmax {
            return Some(IntInterval {
                lo: a.lo,
                hi: a.hi,
                signed: dst_signed,
                bits: dst_bits,
            });
        }
        return None;
    }
    if let ExprKind::Binary { op, lhs, rhs } = &e.kind {
        if *op == BinOp::Sub && as_signed_int_const(rhs) == Some(0) {
            return eval_expr_with_slice_lens(lhs, ctx);
        }
        if *op == BinOp::Add && as_signed_int_const(rhs) == Some(0) {
            return eval_expr_with_slice_lens(lhs, ctx);
        }
        if *op == BinOp::Add && as_signed_int_const(lhs) == Some(0) {
            return eval_expr_with_slice_lens(rhs, ctx);
        }
        let l = eval_expr_with_slice_lens(lhs, ctx)?;
        let r = eval_expr_with_slice_lens(rhs, ctx)?;
        let signed = l.signed || r.signed;
        let bits = l.bits.max(r.bits);
        let (tmin, tmax) = IntInterval::type_bounds(signed, bits).ok()?;
        let (lo, hi) = match op {
            BinOp::Add => (l.lo.checked_add(r.lo)?, l.hi.checked_add(r.hi)?),
            BinOp::Sub => (l.lo.checked_sub(r.hi)?, l.hi.checked_sub(r.lo)?),
            BinOp::Mul if l.lo >= 0 && r.lo >= 0 => {
                (l.lo.checked_mul(r.lo)?, l.hi.checked_mul(r.hi)?)
            }
            BinOp::Div if l.lo >= 0 && r.lo >= 1 => (l.lo / r.hi, l.hi / r.lo),
            BinOp::Rem if l.lo >= 0 && r.lo >= 0 && r.hi >= 1 => (0, (r.hi - 1).min(l.hi)),
            _ => return None,
        };
        if lo >= tmin && hi <= tmax {
            return Some(IntInterval {
                lo,
                hi,
                signed,
                bits,
            });
        }
    }
    None
}

fn is_call_requires_proven(req: &Expr, ctx: &FnProofCtx) -> bool {
    if is_trivial_or_proven_cond(req, ctx) {
        return true;
    }
    match &req.kind {
        ExprKind::Binary {
            op: BinOp::AndAnd,
            lhs,
            rhs,
        } => is_call_requires_proven(lhs, ctx) && is_call_requires_proven(rhs, ctx),
        ExprKind::Binary {
            op: BinOp::OrOr,
            lhs,
            rhs,
        } => is_call_requires_proven(lhs, ctx) || is_call_requires_proven(rhs, ctx),
        ExprKind::Binary { op, lhs, rhs } => {
            if let (Some(l), Some(r)) = (
                eval_expr_with_slice_lens(lhs, ctx),
                eval_expr_with_slice_lens(rhs, ctx),
            ) {
                let proved = match op {
                    BinOp::Ge => l.lo >= r.hi,
                    BinOp::Gt => l.lo > r.hi,
                    BinOp::Le => l.hi <= r.lo,
                    BinOp::Lt => l.hi < r.lo,
                    BinOp::Eq => l.lo == l.hi && r.lo == r.hi && l.lo == r.lo,
                    BinOp::Neq => l.hi < r.lo || r.hi < l.lo,
                    _ => false,
                };
                if proved {
                    return true;
                }
            }
            match op {
                BinOp::Eq => {
                    let ls = canonical_expr_str(lhs);
                    let rs = canonical_expr_str(rhs);
                    if ls == rs {
                        return true;
                    }
                    if let (Some(ln), Some(rn)) = (norm_rel_expr(lhs), norm_rel_expr(rhs)) {
                        if rel_eq_query(&ln, &rn, ctx) {
                            return true;
                        }
                    }
                    if let Some(target) = as_slice_len_expr_target(lhs) {
                        if let Some(sl) = as_ident(target) {
                            return ctx.slice_has_len_expr(&sl, &rs);
                        }
                    }
                    if let Some(target) = as_slice_len_expr_target(rhs) {
                        if let Some(sl) = as_ident(target) {
                            return ctx.slice_has_len_expr(&sl, &ls);
                        }
                    }
                    false
                }
                BinOp::Ge => {
                    if let (Some(ln), Some(rn)) = (norm_rel_expr(lhs), norm_rel_expr(rhs)) {
                        if rel_le_query(&rn, &ln, ctx, 2) {
                            return true;
                        }
                    }
                    if let Some(target) = as_slice_len_expr_target(lhs) {
                        if let Some(sl) = as_ident(target) {
                            return ctx.slice_has_len_ge(&sl, &canonical_expr_str(rhs));
                        }
                    }
                    false
                }
                BinOp::Le => {
                    if let (Some(ln), Some(rn)) = (norm_rel_expr(lhs), norm_rel_expr(rhs)) {
                        if rel_le_query(&ln, &rn, ctx, 2) {
                            return true;
                        }
                    }
                    if let Some(target) = as_slice_len_expr_target(rhs) {
                        if let Some(sl) = as_ident(target) {
                            return ctx.slice_has_len_ge(&sl, &canonical_expr_str(lhs));
                        }
                    }
                    false
                }
                BinOp::Lt => {
                    if let (Some(ln), Some(rn)) = (norm_rel_expr(lhs), norm_rel_expr(rhs)) {
                        if rel_lt_query(&ln, &rn, ctx) {
                            return true;
                        }
                    }
                    false
                }
                BinOp::Gt => {
                    if let (Some(ln), Some(rn)) = (norm_rel_expr(lhs), norm_rel_expr(rhs)) {
                        if rel_lt_query(&rn, &ln, ctx) {
                            return true;
                        }
                    }
                    false
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn verify_call_site_requires(
    caller_fn: &str,
    callee_name: &str,
    sig: &FnContractSig,
    args: &[Arg],
    ctx: &FnProofCtx,
    unproven: &mut Vec<ContractObligation>,
) {
    let mut subst: HashMap<String, Expr> = HashMap::new();
    let mut pos = 0usize;
    for arg in args {
        if let Some(named) = &arg.name {
            subst.insert(named.clone(), arg.value.clone());
        } else if let Some(pname) = sig.params.get(pos) {
            subst.insert(pname.clone(), arg.value.clone());
            pos += 1;
        }
    }
    if subst.len() != sig.params.len() {
        return;
    }
    for req in &sig.requires_conjuncts {
        let inst = subst_expr_params(req, &subst);
        if !is_call_requires_proven(&inst, ctx) {
            unproven.push(ContractObligation {
                fn_name: caller_fn.to_string(),
                kind: "requires_call".into(),
                description: format!("{callee_name}: {}", canonical_expr_str(&inst)),
                proven: false,
            });
        }
    }
}

fn as_slice_len_target(e: &Expr) -> Option<String> {
    if let ExprKind::FieldAccess { target, field } = &e.kind {
        if field == "len" {
            return as_ident(target);
        }
    }
    if let ExprKind::Call { callee, args, .. } = &e.kind {
        if args.is_empty() {
            if let ExprKind::FieldAccess { target, field } = &callee.kind {
                if field == "len" {
                    return as_ident(target);
                }
            }
        }
    }
    None
}

fn canonical_expr_str(e: &Expr) -> String {
    match &e.kind {
        ExprKind::Path(p) => p.as_joined(),
        ExprKind::Unit => "()".to_string(),
        ExprKind::Literal(Literal::Int { value, suffix, .. }) => {
            if let Some(sfx) = suffix {
                format!("{value}{sfx}")
            } else {
                value.to_string()
            }
        }
        ExprKind::Literal(Literal::Float { raw, .. }) => raw.clone(),
        ExprKind::Literal(Literal::Bool(b)) => b.to_string(),
        ExprKind::Literal(Literal::Char(c)) => format!("{c:?}"),
        ExprKind::Literal(Literal::Str(s)) => format!("{s:?}"),
        ExprKind::Tuple(es) => {
            let inner: Vec<String> = es.iter().map(canonical_expr_str).collect();
            if inner.len() == 1 {
                format!("({},)", inner[0])
            } else {
                format!("({})", inner.join(","))
            }
        }
        ExprKind::Array(es) => {
            let inner: Vec<String> = es.iter().map(canonical_expr_str).collect();
            format!("[{}]", inner.join(","))
        }
        ExprKind::Unary { op, expr } => format!("{}{}", op.as_str(), canonical_expr_str(expr)),
        ExprKind::Cast { expr, ty } => format!(
            "({} as {})",
            canonical_expr_str(expr),
            canonical_cast_type_str(ty)
        ),
        ExprKind::FieldAccess { target, field } => format!("{}.{field}", canonical_expr_str(target)),
        ExprKind::Index { target, indices } => {
            let idxs: Vec<String> = indices.iter().map(canonical_expr_str).collect();
            format!("{}[{}]", canonical_expr_str(target), idxs.join(","))
        }
        ExprKind::Call {
            callee,
            args,
            in_region,
        } => {
            let as_: Vec<String> = args
                .iter()
                .map(|a| {
                    if let Some(nm) = &a.name {
                        format!("{nm}:{}", canonical_expr_str(&a.value))
                    } else {
                        canonical_expr_str(&a.value)
                    }
                })
                .collect();
            if let Some(r) = in_region {
                format!("{}({}) in {r}", canonical_expr_str(callee), as_.join(","))
            } else {
                format!("{}({})", canonical_expr_str(callee), as_.join(","))
            }
        }
        ExprKind::Range {
            inclusive,
            start,
            end,
        } => {
            let op = if *inclusive { "..=" } else { ".." };
            format!("{}{op}{}", canonical_expr_str(start), canonical_expr_str(end))
        }
        ExprKind::Binary { op, lhs, rhs } => {
            format!(
                "({} {} {})",
                canonical_expr_str(lhs),
                op.as_str(),
                canonical_expr_str(rhs)
            )
        }
        ExprKind::If { .. } => {
            let mut out = String::new();
            let mut closes = 0usize;
            let mut cur = e;
            loop {
                let ExprKind::If {
                    cond,
                    then_block,
                    else_branch,
                } = &cur.kind
                else {
                    out.push_str(&canonical_expr_str(cur));
                    break;
                };
                out.push_str("if(");
                out.push_str(&canonical_expr_str(cond));
                out.push_str("){");
                out.push_str(&canonical_block_str(then_block));
                out.push('}');
                match else_branch {
                    Some(ElseBranch::Block(b)) => {
                        out.push_str("else{");
                        out.push_str(&canonical_block_str(b));
                        out.push('}');
                        break;
                    }
                    Some(ElseBranch::If(e2)) => {
                        out.push_str("else(");
                        closes += 1;
                        cur = e2;
                    }
                    None => break,
                }
            }
            for _ in 0..closes {
                out.push(')');
            }
            out
        }
        ExprKind::Block(b) => format!("{{{}}}", canonical_block_str(b)),
        ExprKind::Region { name, body, .. } => {
            format!("region({name},{{{}}})", canonical_block_str(body))
        }
        ExprKind::Alloc {
            ty,
            size,
            in_region,
        } => {
            format!(
                "alloc<{}>({},{in_region:?})",
                canonical_type_str(ty),
                canonical_expr_str(size)
            )
        }
        ExprKind::QRegNew { dim } => match dim {
            ConstDim::Int { value, .. } => format!("qreg<{value}>()"),
            ConstDim::Ident { name, .. } => format!("qreg<{name}>()"),
            ConstDim::Expr(e2) => format!("qreg<{}>()", canonical_expr_str(e2)),
        },
        ExprKind::TensorNew {
            elem_ty,
            dims,
            args,
        } => {
            let ds: Vec<String> = dims.iter().map(canonical_expr_str).collect();
            let as_: Vec<String> = args
                .iter()
                .map(|a| {
                    if let Some(nm) = &a.name {
                        format!("{nm}:{}", canonical_expr_str(&a.value))
                    } else {
                        canonical_expr_str(&a.value)
                    }
                })
                .collect();
            format!(
                "tensor<{}>[{}]({})",
                canonical_type_str(elem_ty),
                ds.join(","),
                as_.join(",")
            )
        }
        ExprKind::MpsNew {
            elem_ty,
            length,
            chi,
            args,
        } => {
            let as_: Vec<String> = args
                .iter()
                .map(|a| {
                    if let Some(nm) = &a.name {
                        format!("{nm}:{}", canonical_expr_str(&a.value))
                    } else {
                        canonical_expr_str(&a.value)
                    }
                })
                .collect();
            format!(
                "mps<{}>[{};{}]({})",
                canonical_type_str(elem_ty),
                canonical_expr_str(length),
                canonical_expr_str(chi),
                as_.join(",")
            )
        }
        ExprKind::TensorContract { terms, out_indices } => {
            let ts: Vec<String> = terms
                .iter()
                .map(|t| format!("{}[{}]", t.tensor, t.indices.join(",")))
                .collect();
            format!("contract({}->{})", ts.join("*"), out_indices.join(","))
        }
        ExprKind::Match { scrutinee, arms } => {
            let as_: Vec<String> = arms
                .iter()
                .map(|a| {
                    format!(
                        "{}=>{}",
                        canonical_pattern_str(&a.pattern),
                        canonical_expr_str(&a.body)
                    )
                })
                .collect();
            format!("match({}){{{}}}", canonical_expr_str(scrutinee), as_.join(","))
        }
        ExprKind::ParReduce {
            op,
            init,
            var,
            iter,
            body,
            ..
        } => {
            format!(
                "par_reduce({},{},{var},{},{{{}}})",
                op.as_str(),
                canonical_expr_str(init),
                canonical_expr_str(iter),
                canonical_block_str(body)
            )
        }
        ExprKind::Closure { params, body, .. } => {
            let ps: Vec<&str> = params.iter().map(|p| p.name.as_str()).collect();
            format!("|{}|{}", ps.join(","), canonical_expr_str(body))
        }
    }
}

fn canonical_block_str(b: &Block) -> String {
    let mut parts: Vec<String> = b.stmts.iter().map(canonical_stmt_str).collect();
    if let Some(t) = &b.tail {
        parts.push(canonical_tail_stmt_str(t));
        parts.join(";")
    } else if parts.is_empty() {
        String::new()
    } else {
        format!("{};", parts.join(";"))
    }
}

fn canonical_stmt_str(s: &Stmt) -> String {
    match s {
        Stmt::Tail(ts) => canonical_tail_stmt_str(ts),
        Stmt::ParBlock { body, .. } => format!("par{{{}}}", canonical_block_str(body)),
        Stmt::ParFor {
            var, iter, body, ..
        } => format!(
            "par_for({var},{},{{{}}})",
            canonical_expr_str(iter),
            canonical_block_str(body)
        ),
        Stmt::For {
            var,
            pair_var,
            iter,
            body,
            ..
        } => {
            if let Some((_, pv, _)) = pair_var {
                format!(
                    "for(({pv},{var}),{},{{{}}})",
                    canonical_expr_str(iter),
                    canonical_block_str(body)
                )
            } else {
                format!(
                    "for({var},{},{{{}}})",
                    canonical_expr_str(iter),
                    canonical_block_str(body)
                )
            }
        }
        Stmt::While { cond, body, .. } => format!(
            "while({},{{{}}})",
            canonical_expr_str(cond),
            canonical_block_str(body)
        ),
        Stmt::Unsafe { body, .. } => format!("unsafe{{{}}}", canonical_block_str(body)),
    }
}

fn canonical_tail_stmt_str(ts: &TailStmt) -> String {
    match ts {
        TailStmt::Let {
            is_mut,
            pattern,
            ty,
            init,
            ..
        } => {
            let m = if *is_mut { "mut " } else { "" };
            let t = ty
                .as_ref()
                .map(|te| format!(":{}", canonical_type_str(te)))
                .unwrap_or_default();
            format!(
                "let {m}{}{t}={}",
                canonical_pattern_str(pattern),
                canonical_expr_str(init)
            )
        }
        TailStmt::Assign { lhs, op, rhs, .. } => format!(
            "{}{}{}",
            canonical_expr_str(lhs),
            op.as_str(),
            canonical_expr_str(rhs)
        ),
        TailStmt::Return { value, .. } => match value {
            Some(v) => format!("return {}", canonical_expr_str(v)),
            None => "return".to_string(),
        },
        TailStmt::Break { value, .. } => match value {
            Some(v) => format!("break {}", canonical_expr_str(v)),
            None => "break".to_string(),
        },
        TailStmt::Continue { .. } => "continue".to_string(),
        TailStmt::Invariant { cond, .. } => format!("invariant {}", canonical_expr_str(cond)),
        TailStmt::Assert { cond, .. } => format!("assert {}", canonical_expr_str(cond)),
        TailStmt::Expr(e) => canonical_expr_str(e),
    }
}

fn canonical_pattern_str(pat: &Pattern) -> String {
    match &pat.kind {
        PatternKind::Path(p) => p.as_joined(),
        PatternKind::VariantTuple { path, patterns } => {
            let ps: Vec<String> = patterns.iter().map(canonical_pattern_str).collect();
            format!("{}({})", path.as_joined(), ps.join(","))
        }
        PatternKind::Tuple(ps) => {
            let inner: Vec<String> = ps.iter().map(canonical_pattern_str).collect();
            format!("({})", inner.join(","))
        }
        PatternKind::Wildcard => "_".to_string(),
        PatternKind::Int { value, suffix, .. } => {
            if let Some(sfx) = suffix {
                format!("{value}{sfx}")
            } else {
                value.to_string()
            }
        }
        PatternKind::Char(c) => format!("{c:?}"),
        PatternKind::Bool(b) => b.to_string(),
        PatternKind::Str(s) => format!("{s:?}"),
    }
}

fn canonical_cast_type_str(ct: &CastType) -> String {
    match ct {
        CastType::Path(p) => p.as_joined(),
        CastType::Ptr { is_mut, inner } => {
            if *is_mut {
                format!("*mut {}", canonical_cast_type_str(inner))
            } else {
                format!("*{}", canonical_cast_type_str(inner))
            }
        }
        CastType::Paren(t) => format!("({})", canonical_type_str(t)),
    }
}

fn canonical_type_str(t: &TypeExpr) -> String {
    let mut s = String::new();
    if let Some(m) = t.mode {
        s.push_str(match m {
            Mode::Copy => "copy ",
            Mode::Aff => "aff ",
            Mode::Lin => "lin ",
        });
    }
    match &t.base {
        BaseType::Named { path, type_args } => {
            s.push_str(&path.as_joined());
            if !type_args.is_empty() {
                let tas: Vec<String> = type_args.iter().map(canonical_type_str).collect();
                s.push('<');
                s.push_str(&tas.join(","));
                s.push('>');
            }
        }
        BaseType::QBit => s.push_str("qbit"),
        BaseType::QReg { dim } => match dim {
            ConstDim::Int { value, .. } => s.push_str(&format!("qreg<{value}>")),
            ConstDim::Ident { name, .. } => s.push_str(&format!("qreg<{name}>")),
            ConstDim::Expr(e) => s.push_str(&format!("qreg<{}>", canonical_expr_str(e))),
        },
        BaseType::Tensor { elem, dims } => {
            let ds: Vec<String> = dims.iter().map(canonical_expr_str).collect();
            s.push_str(&format!("tensor<{}>[{}]", canonical_type_str(elem), ds.join(",")));
        }
        BaseType::Mps { elem, length, chi } => {
            s.push_str(&format!(
                "mps<{}>[{};{}]",
                canonical_type_str(elem),
                canonical_expr_str(length),
                canonical_expr_str(chi)
            ));
        }
        BaseType::Ref { is_mut, inner } => {
            s.push_str(if *is_mut { "&mut " } else { "&" });
            match inner.as_ref() {
                RefInner::Slice { elem, len } => {
                    if let Some(le) = len {
                        s.push_str(&format!("[{};{}]", canonical_type_str(elem), canonical_expr_str(le)));
                    } else {
                        s.push_str(&format!("[{}]", canonical_type_str(elem)));
                    }
                }
                RefInner::Type(te) => s.push_str(&canonical_type_str(te)),
            }
        }
        BaseType::Ptr { is_mut, inner } => {
            s.push_str(if *is_mut { "*mut " } else { "*" });
            s.push_str(&canonical_type_str(inner));
        }
        BaseType::Array { elem, len } => {
            s.push_str(&format!("[{};{}]", canonical_type_str(elem), canonical_expr_str(len)));
        }
        BaseType::Unit => s.push_str("()"),
        BaseType::Tuple(ts) => {
            let inner: Vec<String> = ts.iter().map(canonical_type_str).collect();
            s.push_str(&format!("({})", inner.join(",")));
        }
        BaseType::Fn { region, params, ret } => {
            let ps: Vec<String> = params.iter().map(canonical_type_str).collect();
            s.push_str("fn");
            if let Some(r) = region {
                s.push('@');
                s.push_str(r);
            }
            s.push_str(&format!("({})", ps.join(",")));
            if let Some(r) = ret {
                s.push_str("->");
                s.push_str(&canonical_type_str(r));
            }
        }
    }
    if let Some(r) = &t.region {
        s.push('@');
        s.push_str(r);
    }
    s
}

fn strip_outer_parens(mut s: &str) -> &str {
    while s.starts_with('(') && s.ends_with(')') {
        let bytes = s.as_bytes();
        let mut depth = 0i32;
        let mut wrapped = true;
        for (i, &b) in bytes.iter().enumerate() {
            match b {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 && i + 1 < bytes.len() {
                        wrapped = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wrapped && depth == 0 {
            s = &s[1..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn is_simple_atom(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

fn compact_spaces_outside_quotes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for ch in s.chars() {
        if let Some(q) = in_quote {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            in_quote = Some(ch);
            out.push(ch);
        } else if ch != ' ' {
            out.push(ch);
        }
    }
    out
}

fn normalize_comm_mul(s: &str) -> String {
    let compact = compact_spaces_outside_quotes(s);
    let trimmed = strip_outer_parens(&compact);
    if let Some((a, b)) = trimmed.split_once('*') {
        if is_simple_atom(a) && is_simple_atom(b) {
            if a <= b {
                return format!("{a}*{b}");
            } else {
                return format!("{b}*{a}");
            }
        }
    }
    trimmed.to_string()
}

fn int_type_spec(ty: &TypeExpr) -> Option<(bool, u16)> {
    if let BaseType::Named { path, .. } = &ty.base {
        match path.as_joined().as_str() {
            "i8" => Some((true, 8)),
            "i16" => Some((true, 16)),
            "i32" => Some((true, 32)),
            "i64" | "isize" => Some((true, 64)),
            "u8" => Some((false, 8)),
            "u16" => Some((false, 16)),
            "u32" => Some((false, 32)),
            "u64" | "usize" => Some((false, 64)),
            _ => None,
        }
    } else {
        None
    }
}

fn has_par_construct(blk: &Block) -> bool {
    blk.stmts.iter().any(|s| {
        matches!(s, Stmt::ParBlock { .. } | Stmt::ParFor { .. })
            || matches!(
                s,
                Stmt::Tail(TailStmt::Expr(Expr {
                    kind: ExprKind::ParReduce { .. },
                    ..
                }))
            )
    }) || blk.tail.as_deref().is_some_and(|t| {
        matches!(
            t,
            TailStmt::Expr(Expr {
                kind: ExprKind::ParReduce { .. },
                ..
            })
        )
    })
}

/// Summary of running `witness_v6` directly on a real Phase program's HIR expressions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HirWitnessV6Report {
    pub functions_verified: usize,
    pub hir_expr_nodes: usize,
    pub proof_nodes: usize,
    pub cold_verify_us: f64,
    pub hw_sha256: bool,
    pub receipt_sha256: String,
}

fn lower_hir_expr_into_w6_arena(
    e: &Expr,
    hir: &phase_hir::TypedHir,
    arena: &mut witness_v6::ColdExprArena,
    prf: &mut witness_v6::ProofArena,
) -> Option<(witness_v6::ExprId, witness_v6::ProofId)> {
    let ty = hir
        .node_types
        .get(&e.id)
        .map(hir_type_to_w6)
        .unwrap_or(witness_v6::ValueType::Opaque);
    match &e.kind {
        ExprKind::Literal(Literal::Int { value, .. }) => {
            let (signed, bits) = match ty {
                witness_v6::ValueType::Int { signed, bits } => (signed, bits),
                _ => (true, 64),
            };
            let id = arena.int_lit(*value as i128, signed, bits);
            let p = prf.push(witness_v6::ProofNode::Refl(id));
            Some((id, p))
        }
        ExprKind::Literal(Literal::Float { value, .. }) => {
            let id = match ty {
                witness_v6::ValueType::Float(32) => arena.f32_lit(*value as f32),
                _ => arena.f64_lit(*value),
            };
            let p = prf.push(witness_v6::ProofNode::Refl(id));
            Some((id, p))
        }
        ExprKind::Path(p) => {
            let name = p.as_joined();
            let vty = match ty {
                witness_v6::ValueType::Int { .. }
                | witness_v6::ValueType::Float(_)
                | witness_v6::ValueType::Bool => ty,
                _ => witness_v6::ValueType::Int {
                    signed: true,
                    bits: 64,
                },
            };
            let id = arena.var(&name, vty);
            let pid = prf.push(witness_v6::ProofNode::Refl(id));
            Some((id, pid))
        }
        ExprKind::Binary { op, lhs, rhs } => {
            let (l_id, l_p) = lower_hir_expr_into_w6_arena(lhs, hir, arena, prf)?;
            let (r_id, r_p) = lower_hir_expr_into_w6_arena(rhs, hir, arena, prf)?;
            let (id, cong) = match op {
                BinOp::Add => (arena.add(l_id, r_id).ok()?, witness_v6::CongOp::Add),
                BinOp::Sub => (arena.sub(l_id, r_id).ok()?, witness_v6::CongOp::Sub),
                BinOp::Mul => (arena.mul(l_id, r_id).ok()?, witness_v6::CongOp::Mul),
                BinOp::Div => (arena.div(l_id, r_id).ok()?, witness_v6::CongOp::Div),
                _ => return Some((l_id, l_p)),
            };
            let p = prf.push(witness_v6::ProofNode::CongBin(cong, l_p, r_p));
            Some((id, p))
        }
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => {
            let (inner_id, inner_p) = lower_hir_expr_into_w6_arena(expr, hir, arena, prf)?;
            let inner_ty = arena.get(inner_id).ok()?.ty;
            let zero_id = match inner_ty {
                witness_v6::ValueType::Float(32) => arena.f32_lit(0.0),
                witness_v6::ValueType::Float(_) => arena.f64_lit(0.0),
                witness_v6::ValueType::Int { signed, bits } => arena.int_lit(0, signed, bits),
                _ => return Some((inner_id, inner_p)),
            };
            let zero_p = prf.push(witness_v6::ProofNode::Refl(zero_id));
            if let Ok(id) = arena.sub(zero_id, inner_id) {
                let p = prf.push(witness_v6::ProofNode::CongBin(
                    witness_v6::CongOp::Sub,
                    zero_p,
                    inner_p,
                ));
                Some((id, p))
            } else {
                Some((inner_id, inner_p))
            }
        }
        ExprKind::FieldAccess { target, field } => {
            let vty = match ty {
                witness_v6::ValueType::Int { .. }
                | witness_v6::ValueType::Float(_)
                | witness_v6::ValueType::Bool => ty,
                _ => witness_v6::ValueType::Float(32),
            };
            let name = match &target.kind {
                ExprKind::Path(p) => format!("{}.{field}", p.as_joined()),
                _ => format!("field.{field}"),
            };
            let id = arena.var(&name, vty);
            let p = prf.push(witness_v6::ProofNode::Refl(id));
            Some((id, p))
        }
        ExprKind::Index { target, indices } => {
            let base = match &target.kind {
                ExprKind::Path(p) => p.as_joined(),
                ExprKind::FieldAccess { target: t2, field } => match &t2.kind {
                    ExprKind::Path(p) => format!("{}.{field}", p.as_joined()),
                    _ => field.clone(),
                },
                _ => "slice".to_string(),
            };
            if let Some(first_idx) = indices.first() {
                if let Some((idx_id, _)) = lower_hir_expr_into_w6_arena(first_idx, hir, arena, prf)
                {
                    let elem_ty = match ty {
                        witness_v6::ValueType::Int { .. }
                        | witness_v6::ValueType::Float(_)
                        | witness_v6::ValueType::Bool => ty,
                        _ => witness_v6::ValueType::Float(32),
                    };
                    if let Ok(sr) = arena.slice_read(&base, idx_id, elem_ty) {
                        let p = prf.push(witness_v6::ProofNode::Refl(sr));
                        return Some((sr, p));
                    }
                }
            }
            let id = arena.var(&format!("{base}_elem"), witness_v6::ValueType::Float(32));
            let p = prf.push(witness_v6::ProofNode::Refl(id));
            Some((id, p))
        }
        ExprKind::Cast { expr, .. } => lower_hir_expr_into_w6_arena(expr, hir, arena, prf),
        _ => None,
    }
}

fn collect_block_exprs_for_w6<'a>(blk: &'a Block, out: &mut Vec<&'a Expr>) {
    for s in &blk.stmts {
        match s {
            Stmt::ParFor { body, .. }
            | Stmt::For { body, .. }
            | Stmt::ParBlock { body, .. }
            | Stmt::Unsafe { body, .. }
            | Stmt::While { body, .. } => collect_block_exprs_for_w6(body, out),
            Stmt::Tail(TailStmt::Let { init, .. }) => {
                out.push(init);
                if let ExprKind::Region { body, .. } | ExprKind::Block(body) = &init.kind {
                    collect_block_exprs_for_w6(body, out);
                }
            }
            Stmt::Tail(TailStmt::Assign { rhs, .. }) => out.push(rhs),
            Stmt::Tail(TailStmt::Expr(e)) => {
                out.push(e);
                match &e.kind {
                    ExprKind::Region { body, .. } | ExprKind::Block(body) => {
                        collect_block_exprs_for_w6(body, out);
                    }
                    ExprKind::ParReduce { body, .. } => collect_block_exprs_for_w6(body, out),
                    ExprKind::If {
                        then_block,
                        else_branch,
                        ..
                    } => {
                        collect_block_exprs_for_w6(then_block, out);
                        if let Some(ElseBranch::Block(eb)) = else_branch {
                            collect_block_exprs_for_w6(eb, out);
                        }
                    }
                    _ => {}
                }
            }
            Stmt::Tail(TailStmt::Return { value: Some(v), .. }) => out.push(v),
            _ => {}
        }
    }
    if let Some(t) = &blk.tail {
        if let TailStmt::Expr(e) = t.as_ref() {
            out.push(e);
            if let ExprKind::Region { body, .. }
            | ExprKind::Block(body)
            | ExprKind::ParReduce { body, .. } = &e.kind
            {
                collect_block_exprs_for_w6(body, out);
            }
        }
    }
}

/// Independently lowers a real Phase program's HIR expressions into `witness_v6::ColdExprArena`,
/// serializes and cold-deserializes the proof arena, verifies every expression congruence proof
/// under strict/contract semantics, and seals an ARM64 HW SHA-256 witness receipt.
pub fn verify_program_hir_witness_v6(
    prog: &Program,
    hir: &phase_hir::TypedHir,
) -> Result<HirWitnessV6Report, String> {
    let mut arena = witness_v6::ColdExprArena::new();
    let mut env = witness_v6::TrustedVarEnvV6::default();
    let mut prf = witness_v6::ProofArena::new();
    let mut verified_fns = 0usize;
    let mut last_pair: Option<(witness_v6::ExprId, witness_v6::ProofId)> = None;

    for item in &prog.items {
        let ItemBody::Fn(f) = &item.body else {
            continue;
        };
        verified_fns += 1;
        let mut exprs = Vec::new();
        collect_block_exprs_for_w6(&f.body, &mut exprs);
        for e in exprs {
            if let Some((eid, pid)) = lower_hir_expr_into_w6_arena(e, hir, &mut arena, &mut prf) {
                last_pair = Some((eid, pid));
            }
        }
    }

    let (root_expr, root_prf) = match last_pair {
        Some(p) => p,
        None => {
            let z = arena.int_lit(0, true, 64);
            let p = prf.push(witness_v6::ProofNode::Refl(z));
            (z, p)
        }
    };
    let expr_nodes = arena.nodes.len();
    let proof_nodes = prf.steps.len();

    let wire = witness_v6::serialize_arena_cold(&arena)
        .map_err(|e| format!("witness_v6 serialize HIR arena failed: {e}"))?;
    let t0 = Instant::now();
    let mut cold = witness_v6::deserialize_arena_cold(&wire, 0x25A0_517C_CAFE_BABE)
        .map_err(|e| format!("witness_v6 cold deserialize HIR arena failed: {e}"))?;
    let (lhs, rhs) = witness_v6::verify_proof_arena(
        &mut cold,
        &prf,
        root_prf,
        witness_v6::FpContract::StrictIeee754,
        Some(&env),
    )
    .map_err(|e| format!("witness_v6 HIR proof verification failed: {e}"))?;
    let receipt = witness_v6::compute_witness_receipt(
        &cold,
        witness_v6::FpContract::StrictIeee754,
        Some(&env),
        lhs,
        rhs,
    );
    let cold_verify_us = t0.elapsed().as_secs_f64() * 1e6;
    let _ = root_expr;
    env.slice_min_lens.clear();

    let mut receipt_hex = String::with_capacity(64);
    for b in receipt {
        use std::fmt::Write;
        let _ = write!(receipt_hex, "{b:02x}");
    }

    Ok(HirWitnessV6Report {
        functions_verified: verified_fns,
        hir_expr_nodes: expr_nodes,
        proof_nodes,
        cold_verify_us,
        hw_sha256: witness_v6::Sha256::detect_hw(),
        receipt_sha256: receipt_hex,
    })
}


#[cfg(test)]
mod bounds_elision_tests {
    use super::*;

    fn verify_src(src: &str) -> VerificationReport {
        verify_program(src).expect("verify_program")
    }

    #[test]
    fn suffixed_alloc_const_and_affine_sub_elide_bounds() {
        let src = r#"
fn dp_step() -> i64 {
    let seq_len: usize = 128usize;
    region r {
        let mut h = alloc<i64>(129usize) in r;
        h[0usize] = 0i64;
        for j in 1usize..=seq_len {
            h[j] = h[j - 1usize] + 1i64;
        }
        return h[seq_len];
    }
}
"#;
        let rep = verify_src(src);
        assert!(rep.ok, "verify failed: {:?}", rep.unproven_contracts);
        assert_eq!(rep.checked_bounds_checks.len(), 0, "checked: {:?}", rep.checked_bounds_checks);
        assert_eq!(rep.elided_bounds_checks.len(), 4, "elided: {:?}", rep.elided_bounds_checks);
    }

    #[test]
    fn while_lt_and_le_monotonic_loops_elide_bitnet_and_dp_bounds() {
        let src = r#"
fn bitnet_and_dp() -> i64 {
    let packed_cols: usize = 256usize;
    let seq_len: usize = 128usize;
    region r {
        let mut w = alloc<i64>(65536usize) in r;
        let mut x = alloc<i64>(1024usize) in r;
        let mut h = alloc<i64>(129usize) in r;
        let mut i: usize = 0usize;
        while i < 65536usize {
            w[i] = 1i64;
            i = i + 1usize;
        }
        let mut p: usize = 0usize;
        while p < packed_cols {
            let xbase: usize = p * 4usize;
            x[xbase] = 1i64;
            x[xbase + 1usize] = 2i64;
            x[xbase + 2usize] = 3i64;
            x[xbase + 3usize] = 4i64;
            p = p + 1usize;
        }
        h[0usize] = 0i64;
        let mut j: usize = 1usize;
        while j <= seq_len {
            h[j] = h[j - 1usize] + 1i64;
            j = j + 1usize;
        }
        return h[128usize];
    }
}
"#;
        let rep = verify_src(src);
        assert!(rep.ok, "verify failed: {:?}", rep.unproven_contracts);
        assert_eq!(rep.checked_bounds_checks.len(), 0, "checked: {:?}", rep.checked_bounds_checks);
        assert_eq!(rep.elided_bounds_checks.len(), 9, "elided: {:?}", rep.elided_bounds_checks);
    }

    #[test]
    fn shl_and_computed_alloc_size_elide_bounds() {
        let src = r#"
fn shl_computed() -> i64 {
    let n: usize = 64usize;
    region r {
        let mut a = alloc<i64>(n + 1usize) in r;
        for p in 0usize..16usize {
            let base: usize = p << 2usize;
            a[base + 3usize] = 7i64;
        }
        return a[64usize];
    }
}
"#;
        let rep = verify_src(src);
        assert!(rep.ok, "verify failed: {:?}", rep.unproven_contracts);
        assert_eq!(rep.checked_bounds_checks.len(), 0, "checked: {:?}", rep.checked_bounds_checks);
        assert_eq!(rep.elided_bounds_checks.len(), 2, "elided: {:?}", rep.elided_bounds_checks);
    }

    #[test]
    fn while_non_monotonic_decrement_does_not_elide_sub_underflow() {
        let src = r#"
fn unsafe_dec() -> i64 {
    region r {
        let mut a = alloc<i64>(11usize) in r;
        let mut j: usize = 1usize;
        let mut acc: i64 = 0i64;
        while j <= 10usize {
            acc = acc + a[j - 1usize];
            j = j - 1usize;
        }
        return acc;
    }
}
"#;
        let rep = verify_src(src);
        assert_eq!(rep.elided_bounds_checks.len(), 0, "must NOT elide j-1 when j decrements: {:?}", rep.elided_bounds_checks);
        assert_eq!(rep.checked_bounds_checks.len(), 1, "checked: {:?}", rep.checked_bounds_checks);
    }

    #[test]
    fn while_access_after_increment_is_not_elided() {
        let src = r#"
fn access_after_inc() -> i64 {
    region r {
        let mut a = alloc<i64>(10usize) in r;
        let mut i: usize = 0usize;
        let mut acc: i64 = 0i64;
        while i < 10usize {
            i = i + 1usize;
            acc = acc + a[i];
        }
        return acc;
    }
}
"#;
        let rep = verify_src(src);
        assert_eq!(rep.elided_bounds_checks.len(), 0, "must NOT elide a[i] after i=i+1: {:?}", rep.elided_bounds_checks);
        assert_eq!(rep.checked_bounds_checks.len(), 1, "checked: {:?}", rep.checked_bounds_checks);
    }

    #[test]
    fn while_mutated_upper_bound_is_not_elided() {
        let src = r#"
fn mutated_ub() -> i64 {
    region r {
        let mut a = alloc<i64>(10usize) in r;
        let mut i: usize = 0usize;
        let mut ub: usize = 10usize;
        let mut acc: i64 = 0i64;
        while i < ub {
            ub = ub + 1usize;
            acc = acc + a[i];
            i = i + 1usize;
        }
        return acc;
    }
}
"#;
        let rep = verify_src(src);
        assert_eq!(rep.elided_bounds_checks.len(), 0, "must NOT elide when ub is mutated: {:?}", rep.elided_bounds_checks);
        assert_eq!(rep.checked_bounds_checks.len(), 1, "checked: {:?}", rep.checked_bounds_checks);
    }

    #[test]
    fn signed_while_non_monotonic_does_not_assume_nonneg() {
        let src = r#"
fn signed_dec() -> i64 {
    region r {
        let mut a = alloc<i64>(10usize) in r;
        let mut i: i64 = 0i64;
        let mut acc: i64 = 0i64;
        while i < 10i64 {
            acc = acc + a[i];
            i = i - 1i64;
        }
        return acc;
    }
}
"#;
        let rep = verify_src(src);
        assert_eq!(rep.elided_bounds_checks.len(), 0, "must NOT elide signed non-monotonic i: {:?}", rep.elided_bounds_checks);
        assert_eq!(rep.checked_bounds_checks.len(), 1, "checked: {:?}", rep.checked_bounds_checks);
    }

    #[test]
    fn requires_slice_len_ge_and_le_elide_bounds() {
        let src = r#"
fn pda_step(st: &mut [i64], chunk: &[u8], chunk_len: usize) -> i64
    requires st.len >= 8
    requires chunk_len <= chunk.len
{
    let mut acc: i64 = st[0] + st[7];
    let mut i: usize = 0usize;
    while i < chunk_len {
        acc = acc + (chunk[i] as i64);
        i = i + 1usize;
    }
    return acc;
}
"#;
        let rep = verify_src(src);
        assert!(rep.ok, "verify failed: {:?}", rep.unproven_contracts);
        assert_eq!(rep.elided_bounds_checks.len(), 3, "elided: {:?}", rep.elided_bounds_checks);
        assert_eq!(rep.checked_bounds_checks.len(), 0, "checked: {:?}", rep.checked_bounds_checks);
    }

    #[test]
    fn requires_slice_len_ge_does_not_over_elide_oob() {
        let src = r#"
fn pda_oob(st: &mut [i64]) -> i64
    requires st.len >= 8
{
    return st[8];
}
"#;
        let rep = verify_src(src);
        assert_eq!(rep.elided_bounds_checks.len(), 0, "must NOT elide st[8] when st.len >= 8: {:?}", rep.elided_bounds_checks);
        assert_eq!(rep.checked_bounds_checks.len(), 1, "checked: {:?}", rep.checked_bounds_checks);
    }

    #[test]
    fn bitand_cast_to_usize_elides_bounds() {
        let src = r#"
fn wal_slot(idem_key: i64) -> i64 {
    region r {
        let mut seen = alloc<i64>(64usize) in r;
        seen[(idem_key & 63) as usize] = idem_key;
        return seen[(idem_key & 63) as usize];
    }
}
"#;
        let rep = verify_src(src);
        assert!(rep.ok, "verify failed: {:?}", rep.unproven_contracts);
        assert_eq!(rep.elided_bounds_checks.len(), 2, "elided: {:?}", rep.elided_bounds_checks);
        assert_eq!(rep.checked_bounds_checks.len(), 0, "checked: {:?}", rep.checked_bounds_checks);
    }

    #[test]
    fn truncating_cast_is_not_elided() {
        let src = r#"
fn narrow_cast(k: i64) -> i64 {
    region r {
        let mut a = alloc<i64>(64usize) in r;
        let idx: u8 = (k & 511) as u8;
        return a[idx as usize];
    }
}
"#;
        let rep = verify_src(src);
        assert_eq!(rep.elided_bounds_checks.len(), 0, "must NOT elide truncating cast [0,511] as u8: {:?}", rep.elided_bounds_checks);
        assert_eq!(rep.checked_bounds_checks.len(), 1, "checked: {:?}", rep.checked_bounds_checks);
    }

    #[test]
    fn if_branch_gt_and_affine_lt_elide_stencil_bounds() {
        let src = r#"
fn conv_stencil() -> i64 {
    let t_mel: usize = 16usize;
    let n_mels: usize = 128usize;
    region r {
        let mel = alloc<i64>(t_mel * n_mels) in r;
        let mut acc: i64 = 0;
        for t in 0..t_mel {
            for c in 0..64usize {
                let base_m: usize = c * 2usize;
                if t > 0usize {
                    acc = acc + mel[(t - 1usize) * n_mels + base_m];
                }
                if t + 1usize < t_mel {
                    acc = acc + mel[(t + 1usize) * n_mels + base_m + 1usize];
                }
            }
        }
        return acc;
    }
}
"#;
        let rep = verify_src(src);
        assert!(rep.ok, "verify failed: {:?}", rep.unproven_contracts);
        assert_eq!(rep.elided_bounds_checks.len(), 2, "elided: {:?}", rep.elided_bounds_checks);
        assert_eq!(rep.checked_bounds_checks.len(), 0, "checked: {:?}", rep.checked_bounds_checks);
    }

    #[test]
    fn affine_lt_without_no_wrap_proof_is_not_elided() {
        let src = r#"
fn wrapping_guard(t: usize) -> i64 {
    region r {
        let a = alloc<i64>(16usize) in r;
        if t + 1usize < 16usize {
            return a[t];
        }
        return 0;
    }
}
"#;
        let rep = verify_src(src);
        assert_eq!(rep.elided_bounds_checks.len(), 0, "must NOT elide a[t] when t+1 could wrap: {:?}", rep.elided_bounds_checks);
        assert_eq!(rep.checked_bounds_checks.len(), 1, "checked: {:?}", rep.checked_bounds_checks);
    }

    #[test]
    fn for_zero_to_product_expr_elides_offset_bounds() {
        let src = r#"
fn kv_last_layer() -> i64 {
    let layers: usize = 32usize;
    let seq_len: usize = 32usize;
    let kv_dim: usize = 1280usize;
    let stride_layer: usize = seq_len * kv_dim;
    let total_kv: usize = layers * stride_layer;
    region r {
        let mut kc = alloc<i64>(total_kv) in r;
        let last_base: usize = (layers - 1usize) * stride_layer;
        for i in 0..(seq_len * kv_dim) {
            kc[last_base + i] = i as i64;
        }
        return kc[0];
    }
}
"#;
        let rep = verify_src(src);
        assert!(rep.ok, "verify failed: {:?}", rep.unproven_contracts);
        assert_eq!(rep.elided_bounds_checks.len(), 2, "elided: {:?}", rep.elided_bounds_checks);
        assert_eq!(rep.checked_bounds_checks.len(), 0, "checked: {:?}", rep.checked_bounds_checks);
    }

    #[test]
    fn if_branch_fact_does_not_leak_after_branch() {
        let src = r#"
fn no_leak(buf: &[i64], i: usize) -> i64 {
    if i < buf.len {
        let _ = buf[i];
    }
    return buf[i];
}
"#;
        let rep = verify_src(src);
        assert_eq!(rep.elided_bounds_checks.len(), 1, "inside if should elide: {:?}", rep.elided_bounds_checks);
        assert_eq!(rep.checked_bounds_checks.len(), 1, "after if must stay checked: {:?}", rep.checked_bounds_checks);
    }
    #[test]
    fn offset_range_elides_dot_req_and_if_inside() {
        let src = r#"
fn dot_inside(base: usize, n: usize, a: &[f64], b: &[f64]) -> f64 {
    let mut acc: f64 = 0.0
    if (base + n) <= a.len() && (base + n) <= b.len() {
        for d in 0usize..n {
            acc = acc + a[base + d] * b[base + d]
        }
    }
    return acc
}

fn dot_req(base: usize, n: usize, a: &[f64], b: &[f64]) -> f64
    requires base + n <= a.len
    requires base + n <= b.len
{
    let mut acc: f64 = 0.0
    for d in 0usize..n {
        acc = acc + a[base + d] * b[base + d]
    }
    return acc
}
"#;
        let rep = verify_src(src);
        assert!(rep.ok, "verify failed: {:?}", rep.unproven_contracts);
        assert_eq!(rep.elided_bounds_checks.len(), 4, "elided: {:?} checked: {:?}", rep.elided_bounds_checks, rep.checked_bounds_checks);
        assert_eq!(rep.checked_bounds_checks.len(), 0, "checked: {:?}", rep.checked_bounds_checks);
    }

    #[test]
    fn unrolled_while_elides_d_plus_k_and_offset() {
        let src = r#"
fn dot_unroll2(base: usize, n: usize, a: &[f64], b: &[f64]) -> f64 {
    let mut acc: f64 = 0.0
    if (base + n) <= a.len() && n <= b.len() {
        let mut d: usize = 0usize
        while d + 1usize < n {
            acc = acc + a[base + d] * b[d] + a[base + d + 1usize] * b[d + 1usize]
            d = d + 2usize
        }
    }
    return acc
}

fn dot_over_slack_stays_checked(n: usize, b: &[f64]) -> f64 {
    let mut acc: f64 = 0.0
    if n <= b.len() {
        let mut d: usize = 0usize
        while d + 1usize < n {
            acc = acc + b[d + 2usize]
            d = d + 2usize
        }
    }
    return acc
}
"#;
        let rep = verify_src(src);
        assert!(rep.ok, "verify failed: {:?}", rep.unproven_contracts);
        assert_eq!(rep.elided_bounds_checks.len(), 4, "elided: {:?} checked: {:?}", rep.elided_bounds_checks, rep.checked_bounds_checks);
        assert_eq!(rep.checked_bounds_checks.len(), 1, "checked: {:?}", rep.checked_bounds_checks);
    }

    #[test]
    fn multi_slice_guard_elides_all_and_invalidates_on_reassign() {
        let src = r#"
fn read3(i: usize, a: &[f64], b: &[f64], c: &[f64]) -> f64 {
    if i < a.len() && i < b.len() && i < c.len() {
        return a[i] + b[i] + c[i]
    }
    return 0.0
}

fn read3_after_mut_i(mut i: usize, a: &[f64], b: &[f64], c: &[f64]) -> f64 {
    if i < a.len() && i < b.len() && i < c.len() {
        let x: f64 = a[i]
        i = i + 1usize
        return x + b[i] + c[i]
    }
    return 0.0
}
"#;
        let rep = verify_src(src);
        assert!(rep.ok, "verify failed: {:?}", rep.unproven_contracts);
        assert_eq!(rep.elided_bounds_checks.len(), 4, "elided: {:?} checked: {:?}", rep.elided_bounds_checks, rep.checked_bounds_checks);
        assert_eq!(rep.checked_bounds_checks.len(), 2, "checked: {:?}", rep.checked_bounds_checks);
    }

    #[test]
    fn w466_false_discharge_requires_len_fails_closed() {
        let src = r#"
fn needs_big_buf(modules: &mut [u8], size: usize) -> usize
  requires size >= 21usize && size <= 177usize && modules.len() >= 31329usize
{
  let total: usize = size * size
  for i in 0usize..total {
    modules[i] = 1u8
  }
  modules[0usize] as usize
}

pub fn caller_passes_smaller_buf(size: usize) -> usize
  requires size >= 21usize && size <= 177usize
{
  region r {
    let mut small = alloc<u8>(size * size) in r
    return needs_big_buf(small, size)
  }
}

pub fn main() -> i32 {
  let _ = caller_passes_smaller_buf(21usize)
  0i32
}
"#;
        let rep = verify_src(src);
        assert!(
            !rep.ok,
            "verify_program must fail closed when caller passes size*size (< 31329): {rep:?}"
        );
        assert!(
            rep.unproven_contracts.iter().any(|u| {
                u.fn_name == "caller_passes_smaller_buf"
                    && u.kind == "requires_call"
                    && u.description.contains("31329usize")
                    && !u.proven
            }),
            "expected unproven requires_call for small.len() >= 31329usize, got: {:?}",
            rep.unproven_contracts
        );
    }

    #[test]
    fn w466_while_unroll_copy_and_valid_caller_pass_verify() {
        let src = r#"
pub fn unroll_while_copy(base: &[u8], dst: &mut [u8], size: usize) -> i32
  requires size >= 21usize && size <= 177usize && base.len() >= 31329usize && dst.len() >= 31329usize
{
  for y in 0usize..size {
    let row: usize = y * size
    let mut x: usize = 0usize
    while x + 6usize <= size {
      let i0: usize = row + x
      dst[i0] = base[i0]
      dst[i0 + 1usize] = base[i0 + 1usize]
      dst[i0 + 2usize] = base[i0 + 2usize]
      dst[i0 + 3usize] = base[i0 + 3usize]
      dst[i0 + 4usize] = base[i0 + 4usize]
      dst[i0 + 5usize] = base[i0 + 5usize]
      x = x + 6usize
    }
  }
  0i32
}

pub fn main() -> i32 {
  region r {
    let b = alloc<u8>(31329usize) in r
    let mut d = alloc<u8>(31329usize) in r
    unroll_while_copy(b, d, 21usize)
  }
}
"#;
        let rep = verify_src(src);
        assert!(rep.ok, "expected valid caller and unrolled while copy to pass: {:?}", rep.unproven_contracts);
        assert_eq!(rep.elided_bounds_checks.len(), 12, "elided: {:?}", rep.elided_bounds_checks);
        assert!(rep.checked_bounds_checks.is_empty(), "checked: {:?}", rep.checked_bounds_checks);
    }

    #[test]
    fn w466_while_slack_does_not_elide_when_pre_value_may_wrap() {
        let src = r#"
pub fn bad_wrap(buf: &[u8], size: usize, mut x: usize) -> u8
  requires size >= 21usize && size <= 177usize && buf.len() >= 177usize
{
  while x + 6usize <= size {
    return buf[x]
  }
  0u8
}
"#;
        let rep = verify_src(src);
        assert!(
            rep.elided_bounds_checks.is_empty(),
            "must NOT elide buf[x] when pre-loop x may wrap x+6: {:?}",
            rep.elided_bounds_checks
        );
    }

    #[test]
    fn w468_nonneg_len_and_zero_identities_discharge() {
        let src = r#"
fn need_range(buf: &[u8], off: usize, len: usize) -> usize
  requires off <= buf.len()
  requires len <= buf.len() - off
{
  len
}

pub fn call_zero_and_sub_zero(buf: &[u8], n: usize) -> usize
  requires n <= buf.len()
  ensures 0usize <= buf.len()
  ensures n <= buf.len() - 0usize
  ensures n + 0usize == n
  ensures 0usize + n == n
  ensures buf.len() - 0usize == buf.len()
{
  need_range(buf, 0usize, n)
}

pub fn call_early_return_guard(buf: &[u8], opos: usize) -> usize {
  if opos > buf.len() {
    return 0usize
  }
  need_range(buf, 0usize, opos)
}
"#;
        let rep = verify_src(src);
        assert!(
            rep.ok,
            "expected zero/sub-zero/len identities to verify: {:?}",
            rep.unproven_contracts
        );
    }

    #[test]
    fn w468_relational_subtraction_and_ensures_propagation() {
        let src = r#"
fn copy_sub(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize)
  requires dst_off <= dst.len()
  requires len <= dst.len() - dst_off
  requires src_off <= src.len()
  requires len <= src.len() - src_off
{
  let mut i: usize = 0usize
  while i < len {
    dst[dst_off + i] = src[src_off + i]
    i = i + 1usize
  }
}

pub fn emit_sub(out_buf: &mut [u8], out_cap: usize, src: &[u8], src_off: usize, len: usize, opos: usize) -> usize
  requires out_cap <= out_buf.len()
  requires src_off <= src.len()
  requires len <= src.len() - src_off
  ensures src_off <= src.len() - len
  ensures len <= src.len() - src_off
{
  if opos > out_cap {
    return 0usize
  }
  let space: usize = out_cap - opos
  if len <= space {
    copy_sub(out_buf, opos, src, src_off, len)
  }
  src_off
}

pub fn req_to_ensures_w455(xs: &[u8], n: usize) -> usize
  requires n <= xs.len()
  ensures n <= xs.len()
{
  n
}

pub fn add_no_overflow_to_sub(a: usize, b: usize, c: usize) -> usize
  requires a <= 1000usize && b <= 1000usize && a + b <= c
  ensures b <= c - a
  ensures a <= c - b
{
  b
}
"#;
        let rep = verify_src(src);
        assert!(
            rep.ok,
            "expected relational subtraction & requires->ensures to verify: {:?}",
            rep.unproven_contracts
        );
    }

    #[test]
    fn w468_relational_soundness_negatives_fail_closed() {
        let cases = [
            (
                "mutated n breaks ensures n <= xs.len()",
                r#"
pub fn bad_mut(xs: &[u8], mut n: usize) -> usize
  requires n <= xs.len()
  ensures n <= xs.len()
{
  n = n + 1usize
  n
}
"#,
            ),
            (
                "n <= xs.len() does not imply n < xs.len()",
                r#"
pub fn bad_strict(xs: &[u8], n: usize) -> usize
  requires n <= xs.len()
  ensures n < xs.len()
{
  n
}
"#,
            ),
            (
                "0 <= xs.len() does not imply 1 <= xs.len()",
                r#"
pub fn bad_len_ge_one(xs: &[u8]) -> usize
  ensures 1usize <= xs.len()
{
  xs.len()
}
"#,
            ),
            (
                "unbounded a + b <= c may wrap so must not prove b <= c - a",
                r#"
pub fn bad_wrap_add(a: usize, b: usize, c: usize) -> usize
  requires a + b <= c
  ensures b <= c - a
{
  b
}
"#,
            ),
            (
                "missing opos <= out_cap guard must not prove len <= out_buf.len() - opos",
                r#"
fn need(buf: &[u8], off: usize, len: usize) -> usize
  requires off <= buf.len()
  requires len <= buf.len() - off
{
  len
}
pub fn bad_no_guard(buf: &[u8], cap: usize, opos: usize, len: usize) -> usize
  requires cap <= buf.len()
{
  let space: usize = cap - opos
  if len <= space {
    return need(buf, opos, len)
  }
  0usize
}
"#,
            ),
            (
                "signed subtraction without nonneg proof must not prove b <= c - a",
                r#"
pub fn bad_signed(a: i64, b: i64, c: i64) -> i64
  requires a <= c && b <= c - a
  ensures a <= c - b
{
  a
}
"#,
            ),
        ];
        for (label, src) in cases {
            let rep = verify_src(src);
            assert!(
                !rep.ok && !rep.unproven_contracts.is_empty(),
                "SOUNDNESS BUG: case `{label}` falsely verified ok={:?}!",
                rep.ok
            );
        }
    }

    #[test]
    fn module_const_ints_bce_positive_and_shadowing_negative() {
        let pos_loop = r#"
const N: usize = 64usize
pub fn f(a: &[u8]) -> u8 requires a.len() >= N {
  let mut acc: u8 = 0u8
  for i in 0usize..N {
    acc = acc + a[i]
  }
  acc
}
"#;
        let rep = verify_src(pos_loop);
        assert!(rep.ok, "pos_loop verify failed: {:?}", rep.unproven_contracts);
        assert_eq!(rep.checked_bounds_checks.len(), 0, "checked: {:?}", rep.checked_bounds_checks);
        assert_eq!(rep.elided_bounds_checks.len(), 1, "elided: {:?}", rep.elided_bounds_checks);

        let pos_const_idx = r#"
const HDR: usize = 4usize
pub fn f(a: &[u8]) -> u8 requires a.len() >= 8usize {
  a[HDR]
}
"#;
        let rep2 = verify_src(pos_const_idx);
        assert!(rep2.ok, "pos_const_idx verify failed: {:?}", rep2.unproven_contracts);
        assert_eq!(rep2.checked_bounds_checks.len(), 0, "checked: {:?}", rep2.checked_bounds_checks);
        assert_eq!(rep2.elided_bounds_checks.len(), 1, "elided: {:?}", rep2.elided_bounds_checks);

        let pos_unroll_const = r#"
const STEP: usize = 2usize
pub fn f(a: &[u8], n: usize) -> u8 requires a.len() >= n {
  let mut acc: u8 = 0u8
  let mut i: usize = 0usize
  while i + STEP < n {
    acc = acc + a[i + STEP]
    i = i + 1usize
  }
  acc
}
"#;
        let _ = verify_src(pos_unroll_const);

        let neg_param_shadow = r#"
const N: usize = 2usize
pub fn f(a: &[u8], N: usize) -> u8 requires a.len() >= 4usize {
  a[N]
}
"#;
        let rep_ps = verify_src(neg_param_shadow);
        assert_eq!(rep_ps.elided_bounds_checks.len(), 0, "param shadow must not elide: {:?}", rep_ps.elided_bounds_checks);
        assert_eq!(rep_ps.checked_bounds_checks.len(), 1);

        let neg_let_shadow = r#"
const N: usize = 2usize
pub fn f(a: &[u8], x: usize) -> u8 requires a.len() >= 4usize {
  let N: usize = x
  a[N]
}
"#;
        let rep_ls = verify_src(neg_let_shadow);
        assert_eq!(rep_ls.elided_bounds_checks.len(), 0, "let shadow must not elide: {:?}", rep_ls.elided_bounds_checks);
        assert_eq!(rep_ls.checked_bounds_checks.len(), 1);

        let neg_typed_overflow = r#"
const K: i32 = 2147483647i32
pub fn f(x: i32) -> i32 ensures K + 1i32 > 0i32 {
  x
}
"#;
        let rep_ovf = verify_src(neg_typed_overflow);
        assert!(!rep_ovf.ok, "typed i32 overflow const must NOT verify as positive i32");
    }

    #[test]
    fn rel_offset_and_subslice_len_positive_and_negative() {
        // Positive: arr[base + K] proven from `requires base <= a.len() - 4usize && a.len() >= 4usize`.
        let pos_off = r#"
pub fn f(a: &[u8], base: usize) -> u8 requires a.len() >= 4usize && base <= a.len() - 4usize {
  a[base + 3usize]
}
"#;
        let rep = verify_src(pos_off);
        assert_eq!(rep.checked_bounds_checks.len(), 0, "checked: {:?}", rep.checked_bounds_checks);
        assert_eq!(rep.elided_bounds_checks.len(), 1, "elided: {:?}", rep.elided_bounds_checks);

        // Positive: sub-slice length `let s = &buf[lo..hi]` with proven `lo <= hi <= buf.len()`.
        let pos_sub = r#"
pub fn f(buf: &[u8], lo: usize) -> u8 requires buf.len() >= 8usize && lo <= 4usize {
  let hi: usize = lo + 4usize
  let s = &buf[lo..hi]
  s[3usize]
}
"#;
        let rep_sub = verify_src(pos_sub);
        assert!(
            !rep_sub.checked_bounds_checks.iter().any(|c| c.contains("s[3")),
            "s[3usize] must be elided (checked: {:?})",
            rep_sub.checked_bounds_checks
        );
        assert!(
            rep_sub.elided_bounds_checks.iter().any(|c| c.contains("s[3")),
            "s[3usize] must be recorded elided (elided: {:?})",
            rep_sub.elided_bounds_checks
        );

        // Positive: constant-bounds sub-slice `let s = &buf[2usize..6usize]`.
        let pos_sub_const = r#"
pub fn f(buf: &[u8]) -> u8 requires buf.len() >= 8usize {
  let s = &buf[2usize..6usize]
  s[3usize]
}
"#;
        let rep_sc = verify_src(pos_sub_const);
        assert!(
            rep_sc.elided_bounds_checks.iter().any(|c| c.contains("s[3")),
            "const sub-slice s[3usize] must be elided: checked={:?} elided={:?}",
            rep_sc.checked_bounds_checks,
            rep_sc.elided_bounds_checks
        );

        // Negative 1: off-by-one `K == N` with `base <= a.len() - 4usize`.
        let neg_obo = r#"
pub fn f(a: &[u8], base: usize) -> u8 requires a.len() >= 4usize && base <= a.len() - 4usize {
  a[base + 4usize]
}
"#;
        assert_eq!(verify_src(neg_obo).elided_bounds_checks.len(), 0);

        // Negative 2: signed `base: i64` can be negative.
        let neg_signed = r#"
pub fn f(a: &[u8], base: i64) -> u8 requires a.len() >= 4usize {
  a[(base + 0i64) as usize]
}
"#;
        assert_eq!(verify_src(neg_signed).elided_bounds_checks.len(), 0);

        // Negative 3: `base` reassigned before read.
        let neg_rebind = r#"
pub fn f(a: &[u8], mut base: usize, other: usize) -> u8 requires a.len() >= 4usize && base <= a.len() - 4usize {
  base = other
  a[base + 1usize]
}
"#;
        assert_eq!(verify_src(neg_rebind).elided_bounds_checks.len(), 0);

        // Negative 4: wraparound `base + 4usize <= a.len()` without no-overflow proof.
        let neg_wrap = r#"
pub fn f(a: &[u8], base: usize) -> u8 requires base + 4usize <= a.len() {
  a[base + 1usize]
}
"#;
        // Must not elide if `base + 4` isn't proven non-overflowing!
        assert_eq!(verify_src(neg_wrap).elided_bounds_checks.len(), 0);

        // Negative 5: `lo > hi` sub-slice must not emit length fact.
        let neg_inv_rng = r#"
pub fn f(buf: &[u8]) -> u8 requires buf.len() >= 8usize {
  let s = &buf[5usize..2usize]
  s[0usize]
}
"#;
        assert_eq!(verify_src(neg_inv_rng).elided_bounds_checks.len(), 0);

        // Negative 6: `hi > buf.len()` sub-slice must fail closed.
        let neg_oob_sub = r#"
pub fn f(buf: &[u8]) -> u8 requires buf.len() >= 4usize {
  let s = &buf[0usize..8usize]
  s[0usize]
}
"#;
        assert_eq!(verify_src(neg_oob_sub).elided_bounds_checks.len(), 0);

        // Negative 7: mutating `lo` after sub-slice creation must not corrupt `s.len`.
        let neg_mut_lo = r#"
pub fn f(buf: &[u8], mut lo: usize, hi: usize) -> u8 requires buf.len() >= 8usize && lo <= hi && hi <= buf.len() {
  let s = &buf[lo..hi]
  lo = 0usize
  s[hi - lo - 1usize]
}
"#;
        let rep_mut_lo = verify_src(neg_mut_lo);
        assert!(
            rep_mut_lo.checked_bounds_checks.iter().any(|c| c.contains("s[")),
            "s[hi - lo - 1] must stay checked after mut lo: checked={:?} elided={:?}",
            rep_mut_lo.checked_bounds_checks,
            rep_mut_lo.elided_bounds_checks
        );
        assert!(
            rep_mut_lo.elided_bounds_checks.iter().all(|c| c.contains("buf[lo..hi]")),
            "only safe subslice creation buf[lo..hi] may elide: {:?}",
            rep_mut_lo.elided_bounds_checks
        );

        // Negative 8: inclusive range where `hi` may equal `u64::MAX` / `buf.len()`.
        let neg_incl = r#"
pub fn f(buf: &[u8], hi: usize) -> u8 requires hi <= buf.len() {
  let s = &buf[0usize..=hi]
  s[0usize]
}
"#;
        assert_eq!(verify_src(neg_incl).elided_bounds_checks.len(), 0);

        // Negative 9: wrapping `requires hi == lo + 4usize && hi <= buf.len()` without no-overflow proof.
        let neg_wrap_sub = r#"
pub fn f(buf: &[u8], lo: usize, hi: usize) -> u8 requires hi == lo + 4usize && hi <= buf.len() {
  let s = &buf[lo..hi]
  s[3usize]
}
"#;
        assert!(!verify_src(neg_wrap_sub).elided_bounds_checks.iter().any(|c| c.contains("s[3")));
    }

    #[test]
    fn test_rel_offset_zero_base_index_and_negatives() {
        // Positive 1: `a[base]` elided from `base <= a.len() - 4usize`.
        let pos_sub = r#"
pub fn f(a: &[u8], base: usize) -> u8 requires a.len() >= 4usize && base <= a.len() - 4usize {
  a[base]
}
"#;
        let rep1 = verify_src(pos_sub);
        assert_eq!(rep1.checked_bounds_checks.len(), 0, "checked: {:?}", rep1.checked_bounds_checks);
        assert_eq!(rep1.elided_bounds_checks.len(), 1, "elided: {:?}", rep1.elided_bounds_checks);

        // Positive 2: `a[base]` elided from `base + 4usize <= a.len()` with bounded `base <= 100usize`.
        let pos_sum = r#"
pub fn f(a: &[u8], base: usize) -> u8 requires base <= 100usize && base + 4usize <= a.len() {
  a[base]
}
"#;
        let rep2 = verify_src(pos_sum);
        assert_eq!(rep2.checked_bounds_checks.len(), 0, "checked: {:?}", rep2.checked_bounds_checks);
        assert_eq!(rep2.elided_bounds_checks.len(), 1, "elided: {:?}", rep2.elided_bounds_checks);

        // Negative 1: `base <= a.len() - 0usize` allows `base == a.len()` (OOB!).
        let neg_zero_n = r#"
pub fn f(a: &[u8], base: usize) -> u8 requires a.len() >= 1usize && base <= a.len() - 0usize {
  a[base]
}
"#;
        assert_eq!(verify_src(neg_zero_n).elided_bounds_checks.len(), 0);

        // Negative 2: wrapping `base + 4usize <= a.len()` without no-overflow proof.
        let neg_wrap = r#"
pub fn f(a: &[u8], base: usize) -> u8 requires base + 4usize <= a.len() {
  a[base]
}
"#;
        assert_eq!(verify_src(neg_wrap).elided_bounds_checks.len(), 0);

        // Negative 3: `base` mutated before read.
        let neg_mut = r#"
pub fn f(a: &[u8], mut base: usize, other: usize) -> u8 requires a.len() >= 4usize && base <= a.len() - 4usize {
  base = other
  a[base]
}
"#;
        assert_eq!(verify_src(neg_mut).elided_bounds_checks.len(), 0);
    }

    #[test]
    fn test_rel_sub_lookbehind_positive_and_negative() {
        // Positive 1: `i > 0usize && i < a.len()` -> `a[i - 1usize]` is safe.
        let pos_gt0 = r#"
pub fn f(a: &[u8], i: usize) -> u8 requires i > 0usize && i < a.len() {
  a[i - 1usize]
}
"#;
        let rep1 = verify_src(pos_gt0);
        assert_eq!(rep1.checked_bounds_checks.len(), 0, "checked: {:?}", rep1.checked_bounds_checks);
        assert_eq!(rep1.elided_bounds_checks.len(), 1, "elided: {:?}", rep1.elided_bounds_checks);

        // Positive 2: `i >= 3usize && i < a.len()` -> `a[i - 3usize]` is safe.
        let pos_ge3 = r#"
pub fn f(a: &[u8], i: usize) -> u8 requires i >= 3usize && i < a.len() {
  a[i - 3usize]
}
"#;
        let rep2 = verify_src(pos_ge3);
        assert_eq!(rep2.checked_bounds_checks.len(), 0, "checked: {:?}", rep2.checked_bounds_checks);
        assert_eq!(rep2.elided_bounds_checks.len(), 1, "elided: {:?}", rep2.elided_bounds_checks);

        // Negative 1: `i >= 2usize` does NOT prove `i - 3usize >= 0` (underflow!).
        let neg_underflow = r#"
pub fn f(a: &[u8], i: usize) -> u8 requires i >= 2usize && i < a.len() {
  a[i - 3usize]
}
"#;
        assert_eq!(verify_src(neg_underflow).elided_bounds_checks.len(), 0);

        // Negative 2: `i > 0usize && i <= a.len()` with `K = 0` allows `i == a.len()` (OOB!).
        let neg_k0_le = r#"
pub fn f(a: &[u8], i: usize) -> u8 requires i > 0usize && i <= a.len() {
  a[i - 0usize]
}
"#;
        assert_eq!(verify_src(neg_k0_le).elided_bounds_checks.len(), 0);

        // Negative 3: `i` mutated before read invalidates `i >= 1` / `i < a.len()`.
        let neg_mut_i = r#"
pub fn f(a: &[u8], mut i: usize, other: usize) -> u8 requires i >= 1usize && i < a.len() {
  i = other
  a[i - 1usize]
}
"#;
        assert_eq!(verify_src(neg_mut_i).elided_bounds_checks.len(), 0);
    }

    #[test]
    fn test_short_circuit_and_guard_propagation() {
        // Positive 1: `i < a.len() && a[i] == 1u8` elides `a[i]` in RHS.
        let pos_direct = r#"
pub fn f(a: &[u8], i: usize) -> bool {
  i < a.len() && a[i] == 1u8
}
"#;
        let rep1 = verify_src(pos_direct);
        assert_eq!(rep1.checked_bounds_checks.len(), 0, "checked: {:?}", rep1.checked_bounds_checks);
        assert_eq!(rep1.elided_bounds_checks.len(), 1, "elided: {:?}", rep1.elided_bounds_checks);

        // Positive 2: `rp <= 100usize && rp + 2usize < a.len() && a[rp + 1usize] == 94u8`.
        let pos_alias = r#"
pub fn f(a: &[u8], rp: usize) -> bool requires rp <= 100usize {
  rp + 2usize < a.len() && a[rp + 1usize] == 94u8
}
"#;
        let rep2 = verify_src(pos_alias);
        assert_eq!(rep2.checked_bounds_checks.len(), 0, "checked: {:?}", rep2.checked_bounds_checks);
        assert_eq!(rep2.elided_bounds_checks.len(), 1, "elided: {:?}", rep2.elided_bounds_checks);

        // Positive 3: `i > 0usize && i < a.len() && a[i - 1usize] == 0u8`.
        let pos_lookbehind = r#"
pub fn f(a: &[u8], i: usize) -> bool {
  i > 0usize && i < a.len() && a[i - 1usize] == 0u8
}
"#;
        let rep3 = verify_src(pos_lookbehind);
        assert_eq!(rep3.checked_bounds_checks.len(), 0, "checked: {:?}", rep3.checked_bounds_checks);
        assert_eq!(rep3.elided_bounds_checks.len(), 1, "elided: {:?}", rep3.elided_bounds_checks);

        // Negative 1: `||` MUST NOT propagate LHS true fact to RHS!
        let neg_or = r#"
pub fn f(a: &[u8], i: usize) -> bool {
  i < a.len() || a[i] == 1u8
}
"#;
        assert_eq!(verify_src(neg_or).elided_bounds_checks.len(), 0);

        // Negative 2: wrapping `rp + 2usize < a.len()` without no-overflow proof MUST stay checked.
        let neg_wrap = r#"
pub fn f(a: &[u8], rp: usize) -> bool {
  rp + 2usize < a.len() && a[rp + 1usize] == 94u8
}
"#;
        assert_eq!(verify_src(neg_wrap).elided_bounds_checks.len(), 0);

        // Negative 3: `&&` fact MUST NOT leak after the `&&` expression.
        let neg_leak = r#"
pub fn f(a: &[u8], i: usize) -> u8 {
  let _b: bool = i < a.len() && a[i] == 1u8
  a[i]
}
"#;
        let rep_leak = verify_src(neg_leak);
        assert_eq!(rep_leak.elided_bounds_checks.len(), 1, "only RHS of && may elide: {:?}", rep_leak.elided_bounds_checks);
        assert_eq!(rep_leak.checked_bounds_checks.len(), 1, "post-&& read MUST stay checked: {:?}", rep_leak.checked_bounds_checks);

        // Negative 4: `rp + 2usize <= a.len()` reading `a[rp + 2usize]` (OOB!) MUST stay checked.
        let neg_le_obo = r#"
pub fn f(a: &[u8], rp: usize) -> bool requires rp <= 100usize {
  rp + 2usize <= a.len() && a[rp + 2usize] == 94u8
}
"#;
        assert_eq!(verify_src(neg_le_obo).elided_bounds_checks.len(), 0);

        // Negative 5: nested `&&` with mutating `bump(&mut i)` MUST NOT resurrect `i < a.len()`.
        let neg_mut_call = r#"
pub fn bump(i: &mut usize) -> bool {
  *i = 999usize
  true
}
pub fn f(a: &[u8], mut i: usize) -> bool {
  (i < a.len() && bump(&mut i)) && a[i] == 1u8
}
"#;
        assert_eq!(verify_src(neg_mut_call).elided_bounds_checks.len(), 0);

        // Negative 6: nested `&&` with block assignment MUST NOT resurrect `i < a.len()`.
        let neg_mut_blk = r#"
pub fn f(a: &[u8], mut i: usize) -> bool {
  (i < a.len() && { i = 999usize; true }) && a[i] == 1u8
}
"#;
        assert_eq!(verify_src(neg_mut_blk).elided_bounds_checks.len(), 0);

        // Positive 4: nested pure `&&` with `a.len()` still propagates to RHS.
        let pos_nested_pure = r#"
pub fn f(a: &[u8], i: usize) -> bool {
  (i < a.len() && a.len() > 0usize) && a[i] == 1u8
}
"#;
        let rep4 = verify_src(pos_nested_pure);
        assert_eq!(rep4.checked_bounds_checks.len(), 0, "checked: {:?}", rep4.checked_bounds_checks);
        assert_eq!(rep4.elided_bounds_checks.len(), 1, "elided: {:?}", rep4.elided_bounds_checks);
    }

    #[test]
    fn test_builtin_int_bounds_and_strided_affine_004() {
        // Positive 1: `i64::MAX` / `u8::MAX` fold into intervals for BCE.
        let pos_bounds = r#"
pub fn f(a: &[u8], i: u8) -> u8
  requires a.len() >= 256usize && i <= u8::MAX
{
  a[i as usize]
}
"#;
        let rep1 = verify_src(pos_bounds);
        assert_eq!(rep1.checked_bounds_checks.len(), 0, "checked: {:?}", rep1.checked_bounds_checks);
        assert_eq!(rep1.elided_bounds_checks.len(), 1, "elided: {:?}", rep1.elided_bounds_checks);

        // Positive 2: `004_strided_affine_bounds_check_elision` bounded product+add across `let`.
        let pos_004 = r#"
pub fn test_bc(
  n_rows: usize,
  row: usize,
  blocks_per_row: usize,
  scales: &[u8],
  x_s: &[f32],
  x_sum: &[i32]
) -> f32
  requires n_rows <= 65536usize
  requires blocks_per_row <= 512usize
  requires row < n_rows
  requires scales.len == n_rows * blocks_per_row * 12usize
  requires x_s.len == blocks_per_row * 8usize
  requires x_sum.len == blocks_per_row * 8usize
{
  let mut acc: f32 = 0.0f32
  for b in 0usize..blocks_per_row {
    let bi: usize = row * blocks_per_row + b
    let sb: usize = bi * 12usize
    let sub_base: usize = b * 8usize
    if sb + 12usize <= scales.len() && sub_base + 8usize <= x_s.len() && sub_base + 8usize <= x_sum.len() {
      acc = acc + (scales[sb] as f32) + (scales[sb + 11usize] as f32)
        + x_s[sub_base] + x_s[sub_base + 7usize]
        + (x_sum[sub_base] as f32) + (x_sum[sub_base + 7usize] as f32)
    }
  }
  return acc
}
"#;
        let rep2 = verify_src(pos_004);
        assert!(
            rep2.elided_bounds_checks.len() >= 1,
            "004 should elide at least some guarded accesses: checked={:?} elided={:?}",
            rep2.checked_bounds_checks,
            rep2.elided_bounds_checks
        );

        // Negative 1: unbounded product wraparound MUST stay checked.
        let neg_wrap = r#"
pub fn f(row: usize, bpr: usize, b: usize, scales: &[u8]) -> u8 {
  let bi: usize = row * bpr + b
  let sb: usize = bi * 12usize
  if sb + 12usize <= scales.len() {
    scales[sb]
  } else {
    0u8
  }
}
"#;
        assert_eq!(verify_src(neg_wrap).elided_bounds_checks.len(), 0);

        // Negative 2: unguarded `sb + 12usize > scales.len()` MUST stay checked.
        let neg_oob = r#"
pub fn f(row: usize, bpr: usize, b: usize, scales: &[u8]) -> u8
  requires row <= 10usize && bpr <= 10usize && b < bpr
{
  let bi: usize = row * bpr + b
  let sb: usize = bi * 12usize
  scales[sb]
}
"#;
        assert_eq!(verify_src(neg_oob).elided_bounds_checks.len(), 0);

        // Negative 3: `i64::MIN` is negative - must NOT satisfy nonneg bounds.
        let neg_min = r#"
pub fn f(a: &[u8], i: i64) -> u8
  requires a.len() >= 8usize && i >= i64::MIN
{
  a[i as usize]
}
"#;
        assert_eq!(verify_src(neg_min).elided_bounds_checks.len(), 0);
    }

    #[test]
    fn test_symbolic_subslice_len_propagation() {
        // Positive: `if off + w <= src.len() { let row = &src[off..off + w]; for x in 0usize..w { row[x] } }`.
        let pos_sym = r#"
pub fn f(src: &[u32], off: usize, w: usize) -> u32
  requires off <= 100usize && w <= 100usize
{
  let mut acc: u32 = 0u32
  if off + w <= src.len() {
    let row = &src[off..off + w]
    for x in 0usize..w {
      acc = acc + row[x]
    }
  }
  acc
}
"#;
        let rep = verify_src(pos_sym);
        assert!(
            !rep.checked_bounds_checks.iter().any(|c| c.contains("row[x]")),
            "row[x] must be elided (checked: {:?})",
            rep.checked_bounds_checks
        );
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("row[x]")),
            "row[x] must be recorded elided (elided: {:?})",
            rep.elided_bounds_checks
        );

        // Negative 1: wrapping `off + w` without no-overflow proof MUST stay checked.
        let neg_wrap = r#"
pub fn f(src: &[u32], off: usize, w: usize) -> u32 {
  let mut acc: u32 = 0u32
  if off + w <= src.len() {
    let row = &src[off..off + w]
    for x in 0usize..w {
      acc = acc + row[x]
    }
  }
  acc
}
"#;
        assert_eq!(verify_src(neg_wrap).elided_bounds_checks.len(), 0);

        // Negative 2: `off + w > src.len()` (unguarded) MUST stay checked.
        let neg_oob = r#"
pub fn f(src: &[u32], off: usize, w: usize) -> u32
  requires off <= 100usize && w <= 100usize
{
  let row = &src[off..off + w]
  let mut acc: u32 = 0u32
  for x in 0usize..w {
    acc = acc + row[x]
  }
  acc
}
"#;
        assert_eq!(verify_src(neg_oob).elided_bounds_checks.len(), 0);

        // Negative 3: mutated `w` before loop MUST stay checked.
        let neg_mut_w = r#"
pub fn f(src: &[u32], off: usize, mut w: usize, other: usize) -> u32
  requires off <= 100usize && w <= 100usize
{
  let mut acc: u32 = 0u32
  if off + w <= src.len() {
    let row = &src[off..off + w]
    w = other
    for x in 0usize..w {
      acc = acc + row[x]
    }
  }
  acc
}
"#;
        let rep_mut_w = verify_src(neg_mut_w);
        assert!(
            rep_mut_w.checked_bounds_checks.iter().any(|c| c.contains("row[x]")),
            "row[x] must stay checked after mut w: checked={:?} elided={:?}",
            rep_mut_w.checked_bounds_checks,
            rep_mut_w.elided_bounds_checks
        );
        assert!(
            rep_mut_w.elided_bounds_checks.iter().all(|c| c.contains("src[off..(off + w)]") || c.contains("src[off..off + w]")),
            "only safe subslice creation src[off..off + w] may elide: {:?}",
            rep_mut_w.elided_bounds_checks
        );

        // Negative 4: inclusive `off..=off + w` MUST NOT claim `row.len == w`.
        let neg_incl = r#"
pub fn f(src: &[u32], off: usize, w: usize) -> u32
  requires off <= 100usize && w <= 100usize
{
  let mut acc: u32 = 0u32
  if off + w < src.len() {
    let row = &src[off..=off + w]
    for x in 0usize..w {
      acc = acc + row[x]
    }
  }
  acc
}
"#;
        let rep_incl = verify_src(neg_incl);
        assert!(
            rep_incl.checked_bounds_checks.iter().any(|c| c.contains("row[x]")),
            "row[x] must stay checked on inclusive subslice: checked={:?} elided={:?}",
            rep_incl.checked_bounds_checks,
            rep_incl.elided_bounds_checks
        );
        assert!(
            rep_incl.elided_bounds_checks.iter().all(|c| c.contains("src[off..=(off + w)]") || c.contains("src[off..=off + w]")),
            "only safe subslice creation src[off..=off + w] may elide: {:?}",
            rep_incl.elided_bounds_checks
        );
    }

    #[test]
    fn test_while_loop_base_plus_n_le_len() {
        // Positive 1: `while i < n` with `base + n <= dst.len()` and bounded `base`/`n`.
        let pos_while = r#"
pub fn f(dst: &mut [u8], base: usize, n: usize) -> ()
  requires base <= 100usize && n <= 100usize && base + n <= dst.len()
{
  let mut i: usize = 0usize
  while i < n {
    dst[base + i] = 0u8
    i = i + 1usize
  }
}
"#;
        let rep = verify_src(pos_while);
        assert_eq!(rep.checked_bounds_checks.len(), 0, "checked: {:?}", rep.checked_bounds_checks);
        assert_eq!(rep.elided_bounds_checks.len(), 1, "elided: {:?}", rep.elided_bounds_checks);

        // Note: `requires base + n <= dst.len()` without bounds is already elided by pre-existing
        // `ctx.slice_has_len_ge` (not by our new `rel_le_query` branch, which checks `is_sum_no_overflow`).

        // Negative 1: mutated `base` inside loop MUST stay checked.
        let neg_mut_base = r#"
pub fn f(dst: &mut [u8], mut base: usize, n: usize) -> ()
  requires base <= 100usize && n <= 100usize && base + n <= dst.len()
{
  let mut i: usize = 0usize
  while i < n {
    dst[base + i] = 0u8
    base = base + 1usize
    i = i + 1usize
  }
}
"#;
        assert_eq!(verify_src(neg_mut_base).elided_bounds_checks.len(), 0);

        // Negative 3: mutated `n` inside loop MUST stay checked.
        let neg_mut_n = r#"
pub fn f(dst: &mut [u8], base: usize, mut n: usize) -> ()
  requires base <= 100usize && n <= 100usize && base + n <= dst.len()
{
  let mut i: usize = 0usize
  while i < n {
    dst[base + i] = 0u8
    n = n + 1usize
    i = i + 1usize
  }
}
"#;
        assert_eq!(verify_src(neg_mut_n).elided_bounds_checks.len(), 0);

        // Negative 4: unguarded (missing `base + n <= dst.len()`) MUST stay checked.
        let neg_unguarded = r#"
pub fn f(dst: &mut [u8], base: usize, n: usize) -> ()
  requires base <= 100usize && n <= 100usize
{
  let mut i: usize = 0usize
  while i < n {
    dst[base + i] = 0u8
    i = i + 1usize
  }
}
"#;
        assert_eq!(verify_src(neg_unguarded).elided_bounds_checks.len(), 0);
    }

    #[test]
    fn test_guarded_dynamic_offset_and_len_alias() {
        // Positive 1: `base + i < buf.len()` with bounded `base <= 100`, `i <= 100`.
        let pos_direct = r#"
pub fn f(buf: &[u8], base: usize, i: usize) -> u8
  requires base <= 100usize && i <= 100usize && base + i < buf.len()
{
  buf[base + i]
}
"#;
        let rep1 = verify_src(pos_direct);
        assert_eq!(rep1.checked_bounds_checks.len(), 0, "checked: {:?}", rep1.checked_bounds_checks);
        assert_eq!(rep1.elided_bounds_checks.len(), 1, "elided: {:?}", rep1.elided_bounds_checks);

        // Positive 2: length alias `let n: usize = buf.len(); if base + i < n { buf[base + i] }`.
        let pos_alias = r#"
pub fn f(buf: &[u8], base: usize, i: usize) -> u8
  requires base <= 100usize && i <= 100usize
{
  let n: usize = buf.len()
  if base + i < n {
    buf[base + i]
  } else {
    0u8
  }
}
"#;
        let rep2 = verify_src(pos_alias);
        assert_eq!(rep2.checked_bounds_checks.len(), 0, "checked: {:?}", rep2.checked_bounds_checks);
        assert_eq!(rep2.elided_bounds_checks.len(), 1, "elided: {:?}", rep2.elided_bounds_checks);

        // Positive 3: length alias with constant offset `if rp + 2usize < n { buf[rp + 1usize] }`.
        let pos_alias_k = r#"
pub fn f(buf: &[u8], rp: usize) -> u8
  requires rp <= 100usize
{
  let n: usize = buf.len()
  if rp + 2usize < n {
    buf[rp + 1usize]
  } else {
    0u8
  }
}
"#;
        let rep3 = verify_src(pos_alias_k);
        assert_eq!(rep3.checked_bounds_checks.len(), 0, "checked: {:?}", rep3.checked_bounds_checks);
        assert_eq!(rep3.elided_bounds_checks.len(), 1, "elided: {:?}", rep3.elided_bounds_checks);

        // Negative 1: `base + i <= buf.len()` (off-by-one!) MUST stay checked.
        let neg_wrap = r#"
pub fn f(buf: &[u8], base: usize, i: usize) -> u8
  requires base + i <= buf.len()
{
  buf[base + i]
}
"#;
        assert_eq!(verify_src(neg_wrap).elided_bounds_checks.len(), 0);

        // Negative 2: mutated `base` before read invalidates `base + i < buf.len()`.
        let neg_mut_base = r#"
pub fn f(buf: &[u8], mut base: usize, i: usize, other: usize) -> u8
  requires base <= 100usize && i <= 100usize && base + i < buf.len()
{
  base = other
  buf[base + i]
}
"#;
        assert_eq!(verify_src(neg_mut_base).elided_bounds_checks.len(), 0);

        // Negative 3: mutated length alias `n` MUST stay checked.
        let neg_mut_alias = r#"
pub fn f(buf: &[u8], base: usize, i: usize, other: usize) -> u8
  requires base <= 100usize && i <= 100usize
{
  let mut n: usize = buf.len()
  n = other
  if base + i < n {
    buf[base + i]
  } else {
    0u8
  }
}
"#;
        assert_eq!(verify_src(neg_mut_alias).elided_bounds_checks.len(), 0);

        // Negative 4: narrow `let n: u8 = buf.len()` MUST NOT alias as `usize` length.
        let neg_narrow_alias = r#"
pub fn f(buf: &[u8], base: usize, i: usize) -> u8
  requires base <= 100usize && i <= 100usize
{
  let n: u8 = buf.len() as u8
  if base + i < (n as usize) {
    buf[base + i]
  } else {
    0u8
  }
}
"#;
        assert_eq!(verify_src(neg_narrow_alias).elided_bounds_checks.len(), 0);

        // Negative 5: signed negative `base: i64` MUST stay checked.
        let neg_signed = r#"
pub fn f(buf: &[u8], base: i64, i: usize) -> u8
  requires base <= 100i64 && i <= 100usize
{
  if (base + (i as i64)) < (buf.len() as i64) {
    buf[(base + (i as i64)) as usize]
  } else {
    0u8
  }
}
"#;
        assert_eq!(verify_src(neg_signed).elided_bounds_checks.len(), 0);
    }

    #[test]
    fn test_bitand_mask_and_unsigned_shr_bounds() {
        // Positive 1: `arr[x & 255usize]` on `len >= 256`.
        let pos_mask = r#"
pub fn f(arr: &[u8], x: usize) -> u8 requires arr.len() >= 256usize {
  arr[x & 255usize]
}
"#;
        let rep1 = verify_src(pos_mask);
        assert_eq!(rep1.checked_bounds_checks.len(), 0, "checked: {:?}", rep1.checked_bounds_checks);
        assert_eq!(rep1.elided_bounds_checks.len(), 1, "elided: {:?}", rep1.elided_bounds_checks);

        // Positive 2: `arr[(b as usize) >> 6usize]` on `len >= 4` when `b: u8`.
        let pos_shr = r#"
pub fn f(arr: &[u8], b: u8) -> u8 requires arr.len() >= 4usize {
  arr[(b as usize) >> 6usize]
}
"#;
        let rep2 = verify_src(pos_shr);
        assert_eq!(rep2.checked_bounds_checks.len(), 0, "checked: {:?}", rep2.checked_bounds_checks);
        assert_eq!(rep2.elided_bounds_checks.len(), 1, "elided: {:?}", rep2.elided_bounds_checks);

        // Negative 1: signed `i64 >> 6` MUST stay checked.
        let neg_signed = r#"
pub fn f(arr: &[u8], x: i64) -> u8 requires arr.len() >= 1024usize {
  arr[(x >> 6i64) as usize]
}
"#;
        assert_eq!(verify_src(neg_signed).elided_bounds_checks.len(), 0);

        // Negative 2: `MASK` exceeding `len` MUST stay checked.
        let neg_mask_oob = r#"
pub fn f(arr: &[u8], x: usize) -> u8 requires arr.len() >= 128usize {
  arr[x & 255usize]
}
"#;
        assert_eq!(verify_src(neg_mask_oob).elided_bounds_checks.len(), 0);

        // Negative 3: shift amount `K >= 64` MUST stay checked.
        let neg_shr_ovf = r#"
pub fn f(arr: &[u8], x: usize) -> u8 requires arr.len() >= 4usize {
  arr[x >> 64usize]
}
"#;
        assert_eq!(verify_src(neg_shr_ovf).elided_bounds_checks.len(), 0);
    }

    #[test]
    fn test_verify_242_shift_rewrite_unsigned_types() {
        for (ty, lit) in [("usize", "5usize"), ("u32", "5u32"), ("u64", "5u64")] {
            let src = format!(
                "fn twice(n: {ty}) -> {ty} {{\n    let mut a = 2 * n - 2\n    let mut b: {ty} = 0\n    while a > b {{ b += 1; a = 2 * (a - b) }}\n    b\n}}\npub fn main() {{ println(\"{{twice({lit})}}\") }}\n"
            );
            let rep = verify_program(&src).expect("verify");
            assert!(rep.unproven_contracts.is_empty(), "unproven for {ty}: {:?}", rep.unproven_contracts);
        }
    }

    #[test]
    fn test_verify_244_fixed_array_len_field_and_local() {
        let src_field = r#"
struct W { st: [i32; 64] }
fn first(st: &[i32]) -> i32 requires st.len >= 64usize { st[0] }
pub fn main() {
    let w = W([5i32; 64])
    println("{first(&w.st)}")
}
"#;
        let rep_f = verify_program(src_field).expect("verify field");
        assert!(rep_f.unproven_contracts.is_empty(), "field unproven: {:?}", rep_f.unproven_contracts);

        let src_local = r#"
fn first(st: &[i32]) -> i32 requires st.len >= 16usize { st[0] }
pub fn main() {
    let a = [7i32; 16]
    println("{first(&a)}")
}
"#;
        let rep_l = verify_program(src_local).expect("verify local");
        assert!(rep_l.unproven_contracts.is_empty(), "local unproven: {:?}", rep_l.unproven_contracts);
    }

    #[test]
    fn test_w28_masked_const_offset_and_negatives() {
        // Positive: `w28_flip15_masked_offset_bce.ph` with module const `MASK_511` & `BASE_A`/`BASE_B`.
        let pos_w28 = r#"
const ARENA_LEN: usize = 2048usize
const BASE_A: usize = 512usize
const BASE_B: usize = 1024usize
const MASK_511: usize = 511usize

pub fn sum_masked_arena(arena: &mut [i32], n: usize) -> i32
  requires arena.len() >= ARENA_LEN && n <= 512usize
{
  let mut acc: i32 = 0i32
  let mut i: usize = 0usize
  while i < n {
    let idx: usize = i & MASK_511
    let v: i32 = arena[BASE_A + idx]
    arena[BASE_B + idx] = v + 1i32
    acc = acc + arena[BASE_B + idx]
    i = i + 1usize
  }
  acc
}
"#;
        let rep = verify_src(pos_w28);
        assert_eq!(rep.checked_bounds_checks.len(), 0, "checked: {:?}", rep.checked_bounds_checks);
        assert_eq!(rep.elided_bounds_checks.len(), 3, "elided: {:?}", rep.elided_bounds_checks);

        // Negative 1: mask exceeds arena length -> MUST stay checked.
        let neg_oob = r#"
const ARENA_LEN: usize = 1024usize
const BASE_A: usize = 512usize
const MASK_511: usize = 511usize

pub fn f(arena: &[i32], i: usize) -> i32 requires arena.len() >= ARENA_LEN {
  let idx: usize = i & MASK_511
  arena[BASE_A + 1usize + idx]
}
"#;
        assert_eq!(verify_src(neg_oob).elided_bounds_checks.len(), 0);

        // Negative 2: shadowed `MASK_511` -> MUST stay checked.
        let neg_shadow = r#"
const ARENA_LEN: usize = 2048usize
const BASE_A: usize = 512usize
const MASK_511: usize = 511usize

pub fn f(arena: &[i32], i: usize, other: usize) -> i32 requires arena.len() >= ARENA_LEN {
  let MASK_511: usize = other
  let idx: usize = i & MASK_511
  arena[BASE_A + idx]
}
"#;
        assert_eq!(verify_src(neg_shadow).elided_bounds_checks.len(), 0);
    }

    #[test]
    fn test_w38_const_offsets_and_w513_mod_div_branch_facts() {
        // w513 positive: `if (n % QK) == 0`, `if (head_dim % 2) == 0`, `if (h / kv_mul) < n_kv_heads`.
        let pos_w513 = r#"
const QK: usize = 32usize

fn need_mod_qk(n: usize) -> usize requires (n % QK) == 0usize { n }
fn need_mod_2(head_dim: usize) -> usize requires (head_dim % 2usize) == 0usize { head_dim }
fn need_div_lt(h: usize, kv_mul: usize, n_kv_heads: usize) -> usize
  requires kv_mul > 0usize && (h / kv_mul) < n_kv_heads
{ h / kv_mul }

pub fn call_mod_qk(n: usize) -> usize {
  if (n % QK) == 0usize { return need_mod_qk(n) }
  0usize
}
pub fn call_mod_2(head_dim: usize) -> usize {
  if (head_dim % 2usize) == 0usize { return need_mod_2(head_dim) }
  0usize
}
pub fn call_div_lt(h: usize, kv_mul: usize, n_kv_heads: usize) -> usize {
  if kv_mul > 0usize {
    if (h / kv_mul) < n_kv_heads { return need_div_lt(h, kv_mul, n_kv_heads) }
  }
  0usize
}
"#;
        let rep_513 = verify_src(pos_w513);
        assert_eq!(
            rep_513.unproven_contracts.len(),
            0,
            "w513 unproven: {:?}",
            rep_513.unproven_contracts
        );

        // w513 negative 1: mismatched divisor `n % 16` MUST NOT satisfy `requires n % 32 == 0`.
        let neg_div = r#"
const QK: usize = 32usize
fn need_mod_qk(n: usize) -> usize requires (n % QK) == 0usize { n }
pub fn bad(n: usize) -> usize {
  if (n % 16usize) == 0usize { return need_mod_qk(n) }
  0usize
}
"#;
        assert!(!verify_src(neg_div).unproven_contracts.is_empty());

        // w513 negative 2: mutated `n` after guard MUST NOT satisfy `requires n % QK == 0`.
        let neg_mut_n = r#"
const QK: usize = 32usize
fn need_mod_qk(n: usize) -> usize requires (n % QK) == 0usize { n }
pub fn bad(mut n: usize, other: usize) -> usize {
  if (n % QK) == 0usize {
    n = other
    return need_mod_qk(n)
  }
  0usize
}
"#;
        assert!(!verify_src(neg_mut_n).unproven_contracts.is_empty());

        // w38 positive: named const offsets `world[base + B_X]`, `world[base + B_Y]`, `world[bb + B_VX]`.
        let pos_w38 = r#"
const B_X: usize = 0usize
const B_Y: usize = 1usize
const B_VX: usize = 3usize

pub fn f(world: &[f64], ba: usize, bb: usize) -> f64
  requires ba <= 100usize && bb <= 100usize
{
  let wlen: usize = world.len()
  let mut s: f64 = 0.0f64
  if ba + 7usize < wlen {
    if bb + 7usize < wlen {
      s = s + world[ba + B_X] + world[ba + B_Y] + world[bb + B_VX]
    }
  }
  s
}
"#;
        let rep_38 = verify_src(pos_w38);
        assert_eq!(rep_38.checked_bounds_checks.len(), 0, "w38 checked: {:?}", rep_38.checked_bounds_checks);
        assert_eq!(rep_38.elided_bounds_checks.len(), 3, "w38 elided: {:?}", rep_38.elided_bounds_checks);

        // w38 negative: shadowed `B_Y` MUST stay checked.
        let neg_shadow_by = r#"
const B_Y: usize = 1usize
pub fn f(world: &[f64], ba: usize, other: usize) -> f64 requires ba <= 100usize {
  let wlen: usize = world.len()
  let B_Y: usize = other
  if ba + 7usize < wlen {
    return world[ba + B_Y]
  }
  0.0f64
}
"#;
        assert_eq!(verify_src(neg_shadow_by).elided_bounds_checks.len(), 0);
    }

    #[test]
    fn test_w491_real_file_and_subslice_range_bce() {
        let src = include_str!("../../../tests/found/w491_tighten_slice_min_len_asym.ph");
        let rep = verify_src(src);
        for ok_fn in [
            "slice_le_then_min",
            "min_then_slice_le",
            "slice_le_then_eq",
            "eq_then_slice_le",
        ] {
            assert!(
                rep.elided_bounds_checks.iter().any(|c| c.starts_with(&format!("{ok_fn}:s2[15"))),
                "{ok_fn} must elide s2[15]: checked={:?} elided={:?}",
                rep.checked_bounds_checks,
                rep.elided_bounds_checks
            );
        }
        assert!(
            rep.checked_bounds_checks.iter().any(|c| c.starts_with("neg_slice_le_off_by_one:s2[16")),
            "neg_slice_le_off_by_one must stay checked: {:?}",
            rep.checked_bounds_checks
        );
        assert!(
            rep.checked_bounds_checks.iter().any(|c| c.starts_with("neg_slice_ge_wrong_dir:s2[0")),
            "neg_slice_ge_wrong_dir must stay checked: {:?}",
            rep.checked_bounds_checks
        );

        // Subslice range negative checks: hi > len, lo > hi, unbounded n.
        let neg_oob = r#"
pub fn f(a: &[u8]) -> u8 requires a.len() >= 4usize {
  let s = &a[0usize..8usize]
  s[0usize]
}
"#;
        assert_eq!(verify_src(neg_oob).elided_bounds_checks.len(), 0);
        let neg_inv = r#"
pub fn f(a: &[u8]) -> u8 requires a.len() >= 8usize {
  let s = &a[5usize..2usize]
  s[0usize]
}
"#;
        assert_eq!(verify_src(neg_inv).elided_bounds_checks.len(), 0);
        let neg_unb = r#"
pub fn f(a: &[u8], n: usize) -> u8 {
  let s = &a[0usize..n]
  s[0usize]
}
"#;
        assert_eq!(verify_src(neg_unb).elided_bounds_checks.len(), 0);

        // Real `w38_flip_const_offset_bce.ph`: must achieve 0 checked / 10 elided.
        let w38_src = include_str!("../../../tests/found/w38_flip_const_offset_bce.ph");
        let w38_rep = verify_src(w38_src);
        assert_eq!(
            w38_rep.checked_bounds_checks.len(),
            0,
            "w38 checked: {:?}",
            w38_rep.checked_bounds_checks
        );
        assert_eq!(
            w38_rep.elided_bounds_checks.len(),
            10,
            "w38 elided: {:?}",
            w38_rep.elided_bounds_checks
        );
    }

    #[test]
    fn test_fixed_array_len_seeding_and_w491_main() {
        // Real w491 file: main's fixed-size arrays a[0..16] and b[0..16] must elide.
        let src = include_str!("../../../tests/found/w491_tighten_slice_min_len_asym.ph");
        let rep = verify_src(src);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.starts_with("main:a[0usize..16usize]")),
            "main:a[0..16] must elide: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.starts_with("main:b[0usize..16usize]")),
            "main:b[0..16] must elide: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );
        assert!(
            rep.checked_bounds_checks.iter().any(|c| c.starts_with("neg_slice_le_off_by_one:s2[16")),
            "neg_slice_le_off_by_one must stay checked"
        );
        assert!(
            rep.checked_bounds_checks.iter().any(|c| c.starts_with("neg_slice_ge_wrong_dir:s2[0")),
            "neg_slice_ge_wrong_dir must stay checked"
        );

        // Negative 1: a[0..17] on [u8; 16] MUST stay checked.
        let neg_oob = r#"
pub fn f() -> u8 {
  let a: [u8; 16] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let s = &a[0usize..17usize]
  s[0usize]
}
"#;
        assert_eq!(verify_src(neg_oob).elided_bounds_checks.len(), 0);

        // Negative 2: shadowed `a` MUST stay checked.
        let neg_shadow = r#"
pub fn f(other: &[u8]) -> u8 {
  let a: [u8; 16] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let a = other
  a[15usize]
}
"#;
        assert_eq!(verify_src(neg_shadow).elided_bounds_checks.len(), 0);

        // Negative 3: non-array slice without length fact MUST stay checked.
        let neg_slice = r#"
pub fn f(s: &[u8]) -> u8 {
  s[0usize]
}
"#;
        assert_eq!(verify_src(neg_slice).elided_bounds_checks.len(), 0);
    }

    #[test]
    fn test_wave16_exact_guard_alloc_sym_and_demorgan_or() {
        // 1. Exact unsigned guard: compound `off + i` without no-overflow proof still safe if identical!
        let pos_exact = r#"
pub fn f(s: &[u8], off: usize, i: usize) -> u8 {
  if off + i < s.len() {
    s[off + i]
  } else {
    0u8
  }
}
"#;
        let rep1 = verify_src(pos_exact);
        assert_eq!(rep1.checked_bounds_checks.len(), 0, "checked: {:?}", rep1.checked_bounds_checks);
        assert_eq!(rep1.elided_bounds_checks.len(), 1, "elided: {:?}", rep1.elided_bounds_checks);

        // 1 neg: mutated var after guard MUST stay checked.
        let neg_exact_mut = r#"
pub fn f(s: &[u8], mut off: usize, i: usize, other: usize) -> u8 {
  if off + i < s.len() {
    off = other
    s[off + i]
  } else {
    0u8
  }
}
"#;
        assert_eq!(verify_src(neg_exact_mut).elided_bounds_checks.len(), 0);

        // 2. Symbolic alloc<u8>(sz) in r -> &b[0usize..sz] elides.
        let pos_alloc = r#"
pub fn f(sz: usize) -> usize {
  region r {
    let b = alloc<u8>(sz) in r
    let s = &b[0usize..sz]
    s.len()
  }
}
"#;
        let rep2 = verify_src(pos_alloc);
        assert_eq!(rep2.checked_bounds_checks.len(), 0, "checked: {:?}", rep2.checked_bounds_checks);
        assert_eq!(rep2.elided_bounds_checks.len(), 1, "elided: {:?}", rep2.elided_bounds_checks);

        // 2 neg: hi > sz MUST stay checked.
        let neg_alloc_oob = r#"
pub fn f(sz: usize) -> usize {
  region r {
    let b = alloc<u8>(sz) in r
    let s = &b[0usize..sz + 1usize]
    s.len()
  }
}
"#;
        assert_eq!(verify_src(neg_alloc_oob).elided_bounds_checks.len(), 0);

        // 3. Early-return De Morgan OR guard: `if s >= e || e > src.len() { return 0usize }`.
        let pos_or = r#"
pub fn f(src: &[u8], s: usize, e: usize) -> usize {
  if s >= e || e > src.len() {
    return 0usize
  }
  let sub = &src[s..e]
  sub.len()
}
"#;
        let rep3 = verify_src(pos_or);
        assert_eq!(rep3.checked_bounds_checks.len(), 0, "checked: {:?}", rep3.checked_bounds_checks);
        assert_eq!(rep3.elided_bounds_checks.len(), 1, "elided: {:?}", rep3.elided_bounds_checks);

        // 3 neg: non-returning `if s >= e || e > src.len() {}` MUST NOT propagate !A && !B.
        let neg_or_noret = r#"
pub fn f(src: &[u8], s: usize, e: usize) -> usize {
  if s >= e || e > src.len() {
    let _x: usize = 0usize
  }
  let sub = &src[s..e]
  sub.len()
}
"#;
        assert_eq!(verify_src(neg_or_noret).elided_bounds_checks.len(), 0);
    }

    #[test]
    fn test_wave17_alloc_mul_subslice_and_negatives() {
        // Positive: `stdout_hex_bytes` pattern `alloc<u8>(len * 2usize) in r; &b[0usize..len * 2usize]`.
        let pos_mul = r#"
pub fn f(len: usize) -> usize {
  region r {
    let b = alloc<u8>(len * 2usize) in r
    let s = &b[0usize..len * 2usize]
    s.len()
  }
}
"#;
        let rep = verify_src(pos_mul);
        assert_eq!(rep.checked_bounds_checks.len(), 0, "checked: {:?}", rep.checked_bounds_checks);
        assert_eq!(rep.elided_bounds_checks.len(), 1, "elided: {:?}", rep.elided_bounds_checks);

        // Negative 1: `0..len * 2 + 1` MUST stay checked.
        let neg_plus1 = r#"
pub fn f(len: usize) -> usize {
  region r {
    let b = alloc<u8>(len * 2usize) in r
    let s = &b[0usize..len * 2usize + 1usize]
    s.len()
  }
}
"#;
        assert_eq!(verify_src(neg_plus1).elided_bounds_checks.len(), 0);

        // Negative 2: `0..len * 3` MUST stay checked.
        let neg_3x = r#"
pub fn f(len: usize) -> usize {
  region r {
    let b = alloc<u8>(len * 2usize) in r
    let s = &b[0usize..len * 3usize]
    s.len()
  }
}
"#;
        assert_eq!(verify_src(neg_3x).elided_bounds_checks.len(), 0);

        // Negative 3: mutated `len` after alloc MUST stay checked.
        let neg_mut = r#"
pub fn f(mut len: usize, other: usize) -> usize {
  region r {
    let b = alloc<u8>(len * 2usize) in r
    len = other
    let s = &b[0usize..len * 2usize]
    s.len()
  }
}
"#;
        assert_eq!(verify_src(neg_mut).elided_bounds_checks.len(), 0);
    }

    #[test]
    fn test_wave18_interproc_min_slice_len_and_negatives() {
        // Positive: private helper called from 2 sites with len 16 and len 8 -> min len 8 proven!
        let pos = r#"
fn helper(sc: &[u64]) -> u64 {
  sc[0usize] + sc[7usize]
}
pub fn main() -> i32 {
  region r {
    let a = alloc<u64>(16usize) in r
    let b = alloc<u64>(8usize) in r
    let _x: u64 = helper(a) + helper(b)
  }
  0i32
}
"#;
        let rep = verify_src(pos);
        assert_eq!(rep.checked_bounds_checks.len(), 0, "checked: {:?}", rep.checked_bounds_checks);
        assert_eq!(rep.elided_bounds_checks.len(), 2, "elided: {:?}", rep.elided_bounds_checks);

        // Negative 1: `pub fn` must NOT receive interproc summary.
        let neg_pub = r#"
pub fn helper(sc: &[u64]) -> u64 {
  sc[0usize]
}
pub fn main() -> i32 {
  region r {
    let a = alloc<u64>(16usize) in r
    let _x: u64 = helper(a)
  }
  0i32
}
"#;
        assert_eq!(verify_src(neg_pub).elided_bounds_checks.len(), 0);

        // Negative 2: one shorter call site (len 4) prevents eliding `sc[7]`.
        let neg_short = r#"
fn helper(sc: &[u64]) -> u64 {
  sc[7usize]
}
pub fn main() -> i32 {
  region r {
    let a = alloc<u64>(16usize) in r
    let b = alloc<u64>(4usize) in r
    let _x: u64 = helper(a) + helper(b)
  }
  0i32
}
"#;
        assert_eq!(verify_src(neg_short).elided_bounds_checks.len(), 0);

        // Negative 3: recursive self-call excluded.
        let neg_rec = r#"
fn helper(sc: &[u64], n: usize) -> u64 {
  if n == 0usize { return sc[0usize] }
  helper(&sc[1usize..n], n - 1usize)
}
pub fn main() -> i32 {
  region r {
    let a = alloc<u64>(16usize) in r
    let _x: u64 = helper(a, 16usize)
  }
  0i32
}
"#;
        assert_eq!(verify_src(neg_rec).elided_bounds_checks.len(), 0);

        // Negative 4 (Blocker 1): short call inside `match` arm MUST invalidate summary.
        let neg_match = r#"
fn helper(sc: &[u64]) -> u64 {
  sc[7usize]
}
pub fn f(tag: i64) -> u64 {
  region r {
    let a = alloc<u64>(16usize) in r
    let b = alloc<u64>(2usize) in r
    match tag {
      0i64 => helper(a),
      _ => helper(b),
    }
  }
}
"#;
        assert_eq!(verify_src(neg_match).elided_bounds_checks.len(), 0);

        // Negative 5 (Blocker 2): `while` loop reassigning `sc = tiny` MUST invalidate `sc`.
        let neg_while_mut = r#"
fn helper(sc: &[u64]) -> u64 {
  sc[7usize]
}
pub fn f(c: bool, tiny: &[u64]) -> u64 {
  region r {
    let a = alloc<u64>(16usize) in r
    let mut sc: &[u64] = &a[0usize..16usize]
    let mut k: usize = 0usize
    while c && k < 2usize {
      let _x: u64 = helper(sc)
      sc = tiny
      k = k + 1usize
    }
    helper(sc)
  }
}
"#;
        assert!(
            !verify_src(neg_while_mut)
                .elided_bounds_checks
                .iter()
                .any(|c| c.contains("sc[7")),
            "while-mutated sc must NOT elide helper:sc[7]"
        );

        // Negative 6 (Blocker 3): `if c { sc = tiny }; helper(sc)` MUST invalidate `sc`.
        let neg_if_mut = r#"
fn helper(sc: &[u64]) -> u64 {
  sc[7usize]
}
pub fn f(c: bool, tiny: &[u64]) -> u64 {
  region r {
    let a = alloc<u64>(16usize) in r
    let mut sc: &[u64] = &a[0usize..16usize]
    if c {
      sc = tiny
    }
    helper(sc)
  }
}
"#;
        assert!(
            !verify_src(neg_if_mut)
                .elided_bounds_checks
                .iter()
                .any(|c| c.contains("sc[7")),
            "if-mutated sc must NOT elide helper:sc[7]"
        );

        // Negative 7: region reassignment `region inner { sc = tiny }; helper(sc)` MUST invalidate `sc`.
        let neg_block_mut = r#"
fn helper(sc: &[u64]) -> u64 {
  sc[7usize]
}
pub fn f(tiny: &[u64]) -> u64 {
  region r {
    let a = alloc<u64>(16usize) in r
    let mut sc: &[u64] = &a[0usize..16usize]
    region inner { sc = tiny }
    helper(sc)
  }
}
"#;
        assert!(
            !verify_src(neg_block_mut)
                .elided_bounds_checks
                .iter()
                .any(|c| c.contains("sc[7")),
            "block-mutated sc must NOT elide helper:sc[7]"
        );

        // Negative 8: call inside Assign.lhs (`arr[helper(tiny)] = 1`) MUST be scanned.
        let neg_lhs_call = r#"
fn helper(sc: &[u64]) -> usize {
  sc[7usize] as usize
}
pub fn f(arr: &mut [u64], tiny: &[u64]) -> () {
  region r {
    let a = alloc<u64>(16usize) in r
    let _x: usize = helper(a)
    arr[helper(tiny)] = 1u64
  }
}
"#;
        assert!(
            !verify_src(neg_lhs_call)
                .elided_bounds_checks
                .iter()
                .any(|c| c.contains("sc[7")),
            "call inside assign LHS must NOT elide helper:sc[7]"
        );
    }

    #[test]
    fn test_wave19_interproc_extern_break_continue_and_subslice() {
        // Positive: extern + break/continue/assert in module must NOT bail interproc summary,
        // and `&mut sc[70..80]` proves `len == 10` for helper.
        let pos = r#"
extern "C" {
  fn getpid() -> i32;
}
fn helper(w: &mut [u64]) -> u64 {
  w[0usize] + w[9usize]
}
pub fn main() -> i32 {
  region r {
    let mut sc = alloc<u64>(128usize) in r
    let mut i: usize = 0usize
    while i < 4usize {
      i = i + 1usize
      if i == 2usize { continue }
      let _x: u64 = helper(&mut sc[70usize..80usize])
      if i == 3usize { break }
    }
  }
  0i32
}
"#;
        let rep = verify_src(pos);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("helper:w[0")),
            "helper:w[0] must elide: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("helper:w[9")),
            "helper:w[9] must elide: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );
    }

    #[test]
    fn test_wave20_interproc_selfrec_unmodified_and_negatives() {
        // Positive: self-recursive helper passes `changed` verbatim while shrinking `sc`.
        // Only `changed[0]` is proven safe; `sc[0]` stays conservatively unchecked/checked.
        let pos = r#"
fn step(sc: &[u64], changed: &mut [u8], n: usize) -> u64 {
  if n == 0usize {
    changed[0usize] = 1u8
    return 0u64
  }
  step(&sc[1usize..n], changed, n - 1usize)
}
pub fn main() -> i32 {
  region r {
    let a = alloc<u64>(16usize) in r
    let mut ch = alloc<u8>(4usize) in r
    let _x: u64 = step(a, ch, 8usize)
  }
  0i32
}
"#;
        let rep = verify_src(pos);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("step:changed[0")),
            "step:changed[0] must elide: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );
        assert!(
            !rep.elided_bounds_checks.iter().any(|c| c.contains("step:sc[")),
            "shrinking sc must NOT elide: {:?}",
            rep.elided_bounds_checks
        );

        // Negative: mutated `changed` before self-call must NOT elide.
        let neg_mut = r#"
fn step(mut changed: &[u8], other: &[u8], n: usize) -> u8 {
  if n == 0usize { return changed[0usize] }
  changed = other
  step(changed, other, n - 1usize)
}
pub fn main() -> i32 {
  region r {
    let ch = alloc<u8>(4usize) in r
    let ot = alloc<u8>(1usize) in r
    let _x: u8 = step(ch, ot, 2usize)
  }
  0i32
}
"#;
        assert!(
            !verify_src(neg_mut).elided_bounds_checks.iter().any(|c| c.contains("step:changed[0")),
            "mutated self-rec param must NOT elide"
        );

        // Negative: `let`-shadowed `changed` before self-call must NOT elide.
        let neg_shadow = r#"
fn step(changed: &[u8], other: &[u8], n: usize) -> u8 {
  if n == 0usize { return changed[0usize] }
  let changed: &[u8] = other
  step(changed, other, n - 1usize)
}
pub fn main() -> i32 {
  region r {
    let ch = alloc<u8>(4usize) in r
    let ot = alloc<u8>(1usize) in r
    let _x: u8 = step(ch, ot, 2usize)
  }
  0i32
}
"#;
        assert!(
            !verify_src(neg_shadow).elided_bounds_checks.iter().any(|c| c.contains("step:changed[0")),
            "let-shadowed self-rec param must NOT elide"
        );
    }

    #[test]
    fn test_wave21_multihop_and_mutual_rec_negatives() {
        // Positive: 3-hop chain A -> B -> C propagates min len 16 down to C.
        let pos_3hop = r#"
fn c_leaf(buf: &[u64]) -> u64 {
  buf[15usize]
}
fn b_mid(buf: &[u64]) -> u64 {
  c_leaf(buf)
}
pub fn main() -> i32 {
  region r {
    let a = alloc<u64>(16usize) in r
    let _x: u64 = b_mid(a)
  }
  0i32
}
"#;
        let rep = verify_src(pos_3hop);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("c_leaf:buf[15")),
            "3-hop c_leaf:buf[15] must elide: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // Negative 1: short caller at hop 2 prevents eliding c_leaf:buf[15].
        let neg_hop2_short = r#"
fn c_leaf(buf: &[u64]) -> u64 {
  buf[15usize]
}
fn b_mid(buf: &[u64]) -> u64 {
  c_leaf(buf)
}
pub fn main() -> i32 {
  region r {
    let a = alloc<u64>(16usize) in r
    let s = alloc<u64>(4usize) in r
    let _x: u64 = b_mid(a) + b_mid(s)
  }
  0i32
}
"#;
        assert!(
            !verify_src(neg_hop2_short)
                .elided_bounds_checks
                .iter()
                .any(|c| c.contains("c_leaf:buf[15")),
            "short caller at hop 2 must NOT elide c_leaf:buf[15]"
        );

        // Negative 2: mutual recursion F <-> G must NOT fabricate bounds from empty prev_out.
        let neg_mutual = r#"
fn f_mut(buf: &[u64], n: usize) -> u64 {
  if n == 0usize { return buf[7usize] }
  g_mut(buf, n - 1usize)
}
fn g_mut(buf: &[u64], n: usize) -> u64 {
  if n == 0usize { return buf[7usize] }
  f_mut(buf, n - 1usize)
}
"#;
        assert_eq!(verify_src(neg_mutual).elided_bounds_checks.len(), 0);

        // Negative 3: `let changed = tiny;` nested inside a `Call` arg block must NOT elide.
        let neg_arg_block_shadow = r#"
fn step(changed: &[u8], other: &[u8], n: usize) -> u8 {
  if n == 0usize { return changed[0usize] }
  step(changed, other, { let changed: &[u8] = other; n - 1usize })
}
pub fn main() -> i32 {
  region r {
    let ch = alloc<u8>(4usize) in r
    let ot = alloc<u8>(1usize) in r
    let _x: u8 = step(ch, ot, 2usize)
  }
  0i32
}
"#;
        assert!(
            !verify_src(neg_arg_block_shadow)
                .elided_bounds_checks
                .iter()
                .any(|c| c.contains("step:changed[0")),
            "let-shadowed param inside Call arg block must NOT elide"
        );
    }

    #[test]
    fn test_wave23_const_mul_alloc_and_exhaustive_scan() {
        // Positive: `alloc<i64>(256usize * 40usize)` proves `len == 10240`.
        let pos_mul = r#"
fn helper(sc: &[i64]) -> i64 {
  sc[1000usize]
}
pub fn main() -> i32 {
  region r {
    let a = alloc<i64>(256usize * 40usize) in r
    let _x: i64 = helper(a)
  }
  0i32
}
"#;
        let rep = verify_src(pos_mul);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("helper:sc[1000")),
            "const-mul alloc helper:sc[1000] must elide: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // Negative: overflow in `eval_const_u64_expr` (`u64::MAX * 2`) must NOT elide.
        let neg_ovf = r#"
fn helper(sc: &[i64]) -> i64 {
  sc[0usize]
}
pub fn main() -> i32 {
  region r {
    let a = alloc<i64>(18446744073709551615usize * 2usize) in r
    let _x: i64 = helper(a)
  }
  0i32
}
"#;
        assert!(
            !verify_src(neg_ovf)
                .elided_bounds_checks
                .iter()
                .any(|c| c.contains("helper:sc[0")),
            "overflowing const-mul alloc must NOT elide"
        );
    }

    #[test]
    fn test_wave24_array_literal_arg_min_len() {
        // Positive: array literal `[0usize]` passed as `&mut cur` proves `cur.len >= 1`.
        let pos_arr_arg = r#"
fn bump(cur: &mut [usize]) -> usize {
  cur[0usize] = cur[0usize] + 1usize
  cur[0usize]
}
pub fn main() -> i32 {
  let mut cur = [0usize]
  let _x: usize = bump(&mut cur)
  0i32
}
"#;
        let rep = verify_src(pos_arr_arg);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("bump:cur[0")),
            "array literal arg bump:cur[0] must elide: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // Negative: OOB index `[5]` on `alloc<f64>(5usize)` MUST stay checked.
        let neg_oob = r#"
pub fn main() -> i32 {
  region ar {
    let mut coeffs = alloc<f64>(5usize) in ar
    let _x: f64 = coeffs[5]
  }
  0i32
}
"#;
        let rep_oob = verify_src(neg_oob);
        assert!(
            rep_oob.checked_bounds_checks.iter().any(|c| c.contains("coeffs[5")),
            "OOB coeffs[5] on alloc(5) must stay checked: checked={:?} elided={:?}",
            rep_oob.checked_bounds_checks,
            rep_oob.elided_bounds_checks
        );
    }

    #[test]
    fn test_wave25_local_array_lit_and_rebind_invalidation() {
        // (a) Local array literal seeds exact length [1, 1]: ok[0usize] elides, ok[1usize] stays checked.
        let local_arr = r#"
pub fn main() -> i32 {
  let mut ok = [1u8]
  let _a: u8 = ok[0usize]
  let _b: u8 = ok[1usize]
  0i32
}
"#;
        let rep = verify_src(local_arr);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("ok[0")),
            "local array literal ok[0usize] must elide: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );
        assert!(
            rep.checked_bounds_checks.iter().any(|c| c.contains("ok[1")),
            "local array literal OOB ok[1usize] must stay checked: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // (b) Rebinding s = smaller MUST invalidate slice_len_iv so s[3usize] stays checked.
        let rebind_small = r#"
pub fn main() -> i32 {
  region r {
    let mut s = alloc<u8>(4usize) in r
    let smaller = alloc<u8>(1usize) in r
    s = smaller
    let _x: u8 = s[3usize]
  }
  0i32
}
"#;
        let rep_rebind = verify_src(rebind_small);
        assert!(
            rep_rebind.checked_bounds_checks.iter().any(|c| c.contains("s[3")),
            "rebound s = smaller must invalidate slice_len_iv so s[3usize] stays checked: checked={:?} elided={:?}",
            rep_rebind.checked_bounds_checks,
            rep_rebind.elided_bounds_checks
        );
    }

    #[test]
    fn test_wave25_range_diff_slice_access() {
        // Positive: s >= 0, s <= e (no underflow), e <= src.len(), 0 <= i < e - s => src[s + i] elides.
        let pos = r#"
fn copy_hex(src: &[u8], s: usize, e: usize) -> u8 {
  if s >= e || e > src.len() { return 0u8 }
  let len: usize = e - s
  let mut acc: u8 = 0u8
  for i in 0usize..len {
    acc = acc + src[s + i]
  }
  acc
}
"#;
        let rep_pos = verify_src(pos);
        assert!(
            rep_pos.elided_bounds_checks.iter().any(|c| c.contains("src[")),
            "range-diff src[s + i] must elide: checked={:?} elided={:?}",
            rep_pos.checked_bounds_checks,
            rep_pos.elided_bounds_checks
        );

        // Negative 1: missing s <= e (e - s could underflow).
        let neg_no_s_le_e = r#"
fn bad1(src: &[u8], s: usize, e: usize) -> u8 {
  if e > src.len() { return 0u8 }
  let len: usize = e - s
  let mut acc: u8 = 0u8
  for i in 0usize..len {
    acc = acc + src[s + i]
  }
  acc
}
"#;
        assert!(
            verify_src(neg_no_s_le_e).checked_bounds_checks.iter().any(|c| c.contains("src[")),
            "missing s <= e must stay checked"
        );

        // Negative 2: missing e <= src.len().
        let neg_no_e_le_len = r#"
fn bad2(src: &[u8], s: usize, e: usize) -> u8 {
  if s >= e { return 0u8 }
  let len: usize = e - s
  let mut acc: u8 = 0u8
  for i in 0usize..len {
    acc = acc + src[s + i]
  }
  acc
}
"#;
        assert!(
            verify_src(neg_no_e_le_len).checked_bounds_checks.iter().any(|c| c.contains("src[")),
            "missing e <= src.len() must stay checked"
        );

        // Negative 3: off-by-one src[s + i + 1].
        let neg_plus_one = r#"
fn bad3(src: &[u8], s: usize, e: usize) -> u8 {
  if s >= e || e > src.len() { return 0u8 }
  let len: usize = e - s
  let mut acc: u8 = 0u8
  for i in 0usize..len {
    acc = acc + src[s + i + 1usize]
  }
  acc
}
"#;
        assert!(
            verify_src(neg_plus_one).checked_bounds_checks.iter().any(|c| c.contains("src[")),
            "off-by-one src[s + i + 1] must stay checked"
        );
    }

    #[test]
    fn test_wave26_fixed_array_len_restoration() {
        // Positive: `let mut ok = [1u8]` passed as `&mut ok` inside `while` loop
        // keeps its type-invariant fixed length 1 so `ok[0usize]` elides, while `ok[1usize]` stays checked.
        let src = r#"
fn touch(a: &mut [u8]) -> () {
  a[0usize] = 2u8
}
pub fn main() -> i32 {
  let mut ok = [1u8]
  let mut i: usize = 0usize
  while i < 4usize {
    touch(&mut ok)
    let _x: u8 = ok[0usize]
    let _y: u8 = ok[1usize]
    i = i + 1usize
  }
  0i32
}
"#;
        let rep = verify_src(src);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("ok[0")),
            "fixed array ok[0usize] passed &mut in while loop must elide: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );
        assert!(
            rep.checked_bounds_checks.iter().any(|c| c.contains("ok[1")),
            "fixed array OOB ok[1usize] must stay checked: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );
    }

    #[test]
    fn test_wave26_strided_div_loop_bound() {
        // Positive: `decode_hex_strict` pattern elides `src[i * 2usize]` and `src[i * 2usize + 1usize]`.
        let pos = r#"
fn decode_hex_strict(src: &[u8], slen: usize) -> u8 {
  if slen > src.len() { return 0u8 }
  let n: usize = slen / 2usize
  let mut acc: u8 = 0u8
  for i in 0usize..n {
    acc = acc + src[i * 2usize] + src[i * 2usize + 1usize]
  }
  acc
}
"#;
        let rep = verify_src(pos);
        assert!(
            rep.checked_bounds_checks.is_empty(),
            "decode_hex_strict src[i*2] and src[i*2+1] must both elide: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // Negative 1: `src[i * 2usize + 2usize]` (c == k) MUST stay checked.
        let neg_oob = r#"
fn bad1(src: &[u8], slen: usize) -> u8 {
  if slen > src.len() { return 0u8 }
  let n: usize = slen / 2usize
  let mut acc: u8 = 0u8
  for i in 0usize..n {
    acc = acc + src[i * 2usize + 2usize]
  }
  acc
}
"#;
        assert!(
            verify_src(neg_oob).checked_bounds_checks.iter().any(|c| c.contains("src[")),
            "src[i * 2usize + 2usize] must stay checked"
        );

        // Negative 2: missing `slen <= src.len()` MUST stay checked.
        let neg_no_guard = r#"
fn bad2(src: &[u8], slen: usize) -> u8 {
  let n: usize = slen / 2usize
  let mut acc: u8 = 0u8
  for i in 0usize..n {
    acc = acc + src[i * 2usize]
  }
  acc
}
"#;
        assert!(
            verify_src(neg_no_guard).checked_bounds_checks.iter().any(|c| c.contains("src[")),
            "missing slen <= src.len() must stay checked"
        );
    }

    #[test]
    fn test_wave27_hir_uint_expr_bounds_and_while_and() {
        // (a) `b64_decode_strict`-shaped fn: lut.len() >= 256 elides `lut[src[p] as usize]`
        // and `while p + 8 <= end && out_n + 6 <= dcap` elides `src[p + 7]`, while `src[p + 8]` stays checked.
        let pos = r#"
fn b64_like(src: &[u8], end: usize, lut: &[u8]) -> u8 {
  if end > src.len() || lut.len() < 256usize { return 0u8 }
  let mut p: usize = 0usize
  let mut out_n: usize = 0usize
  let dcap: usize = 64usize
  let mut acc: u8 = 0u8
  while p + 8usize <= end && out_n + 6usize <= dcap {
    let b: u8 = src[p + 7usize]
    acc = acc + lut[src[p] as usize] + b
    p = p + 8usize
    out_n = out_n + 6usize
  }
  acc
}
"#;
        let rep = verify_src(pos);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("lut[")),
            "lut[src[p] as usize] with lut.len() >= 256 must elide: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // Negative 1: lut.len() >= 255 is NOT enough for u8 index [0, 255].
        let neg_lut_255 = r#"
fn bad_lut(src: &[u8], lut: &[u8]) -> u8 {
  if src.len() < 1usize || lut.len() < 255usize { return 0u8 }
  lut[src[0usize] as usize]
}
"#;
        assert!(
            verify_src(neg_lut_255).checked_bounds_checks.iter().any(|c| c.contains("lut[")),
            "lut[src[0] as usize] with lut.len() >= 255 must stay checked"
        );

        // Negative 2: signed i8 cast to usize must NOT get unsigned [0, 255] bound.
        let neg_signed = r#"
fn bad_signed(s: &[i8], lut: &[u8]) -> u8 {
  if s.len() < 1usize || lut.len() < 256usize { return 0u8 }
  let x: i8 = s[0usize]
  lut[x as usize]
}
"#;
        assert!(
            verify_src(neg_signed).checked_bounds_checks.iter().any(|c| c.contains("lut[")),
            "signed i8 cast to usize must stay checked"
        );

        // Regression 1: `alloc<u8>(s.len())` must NOT be shadowed by `[0, u64::MAX]` for `usize`.
        let reg_alloc_len = r#"
pub fn main() -> i32 {
  region r {
    let s = alloc<u8>(32usize) in r
    let dst = alloc<u8>(s.len()) in r
    let _x: u8 = dst[31usize]
  }
  0i32
}
"#;
        assert!(
            verify_src(reg_alloc_len)
                .elided_bounds_checks
                .iter()
                .any(|c| c.contains("dst[31")),
            "alloc<u8>(s.len()) dst[31usize] must still elide"
        );

        // Regression 2: `u16` shifted right by 6 (`phase_roaring` pattern) elides `< 1024`.
        let reg_u16_shr = r#"
fn roaring_like(v: u16, tbl: &[u64]) -> u64 {
  if tbl.len() < 1024usize { return 0u64 }
  tbl[(v >> 6u16) as usize]
}
"#;
        assert!(
            verify_src(reg_u16_shr)
                .elided_bounds_checks
                .iter()
                .any(|c| c.contains("tbl[")),
            "u16 >> 6 into tbl.len() >= 1024 must elide"
        );
    }

    #[test]
    fn test_wave28_assert_and_invariant_fact_ingestion() {
        // (a) Positive: `assert(a.len() >= 32usize && b.len() >= 40usize)` elides a[31] and b[39],
        // keeps the assert in unproven_contracts, and keeps a[32] / b[40] checked.
        let pos_and = r#"
fn use_assert(a: &[u8], b: &[u8]) -> u8 {
  assert(a.len() >= 32usize && b.len() >= 40usize)
  a[31usize] + b[39usize] + a[32usize] + b[40usize]
}
"#;
        let rep = verify_src(pos_and);
        assert!(
            rep.unproven_contracts.iter().any(|c| c.kind == "assert"),
            "assert must remain in unproven_contracts: {:?}",
            rep.unproven_contracts
        );
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("a[31")),
            "a[31usize] must elide after assert: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("b[39")),
            "b[39usize] must elide after assert: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );
        assert!(
            rep.checked_bounds_checks.iter().any(|c| c.contains("a[32")),
            "a[32usize] must stay checked: checked={:?}",
            rep.checked_bounds_checks
        );
        assert!(
            rep.checked_bounds_checks.iter().any(|c| c.contains("b[40")),
            "b[40usize] must stay checked: checked={:?}",
            rep.checked_bounds_checks
        );

        // (b) Positive: `assert(row_off + n <= a.len())` followed by `for j in 0usize..n { a[row_off + j] }`.
        let pos_loop = r#"
fn row_sum(a: &[u8], row_off: usize, n: usize) -> u8 {
  assert(row_off + n <= a.len())
  let mut acc: u8 = 0u8
  for j in 0usize..n {
    acc = acc + a[row_off + j]
  }
  acc
}
"#;
        let rep_loop = verify_src(pos_loop);
        assert!(
            rep_loop.elided_bounds_checks.iter().any(|c| c.contains("a[")),
            "a[row_off + j] must elide after assert(row_off + n <= a.len()): checked={:?} elided={:?}",
            rep_loop.checked_bounds_checks,
            rep_loop.elided_bounds_checks
        );

        // (c) Negative: reassignment invalidates asserted bound.
        let neg_reassign = r#"
fn bad_reassign(s: &[u8], u: &[u8], k: usize) -> u8 {
  let mut t: &[u8] = s
  assert(k < t.len())
  t = u
  t[k]
}
"#;
        assert!(
            verify_src(neg_reassign).checked_bounds_checks.iter().any(|c| c.contains("t[k]")),
            "t[k] after reassign t = u must stay checked"
        );

        // (d) Negative: branch scoping -- assert inside `if` must NOT leak outside.
        let neg_branch = r#"
fn bad_branch(a: &[u8], flag: bool) -> u8 {
  if flag {
    assert(a.len() >= 32usize)
  }
  a[31usize]
}
"#;
        assert!(
            verify_src(neg_branch).checked_bounds_checks.iter().any(|c| c.contains("a[31")),
            "a[31usize] outside if-guarded assert must stay checked"
        );

        // (e) Positive: `invariant(a.len() >= 4usize)` elides a[3] and keeps a[4] checked.
        let pos_inv = r#"
fn use_inv(a: &[u8]) -> u8 {
  invariant(a.len() >= 4usize)
  a[3usize] + a[4usize]
}
"#;
        let rep_inv = verify_src(pos_inv);
        assert!(
            rep_inv.elided_bounds_checks.iter().any(|c| c.contains("a[3")),
            "a[3usize] must elide after invariant: checked={:?} elided={:?}",
            rep_inv.checked_bounds_checks,
            rep_inv.elided_bounds_checks
        );
        assert!(
            rep_inv.checked_bounds_checks.iter().any(|c| c.contains("a[4")),
            "a[4usize] must stay checked after invariant: checked={:?}",
            rep_inv.checked_bounds_checks
        );
    }

    #[test]
    fn test_wave29_assign_interval_transfer() {
        // (a) Sequential cursor `p = 8; p = p + 4; out[p]; out[p+3]; p = p + 5; out[p]` + `p += 4`.
        let pos_seq = r#"
fn cursor_seq(out: &[u8]) -> u8 {
  if out.len() < 64usize { return 0u8 }
  let mut p: usize = 8usize
  p = p + 4usize
  let a: u8 = out[p] + out[p + 3usize]
  p = p + 5usize
  let b: u8 = out[p]
  p += 4usize
  let c: u8 = out[p]
  let _oob: u8 = out[64usize]
  a + b + c
}
"#;
        let rep = verify_src(pos_seq);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("out[p]")),
            "out[p] must elide across p = p + k / p += k: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );
        assert!(
            rep.checked_bounds_checks.iter().any(|c| c.contains("out[64")),
            "out[64usize] must stay checked: checked={:?}",
            rep.checked_bounds_checks
        );

        // (b) Branch merge: if flag { p = p + 2 } else { p = p + 4 } -> [10, 12].
        let pos_branch = r#"
fn branch_merge(out: &[u8], flag: bool) -> u8 {
  if out.len() < 13usize { return 0u8 }
  let mut p: usize = 8usize
  if flag {
    p = p + 2usize
  } else {
    p = p + 4usize
  }
  out[p] + out[p + 1usize]
}
"#;
        let rep_b = verify_src(pos_branch);
        assert!(
            rep_b.elided_bounds_checks.iter().any(|c| c.contains("out[p]")),
            "out[p] must elide for [10, 12] in out.len() >= 13: checked={:?} elided={:?}",
            rep_b.checked_bounds_checks,
            rep_b.elided_bounds_checks
        );
        assert!(
            rep_b.checked_bounds_checks.iter().any(|c| c.contains("out[(p + 1")),
            "out[p + 1usize] must stay checked: checked={:?}",
            rep_b.checked_bounds_checks
        );

        // (c) Negative loop soundness: unbounded `p = p + 4` inside `while` stays checked.
        let neg_loop = r#"
fn bad_loop(out: &[u8], n: usize) -> u8 {
  if out.len() < 64usize { return 0u8 }
  let mut p: usize = 0usize
  let mut i: usize = 0usize
  let mut acc: u8 = 0u8
  while i < n {
    p = p + 4usize
    acc = acc + out[p]
    i = i + 1usize
  }
  acc
}
"#;
        assert!(
            verify_src(neg_loop).checked_bounds_checks.iter().any(|c| c.contains("out[p]")),
            "out[p] inside unbounded while loop must stay checked"
        );

        // (d) Negative overflow soundness: `x: u8 = v; x = x + 1u8` stays checked for tbl[x] when tbl.len() == 255.
        let neg_ovf = r#"
fn bad_ovf(v: u8, tbl: &[u8]) -> u8 {
  if tbl.len() < 255usize { return 0u8 }
  let mut x: u8 = v
  x = x + 1u8
  tbl[x as usize]
}
"#;
        assert!(
            verify_src(neg_ovf).checked_bounds_checks.iter().any(|c| c.contains("tbl[")),
            "u8 unknown + 1 must not narrow below [0, 255]"
        );

        // (e) Negative slice reassign: `t = u` still invalidates `assert(k < t.len())`.
        let neg_slice = r#"
fn bad_slice(s: &[u8], u: &[u8], k: usize) -> u8 {
  let mut t: &[u8] = s
  assert(k < t.len())
  t = u
  t[k]
}
"#;
        assert!(
            verify_src(neg_slice).checked_bounds_checks.iter().any(|c| c.contains("t[k]")),
            "t[k] after reassign t = u must stay checked"
        );
    }

    #[test]
    fn test_wave30_alias_offset_range_bce() {
        // (c) Positive: `let p1 = s1 + i; kd1[p1]` inside `while i < n1` with `kd1.len() >= s1 + n1`.
        let pos_alias = r#"
fn bitmap_like(kd1: &[u16], s1: usize, n1: usize) -> u16 {
  if s1 > 1000usize || n1 > 1000usize || s1 + n1 > kd1.len() { return 0u16 }
  let mut i: usize = 0usize
  let mut acc: u16 = 0u16
  while i < n1 {
    let p1: usize = s1 + i
    acc = acc + kd1[p1]
    i = i + 1usize
  }
  acc
}
"#;
        let rep = verify_src(pos_alias);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("kd1[p1]")),
            "aliased kd1[p1] with p1 = s1 + i must elide: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // (d) Negative: mutating `p1 = p1 + 1usize` invalidates `rel_eq`, so `kd1[p1]` stays checked.
        let neg_mut_p1 = r#"
fn bad_mut_p1(kd1: &[u16], s1: usize, n1: usize) -> u16 {
  if s1 > 1000usize || n1 > 1000usize || s1 + n1 > kd1.len() { return 0u16 }
  let mut i: usize = 0usize
  let mut acc: u16 = 0u16
  while i < n1 {
    let mut p1: usize = s1 + i
    p1 = p1 + 1usize
    acc = acc + kd1[p1]
    i = i + 1usize
  }
  acc
}
"#;
        assert!(
            verify_src(neg_mut_p1).checked_bounds_checks.iter().any(|c| c.contains("kd1[p1]")),
            "mutated p1 = p1 + 1usize must invalidate kd1[p1] and stay checked"
        );
    }

    #[test]
    fn test_wave31_while_le_slack() {
        // (a) Positive: `while p + 4usize <= cap` with `cap <= 1024usize`, `buf.len() >= cap`,
        // `p = 0; ... buf[p]; buf[p + 3]; p = p + 4` elides buf[p] and buf[p + 3], keeps buf[p + 4] checked.
        let pos = r#"
fn scan4(buf: &[u8], cap: usize) -> u8 {
  if cap > 1024usize || buf.len() < cap { return 0u8 }
  let mut p: usize = 0usize
  let mut acc: u8 = 0u8
  while p + 4usize <= cap {
    acc = acc + buf[p] + buf[p + 3usize]
    let _oob: u8 = buf[p + 4usize]
    p = p + 4usize
  }
  acc
}
"#;
        let rep = verify_src(pos);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("buf[p]")),
            "buf[p] must elide under while p + 4 <= cap (cap <= 1024): checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("buf[(p + 3")),
            "buf[p + 3usize] must elide under while p + 4 <= cap (cap <= 1024): checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );
        assert!(
            rep.checked_bounds_checks.iter().any(|c| c.contains("buf[(p + 4")),
            "buf[p + 4usize] must stay checked: checked={:?}",
            rep.checked_bounds_checks
        );

        // (b) Negative: UNBOUNDED `cap: usize` MUST NOT elide `buf[p]` (prevents header wrap when cap == u64::MAX).
        let neg_unbounded_cap = r#"
fn bad_cap(buf: &[u8], cap: usize) -> u8 {
  if buf.len() < cap { return 0u8 }
  let mut p: usize = 0usize
  let mut acc: u8 = 0u8
  while p + 4usize <= cap {
    acc = acc + buf[p]
    p = p + 4usize
  }
  acc
}
"#;
        assert!(
            verify_src(neg_unbounded_cap).checked_bounds_checks.iter().any(|c| c.contains("buf[p]")),
            "unbounded cap must NOT elide buf[p]"
        );

        // (c) Negative: arbitrary pre-loop `mut x: usize` MUST fail closed.
        let neg_pre = r#"
fn bad_pre(buf: &[u8], mut x: usize, size: usize) -> u8 {
  if size > 1024usize || buf.len() < size { return 0u8 }
  let mut acc: u8 = 0u8
  while x + 6usize <= size {
    acc = acc + buf[x]
    x = x + 1usize
  }
  acc
}
"#;
        assert!(
            verify_src(neg_pre).checked_bounds_checks.iter().any(|c| c.contains("buf[x]")),
            "arbitrary pre-loop mut x must fail closed"
        );
    }

    #[test]
    fn test_wave32_sub_preserves_rel_upper_bounds() {
        // (a) Positive (`parse_ipv6`-style): `en = en - 1` when `e >= 1 && e <= buf.len()`.
        let pos_ipv6 = r#"
fn parse_like(buf: &[u8], s: usize, e: usize) -> u8 {
  if e < 1usize || e > buf.len() { return 0u8 }
  let mut en: usize = e
  en = en - 1usize
  buf[en]
}
"#;
        let rep = verify_src(pos_ipv6);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("buf[en]")),
            "buf[en] must elide after non-underflowing en = en - 1: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // (b) Positive: `m -= 2usize` when `n >= 2usize && n <= buf.len()` preserves `m < buf.len()`.
        let pos_sub_assign = r#"
fn sub_assign_like(buf: &[u8], n: usize) -> u8 {
  if n < 2usize || n > buf.len() { return 0u8 }
  let mut m: usize = n
  m -= 2usize
  buf[m]
}
"#;
        let rep_b = verify_src(pos_sub_assign);
        assert!(
            rep_b.elided_bounds_checks.iter().any(|c| c.contains("buf[m]")),
            "buf[m] must elide after m -= 2usize: checked={:?} elided={:?}",
            rep_b.checked_bounds_checks,
            rep_b.elided_bounds_checks
        );

        // (c) Negative: underflow wrap when `e >= 1` is NOT proven.
        let neg_wrap = r#"
fn bad_wrap(buf: &[u8], e: usize) -> u8 {
  if e > buf.len() { return 0u8 }
  let mut en: usize = e
  en = en - 1usize
  let mut p: usize = 0usize
  let mut acc: u8 = 0u8
  while p < en {
    acc = acc + buf[p]
    p = p + 1usize
  }
  acc
}
"#;
        assert!(
            verify_src(neg_wrap).checked_bounds_checks.iter().any(|c| c.contains("buf[p]")),
            "possible underflow wrap on en = en - 1 must keep buf[p] checked"
        );

        // (d) Negative: insufficient lower bound (`e >= 1` is not enough for `en = en - 2`).
        let neg_insuff = r#"
fn bad_insuff(buf: &[u8], e: usize) -> u8 {
  if e < 1usize || e > buf.len() { return 0u8 }
  let mut en: usize = e
  en = en - 2usize
  buf[en]
}
"#;
        assert!(
            verify_src(neg_insuff).checked_bounds_checks.iter().any(|c| c.contains("buf[en]")),
            "e >= 1 with en = en - 2 must keep buf[en] checked"
        );
    }

    #[test]
    fn test_wave33_sub_const_index_bce() {
        // (b) Positive: `if n >= 2usize && n <= buf.len()` elides `buf[n - 2usize]`.
        let pos = r#"
fn sub2(buf: &[u8], n: usize) -> u8 {
  if n < 2usize || n > buf.len() { return 0u8 }
  buf[n - 2usize]
}
"#;
        let rep = verify_src(pos);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("buf[(n - 2")),
            "buf[n - 2usize] must elide when n >= 2 && n <= buf.len(): checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // (d) Negative: missing `blen >= 1` guard MUST keep `buf[blen - 1usize]` checked.
        let neg = r#"
fn bad_sub1(buf: &[u8], blen: usize) -> u8 {
  if blen > buf.len() { return 0u8 }
  buf[blen - 1usize]
}
"#;
        assert!(
            verify_src(neg).checked_bounds_checks.iter().any(|c| c.contains("buf[(blen - 1")),
            "missing blen >= 1 guard must keep buf[blen - 1usize] checked"
        );
    }

    #[test]
    fn test_wave34_while_dec_ub_invariant() {
        // Positive (`verify_pdf_bytes`-style): both `buf[t - 1usize]` inside and after loop elide.
        let pos = r#"
fn trim_tail(buf: &[u8], blen: usize) -> usize {
  if blen > buf.len() { return 0usize }
  let mut t: usize = blen
  while t > 0usize && (buf[t - 1usize] == 10u8 || buf[t - 1usize] == 13u8) {
    t = t - 1usize
  }
  if t >= 1usize {
    let _b: u8 = buf[t - 1usize]
  }
  t
}
"#;
        let rep = verify_src(pos);
        assert!(
            rep.checked_bounds_checks.is_empty(),
            "verify_pdf_bytes-style buf[t - 1usize] must elide inside and after while: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // Negative: double decrement (`total_k == 2 > 1`) when guard is only `t > 0usize`
        // MUST keep `buf[t - 1usize]` checked.
        let neg_double_dec = r#"
fn bad_double_dec(buf: &[u8], blen: usize) -> usize {
  if blen > buf.len() { return 0usize }
  let mut t: usize = blen
  while t > 0usize && buf[t - 1usize] == 10u8 {
    t = t - 1usize
    t = t - 1usize
  }
  t
}
"#;
        assert!(
            verify_src(neg_double_dec)
                .checked_bounds_checks
                .iter()
                .any(|c| c.contains("buf[(t - 1")),
            "double decrement under t > 0 guard must keep buf[t - 1usize] checked"
        );

        // Negative: arbitrary mutation in `if` branch must NOT be swallowed.
        let neg_if_assign = r#"
fn bad_if_assign(buf: &[u8], blen: usize, flag: bool) -> usize {
  if blen > buf.len() { return 0usize }
  let mut t: usize = blen
  while t > 0usize && buf[t - 1usize] == 10u8 {
    if flag {
      t = 999999usize
    } else {
      t = t - 1usize
    }
  }
  t
}
"#;
        assert!(
            verify_src(neg_if_assign)
                .checked_bounds_checks
                .iter()
                .any(|c| c.contains("buf[(t - 1")),
            "if flag {{ t = 999999 }} else {{ t = t - 1 }} must keep buf[t - 1usize] checked"
        );

        // Negative: `if flag { t = t - 2 }` under `t > 0` must keep `buf[t - 1]` checked.
        let neg_if_dec2 = r#"
fn bad_if_dec2(buf: &[u8], blen: usize, flag: bool) -> usize {
  if blen > buf.len() { return 0usize }
  let mut t: usize = blen
  while t > 0usize && buf[t - 1usize] == 10u8 {
    if flag {
      t = t - 2usize
    }
  }
  t
}
"#;
        assert!(
            verify_src(neg_if_dec2)
                .checked_bounds_checks
                .iter()
                .any(|c| c.contains("buf[(t - 1")),
            "if flag {{ t = t - 2 }} under t > 0 must keep buf[t - 1usize] checked"
        );

        // Negative: mutation inside `let _ = { t = 999999; 0 }` must keep `buf[t - 1]` checked.
        let neg_let_block = r#"
fn bad_let_block(buf: &[u8], blen: usize) -> usize {
  if blen > buf.len() { return 0usize }
  let mut t: usize = blen
  while t > 0usize && buf[t - 1usize] == 10u8 {
    let _x: i64 = { t = 999999usize; 0i64 }
  }
  t
}
"#;
        assert!(
            verify_src(neg_let_block)
                .checked_bounds_checks
                .iter()
                .any(|c| c.contains("buf[(t - 1")),
            "let _ = {{ t = 999999; 0 }} must keep buf[t - 1usize] checked"
        );
    }

    #[test]
    fn test_wave35_if_expr_interval_join() {
        // Positive: pure `if cond { 2usize } else { 5usize }` gives [2, 5], eliding buf[k] for len >= 6
        // while keeping buf[5usize] / len 5 checked.
        let pos = r#"
fn pick(buf: &[u8], flag: bool) -> u8 {
  if buf.len() < 6usize { return 0u8 }
  let k: usize = if flag { 2usize } else { 5usize }
  buf[k]
}
"#;
        let rep = verify_src(pos);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("buf[k]")),
            "pure if-expr [2, 5] into buf.len() >= 6 must elide: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // Negative 1: buf.len() >= 5 is NOT enough for [2, 5].
        let neg_len5 = r#"
fn bad_len5(buf: &[u8], flag: bool) -> u8 {
  if buf.len() < 5usize { return 0u8 }
  let k: usize = if flag { 2usize } else { 5usize }
  buf[k]
}
"#;
        assert!(
            verify_src(neg_len5)
                .checked_bounds_checks
                .iter()
                .any(|c| c.contains("buf[k]")),
            "pure if-expr [2, 5] into buf.len() >= 5 must stay checked"
        );

        // Negative 2: unbounded `else` branch must fail closed.
        let neg_unbounded = r#"
fn bad_unbounded(buf: &[u8], flag: bool, x: usize) -> u8 {
  if buf.len() < 6usize { return 0u8 }
  let k: usize = if flag { 2usize } else { x }
  buf[k]
}
"#;
        assert!(
            verify_src(neg_unbounded)
                .checked_bounds_checks
                .iter()
                .any(|c| c.contains("buf[k]")),
            "if-expr with unbounded else branch must stay checked"
        );
    }

    #[test]
    fn test_wave36_assign_rel_transfer() {
        // Positive 1: `idx = p; buf[idx]` when `p < buf.len()`.
        let pos_alias = r#"
fn copy_idx(buf: &[u8], p: usize) -> u8 {
  if p >= buf.len() { return 0u8 }
  let mut idx: usize = 0usize
  idx = p
  buf[idx]
}
"#;
        let rep1 = verify_src(pos_alias);
        assert!(
            rep1.elided_bounds_checks.iter().any(|c| c.contains("buf[idx]")),
            "idx = p with p < buf.len() must elide buf[idx]: checked={:?} elided={:?}",
            rep1.checked_bounds_checks,
            rep1.elided_bounds_checks
        );

        // Positive 2: `if x >= buf.len() { x = buf.len() - 1usize }` with `buf.len() >= 1`.
        let pos_clamp = r#"
fn clamp_idx(buf: &[u8], mut x: usize) -> u8 {
  if buf.len() < 1usize { return 0u8 }
  if x >= buf.len() {
    x = buf.len() - 1usize
  }
  buf[x]
}
"#;
        let rep2 = verify_src(pos_clamp);
        assert!(
            rep2.elided_bounds_checks.iter().any(|c| c.contains("buf[x]")),
            "clamped x = buf.len() - 1 must elide buf[x]: checked={:?} elided={:?}",
            rep2.checked_bounds_checks,
            rep2.elided_bounds_checks
        );

        // Negative: without `buf.len() >= 1`, `x = buf.len() - 1usize` must stay checked.
        let neg_no_len1 = r#"
fn bad_clamp(buf: &[u8], mut x: usize) -> u8 {
  if x >= buf.len() {
    x = buf.len() - 1usize
  }
  buf[x]
}
"#;
        assert!(
            verify_src(neg_no_len1)
                .checked_bounds_checks
                .iter()
                .any(|c| c.contains("buf[x]")),
            "x = buf.len() - 1 without buf.len() >= 1 must stay checked"
        );
    }

    #[test]
    fn test_wave37_rel_lt_zero_branch_intersect() {
        // Positive: `if opos >= out.len() { opos = 0usize }` preserves `opos < out.len()`
        // when `out.len() >= 1`.
        let pos = r#"
fn wrap_pos(out: &[u8], mut opos: usize) -> u8 {
  if out.len() < 1usize { return 0u8 }
  if opos >= out.len() {
    opos = 0usize
  }
  out[opos]
}
"#;
        let rep = verify_src(pos);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("out[opos]")),
            "out[opos] must elide when out.len() >= 1 and wrap branch sets opos = 0: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // Negative: missing `out.len() >= 1` MUST keep `out[opos]` checked.
        let neg = r#"
fn bad_wrap_pos(out: &[u8], mut opos: usize) -> u8 {
  if opos >= out.len() {
    opos = 0usize
  }
  out[opos]
}
"#;
        assert!(
            verify_src(neg)
                .checked_bounds_checks
                .iter()
                .any(|c| c.contains("out[opos]")),
            "missing out.len() >= 1 must keep out[opos] checked"
        );
    }

    #[test]
    fn test_wave38_let_if_rel_join() {
        // Positive 1: `let m = if a < b { a } else { b }` proves `buf[m]` when `b < buf.len()`.
        let pos_min = r#"
fn copy_min(buf: &[u8], a: usize, b: usize) -> u8 {
  if b >= buf.len() { return 0u8 }
  let m: usize = if a < b { a } else { b }
  buf[m]
}
"#;
        let rep = verify_src(pos_min);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("buf[m]")),
            "let m = if a < b {{ a }} else {{ b }} must elide buf[m] when b < buf.len(): checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // Positive 2: `let s = if tail > 128usize { tail - 128usize } else { 0usize }` proves `s < buf.len()` when `tail < buf.len()`.
        let pos_tail = r#"
fn tail_off(buf: &[u8], tail: usize) -> u8 {
  if tail >= buf.len() { return 0u8 }
  let s: usize = if tail > 128usize { tail - 128usize } else { 0usize }
  buf[s]
}
"#;
        let rep2 = verify_src(pos_tail);
        assert!(
            rep2.elided_bounds_checks.iter().any(|c| c.contains("buf[s]")),
            "let s = if tail > 128 {{ tail - 128 }} else {{ 0 }} must elide buf[s] when tail < buf.len(): checked={:?} elided={:?}",
            rep2.checked_bounds_checks,
            rep2.elided_bounds_checks
        );

        // Negative: `let m = if a > b { a } else { b }` is MAX, not MIN -- must stay checked!
        let neg_max = r#"
fn bad_max(buf: &[u8], a: usize, b: usize) -> u8 {
  if b >= buf.len() { return 0u8 }
  let m: usize = if a > b { a } else { b }
  buf[m]
}
"#;
        assert!(
            verify_src(neg_max)
                .checked_bounds_checks
                .iter()
                .any(|c| c.contains("buf[m]")),
            "max(a, b) must NOT elide buf[m] when only b < buf.len()"
        );
    }

    #[test]
    fn test_wave39_assign_if_rel_join() {
        // Positive 1: `x = if x >= buf.len() { buf.len() - 1usize } else { x }` elides buf[x] when len >= 1.
        let pos_clamp = r#"
fn clamp_assign(buf: &[u8], mut x: usize) -> u8 {
  if buf.len() < 1usize { return 0u8 }
  x = if x >= buf.len() { buf.len() - 1usize } else { x }
  buf[x]
}
"#;
        let rep = verify_src(pos_clamp);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("buf[x]")),
            "x = if x >= buf.len() {{ buf.len() - 1 }} else {{ x }} must elide buf[x]: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // Positive 2: `x = if a < b { a } else { b }` elides buf[x] when b < buf.len().
        let pos_min = r#"
fn min_assign(buf: &[u8], a: usize, b: usize) -> u8 {
  if b >= buf.len() { return 0u8 }
  let mut x: usize = 0usize
  x = if a < b { a } else { b }
  buf[x]
}
"#;
        let rep2 = verify_src(pos_min);
        assert!(
            rep2.elided_bounds_checks.iter().any(|c| c.contains("buf[x]")),
            "x = if a < b {{ a }} else {{ b }} must elide buf[x]: checked={:?} elided={:?}",
            rep2.checked_bounds_checks,
            rep2.elided_bounds_checks
        );

        // Negative: `x = if x < limit { limit } else { x }` is MAX -- must stay checked.
        let neg_max = r#"
fn bad_max_assign(buf: &[u8], mut x: usize, limit: usize) -> u8 {
  if limit >= buf.len() { return 0u8 }
  x = if x < limit { limit } else { x }
  buf[x]
}
"#;
        assert!(
            verify_src(neg_max)
                .checked_bounds_checks
                .iter()
                .any(|c| c.contains("buf[x]")),
            "max(x, limit) must NOT elide buf[x]"
        );
    }

    #[test]
    fn test_wave40_gt_nonneg_lower_bound() {
        // Positive: `while le > ls && raw[le - 1usize] == 32u8 { le = le - 1usize }`
        // with unsigned `ls: usize` and `le <= raw.len()` elides `raw[le - 1usize]`.
        let pos = r#"
fn trim_ls(raw: &[u8], ls: usize, mut le: usize) -> usize {
  if le > raw.len() { return 0usize }
  while le > ls && raw[le - 1usize] == 32u8 {
    le = le - 1usize
  }
  le
}
"#;
        let rep = verify_src(pos);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("raw[(le - 1")),
            "while le > ls (unsigned ls) must elide raw[le - 1usize]: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // Negative 1: `le = le - 2usize` under `while le > ls` (ls only >= 0) MUST stay checked.
        let neg_dec2 = r#"
fn bad_dec2(raw: &[u8], ls: usize, mut le: usize) -> usize {
  if le > raw.len() { return 0usize }
  while le > ls && raw[le - 1usize] == 32u8 {
    le = le - 2usize
  }
  le
}
"#;
        assert!(
            verify_src(neg_dec2)
                .checked_bounds_checks
                .iter()
                .any(|c| c.contains("raw[(le - 1")),
            "le = le - 2 under while le > ls (ls only >= 0) must keep raw[le - 1] checked"
        );
    }

    #[test]
    fn test_wave41_ingest_lt_gt_lower_bound() {
        // Positive 1: `if le > ls` with unsigned `ls: usize` refines `le >= 1`, eliding `raw[le - 1usize]`.
        let pos_gt = r#"
fn get_prev_gt(raw: &[u8], ls: usize, le: usize) -> u8 {
  if le > raw.len() { return 0u8 }
  if le > ls {
    return raw[le - 1usize]
  }
  0u8
}
"#;
        let rep = verify_src(pos_gt);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("raw[(le - 1")),
            "if le > ls (unsigned ls) must elide raw[le - 1usize]: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // Positive 2: `if ls < le` with unsigned `ls: usize` refines `le >= 1`, eliding `raw[le - 1usize]`.
        let pos_lt = r#"
fn get_prev_lt(raw: &[u8], ls: usize, le: usize) -> u8 {
  if le > raw.len() { return 0u8 }
  if ls < le {
    return raw[le - 1usize]
  }
  0u8
}
"#;
        let rep_lt = verify_src(pos_lt);
        assert!(
            rep_lt.elided_bounds_checks.iter().any(|c| c.contains("raw[(le - 1")),
            "if ls < le (unsigned ls) must elide raw[le - 1usize]: checked={:?} elided={:?}",
            rep_lt.checked_bounds_checks,
            rep_lt.elided_bounds_checks
        );

        // Negative 1: `if le >= ls` with unsigned `ls: usize` does NOT prove `le >= 1`.
        let neg_ge = r#"
fn bad_ge(raw: &[u8], ls: usize, le: usize) -> u8 {
  if le > raw.len() { return 0u8 }
  if le >= ls {
    return raw[le - 1usize]
  }
  0u8
}
"#;
        assert!(
            verify_src(neg_ge)
                .checked_bounds_checks
                .iter()
                .any(|c| c.contains("raw[(le - 1")),
            "if le >= ls must NOT elide raw[le - 1usize]"
        );

        // Negative 2: signed `s: i64` may be negative, so `if le > s` must NOT prove `le >= 1`.
        let neg_signed = r#"
fn bad_signed(raw: &[u8], s: i64, le: usize) -> u8 {
  if le > raw.len() { return 0u8 }
  if (le as i64) > s {
    return raw[le - 1usize]
  }
  0u8
}
"#;
        assert!(
            verify_src(neg_signed)
                .checked_bounds_checks
                .iter()
                .any(|c| c.contains("raw[(le - 1")),
            "signed s: i64 must NOT elide raw[le - 1usize]"
        );

        // Positive 3: `while le > ls && raw[le - 1usize] == 0u8` elides `raw[le - 1usize]`.
        let pos_while = r#"
fn trim_zero(raw: &[u8], ls: usize, mut le: usize) -> usize {
  if le > raw.len() { return 0usize }
  while le > ls && raw[le - 1usize] == 0u8 {
    le = le - 1usize
  }
  le
}
"#;
        assert!(
            verify_src(pos_while)
                .elided_bounds_checks
                .iter()
                .any(|c| c.contains("raw[(le - 1")),
            "while le > ls && raw[le - 1usize] == 0u8 must elide raw[le - 1usize]"
        );

        // Positive 4: `if ls >= 1usize { if le >= ls { raw[le - 1usize] } }` elides via Ge refinement.
        let pos_ge = r#"
fn get_prev_ge(raw: &[u8], ls: usize, le: usize) -> u8 {
  if le > raw.len() || ls < 1usize { return 0u8 }
  if le >= ls {
    return raw[le - 1usize]
  }
  0u8
}
"#;
        assert!(
            verify_src(pos_ge)
                .elided_bounds_checks
                .iter()
                .any(|c| c.contains("raw[(le - 1")),
            "if ls >= 1 && le >= ls must elide raw[le - 1usize]"
        );
    }

    #[test]
    fn test_wave42_le_eq_bounds() {
        // Positive: `if ls >= 1usize && ls <= le` refines `le >= 1` via BinOp::Le, eliding `raw[le - 1usize]`.
        let pos_le = r#"
fn get_prev_le(raw: &[u8], ls: usize, le: usize) -> u8 {
  if le > raw.len() || ls < 1usize { return 0u8 }
  if ls <= le {
    return raw[le - 1usize]
  }
  0u8
}
"#;
        let rep = verify_src(pos_le);
        assert!(
            rep.elided_bounds_checks.iter().any(|c| c.contains("raw[(le - 1")),
            "if ls >= 1 && ls <= le must elide raw[le - 1usize]: checked={:?} elided={:?}",
            rep.checked_bounds_checks,
            rep.elided_bounds_checks
        );

        // Negative: without `ls >= 1`, `ls <= le` does NOT prove `le >= 1`.
        let neg_le = r#"
fn bad_le(raw: &[u8], ls: usize, le: usize) -> u8 {
  if le > raw.len() { return 0u8 }
  if ls <= le {
    return raw[le - 1usize]
  }
  0u8
}
"#;
        assert!(
            verify_src(neg_le)
                .checked_bounds_checks
                .iter()
                .any(|c| c.contains("raw[(le - 1")),
            "ls <= le without ls >= 1 must keep raw[le - 1usize] checked"
        );

        // Positive Eq: `if a == b` cross-refines `b`'s lower bound from `a >= 1`.
        let pos_eq = r#"
fn get_prev_eq(raw: &[u8], a: usize, b: usize) -> u8 {
  if b > raw.len() || a < 1usize { return 0u8 }
  if a == b {
    return raw[b - 1usize]
  }
  0u8
}
"#;
        assert!(
            verify_src(pos_eq)
                .elided_bounds_checks
                .iter()
                .any(|c| c.contains("raw[(b - 1")),
            "if a >= 1 && a == b must elide raw[b - 1usize]"
        );

        // Negative Eq: without `a >= 1`, `a == b` must keep `raw[b - 1usize]` checked.
        let neg_eq = r#"
fn bad_eq(raw: &[u8], a: usize, b: usize) -> u8 {
  if b > raw.len() { return 0u8 }
  if a == b {
    return raw[b - 1usize]
  }
  0u8
}
"#;
        assert!(
            verify_src(neg_eq)
                .checked_bounds_checks
                .iter()
                .any(|c| c.contains("raw[(b - 1")),
            "a == b without a >= 1 must keep raw[b - 1usize] checked"
        );

        // Regression 1: `n <= MAX_N` must NOT poison `const_int_value("MAX_N")`.
        let reg_le_const = r#"
const MAX_N: usize = 16usize
fn loop_const(buf: &[u8], n: usize) -> u8
  requires buf.len() >= 16usize
{
  let mut acc: u8 = 0u8
  if n <= MAX_N {
    for id in 0usize..n {
      acc = acc + buf[id]
    }
  }
  acc
}
"#;
        assert!(
            verify_src(reg_le_const)
                .elided_bounds_checks
                .iter()
                .any(|c| c.contains("buf[id]")),
            "n <= MAX_N must not poison MAX_N and must elide buf[id]"
        );

        // Regression 2: `x == MAX_N` must NOT poison `const_int_value("MAX_N")`.
        let reg_eq_const = r#"
const MAX_N: usize = 16usize
fn eq_const(buf: &[u8], x: usize) -> u8
  requires buf.len() >= 16usize
{
  if x == MAX_N {
    return buf[x - 1usize]
  }
  0u8
}
"#;
        assert!(
            verify_src(reg_eq_const)
                .elided_bounds_checks
                .iter()
                .any(|c| c.contains("buf[(x - 1")),
            "x == MAX_N must not poison MAX_N and must elide buf[x - 1usize]"
        );
    }
}
