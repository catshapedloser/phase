use std::fmt;

use serde::{Deserialize, Serialize};

/// Locked architectural ceiling on canonical Micro-MIR opcodes (Unified Ultra-Core v2.0).
pub const MAX_MIR_OPCODES: usize = 28;

/// Exact number of variants in [`MirOp`].
pub const MIR_OPCODE_COUNT: usize = 27;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ValueId(pub u32);

impl fmt::Display for ValueId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "%{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BlockId(pub u32);

impl fmt::Display for BlockId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bb{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RegionId(pub u32);

impl fmt::Display for RegionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "r{}", self.0)
    }
}

/// Hylo Mutable Value Semantics (MVS) parameter passing mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ParamMode {
    /// Immutable borrow or copy-by-value (`let`).
    Let,
    /// Exclusive mutable projection (`inout`).
    InOut,
    /// Ownership transfer / consuming move (`sink`).
    Sink,
}

impl ParamMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ParamMode::Let => "let",
            ParamMode::InOut => "inout",
            ParamMode::Sink => "sink",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "let" => Some(ParamMode::Let),
            "inout" => Some(ParamMode::InOut),
            "sink" => Some(ParamMode::Sink),
            _ => None,
        }
    }
}

impl fmt::Display for ParamMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Wuffs/SPARK-style inclusive integer interval fact `[min..=max]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IntervalFact {
    pub min: Option<i128>,
    pub max: Option<i128>,
}

impl IntervalFact {
    pub const fn unbounded() -> Self {
        Self {
            min: None,
            max: None,
        }
    }

    pub const fn exact(v: i128) -> Self {
        Self {
            min: Some(v),
            max: Some(v),
        }
    }

    pub const fn range(min: i128, max: i128) -> Self {
        Self {
            min: Some(min),
            max: Some(max),
        }
    }

    pub const fn at_least(min: i128) -> Self {
        Self {
            min: Some(min),
            max: None,
        }
    }

    pub const fn at_most(max: i128) -> Self {
        Self {
            min: None,
            max: Some(max),
        }
    }

    pub fn is_valid(&self) -> bool {
        match (self.min, self.max) {
            (Some(lo), Some(hi)) => lo <= hi,
            _ => true,
        }
    }

    pub fn intersect(&self, other: IntervalFact) -> IntervalFact {
        let min = match (self.min, other.min) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let max = match (self.max, other.max) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        IntervalFact { min, max }
    }
}

impl fmt::Display for IntervalFact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[")?;
        match self.min {
            Some(lo) => write!(f, "{lo}")?,
            None => write!(f, "_")?,
        }
        write!(f, "..=")?;
        match self.max {
            Some(hi) => write!(f, "{hi}")?,
            None => write!(f, "_")?,
        }
        write!(f, "]")
    }
}

/// Canonical `#` attributes carried on Micro-MIR functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MirAttr {
    Gpu,
    Tile,
    Sme2,
    AsmKernel,
    ConstantTime,
    Realtime,
    Local,
    Diff,
}

impl MirAttr {
    pub fn as_str(self) -> &'static str {
        match self {
            MirAttr::Gpu => "gpu",
            MirAttr::Tile => "tile",
            MirAttr::Sme2 => "sme2",
            MirAttr::AsmKernel => "asm_kernel",
            MirAttr::ConstantTime => "constant_time",
            MirAttr::Realtime => "realtime",
            MirAttr::Local => "local",
            MirAttr::Diff => "diff",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "gpu" => Some(MirAttr::Gpu),
            "tile" => Some(MirAttr::Tile),
            "sme2" => Some(MirAttr::Sme2),
            "asm_kernel" => Some(MirAttr::AsmKernel),
            "constant_time" => Some(MirAttr::ConstantTime),
            "realtime" => Some(MirAttr::Realtime),
            "local" => Some(MirAttr::Local),
            "diff" => Some(MirAttr::Diff),
            _ => None,
        }
    }
}

impl fmt::Display for MirAttr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.as_str())
    }
}

/// Canonical Micro-MIR type system.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MirType {
    Unit,
    Bool,
    Int(u16),
    UInt(u16),
    Float(u16),
    Char,
    Str,
    Ptr { is_mut: bool, elem: Box<MirType> },
    Slice { is_mut: bool, elem: Box<MirType> },
    Array { elem: Box<MirType>, len: u64 },
    Tensor { elem: Box<MirType>, rank: usize },
    Tuple(Vec<MirType>),
    Struct(String),
    Never,
}

impl MirType {
    pub fn is_int(&self) -> bool {
        matches!(self, MirType::Int(_) | MirType::UInt(_))
    }

    pub fn is_signed_int(&self) -> bool {
        matches!(self, MirType::Int(_))
    }

    pub fn is_float(&self) -> bool {
        matches!(self, MirType::Float(_))
    }

    pub fn is_numeric(&self) -> bool {
        self.is_int() || self.is_float()
    }

    pub fn is_scalar(&self) -> bool {
        matches!(
            self,
            MirType::Unit
                | MirType::Bool
                | MirType::Int(_)
                | MirType::UInt(_)
                | MirType::Float(_)
                | MirType::Char
                | MirType::Ptr { .. }
        )
    }

    pub fn ptr(is_mut: bool, elem: MirType) -> Self {
        MirType::Ptr {
            is_mut,
            elem: Box::new(elem),
        }
    }

    pub fn slice(is_mut: bool, elem: MirType) -> Self {
        MirType::Slice {
            is_mut,
            elem: Box::new(elem),
        }
    }
}

impl fmt::Display for MirType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MirType::Unit => write!(f, "()"),
            MirType::Bool => write!(f, "bool"),
            MirType::Int(bits) => write!(f, "i{bits}"),
            MirType::UInt(bits) => write!(f, "u{bits}"),
            MirType::Float(bits) => write!(f, "f{bits}"),
            MirType::Char => write!(f, "char"),
            MirType::Str => write!(f, "str"),
            MirType::Ptr { is_mut, elem } => {
                if *is_mut {
                    write!(f, "*mut {elem}")
                } else {
                    write!(f, "*{elem}")
                }
            }
            MirType::Slice { is_mut, elem } => {
                if *is_mut {
                    write!(f, "&mut [{elem}]")
                } else {
                    write!(f, "&[{elem}]")
                }
            }
            MirType::Array { elem, len } => write!(f, "[{elem}; {len}]"),
            MirType::Tensor { elem, rank } => write!(f, "tensor<{elem}, {rank}>"),
            MirType::Tuple(elems) => {
                write!(f, "(")?;
                for (i, ty) in elems.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{ty}")?;
                }
                if elems.len() == 1 {
                    write!(f, ",")?;
                }
                write!(f, ")")
            }
            MirType::Struct(name) => write!(f, "struct {name}"),
            MirType::Never => write!(f, "!"),
        }
    }
}

/// Constant literal payloads for [`MirOp::Const`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ConstVal {
    Unit,
    Bool(bool),
    Int(i128),
    UInt(u128),
    Float(f64),
    Char(char),
    Str(String),
}

/// Binary scalar operations for [`MirOp::BinOp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MirBinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    And,
    Or,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl MirBinOp {
    pub fn as_str(self) -> &'static str {
        match self {
            MirBinOp::Add => "add",
            MirBinOp::Sub => "sub",
            MirBinOp::Mul => "mul",
            MirBinOp::Div => "div",
            MirBinOp::Rem => "rem",
            MirBinOp::BitAnd => "bitand",
            MirBinOp::BitOr => "bitor",
            MirBinOp::BitXor => "bitxor",
            MirBinOp::Shl => "shl",
            MirBinOp::Shr => "shr",
            MirBinOp::And => "and",
            MirBinOp::Or => "or",
            MirBinOp::Eq => "eq",
            MirBinOp::Ne => "ne",
            MirBinOp::Lt => "lt",
            MirBinOp::Le => "le",
            MirBinOp::Gt => "gt",
            MirBinOp::Ge => "ge",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "add" => Some(MirBinOp::Add),
            "sub" => Some(MirBinOp::Sub),
            "mul" => Some(MirBinOp::Mul),
            "div" => Some(MirBinOp::Div),
            "rem" => Some(MirBinOp::Rem),
            "bitand" => Some(MirBinOp::BitAnd),
            "bitor" => Some(MirBinOp::BitOr),
            "bitxor" => Some(MirBinOp::BitXor),
            "shl" => Some(MirBinOp::Shl),
            "shr" => Some(MirBinOp::Shr),
            "and" => Some(MirBinOp::And),
            "or" => Some(MirBinOp::Or),
            "eq" => Some(MirBinOp::Eq),
            "ne" => Some(MirBinOp::Ne),
            "lt" => Some(MirBinOp::Lt),
            "le" => Some(MirBinOp::Le),
            "gt" => Some(MirBinOp::Gt),
            "ge" => Some(MirBinOp::Ge),
            _ => None,
        }
    }

    pub fn is_comparison(self) -> bool {
        matches!(
            self,
            MirBinOp::Eq
                | MirBinOp::Ne
                | MirBinOp::Lt
                | MirBinOp::Le
                | MirBinOp::Gt
                | MirBinOp::Ge
        )
    }

    pub fn is_arithmetic(self) -> bool {
        matches!(
            self,
            MirBinOp::Add | MirBinOp::Sub | MirBinOp::Mul | MirBinOp::Div | MirBinOp::Rem
        )
    }

    pub fn is_bitwise(self) -> bool {
        matches!(
            self,
            MirBinOp::BitAnd
                | MirBinOp::BitOr
                | MirBinOp::BitXor
                | MirBinOp::Shl
                | MirBinOp::Shr
        )
    }

    pub fn is_logical(self) -> bool {
        matches!(self, MirBinOp::And | MirBinOp::Or)
    }
}

/// Unary scalar operations for [`MirOp::UnOp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MirUnOp {
    Neg,
    Not,
    BitNot,
}

impl MirUnOp {
    pub fn as_str(self) -> &'static str {
        match self {
            MirUnOp::Neg => "neg",
            MirUnOp::Not => "not",
            MirUnOp::BitNot => "bitnot",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "neg" => Some(MirUnOp::Neg),
            "not" => Some(MirUnOp::Not),
            "bitnot" => Some(MirUnOp::BitNot),
            _ => None,
        }
    }
}

/// Aggregate constructor kinds for [`MirOp::MakeAggregate`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AggregateKind {
    Tuple,
    Array,
    Struct(String),
}

/// Assertion/contract categories for [`MirOp::Assert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AssertKind {
    Requires,
    Ensures,
    Assert,
    Invariant,
    BoundsCheck,
}

impl AssertKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AssertKind::Requires => "requires",
            AssertKind::Ensures => "ensures",
            AssertKind::Assert => "assert",
            AssertKind::Invariant => "invariant",
            AssertKind::BoundsCheck => "bounds",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "requires" => Some(AssertKind::Requires),
            "ensures" => Some(AssertKind::Ensures),
            "assert" => Some(AssertKind::Assert),
            "invariant" => Some(AssertKind::Invariant),
            "bounds" => Some(AssertKind::BoundsCheck),
            _ => None,
        }
    }
}

/// Whether an opcode requires, forbids, or optionally accepts an SSA destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestReq {
    Required,
    Forbidden,
    OptionalUnit,
}

/// Canonical 27-opcode SSA/CFG Micro-MIR instruction set (strictly <= 28 opcodes).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum MirOp {
    // --- Constants & SSA (4) ---
    Const(ConstVal),
    Copy(ValueId),
    Phi(Vec<(BlockId, ValueId)>),
    Select {
        cond: ValueId,
        then_val: ValueId,
        else_val: ValueId,
    },

    // --- Scalar ALU & Casts (3) ---
    BinOp {
        op: MirBinOp,
        lhs: ValueId,
        rhs: ValueId,
    },
    UnOp {
        op: MirUnOp,
        operand: ValueId,
    },
    Cast {
        value: ValueId,
        target: MirType,
    },

    // --- Mutable Local Slots & Memory (3) ---
    SlotAlloc {
        elem_ty: MirType,
    },
    Load {
        ptr: ValueId,
    },
    Store {
        ptr: ValueId,
        value: ValueId,
    },

    // --- Aggregates, Slices & Indexing (7) ---
    MakeAggregate {
        kind: AggregateKind,
        elems: Vec<ValueId>,
    },
    FieldGet {
        base: ValueId,
        field: String,
    },
    FieldAddr {
        base: ValueId,
        field: String,
    },
    IndexGet {
        base: ValueId,
        index: ValueId,
        checked: bool,
    },
    IndexSet {
        base: ValueId,
        index: ValueId,
        value: ValueId,
        checked: bool,
    },
    IndexAddr {
        base: ValueId,
        index: ValueId,
        checked: bool,
    },
    SliceView {
        base: ValueId,
        is_mut: bool,
    },

    // --- Lexical Region Arenas (3) ---
    RegionEnter {
        region: RegionId,
        name: String,
    },
    RegionExit {
        region: RegionId,
    },
    RegionAlloc {
        region: Option<RegionId>,
        elem_ty: MirType,
        count: ValueId,
        init: Option<ValueId>,
    },

    // --- Calls & Safe Hardware Intrinsics (2) ---
    Call {
        callee: String,
        args: Vec<ValueId>,
        in_region: Option<RegionId>,
    },
    Intrinsic {
        name: String,
        args: Vec<ValueId>,
    },

    // --- Contracts & Wuffs Interval Facts (2) ---
    Assert {
        cond: ValueId,
        kind: AssertKind,
    },
    AssumeFact {
        value: ValueId,
        fact: IntervalFact,
    },

    // --- Structured Parallelism & Ownership (3) ---
    ParFor {
        start: ValueId,
        end: ValueId,
        inclusive: bool,
        tile: Option<u64>,
        body_func: String,
        captures: Vec<ValueId>,
    },
    /// Frees what the place still owns: nothing where it was moved. `value` is the slot of a
    /// variable that has one. `path` leads to a part of it.
    Drop {
        value: ValueId,
        path: Vec<String>,
    },
    /// Says something about a value and does nothing. Taken out before anything is built.
    Mark {
        kind: MarkKind,
        value: ValueId,
        path: Vec<String>,
    },
}

/// What a `mark` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MarkKind {
    /// Another place owns the memory from here on.
    Moved,
    /// Copied out from behind a view, so two places own the same memory.
    Twice,
    /// Copied out from behind a view for an open generic type parameter.
    TwiceOpen,
    /// Explicit `drop(...)` at the call site, distinct from scope-end cleanup.
    Spent,
    /// Region closed here.
    Closed,
    /// A plain C pointer, not a checked view.
    Raw,
    /// Must be used up exactly once.
    Lin,
    /// Illegal `&mut` borrow of an immutable local lowered under `--unchecked`.
    MutImmut,
}

impl MarkKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MarkKind::Moved => "moved",
            MarkKind::Twice => "twice",
            MarkKind::TwiceOpen => "twice_open",
            MarkKind::Spent => "spent",
            MarkKind::Closed => "closed",
            MarkKind::Raw => "raw",
            MarkKind::Lin => "lin",
            MarkKind::MutImmut => "mut_immut",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        [
            MarkKind::Moved,
            MarkKind::Twice,
            MarkKind::TwiceOpen,
            MarkKind::Spent,
            MarkKind::Closed,
            MarkKind::Raw,
            MarkKind::Lin,
            MarkKind::MutImmut,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
    }
}

impl MirOp {
    /// Exhaustive opcode ordinal in `0..MIR_OPCODE_COUNT`.
    pub fn opcode_index(&self) -> usize {
        match self {
            MirOp::Const(_) => 0,
            MirOp::Copy(_) => 1,
            MirOp::Phi(_) => 2,
            MirOp::Select { .. } => 3,
            MirOp::BinOp { .. } => 4,
            MirOp::UnOp { .. } => 5,
            MirOp::Cast { .. } => 6,
            MirOp::SlotAlloc { .. } => 7,
            MirOp::Load { .. } => 8,
            MirOp::Store { .. } => 9,
            MirOp::MakeAggregate { .. } => 10,
            MirOp::FieldGet { .. } => 11,
            MirOp::FieldAddr { .. } => 12,
            MirOp::IndexGet { .. } => 13,
            MirOp::IndexSet { .. } => 14,
            MirOp::IndexAddr { .. } => 15,
            MirOp::SliceView { .. } => 16,
            MirOp::RegionEnter { .. } => 17,
            MirOp::RegionExit { .. } => 18,
            MirOp::RegionAlloc { .. } => 19,
            MirOp::Call { .. } => 20,
            MirOp::Intrinsic { .. } => 21,
            MirOp::Assert { .. } => 22,
            MirOp::AssumeFact { .. } => 23,
            MirOp::ParFor { .. } => 24,
            MirOp::Drop { .. } => 25,
            MirOp::Mark { .. } => 26,
        }
    }

    pub fn opcode_name(&self) -> &'static str {
        match self {
            MirOp::Const(_) => "const",
            MirOp::Copy(_) => "copy",
            MirOp::Phi(_) => "phi",
            MirOp::Select { .. } => "select",
            MirOp::BinOp { .. } => "binop",
            MirOp::UnOp { .. } => "unop",
            MirOp::Cast { .. } => "cast",
            MirOp::SlotAlloc { .. } => "slot_alloc",
            MirOp::Load { .. } => "load",
            MirOp::Store { .. } => "store",
            MirOp::MakeAggregate { .. } => "make_agg",
            MirOp::FieldGet { .. } => "field_get",
            MirOp::FieldAddr { .. } => "field_addr",
            MirOp::IndexGet { .. } => "index_get",
            MirOp::IndexSet { .. } => "index_set",
            MirOp::IndexAddr { .. } => "index_addr",
            MirOp::SliceView { .. } => "slice_view",
            MirOp::RegionEnter { .. } => "region_enter",
            MirOp::RegionExit { .. } => "region_exit",
            MirOp::RegionAlloc { .. } => "region_alloc",
            MirOp::Call { .. } => "call",
            MirOp::Intrinsic { .. } => "intrinsic",
            MirOp::Assert { .. } => "assert",
            MirOp::AssumeFact { .. } => "assume_fact",
            MirOp::ParFor { .. } => "par_for",
            MirOp::Drop { .. } => "drop",
            MirOp::Mark { .. } => "mark",
        }
    }

    pub fn dest_requirement(&self) -> DestReq {
        match self {
            MirOp::Const(_)
            | MirOp::Copy(_)
            | MirOp::Phi(_)
            | MirOp::Select { .. }
            | MirOp::BinOp { .. }
            | MirOp::UnOp { .. }
            | MirOp::Cast { .. }
            | MirOp::SlotAlloc { .. }
            | MirOp::Load { .. }
            | MirOp::MakeAggregate { .. }
            | MirOp::FieldGet { .. }
            | MirOp::FieldAddr { .. }
            | MirOp::IndexGet { .. }
            | MirOp::IndexAddr { .. }
            | MirOp::SliceView { .. }
            | MirOp::RegionAlloc { .. } => DestReq::Required,
            MirOp::Store { .. }
            | MirOp::IndexSet { .. }
            | MirOp::RegionEnter { .. }
            | MirOp::RegionExit { .. }
            | MirOp::Assert { .. }
            | MirOp::AssumeFact { .. }
            | MirOp::ParFor { .. }
            | MirOp::Drop { .. }
            | MirOp::Mark { .. } => DestReq::Forbidden,
            MirOp::Call { .. } | MirOp::Intrinsic { .. } => DestReq::OptionalUnit,
        }
    }

    /// Returns all SSA `ValueId` operands consumed by this instruction (in deterministic order).
    pub fn uses(&self) -> Vec<ValueId> {
        match self {
            MirOp::Const(_)
            | MirOp::SlotAlloc { .. }
            | MirOp::RegionEnter { .. }
            | MirOp::RegionExit { .. } => Vec::new(),
            MirOp::Copy(v)
            | MirOp::UnOp { operand: v, .. }
            | MirOp::Cast { value: v, .. }
            | MirOp::Load { ptr: v }
            | MirOp::FieldGet { base: v, .. }
            | MirOp::FieldAddr { base: v, .. }
            | MirOp::SliceView { base: v, .. }
            | MirOp::Assert { cond: v, .. }
            | MirOp::AssumeFact { value: v, .. }
            | MirOp::Drop { value: v, .. }
            | MirOp::Mark { value: v, .. } => vec![*v],
            MirOp::Phi(entries) => entries.iter().map(|(_, v)| *v).collect(),
            MirOp::Select {
                cond,
                then_val,
                else_val,
            } => vec![*cond, *then_val, *else_val],
            MirOp::BinOp { lhs, rhs, .. } => vec![*lhs, *rhs],
            MirOp::Store { ptr, value } => vec![*ptr, *value],
            MirOp::MakeAggregate { elems, .. } => elems.clone(),
            MirOp::IndexGet { base, index, .. } | MirOp::IndexAddr { base, index, .. } => {
                vec![*base, *index]
            }
            MirOp::IndexSet {
                base, index, value, ..
            } => vec![*base, *index, *value],
            MirOp::RegionAlloc { count, init, .. } => {
                let mut out = vec![*count];
                if let Some(iv) = init {
                    out.push(*iv);
                }
                out
            }
            MirOp::Call { args, .. } | MirOp::Intrinsic { args, .. } => args.clone(),
            MirOp::ParFor {
                start,
                end,
                captures,
                ..
            } => {
                let mut out = Vec::with_capacity(2 + captures.len());
                out.push(*start);
                out.push(*end);
                out.extend_from_slice(captures);
                out
            }
        }
    }
}

/// Optional source provenance attached to a Micro-MIR instruction (`@line:col` or `@line:col name`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MirLoc {
    pub line: u32,
    pub col: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MirInst {
    pub dest: Option<ValueId>,
    pub ty: MirType,
    pub op: MirOp,
    pub fact: Option<IntervalFact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loc: Option<MirLoc>,
}

/// Basic block CFG terminator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MirTerm {
    Goto {
        target: BlockId,
    },
    Branch {
        cond: ValueId,
        then_bb: BlockId,
        else_bb: BlockId,
    },
    Return(Option<ValueId>),
    Trap {
        message: String,
    },
    Unreachable,
}

impl MirTerm {
    pub fn successors(&self) -> Vec<BlockId> {
        match self {
            MirTerm::Goto { target } => vec![*target],
            MirTerm::Branch {
                then_bb, else_bb, ..
            } => {
                if then_bb == else_bb {
                    vec![*then_bb]
                } else {
                    vec![*then_bb, *else_bb]
                }
            }
            MirTerm::Return(_) | MirTerm::Trap { .. } | MirTerm::Unreachable => Vec::new(),
        }
    }

    pub fn uses(&self) -> Vec<ValueId> {
        match self {
            MirTerm::Branch { cond, .. } => vec![*cond],
            MirTerm::Return(Some(v)) => vec![*v],
            MirTerm::Goto { .. }
            | MirTerm::Return(None)
            | MirTerm::Trap { .. }
            | MirTerm::Unreachable => Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BasicBlock {
    pub id: BlockId,
    pub insts: Vec<MirInst>,
    pub term: MirTerm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirParam {
    pub id: ValueId,
    pub name: String,
    pub ty: MirType,
    pub mode: ParamMode,
    pub fact: Option<IntervalFact>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MirContractKind {
    Requires,
    Ensures,
}

impl MirContractKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MirContractKind::Requires => "requires",
            MirContractKind::Ensures => "ensures",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "requires" => Some(MirContractKind::Requires),
            "ensures" => Some(MirContractKind::Ensures),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirContract {
    pub kind: MirContractKind,
    pub target: Option<ValueId>,
    pub fact: Option<IntervalFact>,
    pub desc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirStruct {
    pub name: String,
    pub fields: Vec<(String, MirType)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirExtern {
    pub name: String,
    pub params: Vec<MirType>,
    pub ret_type: MirType,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MirFunc {
    pub name: String,
    pub attrs: Vec<MirAttr>,
    pub params: Vec<MirParam>,
    pub ret_type: MirType,
    pub contracts: Vec<MirContract>,
    pub blocks: Vec<BasicBlock>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MirModule {
    pub name: String,
    pub structs: Vec<MirStruct>,
    pub externs: Vec<MirExtern>,
    pub funcs: Vec<MirFunc>,
}

impl MirModule {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            structs: Vec::new(),
            externs: Vec::new(),
            funcs: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn opcode_count_is_exact_and_within_28() {
        let samples = vec![
            MirOp::Const(ConstVal::Unit),
            MirOp::Copy(ValueId(0)),
            MirOp::Phi(vec![]),
            MirOp::Select {
                cond: ValueId(0),
                then_val: ValueId(1),
                else_val: ValueId(2),
            },
            MirOp::BinOp {
                op: MirBinOp::Add,
                lhs: ValueId(0),
                rhs: ValueId(1),
            },
            MirOp::UnOp {
                op: MirUnOp::Neg,
                operand: ValueId(0),
            },
            MirOp::Cast {
                value: ValueId(0),
                target: MirType::Int(64),
            },
            MirOp::SlotAlloc {
                elem_ty: MirType::Int(64),
            },
            MirOp::Load { ptr: ValueId(0) },
            MirOp::Store {
                ptr: ValueId(0),
                value: ValueId(1),
            },
            MirOp::MakeAggregate {
                kind: AggregateKind::Tuple,
                elems: vec![],
            },
            MirOp::FieldGet {
                base: ValueId(0),
                field: "x".to_string(),
            },
            MirOp::FieldAddr {
                base: ValueId(0),
                field: "x".to_string(),
            },
            MirOp::IndexGet {
                base: ValueId(0),
                index: ValueId(1),
                checked: true,
            },
            MirOp::IndexSet {
                base: ValueId(0),
                index: ValueId(1),
                value: ValueId(2),
                checked: true,
            },
            MirOp::IndexAddr {
                base: ValueId(0),
                index: ValueId(1),
                checked: true,
            },
            MirOp::SliceView {
                base: ValueId(0),
                is_mut: false,
            },
            MirOp::RegionEnter {
                region: RegionId(1),
                name: "r".to_string(),
            },
            MirOp::RegionExit {
                region: RegionId(1),
            },
            MirOp::RegionAlloc {
                region: None,
                elem_ty: MirType::UInt(8),
                count: ValueId(0),
                init: None,
            },
            MirOp::Call {
                callee: "f".to_string(),
                args: vec![],
                in_region: None,
            },
            MirOp::Intrinsic {
                name: "crc32".to_string(),
                args: vec![],
            },
            MirOp::Assert {
                cond: ValueId(0),
                kind: AssertKind::Requires,
            },
            MirOp::AssumeFact {
                value: ValueId(0),
                fact: IntervalFact::at_least(0),
            },
            MirOp::ParFor {
                start: ValueId(0),
                end: ValueId(1),
                inclusive: false,
                tile: None,
                body_func: "body".to_string(),
                captures: vec![],
            },
            MirOp::Drop { value: ValueId(0), path: vec![] },
            MirOp::Mark { kind: MarkKind::Moved, value: ValueId(0), path: vec!["x".to_string()] },
        ];

        assert_eq!(samples.len(), MIR_OPCODE_COUNT);
        assert!(
            MIR_OPCODE_COUNT <= MAX_MIR_OPCODES,
            "MirOp has {MIR_OPCODE_COUNT} opcodes, exceeding cap {MAX_MIR_OPCODES}"
        );

        let indices: BTreeSet<usize> = samples.iter().map(MirOp::opcode_index).collect();
        let names: BTreeSet<&str> = samples.iter().map(MirOp::opcode_name).collect();
        assert_eq!(indices.len(), MIR_OPCODE_COUNT);
        assert_eq!(names.len(), MIR_OPCODE_COUNT);
        assert_eq!(*indices.first().expect("non-empty"), 0);
        assert_eq!(*indices.last().expect("non-empty"), MIR_OPCODE_COUNT - 1);
    }

    #[test]
    fn interval_fact_validity_and_intersection() {
        assert!(IntervalFact::range(0, 10).is_valid());
        assert!(IntervalFact::exact(5).is_valid());
        assert!(!IntervalFact::range(10, 5).is_valid());
        let inter = IntervalFact::at_least(0).intersect(IntervalFact::at_most(100));
        assert_eq!(inter, IntervalFact::range(0, 100));
        assert!(inter.is_valid());
        let empty = IntervalFact::at_least(50).intersect(IntervalFact::at_most(10));
        assert!(!empty.is_valid());
    }
}
