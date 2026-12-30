use std::collections::{BTreeMap, BTreeSet, VecDeque};

use thiserror::Error;

use crate::ir::{
    AggregateKind, BlockId, ConstVal, DestReq, IntervalFact, MirAttr, MirBinOp, MirContractKind,
    MirExtern, MirFunc, MirInst, MirModule, MirOp, MirStruct, MirTerm, MirType, MirUnOp,
    ParamMode, RegionId, ValueId,
};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MirError {
    #[error("duplicate struct `{name}`")]
    DuplicateStruct { name: String },
    #[error("duplicate field `{field}` in struct `{struct_name}`")]
    DuplicateStructField { struct_name: String, field: String },
    #[error("duplicate extern `{name}`")]
    DuplicateExtern { name: String },
    #[error("duplicate function `{name}`")]
    DuplicateFunc { name: String },
    #[error("function `{name}` collides with extern declaration")]
    ExternFuncCollision { name: String },
    #[error("fn `{func}`: duplicate attribute `{attr}`")]
    DuplicateAttr { func: String, attr: MirAttr },
    #[error("fn `{func}`: incompatible attributes `{a}` and `{b}`")]
    IncompatibleAttrs {
        func: String,
        a: MirAttr,
        b: MirAttr,
    },
    #[error("fn `{func}`: invalid parameter `{param}` ({id}): {reason}")]
    InvalidParam {
        func: String,
        param: String,
        id: ValueId,
        reason: String,
    },
    #[error("fn `{func}`: invalid contract `{desc}`: {reason}")]
    InvalidContract {
        func: String,
        desc: String,
        reason: String,
    },
    #[error("fn `{func}`: {reason}")]
    InvalidCfg { func: String, reason: String },
    #[error("fn `{func}` {block}: duplicate SSA definition of {value}")]
    DuplicateSsaDef {
        func: String,
        block: BlockId,
        value: ValueId,
    },
    #[error("fn `{func}` {block}: invalid destination for `{op}`: {reason}")]
    InvalidDest {
        func: String,
        block: BlockId,
        op: String,
        reason: String,
    },
    #[error("fn `{func}` {block}: use of undefined SSA value {value}")]
    UndefinedValue {
        func: String,
        block: BlockId,
        value: ValueId,
    },
    #[error("fn `{func}` {block}: SSA value {value} does not dominate use")]
    DominanceViolation {
        func: String,
        block: BlockId,
        value: ValueId,
    },
    #[error("fn `{func}` {block}: invalid phi node: {reason}")]
    InvalidPhi {
        func: String,
        block: BlockId,
        reason: String,
    },
    #[error("fn `{func}` {block}: dangling CFG target {target}")]
    DanglingBlockTarget {
        func: String,
        block: BlockId,
        target: BlockId,
    },
    #[error("fn `{func}` {block}: type mismatch: {reason}")]
    TypeMismatch {
        func: String,
        block: BlockId,
        reason: String,
    },
    #[error("fn `{func}` {block}: invalid interval fact {fact}: {reason}")]
    InvalidInterval {
        func: String,
        block: BlockId,
        fact: IntervalFact,
        reason: String,
    },
    #[error("fn `{func}` {block}: region balance error: {reason}")]
    RegionBalance {
        func: String,
        block: BlockId,
        reason: String,
    },
    #[error("fn `{func}` {block}: effect violation: {reason}")]
    EffectViolation {
        func: String,
        block: BlockId,
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DefSite {
    Param,
    Inst { block: BlockId, index: usize },
}

/// Fail-closed verifier for a [`MirModule`].
pub fn verify_mir(module: &MirModule) -> Result<(), Vec<MirError>> {
    let mut errors = Vec::new();

    let mut structs: BTreeMap<&str, &MirStruct> = BTreeMap::new();
    for s in &module.structs {
        if structs.insert(s.name.as_str(), s).is_some() {
            errors.push(MirError::DuplicateStruct {
                name: s.name.clone(),
            });
        }
        let mut seen_fields = BTreeSet::new();
        for (fname, _) in &s.fields {
            if !seen_fields.insert(fname.as_str()) {
                errors.push(MirError::DuplicateStructField {
                    struct_name: s.name.clone(),
                    field: fname.clone(),
                });
            }
        }
    }

    let mut externs: BTreeMap<&str, &MirExtern> = BTreeMap::new();
    for ext in &module.externs {
        if externs.insert(ext.name.as_str(), ext).is_some() {
            errors.push(MirError::DuplicateExtern {
                name: ext.name.clone(),
            });
        }
    }

    let mut funcs: BTreeMap<&str, &MirFunc> = BTreeMap::new();
    for f in &module.funcs {
        if funcs.insert(f.name.as_str(), f).is_some() {
            errors.push(MirError::DuplicateFunc {
                name: f.name.clone(),
            });
        }
        if externs.contains_key(f.name.as_str()) {
            errors.push(MirError::ExternFuncCollision {
                name: f.name.clone(),
            });
        }
    }

    for func in &module.funcs {
        verify_func(func, &structs, &externs, &funcs, &mut errors);
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn verify_func(
    func: &MirFunc,
    structs: &BTreeMap<&str, &MirStruct>,
    externs: &BTreeMap<&str, &MirExtern>,
    funcs: &BTreeMap<&str, &MirFunc>,
    errors: &mut Vec<MirError>,
) {
    let fname = &func.name;

    // 1. Attributes
    let mut seen_attrs = BTreeSet::new();
    for &attr in &func.attrs {
        if !seen_attrs.insert(attr) {
            errors.push(MirError::DuplicateAttr {
                func: fname.clone(),
                attr,
            });
        }
    }
    if seen_attrs.contains(&MirAttr::Realtime) && seen_attrs.contains(&MirAttr::Diff) {
        errors.push(MirError::IncompatibleAttrs {
            func: fname.clone(),
            a: MirAttr::Realtime,
            b: MirAttr::Diff,
        });
    }

    // 2. Parameters & ParamMode
    let mut def_sites: BTreeMap<ValueId, DefSite> = BTreeMap::new();
    let mut value_types: BTreeMap<ValueId, MirType> = BTreeMap::new();
    let mut param_ids: BTreeSet<ValueId> = BTreeSet::new();
    let mut param_names: BTreeSet<&str> = BTreeSet::new();

    for p in &func.params {
        if !param_names.insert(p.name.as_str()) {
            errors.push(MirError::InvalidParam {
                func: fname.clone(),
                param: p.name.clone(),
                id: p.id,
                reason: "duplicate parameter name".to_string(),
            });
        }
        if def_sites.insert(p.id, DefSite::Param).is_some() {
            errors.push(MirError::DuplicateSsaDef {
                func: fname.clone(),
                block: BlockId(0),
                value: p.id,
            });
        }
        param_ids.insert(p.id);
        value_types.insert(p.id, p.ty.clone());

        if p.ty == MirType::Never {
            errors.push(MirError::InvalidParam {
                func: fname.clone(),
                param: p.name.clone(),
                id: p.id,
                reason: "parameter cannot have Never (`!`) type".to_string(),
            });
        }

        match p.mode {
            ParamMode::Let => {}
            ParamMode::InOut => {
                if p.ty == MirType::Unit
                    || matches!(p.ty, MirType::Ptr { is_mut: false, .. })
                    || matches!(p.ty, MirType::Slice { is_mut: false, .. })
                {
                    errors.push(MirError::InvalidParam {
                        func: fname.clone(),
                        param: p.name.clone(),
                        id: p.id,
                        reason: format!(
                            "inout parameter cannot have immutable/unit type `{}`",
                            p.ty
                        ),
                    });
                }
            }
            ParamMode::Sink => {
                if matches!(p.ty, MirType::Ptr { is_mut: false, .. })
                    || matches!(p.ty, MirType::Slice { is_mut: false, .. })
                {
                    errors.push(MirError::InvalidParam {
                        func: fname.clone(),
                        param: p.name.clone(),
                        id: p.id,
                        reason: format!("sink parameter cannot be immutable borrow `{}`", p.ty),
                    });
                }
            }
        }

        if let Some(fact) = p.fact {
            if !fact.is_valid() {
                errors.push(MirError::InvalidParam {
                    func: fname.clone(),
                    param: p.name.clone(),
                    id: p.id,
                    reason: format!("invalid interval fact {fact} (min > max)"),
                });
            } else if !p.ty.is_int() {
                errors.push(MirError::InvalidParam {
                    func: fname.clone(),
                    param: p.name.clone(),
                    id: p.id,
                    reason: format!("interval fact {fact} requires integer type, found `{}`", p.ty),
                });
            }
        }
    }

    // 3. Basic blocks & unique block IDs
    if func.blocks.is_empty() {
        errors.push(MirError::InvalidCfg {
            func: fname.clone(),
            reason: "function has no basic blocks".to_string(),
        });
        return;
    }
    if func.blocks[0].id != BlockId(0) {
        errors.push(MirError::InvalidCfg {
            func: fname.clone(),
            reason: format!("entry block must be bb0, found {}", func.blocks[0].id),
        });
    }

    let mut block_map: BTreeMap<BlockId, usize> = BTreeMap::new();
    for (idx, bb) in func.blocks.iter().enumerate() {
        if block_map.insert(bb.id, idx).is_some() {
            errors.push(MirError::InvalidCfg {
                func: fname.clone(),
                reason: format!("duplicate block id {}", bb.id),
            });
        }
    }

    // 4. Collect SSA definitions and check dest/fact discipline
    for bb in &func.blocks {
        for (idx, inst) in bb.insts.iter().enumerate() {
            match inst.op.dest_requirement() {
                DestReq::Required => {
                    if inst.dest.is_none() {
                        errors.push(MirError::InvalidDest {
                            func: fname.clone(),
                            block: bb.id,
                            op: inst.op.opcode_name().to_string(),
                            reason: "value-producing opcode requires an SSA destination".to_string(),
                        });
                    }
                }
                DestReq::Forbidden => {
                    if inst.dest.is_some() {
                        errors.push(MirError::InvalidDest {
                            func: fname.clone(),
                            block: bb.id,
                            op: inst.op.opcode_name().to_string(),
                            reason: "effect-only opcode must not define an SSA destination"
                                .to_string(),
                        });
                    }
                    if inst.ty != MirType::Unit {
                        errors.push(MirError::TypeMismatch {
                            func: fname.clone(),
                            block: bb.id,
                            reason: format!(
                                "effect-only opcode `{}` must have Unit type `()`, found `{}`",
                                inst.op.opcode_name(),
                                inst.ty
                            ),
                        });
                    }
                }
                DestReq::OptionalUnit => {
                    if inst.dest.is_none() && inst.ty != MirType::Unit {
                        errors.push(MirError::InvalidDest {
                            func: fname.clone(),
                            block: bb.id,
                            op: inst.op.opcode_name().to_string(),
                            reason: format!(
                                "non-Unit result `{}` requires an SSA destination",
                                inst.ty
                            ),
                        });
                    }
                }
            }

            if let Some(dest) = inst.dest {
                if def_sites
                    .insert(
                        dest,
                        DefSite::Inst {
                            block: bb.id,
                            index: idx,
                        },
                    )
                    .is_some()
                {
                    errors.push(MirError::DuplicateSsaDef {
                        func: fname.clone(),
                        block: bb.id,
                        value: dest,
                    });
                } else {
                    value_types.insert(dest, inst.ty.clone());
                }
            }

            if let Some(fact) = inst.fact {
                if !fact.is_valid() {
                    errors.push(MirError::InvalidInterval {
                        func: fname.clone(),
                        block: bb.id,
                        fact,
                        reason: "min exceeds max".to_string(),
                    });
                } else if !inst.ty.is_int() {
                    errors.push(MirError::InvalidInterval {
                        func: fname.clone(),
                        block: bb.id,
                        fact,
                        reason: format!("interval fact requires integer type, found `{}`", inst.ty),
                    });
                }
            }
        }
    }

    // 5. Contracts well-formedness (after SSA defs collected so Ensures can check values)
    for c in &func.contracts {
        if c.desc.trim().is_empty() {
            errors.push(MirError::InvalidContract {
                func: fname.clone(),
                desc: c.desc.clone(),
                reason: "contract description must not be empty".to_string(),
            });
        }
        if let Some(fact) = c.fact {
            if !fact.is_valid() {
                errors.push(MirError::InvalidContract {
                    func: fname.clone(),
                    desc: c.desc.clone(),
                    reason: format!("invalid interval fact {fact} (min > max)"),
                });
            }
        }
        match c.kind {
            MirContractKind::Requires => {
                if let Some(target) = c.target {
                    if !param_ids.contains(&target) {
                        errors.push(MirError::InvalidContract {
                            func: fname.clone(),
                            desc: c.desc.clone(),
                            reason: format!(
                                "requires contract target {target} is not a function parameter"
                            ),
                        });
                    } else if let (Some(fact), Some(ty)) = (c.fact, value_types.get(&target)) {
                        if !ty.is_int() {
                            errors.push(MirError::InvalidContract {
                                func: fname.clone(),
                                desc: c.desc.clone(),
                                reason: format!(
                                    "requires interval {fact} on non-integer param {target} of type `{ty}`"
                                ),
                            });
                        }
                    }
                }
            }
            MirContractKind::Ensures => {
                if let Some(target) = c.target {
                    match value_types.get(&target) {
                        None => errors.push(MirError::InvalidContract {
                            func: fname.clone(),
                            desc: c.desc.clone(),
                            reason: format!(
                                "ensures contract target {target} is not defined in function"
                            ),
                        }),
                        Some(ty) => {
                            if let Some(fact) = c.fact {
                                if !ty.is_int() {
                                    errors.push(MirError::InvalidContract {
                                        func: fname.clone(),
                                        desc: c.desc.clone(),
                                        reason: format!(
                                            "ensures interval {fact} on non-integer value {target} of type `{ty}`"
                                        ),
                                    });
                                }
                            }
                        }
                    }
                } else if let Some(fact) = c.fact {
                    if !func.ret_type.is_int() {
                        errors.push(MirError::InvalidContract {
                            func: fname.clone(),
                            desc: c.desc.clone(),
                            reason: format!(
                                "ensures return interval {fact} requires integer return type, found `{}`",
                                func.ret_type
                            ),
                        });
                    }
                }
            }
        }
    }

    // 6. CFG targets & predecessor graph
    let mut preds: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
    for bb in &func.blocks {
        preds.entry(bb.id).or_default();
    }
    for bb in &func.blocks {
        for succ in bb.term.successors() {
            if !block_map.contains_key(&succ) {
                errors.push(MirError::DanglingBlockTarget {
                    func: fname.clone(),
                    block: bb.id,
                    target: succ,
                });
            } else {
                preds.entry(succ).or_default().push(bb.id);
            }
        }
    }

    // 7. Reachability & Dominator tree (Cooper-Harvey-Kennedy iterative algorithm)
    let entry = func.blocks[0].id;
    let rpo = compute_rpo(entry, func, &block_map);
    let reachable: BTreeSet<BlockId> = rpo.iter().copied().collect();
    let idom = compute_dominators(&rpo, &preds);

    // 8. Dominance, def-before-use, Phi placement, and type checking
    let is_realtime = seen_attrs.contains(&MirAttr::Realtime);
    for bb in &func.blocks {
        let bb_reachable = reachable.contains(&bb.id);
        let mut seen_non_phi = false;

        for (idx, inst) in bb.insts.iter().enumerate() {
            if let MirOp::Phi(entries) = &inst.op {
                if seen_non_phi {
                    errors.push(MirError::InvalidPhi {
                        func: fname.clone(),
                        block: bb.id,
                        reason: "phi instruction must appear before non-phi instructions"
                            .to_string(),
                    });
                }
                verify_phi(
                    fname,
                    bb.id,
                    bb_reachable,
                    inst,
                    entries,
                    &preds,
                    &reachable,
                    &idom,
                    &def_sites,
                    &value_types,
                    errors,
                );
            } else {
                seen_non_phi = true;
                for used in inst.op.uses() {
                    check_use_dominates(
                        fname,
                        bb.id,
                        Some(idx),
                        bb_reachable,
                        used,
                        &def_sites,
                        &idom,
                        errors,
                    );
                }
                verify_inst_types(
                    fname,
                    bb.id,
                    inst,
                    &value_types,
                    structs,
                    externs,
                    funcs,
                    errors,
                );
            }

            if is_realtime {
                match &inst.op {
                    MirOp::RegionAlloc { .. } => errors.push(MirError::EffectViolation {
                        func: fname.clone(),
                        block: bb.id,
                        reason: "#realtime function forbids region_alloc".to_string(),
                    }),
                    MirOp::ParFor { .. } => errors.push(MirError::EffectViolation {
                        func: fname.clone(),
                        block: bb.id,
                        reason: "#realtime function forbids par_for".to_string(),
                    }),
                    _ => {}
                }
            }
        }

        for used in bb.term.uses() {
            check_use_dominates(
                fname,
                bb.id,
                None,
                bb_reachable,
                used,
                &def_sites,
                &idom,
                errors,
            );
        }
        verify_term_types(fname, bb.id, &bb.term, &func.ret_type, &value_types, errors);
    }

    // 9. CFG region nesting balance (enter/exit LIFO + merge equality + return emptiness)
    verify_regions(fname, entry, func, &block_map, &reachable, errors);
}

fn compute_rpo(
    entry: BlockId,
    func: &MirFunc,
    block_map: &BTreeMap<BlockId, usize>,
) -> Vec<BlockId> {
    let mut visited = BTreeSet::new();
    let mut postorder = Vec::new();
    let mut stack: Vec<(BlockId, bool)> = vec![(entry, false)];

    while let Some((bb_id, expanded)) = stack.pop() {
        if expanded {
            postorder.push(bb_id);
            continue;
        }
        if !visited.insert(bb_id) {
            continue;
        }
        stack.push((bb_id, true));
        if let Some(&idx) = block_map.get(&bb_id) {
            let succs = func.blocks[idx].term.successors();
            for succ in succs.into_iter().rev() {
                if block_map.contains_key(&succ) && !visited.contains(&succ) {
                    stack.push((succ, false));
                }
            }
        }
    }

    postorder.reverse();
    postorder
}

fn compute_dominators(
    rpo: &[BlockId],
    preds: &BTreeMap<BlockId, Vec<BlockId>>,
) -> BTreeMap<BlockId, BlockId> {
    let mut rpo_num: BTreeMap<BlockId, usize> = BTreeMap::new();
    for (i, &bb) in rpo.iter().enumerate() {
        rpo_num.insert(bb, i);
    }

    let mut idom: BTreeMap<BlockId, BlockId> = BTreeMap::new();
    let Some(&entry) = rpo.first() else {
        return idom;
    };
    idom.insert(entry, entry);

    let intersect = |mut b1: BlockId, mut b2: BlockId, idom: &BTreeMap<BlockId, BlockId>| {
        while b1 != b2 {
            while rpo_num[&b1] > rpo_num[&b2] {
                b1 = idom[&b1];
            }
            while rpo_num[&b2] > rpo_num[&b1] {
                b2 = idom[&b2];
            }
        }
        b1
    };

    let mut changed = true;
    while changed {
        changed = false;
        for &bb in &rpo[1..] {
            let Some(bb_preds) = preds.get(&bb) else {
                continue;
            };
            let mut new_idom: Option<BlockId> = None;
            for &p in bb_preds {
                if idom.contains_key(&p) {
                    new_idom = Some(match new_idom {
                        None => p,
                        Some(cur) => intersect(p, cur, &idom),
                    });
                }
            }
            if let Some(d) = new_idom {
                if idom.get(&bb) != Some(&d) {
                    idom.insert(bb, d);
                    changed = true;
                }
            }
        }
    }

    idom
}

fn dominates(dom: BlockId, node: BlockId, idom: &BTreeMap<BlockId, BlockId>) -> bool {
    if dom == node {
        return true;
    }
    let mut cur = node;
    while let Some(&parent) = idom.get(&cur) {
        if parent == dom {
            return true;
        }
        if parent == cur {
            break;
        }
        cur = parent;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn check_use_dominates(
    fname: &str,
    use_block: BlockId,
    use_inst_idx: Option<usize>,
    use_block_reachable: bool,
    value: ValueId,
    def_sites: &BTreeMap<ValueId, DefSite>,
    idom: &BTreeMap<BlockId, BlockId>,
    errors: &mut Vec<MirError>,
) {
    let Some(&site) = def_sites.get(&value) else {
        errors.push(MirError::UndefinedValue {
            func: fname.to_string(),
            block: use_block,
            value,
        });
        return;
    };

    match site {
        DefSite::Param => {}
        DefSite::Inst { block, index } => {
            if block == use_block {
                if let Some(uidx) = use_inst_idx {
                    if index >= uidx {
                        errors.push(MirError::DominanceViolation {
                            func: fname.to_string(),
                            block: use_block,
                            value,
                        });
                    }
                }
            } else if use_block_reachable && !dominates(block, use_block, idom) {
                errors.push(MirError::DominanceViolation {
                    func: fname.to_string(),
                    block: use_block,
                    value,
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_phi(
    fname: &str,
    bb_id: BlockId,
    bb_reachable: bool,
    inst: &MirInst,
    entries: &[(BlockId, ValueId)],
    preds: &BTreeMap<BlockId, Vec<BlockId>>,
    reachable: &BTreeSet<BlockId>,
    idom: &BTreeMap<BlockId, BlockId>,
    def_sites: &BTreeMap<ValueId, DefSite>,
    value_types: &BTreeMap<ValueId, MirType>,
    errors: &mut Vec<MirError>,
) {
    if entries.is_empty() {
        errors.push(MirError::InvalidPhi {
            func: fname.to_string(),
            block: bb_id,
            reason: "phi node has no incoming edges".to_string(),
        });
        return;
    }

    let pred_set: BTreeSet<BlockId> = preds
        .get(&bb_id)
        .map(|v| v.iter().copied().collect())
        .unwrap_or_default();
    let mut seen_preds = BTreeSet::new();

    for &(pred_bb, val) in entries {
        if !seen_preds.insert(pred_bb) {
            errors.push(MirError::InvalidPhi {
                func: fname.to_string(),
                block: bb_id,
                reason: format!("duplicate incoming predecessor {pred_bb} in phi"),
            });
        }
        if !pred_set.contains(&pred_bb) {
            errors.push(MirError::InvalidPhi {
                func: fname.to_string(),
                block: bb_id,
                reason: format!("{pred_bb} is not a CFG predecessor of {bb_id}"),
            });
        }

        match def_sites.get(&val) {
            None => errors.push(MirError::UndefinedValue {
                func: fname.to_string(),
                block: bb_id,
                value: val,
            }),
            Some(DefSite::Param) => {}
            Some(DefSite::Inst { block: def_bb, .. }) => {
                if reachable.contains(&pred_bb) && !dominates(*def_bb, pred_bb, idom) {
                    errors.push(MirError::DominanceViolation {
                        func: fname.to_string(),
                        block: bb_id,
                        value: val,
                    });
                }
            }
        }

        if let Some(vty) = value_types.get(&val) {
            if vty != &inst.ty {
                errors.push(MirError::TypeMismatch {
                    func: fname.to_string(),
                    block: bb_id,
                    reason: format!(
                        "phi incoming {val} from {pred_bb} has type `{vty}`, expected `{}`",
                        inst.ty
                    ),
                });
            }
        }
    }

    if bb_reachable {
        for &p in &pred_set {
            if reachable.contains(&p) && !seen_preds.contains(&p) {
                errors.push(MirError::InvalidPhi {
                    func: fname.to_string(),
                    block: bb_id,
                    reason: format!("phi is missing reachable predecessor {p}"),
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_inst_types(
    fname: &str,
    bb_id: BlockId,
    inst: &MirInst,
    value_types: &BTreeMap<ValueId, MirType>,
    structs: &BTreeMap<&str, &MirStruct>,
    externs: &BTreeMap<&str, &MirExtern>,
    funcs: &BTreeMap<&str, &MirFunc>,
    errors: &mut Vec<MirError>,
) {
    let mut type_err = |msg: String| {
        errors.push(MirError::TypeMismatch {
            func: fname.to_string(),
            block: bb_id,
            reason: msg,
        });
    };

    match &inst.op {
        MirOp::Const(cv) => {
            let ok = match cv {
                ConstVal::Unit => inst.ty == MirType::Unit,
                ConstVal::Bool(_) => inst.ty == MirType::Bool,
                ConstVal::Int(v) => match inst.ty {
                    MirType::Int(bits) => int_fits_signed(*v, bits),
                    MirType::UInt(bits) => *v >= 0 && uint_fits_unsigned(*v as u128, bits),
                    _ => false,
                },
                ConstVal::UInt(v) => match inst.ty {
                    MirType::UInt(bits) => uint_fits_unsigned(*v, bits),
                    MirType::Int(bits) => *v <= i128::MAX as u128 && int_fits_signed(*v as i128, bits),
                    _ => false,
                },
                ConstVal::Float(_) => matches!(inst.ty, MirType::Float(32 | 64)),
                ConstVal::Char(_) => inst.ty == MirType::Char,
                ConstVal::Str(_) => inst.ty == MirType::Str,
            };
            if !ok {
                type_err(format!("const literal {cv:?} does not match type `{}`", inst.ty));
            }
        }
        MirOp::Copy(v) => {
            if let Some(vty) = value_types.get(v) {
                if vty != &inst.ty {
                    type_err(format!("copy of {v} (`{vty}`) into `{}`", inst.ty));
                }
            }
        }
        MirOp::Phi(_) => {}
        MirOp::Select {
            cond,
            then_val,
            else_val,
        } => {
            if let Some(cty) = value_types.get(cond) {
                if *cty != MirType::Bool {
                    type_err(format!("select cond {cond} must be bool, found `{cty}`"));
                }
            }
            if let Some(tty) = value_types.get(then_val) {
                if tty != &inst.ty {
                    type_err(format!(
                        "select then value {then_val} (`{tty}`) != `{}`",
                        inst.ty
                    ));
                }
            }
            if let Some(ety) = value_types.get(else_val) {
                if ety != &inst.ty {
                    type_err(format!(
                        "select else value {else_val} (`{ety}`) != `{}`",
                        inst.ty
                    ));
                }
            }
        }
        MirOp::BinOp { op, lhs, rhs } => {
            if let (Some(lty), Some(rty)) = (value_types.get(lhs), value_types.get(rhs)) {
                if lty != rty {
                    type_err(format!(
                        "binop `{}` operand type mismatch: `{lty}` vs `{rty}`",
                        op.as_str()
                    ));
                } else if op.is_comparison() {
                    if inst.ty != MirType::Bool {
                        type_err(format!(
                            "comparison `{}` must return bool, found `{}`",
                            op.as_str(),
                            inst.ty
                        ));
                    }
                } else if op.is_arithmetic() {
                    if !lty.is_numeric() {
                        type_err(format!(
                            "arithmetic `{}` requires numeric operands, found `{lty}`",
                            op.as_str()
                        ));
                    }
                    if &inst.ty != lty {
                        type_err(format!(
                            "arithmetic `{}` result `{}` != operand type `{lty}`",
                            op.as_str(),
                            inst.ty
                        ));
                    }
                } else if op.is_bitwise() {
                    let valid_bit = lty.is_int()
                        || (matches!(op, MirBinOp::BitAnd | MirBinOp::BitOr | MirBinOp::BitXor)
                            && *lty == MirType::Bool);
                    if !valid_bit {
                        type_err(format!(
                            "bitwise `{}` requires integer operands, found `{lty}`",
                            op.as_str()
                        ));
                    }
                    if &inst.ty != lty {
                        type_err(format!(
                            "bitwise `{}` result `{}` != operand type `{lty}`",
                            op.as_str(),
                            inst.ty
                        ));
                    }
                } else if op.is_logical()
                    && (*lty != MirType::Bool || inst.ty != MirType::Bool)
                {
                    type_err(format!(
                        "logical `{}` requires bool operands and bool result, found `{lty}` -> `{}`",
                        op.as_str(),
                        inst.ty
                    ));
                }
            }
        }
        MirOp::UnOp { op, operand } => {
            if let Some(oty) = value_types.get(operand) {
                match op {
                    MirUnOp::Neg => {
                        if !oty.is_signed_int() && !oty.is_float() {
                            type_err(format!("neg requires signed int or float, found `{oty}`"));
                        }
                        if &inst.ty != oty {
                            type_err(format!("neg result `{}` != `{oty}`", inst.ty));
                        }
                    }
                    MirUnOp::Not => {
                        if *oty != MirType::Bool || inst.ty != MirType::Bool {
                            type_err(format!(
                                "not requires bool -> bool, found `{oty}` -> `{}`",
                                inst.ty
                            ));
                        }
                    }
                    MirUnOp::BitNot => {
                        if !oty.is_int() || &inst.ty != oty {
                            type_err(format!(
                                "bitnot requires integer -> same integer, found `{oty}` -> `{}`",
                                inst.ty
                            ));
                        }
                    }
                }
            }
        }
        MirOp::Cast { value, target } => {
            if &inst.ty != target {
                type_err(format!("cast target `{target}` != result type `{}`", inst.ty));
            }
            if let Some(src) = value_types.get(value) {
                if !is_valid_cast(src, target) {
                    type_err(format!("invalid cast from `{src}` to `{target}`"));
                }
            }
        }
        MirOp::SlotAlloc { elem_ty } => {
            let expected = MirType::ptr(true, elem_ty.clone());
            if inst.ty != expected {
                type_err(format!(
                    "slot_alloc `{elem_ty}` must return `{expected}`, found `{}`",
                    inst.ty
                ));
            }
        }
        MirOp::Load { ptr } => {
            if let Some(pty) = value_types.get(ptr) {
                match pty {
                    MirType::Ptr { elem, .. } => {
                        if elem.as_ref() != &inst.ty {
                            type_err(format!(
                                "load from `{pty}` yields `{elem}`, expected `{}`",
                                inst.ty
                            ));
                        }
                    }
                    _ => type_err(format!("load requires pointer operand, found `{pty}`")),
                }
            }
        }
        MirOp::Store { ptr, value } => {
            if let Some(pty) = value_types.get(ptr) {
                match pty {
                    MirType::Ptr { is_mut: true, elem } => {
                        if let Some(vty) = value_types.get(value) {
                            if elem.as_ref() != vty {
                                type_err(format!(
                                    "store of `{vty}` into `{pty}` (expects `{elem}`)"
                                ));
                            }
                        }
                    }
                    MirType::Ptr { is_mut: false, .. } => {
                        type_err(format!("cannot store through immutable pointer `{pty}`"));
                    }
                    _ => type_err(format!("store requires mutable pointer, found `{pty}`")),
                }
            }
        }
        MirOp::MakeAggregate { kind, elems } => match kind {
            AggregateKind::Tuple => match &inst.ty {
                MirType::Tuple(ts) => {
                    if ts.len() != elems.len() {
                        type_err(format!(
                            "tuple constructor has {} elems, expected {}",
                            elems.len(),
                            ts.len()
                        ));
                    } else {
                        for (e, expected) in elems.iter().zip(ts.iter()) {
                            if let Some(ety) = value_types.get(e) {
                                if ety != expected {
                                    type_err(format!(
                                        "tuple elem {e} has `{ety}`, expected `{expected}`"
                                    ));
                                }
                            }
                        }
                    }
                }
                _ => type_err(format!("tuple make_agg requires Tuple type, found `{}`", inst.ty)),
            },
            AggregateKind::Array => match &inst.ty {
                MirType::Array { elem, len } => {
                    if elems.len() as u64 != *len {
                        type_err(format!(
                            "array constructor has {} elems, expected {len}",
                            elems.len()
                        ));
                    }
                    for e in elems {
                        if let Some(ety) = value_types.get(e) {
                            if ety != elem.as_ref() {
                                type_err(format!("array elem {e} has `{ety}`, expected `{elem}`"));
                            }
                        }
                    }
                }
                _ => type_err(format!("array make_agg requires Array type, found `{}`", inst.ty)),
            },
            AggregateKind::Struct(sname) => {
                if inst.ty != MirType::Struct(sname.clone()) {
                    type_err(format!(
                        "struct make_agg `{sname}` requires `struct {sname}`, found `{}`",
                        inst.ty
                    ));
                }
                if let Some(sdecl) = structs.get(sname.as_str()) {
                    if elems.len() != sdecl.fields.len() {
                        type_err(format!(
                            "struct `{sname}` expects {} fields, got {}",
                            sdecl.fields.len(),
                            elems.len()
                        ));
                    } else {
                        for (e, (field_name, fty)) in elems.iter().zip(sdecl.fields.iter()) {
                            if let Some(ety) = value_types.get(e) {
                                if ety != fty {
                                    type_err(format!(
                                        "struct `{sname}` field `{field_name}` expects `{fty}`, got `{ety}`"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        },
        MirOp::FieldGet { base, field } => {
            if let Some(bty) = value_types.get(base) {
                let inner = match bty {
                    MirType::Ptr { elem, .. } => elem.as_ref(),
                    other => other,
                };
                match inner {
                    MirType::Slice { .. }
                    | MirType::Str
                    | MirType::Array { .. }
                    | MirType::Tensor { .. }
                        if field == "len" =>
                    {
                        if inst.ty != MirType::UInt(64) {
                            type_err(format!(
                                "`.len` field must have type `u64`, found `{}`",
                                inst.ty
                            ));
                        }
                    }
                    MirType::Tuple(ts) => {
                        if let Ok(idx) = field.parse::<usize>() {
                            match ts.get(idx) {
                                Some(fty) if fty == &inst.ty => {}
                                Some(fty) => type_err(format!(
                                    "tuple field `.{idx}` has `{fty}`, expected `{}`",
                                    inst.ty
                                )),
                                None => type_err(format!(
                                    "tuple field `.{idx}` out of bounds for `{inner}`"
                                )),
                            }
                        } else {
                            type_err(format!("invalid tuple field `{field}`"));
                        }
                    }
                    MirType::Struct(sname) => {
                        if let Some(sdecl) = structs.get(sname.as_str()) {
                            match sdecl.fields.iter().find(|(n, _)| n == field) {
                                Some((_, fty)) if fty == &inst.ty => {}
                                Some((_, fty)) => type_err(format!(
                                    "struct `{sname}.{field}` has `{fty}`, expected `{}`",
                                    inst.ty
                                )),
                                None => type_err(format!(
                                    "struct `{sname}` has no field `{field}`"
                                )),
                            }
                        }
                    }
                    _ => type_err(format!(
                        "cannot access field `{field}` on type `{bty}`"
                    )),
                }
            }
        }
        MirOp::FieldAddr { base, field } => {
            if let Some(bty) = value_types.get(base) {
                match bty {
                    MirType::Ptr { is_mut, elem } => match &inst.ty {
                        MirType::Ptr {
                            is_mut: out_mut,
                            elem: out_elem,
                        } => {
                            if *out_mut && !*is_mut {
                                type_err(
                                    "field_addr cannot produce mutable pointer from immutable base"
                                        .to_string(),
                                );
                            }
                            match elem.as_ref() {
                                MirType::Struct(sname) => {
                                    if let Some(sdecl) = structs.get(sname.as_str()) {
                                        match sdecl.fields.iter().find(|(n, _)| n == field) {
                                            Some((_, fty)) if fty == out_elem.as_ref() => {}
                                            Some((_, fty)) => type_err(format!(
                                                "field_addr `{sname}.{field}` expects `{fty}`, got `{out_elem}`"
                                            )),
                                            None => type_err(format!(
                                                "struct `{sname}` has no field `{field}`"
                                            )),
                                        }
                                    }
                                }
                                MirType::Tuple(ts) => {
                                    if let Ok(idx) = field.parse::<usize>() {
                                        match ts.get(idx) {
                                            Some(fty) if fty == out_elem.as_ref() => {}
                                            Some(fty) => type_err(format!(
                                                "tuple field_addr `.{idx}` expects `{fty}`, got `{out_elem}`"
                                            )),
                                            None => type_err(format!(
                                                "tuple field_addr `.{idx}` out of bounds"
                                            )),
                                        }
                                    } else {
                                        type_err(format!("invalid tuple field `{field}`"));
                                    }
                                }
                                _ => type_err(format!(
                                    "field_addr requires pointer to struct/tuple, found `{bty}`"
                                )),
                            }
                        }
                        _ => type_err(format!(
                            "field_addr must return pointer type, found `{}`",
                            inst.ty
                        )),
                    },
                    _ => type_err(format!("field_addr requires pointer base, found `{bty}`")),
                }
            }
        }
        MirOp::IndexGet { base, index, .. } => {
            if let Some(ity) = value_types.get(index) {
                if !ity.is_int() {
                    type_err(format!("index_get index must be integer, found `{ity}`"));
                }
            }
            if let Some(bty) = value_types.get(base) {
                match index_elem_type(bty) {
                    Some((ety, _)) => {
                        if ety != &inst.ty {
                            type_err(format!(
                                "index_get on `{bty}` yields `{ety}`, expected `{}`",
                                inst.ty
                            ));
                        }
                    }
                    None => type_err(format!("cannot index into type `{bty}`")),
                }
            }
        }
        MirOp::IndexSet {
            base, index, value, ..
        } => {
            if let Some(ity) = value_types.get(index) {
                if !ity.is_int() {
                    type_err(format!("index_set index must be integer, found `{ity}`"));
                }
            }
            if let Some(bty) = value_types.get(base) {
                match index_elem_type(bty) {
                    Some((ety, can_mut)) => {
                        if !can_mut {
                            type_err(format!("cannot index_set immutable base `{bty}`"));
                        }
                        if let Some(vty) = value_types.get(value) {
                            if ety != vty {
                                type_err(format!(
                                    "index_set value `{vty}` does not match element `{ety}`"
                                ));
                            }
                        }
                    }
                    None => type_err(format!("cannot index_set into type `{bty}`")),
                }
            }
        }
        MirOp::IndexAddr { base, index, .. } => {
            if let Some(ity) = value_types.get(index) {
                if !ity.is_int() {
                    type_err(format!("index_addr index must be integer, found `{ity}`"));
                }
            }
            if let Some(bty) = value_types.get(base) {
                match index_elem_type(bty) {
                    Some((ety, can_mut)) => match &inst.ty {
                        MirType::Ptr { is_mut, elem } => {
                            if *is_mut && !can_mut {
                                type_err(format!(
                                    "index_addr cannot take mutable elem pointer from `{bty}`"
                                ));
                            }
                            if elem.as_ref() != ety {
                                type_err(format!(
                                    "index_addr element `{elem}` != `{ety}`"
                                ));
                            }
                        }
                        _ => type_err(format!(
                            "index_addr must return pointer, found `{}`",
                            inst.ty
                        )),
                    },
                    None => type_err(format!("cannot index_addr into type `{bty}`")),
                }
            }
        }
        MirOp::SliceView { base, is_mut } => {
            if let Some(bty) = value_types.get(base) {
                match index_elem_type(bty) {
                    Some((ety, can_mut)) => {
                        if *is_mut && !can_mut {
                            type_err(format!(
                                "slice_view mut cannot borrow immutable base `{bty}`"
                            ));
                        }
                        let expected = MirType::slice(*is_mut, ety.clone());
                        if inst.ty != expected {
                            type_err(format!(
                                "slice_view yields `{expected}`, found `{}`",
                                inst.ty
                            ));
                        }
                    }
                    None => type_err(format!("slice_view requires container/ptr, found `{bty}`")),
                }
            }
        }
        MirOp::RegionEnter { .. } | MirOp::RegionExit { .. } => {}
        MirOp::RegionAlloc {
            elem_ty,
            count,
            init,
            ..
        } => {
            if let Some(cty) = value_types.get(count) {
                if !cty.is_int() {
                    type_err(format!("region_alloc count must be integer, found `{cty}`"));
                }
            }
            if let Some(iv) = init {
                if let Some(ity) = value_types.get(iv) {
                    if ity != elem_ty {
                        type_err(format!(
                            "region_alloc init `{ity}` does not match elem type `{elem_ty}`"
                        ));
                    }
                }
            }
            let ok_ret = match &inst.ty {
                MirType::Tensor { elem, .. } => elem.as_ref() == elem_ty,
                MirType::Slice { is_mut: true, elem } => elem.as_ref() == elem_ty,
                MirType::Ptr { is_mut: true, elem } => elem.as_ref() == elem_ty,
                _ => false,
            };
            if !ok_ret {
                type_err(format!(
                    "region_alloc elem `{elem_ty}` must produce Tensor/mut Slice/mut Ptr, found `{}`",
                    inst.ty
                ));
            }
        }
        MirOp::Call { callee, args, .. } => {
            if let Some(target_fn) = funcs.get(callee.as_str()) {
                if target_fn.params.len() != args.len() {
                    type_err(format!(
                        "call `{callee}` expects {} args, got {}",
                        target_fn.params.len(),
                        args.len()
                    ));
                } else {
                    for (arg, param) in args.iter().zip(target_fn.params.iter()) {
                        if let Some(aty) = value_types.get(arg) {
                            if aty != &param.ty {
                                type_err(format!(
                                    "call `{callee}` arg {arg} has `{aty}`, expected `{}`",
                                    param.ty
                                ));
                            }
                        }
                    }
                }
                if inst.ty != target_fn.ret_type {
                    type_err(format!(
                        "call `{callee}` returns `{}`, expected `{}`",
                        target_fn.ret_type, inst.ty
                    ));
                }
            } else if let Some(ext) = externs.get(callee.as_str()) {
                if ext.params.len() != args.len() {
                    type_err(format!(
                        "extern call `{callee}` expects {} args, got {}",
                        ext.params.len(),
                        args.len()
                    ));
                } else {
                    for (arg, pty) in args.iter().zip(ext.params.iter()) {
                        if let Some(aty) = value_types.get(arg) {
                            if aty != pty {
                                type_err(format!(
                                    "extern call `{callee}` arg {arg} has `{aty}`, expected `{pty}`"
                                ));
                            }
                        }
                    }
                }
                if inst.ty != ext.ret_type {
                    type_err(format!(
                        "extern call `{callee}` returns `{}`, expected `{}`",
                        ext.ret_type, inst.ty
                    ));
                }
            }
        }
        MirOp::Intrinsic { name, .. } => {
            if name.trim().is_empty() {
                type_err("intrinsic name must not be empty".to_string());
            }
        }
        MirOp::Assert { cond, .. } => {
            if let Some(cty) = value_types.get(cond) {
                if *cty != MirType::Bool {
                    type_err(format!("assert cond must be bool, found `{cty}`"));
                }
            }
        }
        MirOp::AssumeFact { value, fact } => {
            if let Some(vty) = value_types.get(value) {
                if !vty.is_int() {
                    type_err(format!(
                        "assume_fact requires integer value, found `{vty}`"
                    ));
                }
            }
            if !fact.is_valid() {
                errors.push(MirError::InvalidInterval {
                    func: fname.to_string(),
                    block: bb_id,
                    fact: *fact,
                    reason: "min exceeds max".to_string(),
                });
            }
        }
        MirOp::ParFor {
            start,
            end,
            tile,
            body_func,
            captures,
            ..
        } => {
            if *tile == Some(0) {
                type_err("par_for tile size must be >= 1".to_string());
            }
            let start_ty = value_types.get(start);
            let end_ty = value_types.get(end);
            if let (Some(sty), Some(ety)) = (start_ty, end_ty) {
                if !sty.is_int() || sty != ety {
                    type_err(format!(
                        "par_for bounds must be matching integers, found `{sty}` and `{ety}`"
                    ));
                }
            }
            match funcs.get(body_func.as_str()) {
                None => type_err(format!("par_for body function `{body_func}` not found")),
                Some(bf) => {
                    if bf.ret_type != MirType::Unit {
                        type_err(format!(
                            "par_for body `{body_func}` must return `()`, found `{}`",
                            bf.ret_type
                        ));
                    }
                    if bf.params.len() != 1 + captures.len() {
                        type_err(format!(
                            "par_for body `{body_func}` expects {} params (1 idx + {} captures), found {}",
                            1 + captures.len(),
                            captures.len(),
                            bf.params.len()
                        ));
                    } else {
                        if let Some(sty) = start_ty {
                            if &bf.params[0].ty != sty {
                                type_err(format!(
                                    "par_for body `{body_func}` index param has `{}`, expected `{sty}`",
                                    bf.params[0].ty
                                ));
                            }
                        }
                        for (cap, param) in captures.iter().zip(bf.params[1..].iter()) {
                            if let Some(cty) = value_types.get(cap) {
                                if cty != &param.ty {
                                    type_err(format!(
                                        "par_for capture {cap} has `{cty}`, expected `{}`",
                                        param.ty
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        MirOp::Drop { value, path } => {
            if !value_types.contains_key(value) {
                type_err(format!("drop references undefined value {value}"));
            }
            if path.iter().any(|s| s.is_empty()) {
                type_err(format!("drop on {value} has empty path segment"));
            }
        }
        MirOp::Mark { kind, value, path } => {
            let Some(vty) = value_types.get(value) else {
                type_err(format!("mark {} references undefined value {value}", kind.as_str()));
                return;
            };
            if path.iter().any(|s| s.is_empty()) {
                type_err(format!("mark {} on {value} has empty path segment", kind.as_str()));
            }
            if *kind == crate::ir::MarkKind::Raw && path.is_empty() && !matches!(vty, MirType::Ptr { .. }) {
                type_err(format!("mark raw expects pointer type on {value}, got `{vty}`"));
            }
        }
    }
}

fn int_fits_signed(v: i128, bits: u16) -> bool {
    match bits {
        8 => (i8::MIN as i128..=i8::MAX as i128).contains(&v),
        16 => (i16::MIN as i128..=i16::MAX as i128).contains(&v),
        32 => (i32::MIN as i128..=i32::MAX as i128).contains(&v),
        64 => (i64::MIN as i128..=i64::MAX as i128).contains(&v),
        128 => true,
        _ => false,
    }
}

fn uint_fits_unsigned(v: u128, bits: u16) -> bool {
    match bits {
        8 => v <= u8::MAX as u128,
        16 => v <= u16::MAX as u128,
        32 => v <= u32::MAX as u128,
        64 => v <= u64::MAX as u128,
        128 => true,
        _ => false,
    }
}

fn index_elem_type(base_ty: &MirType) -> Option<(&MirType, bool)> {
    static U8_TY: MirType = MirType::UInt(8);
    match base_ty {
        MirType::Slice { is_mut, elem } => Some((elem.as_ref(), *is_mut)),
        MirType::Array { elem, .. } => Some((elem.as_ref(), true)),
        MirType::Tensor { elem, .. } => Some((elem.as_ref(), true)),
        MirType::Str => Some((&U8_TY, false)),
        MirType::Ptr { is_mut, elem } => match elem.as_ref() {
            MirType::Array { elem: inner, .. } | MirType::Tensor { elem: inner, .. } => {
                Some((inner.as_ref(), *is_mut))
            }
            MirType::Slice {
                is_mut: sm,
                elem: inner,
            } => Some((inner.as_ref(), *sm)),
            MirType::Str => Some((&U8_TY, false)),
            other => Some((other, *is_mut)),
        },
        _ => None,
    }
}

fn is_valid_cast(src: &MirType, dst: &MirType) -> bool {
    if src == dst {
        return true;
    }
    if src.is_numeric() && dst.is_numeric() {
        return true;
    }
    match (src, dst) {
        (MirType::Bool, MirType::Int(_) | MirType::UInt(_)) => true,
        (MirType::Char, MirType::Int(_) | MirType::UInt(_)) => true,
        (MirType::Int(_) | MirType::UInt(_), MirType::Char) => true,
        (
            MirType::Ptr {
                is_mut: src_mut, ..
            },
            MirType::Ptr {
                is_mut: dst_mut, ..
            },
        ) => !(*dst_mut && !*src_mut),
        (MirType::Ptr { .. }, MirType::UInt(64) | MirType::Int(64)) => true,
        (MirType::UInt(64) | MirType::Int(64), MirType::Ptr { .. }) => true,
        (
            MirType::Slice {
                is_mut: true,
                elem: e1,
            },
            MirType::Slice {
                is_mut: false,
                elem: e2,
            },
        ) => e1 == e2,
        _ => false,
    }
}

fn verify_term_types(
    fname: &str,
    bb_id: BlockId,
    term: &MirTerm,
    ret_type: &MirType,
    value_types: &BTreeMap<ValueId, MirType>,
    errors: &mut Vec<MirError>,
) {
    match term {
        MirTerm::Branch { cond, .. } => {
            if let Some(cty) = value_types.get(cond) {
                if *cty != MirType::Bool {
                    errors.push(MirError::TypeMismatch {
                        func: fname.to_string(),
                        block: bb_id,
                        reason: format!("branch condition {cond} must be bool, found `{cty}`"),
                    });
                }
            }
        }
        MirTerm::Return(None) => {
            if *ret_type != MirType::Unit {
                errors.push(MirError::TypeMismatch {
                    func: fname.to_string(),
                    block: bb_id,
                    reason: format!("bare return in function returning `{ret_type}`"),
                });
            }
        }
        MirTerm::Return(Some(val)) => {
            if let Some(vty) = value_types.get(val) {
                if vty != ret_type {
                    errors.push(MirError::TypeMismatch {
                        func: fname.to_string(),
                        block: bb_id,
                        reason: format!(
                            "return value {val} has `{vty}`, expected `{ret_type}`"
                        ),
                    });
                }
            }
        }
        MirTerm::Goto { .. } | MirTerm::Trap { .. } | MirTerm::Unreachable => {}
    }
}

fn verify_regions(
    fname: &str,
    entry: BlockId,
    func: &MirFunc,
    block_map: &BTreeMap<BlockId, usize>,
    reachable: &BTreeSet<BlockId>,
    errors: &mut Vec<MirError>,
) {
    let mut entry_stacks: BTreeMap<BlockId, Vec<RegionId>> = BTreeMap::new();
    let mut worklist: VecDeque<BlockId> = VecDeque::new();
    let mut visited_for_body: BTreeSet<BlockId> = BTreeSet::new();

    entry_stacks.insert(entry, Vec::new());
    worklist.push_back(entry);

    while let Some(bb_id) = worklist.pop_front() {
        if !visited_for_body.insert(bb_id) {
            continue;
        }
        let Some(&idx) = block_map.get(&bb_id) else {
            continue;
        };
        let bb = &func.blocks[idx];
        let mut stack = entry_stacks[&bb_id].clone();
        step_block_regions(fname, bb_id, &bb.insts, &bb.term, &mut stack, errors);

        for succ in bb.term.successors() {
            if !block_map.contains_key(&succ) {
                continue;
            }
            match entry_stacks.get(&succ) {
                None => {
                    entry_stacks.insert(succ, stack.clone());
                    worklist.push_back(succ);
                }
                Some(existing) => {
                    if existing != &stack {
                        errors.push(MirError::RegionBalance {
                            func: fname.to_string(),
                            block: succ,
                            reason: format!(
                                "inconsistent active region stacks on merge into {succ}: {existing:?} vs {stack:?}"
                            ),
                        });
                    }
                }
            }
        }
    }

    // Also locally check unreachable blocks so invalid region ops never slip by.
    for bb in &func.blocks {
        if !reachable.contains(&bb.id) {
            let mut stack = Vec::new();
            step_block_regions(fname, bb.id, &bb.insts, &bb.term, &mut stack, errors);
        }
    }
}

fn step_block_regions(
    fname: &str,
    bb_id: BlockId,
    insts: &[MirInst],
    term: &MirTerm,
    stack: &mut Vec<RegionId>,
    errors: &mut Vec<MirError>,
) {
    for inst in insts {
        match &inst.op {
            MirOp::RegionEnter { region, .. } => {
                if stack.contains(region) {
                    errors.push(MirError::RegionBalance {
                        func: fname.to_string(),
                        block: bb_id,
                        reason: format!("region {region} is already active on stack"),
                    });
                } else {
                    stack.push(*region);
                }
            }
            MirOp::RegionExit { region } => match stack.last().copied() {
                Some(top) if top == *region => {
                    stack.pop();
                }
                Some(top) => {
                    errors.push(MirError::RegionBalance {
                        func: fname.to_string(),
                        block: bb_id,
                        reason: format!(
                            "region_exit {region} violates LIFO nesting (active top is {top})"
                        ),
                    });
                }
                None => {
                    errors.push(MirError::RegionBalance {
                        func: fname.to_string(),
                        block: bb_id,
                        reason: format!("region_exit {region} with no active region"),
                    });
                }
            },
            MirOp::RegionAlloc {
                region: Some(r), ..
            } => {
                if !stack.contains(r) {
                    errors.push(MirError::RegionBalance {
                        func: fname.to_string(),
                        block: bb_id,
                        reason: format!("region_alloc targets inactive region {r}"),
                    });
                }
            }
            MirOp::Call {
                in_region: Some(r), ..
            } => {
                if !stack.contains(r) {
                    errors.push(MirError::RegionBalance {
                        func: fname.to_string(),
                        block: bb_id,
                        reason: format!("call targets inactive region {r}"),
                    });
                }
            }
            _ => {}
        }
    }

    if matches!(term, MirTerm::Return(_)) && !stack.is_empty() {
        errors.push(MirError::RegionBalance {
            func: fname.to_string(),
            block: bb_id,
            reason: format!(
                "return leaves unclosed active regions on stack: {stack:?}"
            ),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{BasicBlock, MirContract, MirParam};

    fn make_simple_func(blocks: Vec<BasicBlock>) -> MirModule {
        let mut m = MirModule::new("test");
        m.funcs.push(MirFunc {
            name: "f".to_string(),
            attrs: vec![],
            params: vec![MirParam {
                id: ValueId(0),
                name: "x".to_string(),
                ty: MirType::Int(64),
                mode: ParamMode::Let,
                fact: None,
            }],
            ret_type: MirType::Int(64),
            contracts: vec![],
            blocks,
        });
        m
    }

    #[test]
    fn rejects_broken_dominance() {
        // bb0 branches to bb1 and bb2; bb1 defines %2, bb2 uses %2 (does not dominate!).
        let m = make_simple_func(vec![
            BasicBlock {
                id: BlockId(0),
                insts: vec![MirInst {
                    dest: Some(ValueId(1)),
                    ty: MirType::Bool,
                    op: MirOp::Const(ConstVal::Bool(true)),
                    fact: None,
                    loc: None,
                }],
                term: MirTerm::Branch {
                    cond: ValueId(1),
                    then_bb: BlockId(1),
                    else_bb: BlockId(2),
                },
            },
            BasicBlock {
                id: BlockId(1),
                insts: vec![MirInst {
                    dest: Some(ValueId(2)),
                    ty: MirType::Int(64),
                    op: MirOp::Const(ConstVal::Int(42)),
                    fact: None,
                    loc: None,
                }],
                term: MirTerm::Return(Some(ValueId(2))),
            },
            BasicBlock {
                id: BlockId(2),
                insts: vec![MirInst {
                    dest: Some(ValueId(3)),
                    ty: MirType::Int(64),
                    op: MirOp::BinOp {
                        op: MirBinOp::Add,
                        lhs: ValueId(0),
                        rhs: ValueId(2),
                    },
                    fact: None,
                    loc: None,
                }],
                term: MirTerm::Return(Some(ValueId(3))),
            },
        ]);

        let errs = verify_mir(&m).expect_err("must reject dominance violation");
        assert!(
            errs.iter().any(|e| matches!(
                e,
                MirError::DominanceViolation {
                    block: BlockId(2),
                    value: ValueId(2),
                    ..
                }
            )),
            "expected DominanceViolation, got {errs:?}"
        );
    }

    #[test]
    fn rejects_dangling_cfg_target() {
        let m = make_simple_func(vec![BasicBlock {
            id: BlockId(0),
            insts: vec![],
            term: MirTerm::Goto {
                target: BlockId(99),
            },
        }]);

        let errs = verify_mir(&m).expect_err("must reject dangling target");
        assert!(
            errs.iter().any(|e| matches!(
                e,
                MirError::DanglingBlockTarget {
                    target: BlockId(99),
                    ..
                }
            )),
            "expected DanglingBlockTarget, got {errs:?}"
        );
    }

    #[test]
    fn rejects_unbalanced_region_on_return_and_merge() {
        // Case 1: enter without exit before return.
        let m1 = make_simple_func(vec![BasicBlock {
            id: BlockId(0),
            insts: vec![MirInst {
                dest: None,
                ty: MirType::Unit,
                op: MirOp::RegionEnter {
                    region: RegionId(1),
                    name: "scratch".to_string(),
                },
                fact: None,
                loc: None,
            }],
            term: MirTerm::Return(Some(ValueId(0))),
        }]);
        let errs1 = verify_mir(&m1).expect_err("must reject unclosed region on return");
        assert!(
            errs1
                .iter()
                .any(|e| matches!(e, MirError::RegionBalance { .. })),
            "expected RegionBalance, got {errs1:?}"
        );

        // Case 2: LIFO mismatch (enter r1, enter r2, exit r1).
        let m2 = make_simple_func(vec![BasicBlock {
            id: BlockId(0),
            insts: vec![
                MirInst {
                    dest: None,
                    ty: MirType::Unit,
                    op: MirOp::RegionEnter {
                        region: RegionId(1),
                        name: "outer".to_string(),
                    },
                    fact: None,
                    loc: None,
                },
                MirInst {
                    dest: None,
                    ty: MirType::Unit,
                    op: MirOp::RegionEnter {
                        region: RegionId(2),
                        name: "inner".to_string(),
                    },
                    fact: None,
                    loc: None,
                },
                MirInst {
                    dest: None,
                    ty: MirType::Unit,
                    op: MirOp::RegionExit {
                        region: RegionId(1),
                    },
                    fact: None,
                    loc: None,
                },
            ],
            term: MirTerm::Return(Some(ValueId(0))),
        }]);
        let errs2 = verify_mir(&m2).expect_err("must reject non-LIFO region exit");
        assert!(
            errs2
                .iter()
                .any(|e| matches!(e, MirError::RegionBalance { .. })),
            "expected RegionBalance, got {errs2:?}"
        );

        // Case 3: Branch enters region on one arm only, then merges.
        let m3 = make_simple_func(vec![
            BasicBlock {
                id: BlockId(0),
                insts: vec![MirInst {
                    dest: Some(ValueId(1)),
                    ty: MirType::Bool,
                    op: MirOp::Const(ConstVal::Bool(true)),
                    fact: None,
                    loc: None,
                }],
                term: MirTerm::Branch {
                    cond: ValueId(1),
                    then_bb: BlockId(1),
                    else_bb: BlockId(2),
                },
            },
            BasicBlock {
                id: BlockId(1),
                insts: vec![MirInst {
                    dest: None,
                    ty: MirType::Unit,
                    op: MirOp::RegionEnter {
                        region: RegionId(1),
                        name: "a".to_string(),
                    },
                    fact: None,
                    loc: None,
                }],
                term: MirTerm::Goto { target: BlockId(2) },
            },
            BasicBlock {
                id: BlockId(2),
                insts: vec![],
                term: MirTerm::Return(Some(ValueId(0))),
            },
        ]);
        let errs3 = verify_mir(&m3).expect_err("must reject mismatched merge region stack");
        assert!(
            errs3
                .iter()
                .any(|e| matches!(e, MirError::RegionBalance { .. })),
            "expected RegionBalance, got {errs3:?}"
        );
    }

    #[test]
    fn rejects_type_mismatch_and_duplicate_ssa_and_bad_param_mode() {
        let mut m = make_simple_func(vec![BasicBlock {
            id: BlockId(0),
            insts: vec![
                MirInst {
                    dest: Some(ValueId(1)),
                    ty: MirType::Bool,
                    op: MirOp::Const(ConstVal::Bool(true)),
                    fact: None,
                    loc: None,
                },
                // Type mismatch: i64 + bool
                MirInst {
                    dest: Some(ValueId(2)),
                    ty: MirType::Int(64),
                    op: MirOp::BinOp {
                        op: MirBinOp::Add,
                        lhs: ValueId(0),
                        rhs: ValueId(1),
                    },
                    fact: None,
                    loc: None,
                },
                // Duplicate SSA def of %1
                MirInst {
                    dest: Some(ValueId(1)),
                    ty: MirType::Int(64),
                    op: MirOp::Const(ConstVal::Int(7)),
                    fact: None,
                    loc: None,
                },
            ],
            term: MirTerm::Return(Some(ValueId(2))),
        }]);
        m.funcs[0].params.push(MirParam {
            id: ValueId(9),
            name: "bad_inout".to_string(),
            ty: MirType::slice(false, MirType::UInt(8)),
            mode: ParamMode::InOut,
            fact: None,
        });
        m.funcs[0].contracts.push(MirContract {
            kind: MirContractKind::Requires,
            target: Some(ValueId(0)),
            fact: Some(IntervalFact::range(10, 5)),
            desc: "inverted".to_string(),
        });

        let errs = verify_mir(&m).expect_err("must reject multiple violations");
        assert!(errs.iter().any(|e| matches!(e, MirError::TypeMismatch { .. })));
        assert!(errs.iter().any(|e| matches!(e, MirError::DuplicateSsaDef { .. })));
        assert!(errs.iter().any(|e| matches!(e, MirError::InvalidParam { .. })));
        assert!(errs.iter().any(|e| matches!(e, MirError::InvalidContract { .. })));
    }

    #[test]
    fn rejects_realtime_with_diff_or_alloc() {
        let mut m = make_simple_func(vec![BasicBlock {
            id: BlockId(0),
            insts: vec![
                MirInst {
                    dest: Some(ValueId(1)),
                    ty: MirType::UInt(64),
                    op: MirOp::Const(ConstVal::UInt(16)),
                    fact: None,
                    loc: None,
                },
                MirInst {
                    dest: Some(ValueId(2)),
                    ty: MirType::Tensor {
                        elem: Box::new(MirType::UInt(8)),
                        rank: 1,
                    },
                    op: MirOp::RegionAlloc {
                        region: None,
                        elem_ty: MirType::UInt(8),
                        count: ValueId(1),
                        init: None,
                    },
                    fact: None,
                    loc: None,
                },
            ],
            term: MirTerm::Return(Some(ValueId(0))),
        }]);
        m.funcs[0].attrs = vec![MirAttr::Realtime, MirAttr::Diff];
        let errs = verify_mir(&m).expect_err("must reject #realtime violations");
        assert!(errs
            .iter()
            .any(|e| matches!(e, MirError::IncompatibleAttrs { .. })));
        assert!(errs
            .iter()
            .any(|e| matches!(e, MirError::EffectViolation { .. })));
    }

    #[test]
    fn rejects_same_block_use_before_def_and_bad_phi_and_imm_store() {
        // Case 1: same-block use before def (%1 used before it is defined)
        let m1 = make_simple_func(vec![BasicBlock {
            id: BlockId(0),
            insts: vec![
                MirInst {
                    dest: Some(ValueId(2)),
                    ty: MirType::Int(64),
                    op: MirOp::BinOp {
                        op: MirBinOp::Add,
                        lhs: ValueId(0),
                        rhs: ValueId(1),
                    },
                    fact: None,
                    loc: None,
                },
                MirInst {
                    dest: Some(ValueId(1)),
                    ty: MirType::Int(64),
                    op: MirOp::Const(ConstVal::Int(1)),
                    fact: None,
                    loc: None,
                },
            ],
            term: MirTerm::Return(Some(ValueId(2))),
        }]);
        let errs1 = verify_mir(&m1).expect_err("must reject use-before-def");
        assert!(errs1.iter().any(|e| matches!(
            e,
            MirError::DominanceViolation {
                value: ValueId(1),
                ..
            }
        )));

        // Case 2: Phi after non-Phi + missing predecessor
        let m2 = make_simple_func(vec![
            BasicBlock {
                id: BlockId(0),
                insts: vec![MirInst {
                    dest: Some(ValueId(1)),
                    ty: MirType::Bool,
                    op: MirOp::Const(ConstVal::Bool(true)),
                    fact: None,
                    loc: None,
                }],
                term: MirTerm::Branch {
                    cond: ValueId(1),
                    then_bb: BlockId(1),
                    else_bb: BlockId(2),
                },
            },
            BasicBlock {
                id: BlockId(1),
                insts: vec![],
                term: MirTerm::Goto { target: BlockId(2) },
            },
            BasicBlock {
                id: BlockId(2),
                insts: vec![
                    MirInst {
                        dest: Some(ValueId(2)),
                        ty: MirType::Int(64),
                        op: MirOp::Const(ConstVal::Int(1)),
                        fact: None,
                        loc: None,
                    },
                    MirInst {
                        dest: Some(ValueId(3)),
                        ty: MirType::Int(64),
                        op: MirOp::Phi(vec![(BlockId(0), ValueId(0))]),
                        fact: None,
                        loc: None,
                    },
                ],
                term: MirTerm::Return(Some(ValueId(3))),
            },
        ]);
        let errs2 = verify_mir(&m2).expect_err("must reject misplaced/incomplete phi");
        assert!(errs2.iter().filter(|e| matches!(e, MirError::InvalidPhi { .. })).count() >= 2);

        // Case 3: Store through immutable pointer + RegionAlloc on inactive region
        let mut m3 = make_simple_func(vec![BasicBlock {
            id: BlockId(0),
            insts: vec![
                MirInst {
                    dest: None,
                    ty: MirType::Unit,
                    op: MirOp::Store {
                        ptr: ValueId(5),
                        value: ValueId(0),
                    },
                    fact: None,
                    loc: None,
                },
                MirInst {
                    dest: Some(ValueId(6)),
                    ty: MirType::UInt(64),
                    op: MirOp::Const(ConstVal::UInt(4)),
                    fact: None,
                    loc: None,
                },
                MirInst {
                    dest: Some(ValueId(7)),
                    ty: MirType::Tensor {
                        elem: Box::new(MirType::UInt(8)),
                        rank: 1,
                    },
                    op: MirOp::RegionAlloc {
                        region: Some(RegionId(7)),
                        elem_ty: MirType::UInt(8),
                        count: ValueId(6),
                        init: None,
                    },
                    fact: None,
                    loc: None,
                },
            ],
            term: MirTerm::Return(Some(ValueId(0))),
        }]);
        m3.funcs[0].params.push(MirParam {
            id: ValueId(5),
            name: "imm_ptr".to_string(),
            ty: MirType::ptr(false, MirType::Int(64)),
            mode: ParamMode::Let,
            fact: None,
        });
        let errs3 = verify_mir(&m3).expect_err("must reject imm store & inactive region");
        assert!(errs3.iter().any(|e| matches!(e, MirError::TypeMismatch { .. })));
        assert!(errs3.iter().any(|e| matches!(e, MirError::RegionBalance { .. })));
    }
}
