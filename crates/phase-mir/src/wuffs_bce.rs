use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::ir::{
    AggregateKind, BlockId, ConstVal, IntervalFact, MirBinOp, MirContractKind, MirFunc, MirInst,
    MirModule, MirOp, MirTerm, MirType, MirUnOp, ValueId,
};
use crate::mem2reg::compute_rpo;
use crate::verify::{verify_mir, MirError};

/// Summary statistics produced by [`run_wuffs_bce`] / [`run_wuffs_bce_func`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BceStats {
    pub total_index_ops: usize,
    pub elided_before: usize,
    pub elided_after: usize,
    pub newly_elided: usize,
    pub remaining_checked: usize,
    pub facts_annotated: usize,
}

impl BceStats {
    fn add_assign(&mut self, other: BceStats) {
        self.total_index_ops += other.total_index_ops;
        self.elided_before += other.elided_before;
        self.elided_after += other.elided_after;
        self.newly_elided += other.newly_elided;
        self.remaining_checked += other.remaining_checked;
        self.facts_annotated += other.facts_annotated;
    }
}

/// Run forward CFG Wuffs interval-fact propagation and fail-closed bounds-check
/// elision over every function in `module`, then verify with [`verify_mir`].
pub fn run_wuffs_bce(module: &mut MirModule) -> Result<BceStats, Vec<MirError>> {
    let structs: BTreeMap<String, Vec<(String, MirType)>> = module
        .structs
        .iter()
        .map(|s| (s.name.clone(), s.fields.clone()))
        .collect();
    let mut total = BceStats::default();
    for func in &mut module.funcs {
        let stats = run_wuffs_bce_func_with_structs(func, &structs);
        total.add_assign(stats);
    }
    verify_mir(module)?;
    Ok(total)
}

/// Forward CFG dataflow Wuffs interval-fact propagation over a single [`MirFunc`].
///
/// Flips `IndexGet`, `IndexSet`, and `IndexAddr` from `checked = true` to
/// `checked = false` ONLY when both `index >= 0` and `index < container_len`
/// are mathematically proven without wraparound/overflow ambiguity.
/// Fail-closed: any unknown bound, possible overflow, truncation cast, or
/// aliasing mutation leaves `checked = true`.
pub fn run_wuffs_bce_func(func: &mut MirFunc) -> BceStats {
    let empty = BTreeMap::new();
    run_wuffs_bce_func_with_structs(func, &empty)
}

fn run_wuffs_bce_func_with_structs(
    func: &mut MirFunc,
    structs: &BTreeMap<String, Vec<(String, MirType)>>,
) -> BceStats {
    let mut stats = BceStats::default();
    if func.blocks.is_empty() {
        return stats;
    }

    // Count index operations before BCE.
    for bb in &func.blocks {
        for inst in &bb.insts {
            if let Some(checked) = index_op_checked(&inst.op) {
                stats.total_index_ops += 1;
                if !checked {
                    stats.elided_before += 1;
                }
            }
        }
    }

    // 1. Build CFG metadata, RPO, predecessors, dominators, value types, and def map.
    let mut block_map: BTreeMap<BlockId, usize> = BTreeMap::new();
    for (idx, bb) in func.blocks.iter().enumerate() {
        block_map.insert(bb.id, idx);
    }
    let entry = func.blocks[0].id;
    let rpo = compute_rpo(entry, func, &block_map);
    let reachable: BTreeSet<BlockId> = rpo.iter().copied().collect();

    let mut preds: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
    for bb in &func.blocks {
        preds.entry(bb.id).or_default();
    }
    for bb in &func.blocks {
        for succ in bb.term.successors() {
            if block_map.contains_key(&succ) {
                let list = preds.entry(succ).or_default();
                if !list.contains(&bb.id) {
                    list.push(bb.id);
                }
            }
        }
    }

    let idom = compute_dominators(&rpo, &preds);

    let mut value_types: BTreeMap<ValueId, MirType> = BTreeMap::new();
    let mut def_inst_loc: BTreeMap<ValueId, (BlockId, usize)> = BTreeMap::new();
    for p in &func.params {
        value_types.insert(p.id, p.ty.clone());
    }
    for bb in &func.blocks {
        for (idx, inst) in bb.insts.iter().enumerate() {
            if let Some(d) = inst.dest {
                value_types.insert(d, inst.ty.clone());
                def_inst_loc.insert(d, (bb.id, idx));
            }
        }
    }

    // 2. Collect sound container length facts (constant array lengths, RegionAlloc counts,
    //    subslice lengths, struct MakeAggregate container fields, FieldGet("len"), and
    //    single-store non-escaping slots).
    let containers = analyze_containers(func, &value_types, structs);

    // 3. Forward CFG dataflow with branch-edge refinement and loop widening.
    let mut entry_state = BceState::reachable_empty();
    for p in &func.params {
        if let Some(tb) = type_bounds(&p.ty) {
            let fact = match p.fact {
                Some(pf) if pf.is_valid() => tb.intersect(pf),
                _ => tb,
            };
            if fact.is_valid() {
                entry_state.intervals.insert(p.id, fact);
            } else {
                entry_state.intervals.insert(p.id, tb);
            }
        }
    }
    for c in &func.contracts {
        if c.kind == MirContractKind::Requires {
            if let (Some(pid), Some(cf)) = (c.target, c.fact) {
                if cf.is_valid() && value_types.get(&pid).is_some_and(MirType::is_int) {
                    entry_state.tighten_interval(pid, cf);
                }
            }
        }
    }

    let mut in_states: BTreeMap<BlockId, BceState> = BTreeMap::new();
    let mut after_phi_states: BTreeMap<BlockId, BceState> = BTreeMap::new();
    let mut edge_states: BTreeMap<(BlockId, BlockId), BceState> = BTreeMap::new();
    let mut visits: BTreeMap<BlockId, usize> = BTreeMap::new();
    for &b in &rpo {
        in_states.insert(b, BceState::bottom());
        after_phi_states.insert(b, BceState::bottom());
        visits.insert(b, 0);
    }

    let mut const_ints: BTreeMap<ValueId, i128> = BTreeMap::new();
    for bb in &func.blocks {
        for inst in &bb.insts {
            if let Some(d) = inst.dest {
                match inst.op {
                    MirOp::Const(ConstVal::Int(v)) => {
                        const_ints.insert(d, v);
                    }
                    MirOp::Const(ConstVal::UInt(v)) if v <= i128::MAX as u128 => {
                        const_ints.insert(d, v as i128);
                    }
                    _ => {}
                }
            }
        }
    }

    let ctx = AnalysisCtx {
        func,
        block_map: &block_map,
        preds: &preds,
        idom: &idom,
        value_types: &value_types,
        def_inst_loc: &def_inst_loc,
        const_ints: &const_ints,
        containers: &containers,
        structs,
    };

    const MAX_WORKLIST_STEPS: usize = 4096;
    let mut worklist: VecDeque<BlockId> = VecDeque::new();
    let mut in_queue: BTreeSet<BlockId> = BTreeSet::new();
    worklist.push_back(entry);
    in_queue.insert(entry);

    let mut steps = 0usize;
    let mut converged = true;
    while let Some(bb_id) = worklist.pop_front() {
        in_queue.remove(&bb_id);
        steps += 1;
        if steps > MAX_WORKLIST_STEPS {
            // Fail-closed convergence guard: if the worklist does not reach a true
            // fixpoint, do NOT elide any bounds checks in this function.
            converged = false;
            break;
        }

        let visit_count = *visits.get(&bb_id).unwrap_or(&0);
        let is_merge = preds
            .get(&bb_id)
            .is_some_and(|ps| ps.iter().filter(|p| reachable.contains(p)).count() >= 2);
        let widen = visit_count >= 2 && is_merge;
        let new_in = if bb_id == entry {
            entry_state.clone()
        } else {
            let incoming: Vec<&BceState> = preds
                .get(&bb_id)
                .map(|ps| {
                    ps.iter()
                        .filter(|p| reachable.contains(p))
                        .filter_map(|p| edge_states.get(&(*p, bb_id)))
                        .filter(|st| st.reachable)
                        .collect()
                })
                .unwrap_or_default();
            if incoming.is_empty() {
                BceState::bottom()
            } else {
                let joined = join_states(&incoming);
                if widen && in_states[&bb_id].reachable {
                    widen_state(&in_states[&bb_id], &joined, &value_types)
                } else {
                    joined
                }
            }
        };

        let prev_after_phi = after_phi_states[&bb_id].clone();
        in_states.insert(bb_id, new_in.clone());
        visits.insert(bb_id, visit_count + 1);

        if !new_in.reachable {
            after_phi_states.insert(bb_id, new_in);
            continue;
        }

        let mut state = new_in;
        let bb = &func.blocks[block_map[&bb_id]];

        // Step Phi instructions first (widening against `prev_after_phi` so loop
        // induction Phis properly widen to type bounds on visit >= 2).
        let mut first_non_phi = 0usize;
        for (iidx, inst) in bb.insts.iter().enumerate() {
            if let MirOp::Phi(entries) = &inst.op {
                if let Some(dest) = inst.dest {
                    step_phi(
                        dest,
                        &inst.ty,
                        entries,
                        bb_id,
                        &edge_states,
                        &prev_after_phi,
                        widen,
                        &mut state,
                        &ctx,
                    );
                }
                first_non_phi = iidx + 1;
            } else {
                break;
            }
        }

        if visit_count > 0 && state == prev_after_phi {
            continue;
        }
        after_phi_states.insert(bb_id, state.clone());

        for inst in &bb.insts[first_non_phi..] {
            step_inst(inst, &mut state, &ctx);
            if !state.reachable {
                break;
            }
        }

        if !state.reachable {
            continue;
        }

        // Compute outgoing edge states with branch-condition refinement.
        let out_edges = compute_outgoing_edges(&bb.term, &state, &ctx);
        for (succ, edge_st) in out_edges {
            if !reachable.contains(&succ) {
                continue;
            }
            let changed = edge_states
                .get(&(bb_id, succ))
                .is_none_or(|prev| prev != &edge_st);
            if changed {
                edge_states.insert((bb_id, succ), edge_st);
                if in_queue.insert(succ) {
                    worklist.push_back(succ);
                }
            }
        }
    }

    if !converged {
        stats.elided_after = stats.elided_before;
        stats.remaining_checked = stats.total_index_ops.saturating_sub(stats.elided_after);
        return stats;
    }

    // 3b. Bounded synchronous Cousot-Cousot narrowing (2 sweeps without widening):
    //     Since the converged state `X_0` is a post-fixpoint (`F(X_0) <= X_0`) and the
    //     abstract transfer `F` is monotone, `X_{k+1} = F(X_k)` remains a sound
    //     over-approximation while recovering tight bounds (e.g. modulo ring-buffer
    //     loops `ptr = (ptr + 1) % N` where widening overshot to `u64::MAX`).
    const NARROWING_SWEEPS: usize = 4;
    for _ in 0..NARROWING_SWEEPS {
        let prev_edge_states = edge_states.clone();
        let mut next_edge_states: BTreeMap<(BlockId, BlockId), BceState> = BTreeMap::new();
        let mut next_after_phi: BTreeMap<BlockId, BceState> = BTreeMap::new();

        for &bb_id in &rpo {
            let new_in = if bb_id == entry {
                entry_state.clone()
            } else {
                let incoming: Vec<&BceState> = preds
                    .get(&bb_id)
                    .map(|ps| {
                        ps.iter()
                            .filter(|p| reachable.contains(p))
                            .filter_map(|p| prev_edge_states.get(&(*p, bb_id)))
                            .filter(|st| st.reachable)
                            .collect()
                    })
                    .unwrap_or_default();
                if incoming.is_empty() {
                    BceState::bottom()
                } else {
                    join_states(&incoming)
                }
            };

            if !new_in.reachable {
                next_after_phi.insert(bb_id, new_in);
                continue;
            }

            let mut state = new_in;
            let bb = &func.blocks[block_map[&bb_id]];
            let dummy_prev = BceState::bottom();
            let mut first_non_phi = 0usize;
            for (iidx, inst) in bb.insts.iter().enumerate() {
                if let MirOp::Phi(entries) = &inst.op {
                    if let Some(dest) = inst.dest {
                        step_phi(
                            dest,
                            &inst.ty,
                            entries,
                            bb_id,
                            &prev_edge_states,
                            &dummy_prev,
                            false,
                            &mut state,
                            &ctx,
                        );
                    }
                    first_non_phi = iidx + 1;
                } else {
                    break;
                }
            }
            next_after_phi.insert(bb_id, state.clone());

            for inst in &bb.insts[first_non_phi..] {
                step_inst(inst, &mut state, &ctx);
                if !state.reachable {
                    break;
                }
            }
            if !state.reachable {
                continue;
            }
            for (succ, edge_st) in compute_outgoing_edges(&bb.term, &state, &ctx) {
                if reachable.contains(&succ) {
                    next_edge_states.insert((bb_id, succ), edge_st);
                }
            }
        }

        if next_after_phi == after_phi_states && next_edge_states == edge_states {
            break;
        }
        after_phi_states = next_after_phi;
        edge_states = next_edge_states;
    }

    // 4. Final read-only pass over reachable blocks using converged `after_phi_states`
    //    to decide which index checks are provably in-bounds and which integer defs gain
    //    tighter facts.
    let mut elide_sites: Vec<(usize, usize)> = Vec::new();
    let mut fact_updates: Vec<(usize, usize, IntervalFact)> = Vec::new();

    for &bb_id in &rpo {
        let Some(init_state) = after_phi_states.get(&bb_id) else {
            continue;
        };
        if !init_state.reachable {
            continue;
        }
        let bidx = block_map[&bb_id];
        let bb = &func.blocks[bidx];
        let mut state = init_state.clone();

        for (iidx, inst) in bb.insts.iter().enumerate() {
            if matches!(inst.op, MirOp::Phi(_)) {
                continue;
            }

            // Check index bounds BEFORE stepping instruction (using pre-instruction state).
            match &inst.op {
                MirOp::IndexGet {
                    base,
                    index,
                    checked: true,
                }
                | MirOp::IndexSet {
                    base,
                    index,
                    checked: true,
                    ..
                }
                | MirOp::IndexAddr {
                    base,
                    index,
                    checked: true,
                } => {
                    if is_provably_in_bounds(*base, *index, &state, &ctx) {
                        elide_sites.push((bidx, iidx));
                    }
                }
                _ => {}
            }

            step_inst(inst, &mut state, &ctx);

            // Optionally record tightened definition-site interval fact on integer ops
            // (never on Phi, and only when strictly tighter than type bounds and valid).
            if let Some(dest) = inst.dest {
                if inst.ty.is_int() && !matches!(inst.op, MirOp::Const(_)) {
                    if let Some(derived) = state.intervals.get(&dest).copied() {
                        if derived.is_valid() && is_meaningful_fact(derived, &inst.ty) {
                            let should_update = match inst.fact {
                                None => true,
                                Some(old) => is_strictly_tighter(derived, old),
                            };
                            if should_update {
                                let merged = match inst.fact {
                                    Some(old) if old.is_valid() => old.intersect(derived),
                                    _ => derived,
                                };
                                if merged.is_valid() {
                                    fact_updates.push((bidx, iidx, merged));
                                }
                            }
                        }
                    }
                }
            }

            if !state.reachable {
                break;
            }
        }
    }

    // 5. Apply mutations cleanly.
    for (bidx, iidx) in elide_sites {
        match &mut func.blocks[bidx].insts[iidx].op {
            MirOp::IndexGet { checked, .. }
            | MirOp::IndexSet { checked, .. }
            | MirOp::IndexAddr { checked, .. } => {
                if *checked {
                    *checked = false;
                    stats.newly_elided += 1;
                }
            }
            _ => {}
        }
    }
    for (bidx, iidx, fact) in fact_updates {
        func.blocks[bidx].insts[iidx].fact = Some(fact);
        stats.facts_annotated += 1;
    }

    stats.elided_after = stats.elided_before + stats.newly_elided;
    stats.remaining_checked = stats.total_index_ops.saturating_sub(stats.elided_after);
    stats
}

struct AnalysisCtx<'a> {
    func: &'a MirFunc,
    block_map: &'a BTreeMap<BlockId, usize>,
    preds: &'a BTreeMap<BlockId, Vec<BlockId>>,
    idom: &'a BTreeMap<BlockId, BlockId>,
    value_types: &'a BTreeMap<ValueId, MirType>,
    def_inst_loc: &'a BTreeMap<ValueId, (BlockId, usize)>,
    const_ints: &'a BTreeMap<ValueId, i128>,
    containers: &'a ContainerLengths,
    structs: &'a BTreeMap<String, Vec<(String, MirType)>>,
}

impl<'a> AnalysisCtx<'a> {
    fn def_inst(&self, v: ValueId) -> Option<&'a MirInst> {
        let &(bb_id, idx) = self.def_inst_loc.get(&v)?;
        let &bidx = self.block_map.get(&bb_id)?;
        self.func.blocks[bidx].insts.get(idx)
    }

    fn dominates(&self, dom: BlockId, node: BlockId) -> bool {
        if dom == node {
            return true;
        }
        let mut cur = node;
        while let Some(&parent) = self.idom.get(&cur) {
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
}

#[derive(Debug, Default)]
struct ContainerLengths {
    /// Compile-time constant lengths (from `[T; N]` or `* [T; N]`).
    const_len: BTreeMap<ValueId, u64>,
    /// Container value -> SSA values known to equal `container.len`.
    len_vals: BTreeMap<ValueId, BTreeSet<ValueId>>,
    /// Non-escaping local scalar `SlotAlloc`s (stores to these cannot alias struct pointers).
    local_scalar_slots: BTreeSet<ValueId>,
    /// Immutable container field lengths on non-escaping local struct slots: `(slot, field) -> init_elem`.
    immutable_struct_field_init: BTreeMap<(ValueId, String), ValueId>,
}

fn analyze_containers(
    func: &MirFunc,
    value_types: &BTreeMap<ValueId, MirType>,
    structs: &BTreeMap<String, Vec<(String, MirType)>>,
) -> ContainerLengths {
    let mut cl = ContainerLengths::default();

    // 1. Static constant lengths from Array types (values and pointers to arrays).
    for (&vid, ty) in value_types {
        if let Some(n) = array_const_len(ty) {
            cl.const_len.insert(vid, n);
        }
    }

    // Track exact zero constants so `subslice(base, 0, end)` knows `len == end`.
    let mut zero_consts: BTreeSet<ValueId> = BTreeSet::new();
    // Track MakeAggregate(Struct) initializers for field-level length propagation.
    let mut struct_agg_fields: BTreeMap<(ValueId, String), ValueId> = BTreeMap::new();
    for bb in &func.blocks {
        for inst in &bb.insts {
            let Some(d) = inst.dest else { continue };
            match &inst.op {
                MirOp::Const(ConstVal::Int(0)) | MirOp::Const(ConstVal::UInt(0)) => {
                    zero_consts.insert(d);
                }
                MirOp::MakeAggregate {
                    kind: AggregateKind::Struct(sname),
                    elems,
                } => {
                    if let Some(fdefs) = structs.get(sname) {
                        for ((fname, _), &eval) in fdefs.iter().zip(elems.iter()) {
                            struct_agg_fields.insert((d, fname.clone()), eval);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // 2. Identify single-store non-escaping Tensor/Slice/Array slots, local scalar slots,
    //    and non-escaping local Struct slots whose container fields are never reassigned.
    let mut slot_store_vals: BTreeMap<ValueId, Vec<ValueId>> = BTreeMap::new();
    let mut slot_escaped: BTreeSet<ValueId> = BTreeSet::new();
    let mut scalar_slot_candidates: BTreeSet<ValueId> = BTreeSet::new();
    let mut scalar_slot_escaped: BTreeSet<ValueId> = BTreeSet::new();
    let mut struct_slot_stores: BTreeMap<ValueId, Vec<ValueId>> = BTreeMap::new();
    let mut struct_slot_escaped: BTreeSet<ValueId> = BTreeSet::new();
    let mut field_addr_origin: BTreeMap<ValueId, (ValueId, String)> = BTreeMap::new();
    let mut mutated_struct_fields: BTreeSet<(ValueId, String)> = BTreeSet::new();

    for bb in &func.blocks {
        for inst in &bb.insts {
            if let (Some(d), MirOp::SlotAlloc { elem_ty }) = (inst.dest, &inst.op) {
                if matches!(
                    elem_ty,
                    MirType::Tensor { .. } | MirType::Slice { .. } | MirType::Array { .. }
                ) {
                    slot_store_vals.entry(d).or_default();
                } else if elem_ty.is_scalar() && !matches!(elem_ty, MirType::Ptr { .. }) {
                    scalar_slot_candidates.insert(d);
                } else if matches!(elem_ty, MirType::Struct(_)) {
                    struct_slot_stores.entry(d).or_default();
                }
            }
        }
    }
    for bb in &func.blocks {
        for inst in &bb.insts {
            if let (Some(d), MirOp::FieldAddr { base, field }) = (inst.dest, &inst.op) {
                if struct_slot_stores.contains_key(base) {
                    field_addr_origin.insert(d, (*base, field.clone()));
                }
            }
        }
    }
    for bb in &func.blocks {
        for inst in &bb.insts {
            match &inst.op {
                MirOp::Store { ptr, value } => {
                    if let Some(stores) = slot_store_vals.get_mut(ptr) {
                        stores.push(*value);
                    }
                    if slot_store_vals.contains_key(value) {
                        slot_escaped.insert(*value);
                    }
                    if scalar_slot_candidates.contains(value) {
                        scalar_slot_escaped.insert(*value);
                    }
                    if let Some(stores) = struct_slot_stores.get_mut(ptr) {
                        stores.push(*value);
                    }
                    if struct_slot_stores.contains_key(value) {
                        struct_slot_escaped.insert(*value);
                    }
                    if let Some(key) = field_addr_origin.get(ptr) {
                        mutated_struct_fields.insert(key.clone());
                    }
                    if let Some(key) = field_addr_origin.get(value) {
                        mutated_struct_fields.insert(key.clone());
                    }
                }
                MirOp::Load { ptr } => {
                    let _ = ptr;
                }
                MirOp::IndexGet { index, .. } => {
                    if slot_store_vals.contains_key(index) {
                        slot_escaped.insert(*index);
                    }
                    if scalar_slot_candidates.contains(index) {
                        scalar_slot_escaped.insert(*index);
                    }
                    if struct_slot_stores.contains_key(index) {
                        struct_slot_escaped.insert(*index);
                    }
                    if let Some(key) = field_addr_origin.get(index) {
                        mutated_struct_fields.insert(key.clone());
                    }
                }
                MirOp::IndexSet { index, value, .. } => {
                    if slot_store_vals.contains_key(index) {
                        slot_escaped.insert(*index);
                    }
                    if slot_store_vals.contains_key(value) {
                        slot_escaped.insert(*value);
                    }
                    if scalar_slot_candidates.contains(index) {
                        scalar_slot_escaped.insert(*index);
                    }
                    if scalar_slot_candidates.contains(value) {
                        scalar_slot_escaped.insert(*value);
                    }
                    if struct_slot_stores.contains_key(index) {
                        struct_slot_escaped.insert(*index);
                    }
                    if struct_slot_stores.contains_key(value) {
                        struct_slot_escaped.insert(*value);
                    }
                    if let Some(key) = field_addr_origin.get(index) {
                        mutated_struct_fields.insert(key.clone());
                    }
                    if let Some(key) = field_addr_origin.get(value) {
                        mutated_struct_fields.insert(key.clone());
                    }
                }
                MirOp::SliceView { .. } => {}
                MirOp::FieldGet { .. } => {}
                MirOp::FieldAddr { .. } => {}
                // Ends the slot, or annotates it, and says nothing about what was in it before.
                MirOp::Drop { .. } | MirOp::Mark { .. } => {}
                other => {
                    for u in other.uses() {
                        if slot_store_vals.contains_key(&u) {
                            slot_escaped.insert(u);
                        }
                        if scalar_slot_candidates.contains(&u) {
                            scalar_slot_escaped.insert(u);
                        }
                        if struct_slot_stores.contains_key(&u) {
                            struct_slot_escaped.insert(u);
                        }
                        if let Some(key) = field_addr_origin.get(&u) {
                            mutated_struct_fields.insert(key.clone());
                        }
                    }
                }
            }
        }
        for u in bb.term.uses() {
            if slot_store_vals.contains_key(&u) {
                slot_escaped.insert(u);
            }
            if scalar_slot_candidates.contains(&u) {
                scalar_slot_escaped.insert(u);
            }
            if struct_slot_stores.contains_key(&u) {
                struct_slot_escaped.insert(u);
            }
            if let Some(key) = field_addr_origin.get(&u) {
                mutated_struct_fields.insert(key.clone());
            }
        }
    }

    for slot in scalar_slot_candidates {
        if !scalar_slot_escaped.contains(&slot) {
            cl.local_scalar_slots.insert(slot);
        }
    }

    let mut immutable_slot_init: BTreeMap<ValueId, ValueId> = BTreeMap::new();
    for (slot, stores) in &slot_store_vals {
        if !slot_escaped.contains(slot) && stores.len() == 1 {
            immutable_slot_init.insert(*slot, stores[0]);
        }
    }

    for (slot, stores) in &struct_slot_stores {
        if !struct_slot_escaped.contains(slot) && stores.len() == 1 {
            let init_agg = stores[0];
            for ((agg_v, fname), &field_init) in &struct_agg_fields {
                if *agg_v == init_agg && !mutated_struct_fields.contains(&(*slot, fname.clone())) {
                    cl.immutable_struct_field_init
                        .insert((*slot, fname.clone()), field_init);
                }
            }
        }
    }

    // 3. Collect RegionAlloc lengths, subslice lengths, MakeAggregate struct container fields,
    //    FieldGet("len"), SliceView, Copy, and single-store loads.
    for _ in 0..6 {
        let mut changed = false;
        for bb in &func.blocks {
            for inst in &bb.insts {
                let Some(dest) = inst.dest else { continue };
                match &inst.op {
                    MirOp::RegionAlloc { count, .. } => {
                        if cl.len_vals.entry(dest).or_default().insert(*count) {
                            changed = true;
                        }
                    }
                    MirOp::Intrinsic { name, args }
                        if (name == "subslice" || name == "subslice_mut") && args.len() == 3 =>
                    {
                        if zero_consts.contains(&args[1])
                            && cl.len_vals.entry(dest).or_default().insert(args[2])
                        {
                            changed = true;
                        }
                    }
                    MirOp::FieldGet { base, field } if field == "len" => {
                        let base_is_safe = match value_types.get(base) {
                            Some(
                                MirType::Slice { .. }
                                | MirType::Tensor { .. }
                                | MirType::Array { .. }
                                | MirType::Str,
                            ) => true,
                            Some(MirType::Ptr { is_mut: false, .. }) => true,
                            Some(MirType::Ptr { is_mut: true, .. }) => {
                                immutable_slot_init.contains_key(base)
                                    || field_addr_origin
                                        .get(base)
                                        .is_some_and(|k| cl.immutable_struct_field_init.contains_key(k))
                            }
                            _ => false,
                        };
                        if base_is_safe && cl.len_vals.entry(*base).or_default().insert(dest) {
                            changed = true;
                        }
                    }
                    MirOp::FieldGet { base, field } => {
                        // Propagate container lengths from immutable MakeAggregate(Struct) or
                        // non-mutated local struct slot fields.
                        let src_val = struct_agg_fields
                            .get(&(*base, field.clone()))
                            .copied()
                            .or_else(|| {
                                cl.immutable_struct_field_init
                                    .get(&(*base, field.clone()))
                                    .copied()
                            });
                        if let Some(sv) = src_val {
                            if let Some(&n) = cl.const_len.get(&sv) {
                                if cl.const_len.insert(dest, n) != Some(n) {
                                    changed = true;
                                }
                            }
                            if let Some(lv) = cl.len_vals.get(&sv).cloned() {
                                let dst_set = cl.len_vals.entry(dest).or_default();
                                for v in lv {
                                    if dst_set.insert(v) {
                                        changed = true;
                                    }
                                }
                            }
                        }
                    }
                    MirOp::FieldAddr { base, field } => {
                        if let Some(&sv) =
                            cl.immutable_struct_field_init.get(&(*base, field.clone()))
                        {
                            if let Some(&n) = cl.const_len.get(&sv) {
                                if cl.const_len.insert(dest, n) != Some(n) {
                                    changed = true;
                                }
                            }
                            if let Some(lv) = cl.len_vals.get(&sv).cloned() {
                                let dst_set = cl.len_vals.entry(dest).or_default();
                                for v in lv {
                                    if dst_set.insert(v) {
                                        changed = true;
                                    }
                                }
                            }
                        }
                    }
                    MirOp::SliceView { base, .. }
                    | MirOp::Copy(base)
                    | MirOp::Cast { value: base, .. } => {
                        let propagates = matches!(
                            &inst.op,
                            MirOp::SliceView { .. } | MirOp::Copy(_)
                        ) || matches!(
                            (&inst.ty, value_types.get(base)),
                            (MirType::Slice { .. }, Some(MirType::Slice { .. }))
                        );
                        if propagates {
                            if let Some(&n) = cl.const_len.get(base) {
                                if cl.const_len.insert(dest, n) != Some(n) {
                                    changed = true;
                                }
                            }
                            if let Some(lv) = cl.len_vals.get(base).cloned() {
                                let dst_set = cl.len_vals.entry(dest).or_default();
                                for v in lv {
                                    if dst_set.insert(v) {
                                        changed = true;
                                    }
                                }
                            }
                            if let Some(lv) = cl.len_vals.get(&dest).cloned() {
                                let base_set = cl.len_vals.entry(*base).or_default();
                                for v in lv {
                                    if base_set.insert(v) {
                                        changed = true;
                                    }
                                }
                            }
                        }
                    }
                    MirOp::Load { ptr } => {
                        let init_val_opt = immutable_slot_init.get(ptr).copied().or_else(|| {
                            field_addr_origin
                                .get(ptr)
                                .and_then(|k| cl.immutable_struct_field_init.get(k).copied())
                        });
                        if let Some(init_val) = init_val_opt {
                            if let Some(&n) = cl.const_len.get(&init_val) {
                                if cl.const_len.insert(dest, n) != Some(n) {
                                    changed = true;
                                }
                            }
                            if let Some(lv) = cl.len_vals.get(&init_val).cloned() {
                                let dst_set = cl.len_vals.entry(dest).or_default();
                                for v in lv {
                                    if dst_set.insert(v) {
                                        changed = true;
                                    }
                                }
                            }
                            if let Some(lv) = cl.len_vals.get(&dest).cloned() {
                                let slot_set = cl.len_vals.entry(*ptr).or_default();
                                for v in lv {
                                    if slot_set.insert(v) {
                                        changed = true;
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        // Mirror single-store slot init <-> slot itself.
        for (&slot, &init_val) in &immutable_slot_init {
            if let Some(&n) = cl.const_len.get(&init_val) {
                if cl.const_len.insert(slot, n) != Some(n) {
                    changed = true;
                }
            }
            if let Some(lv) = cl.len_vals.get(&init_val).cloned() {
                let slot_set = cl.len_vals.entry(slot).or_default();
                for v in lv {
                    if slot_set.insert(v) {
                        changed = true;
                    }
                }
            }
            if let Some(lv) = cl.len_vals.get(&slot).cloned() {
                let init_set = cl.len_vals.entry(init_val).or_default();
                for v in lv {
                    if init_set.insert(v) {
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    cl
}

fn array_const_len(ty: &MirType) -> Option<u64> {
    match ty {
        MirType::Array { len, .. } => Some(*len),
        MirType::Ptr { elem, .. } => match elem.as_ref() {
            MirType::Array { len, .. } => Some(*len),
            _ => None,
        },
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DiffRhs {
    Const(i128),
    Var(ValueId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BceState {
    reachable: bool,
    intervals: BTreeMap<ValueId, IntervalFact>,
    strict_lt: BTreeMap<ValueId, BTreeSet<ValueId>>,
    le_rel: BTreeMap<ValueId, BTreeSet<ValueId>>,
    /// Exact non-underflowing subtraction `v == target - rhs` (with `target >= rhs >= 0`).
    diff_rel: BTreeMap<ValueId, (ValueId, DiffRhs)>,
    /// Exact non-negative integer division `v == num / den` (with `num >= 0, den >= 1`).
    div_rel: BTreeMap<ValueId, (ValueId, ValueId)>,
    /// Exact overflow-free product `v == a * b` (with `a >= 0, b >= 0, a*b <= T::MAX`).
    mul_rel: BTreeMap<ValueId, (ValueId, ValueId)>,
    /// Path-sensitive canonical field value for `(base, field)`. Cleared for pointer bases
    /// on any aliasing `Store` or `Call` to guarantee 100% fail-closed soundness.
    field_vals: BTreeMap<(ValueId, String), ValueId>,
    /// Dynamic container length links derived along a path (e.g., from repeated struct fields).
    dyn_len_vals: BTreeMap<ValueId, BTreeSet<ValueId>>,
}

impl BceState {
    fn bottom() -> Self {
        Self {
            reachable: false,
            intervals: BTreeMap::new(),
            strict_lt: BTreeMap::new(),
            le_rel: BTreeMap::new(),
            diff_rel: BTreeMap::new(),
            div_rel: BTreeMap::new(),
            mul_rel: BTreeMap::new(),
            field_vals: BTreeMap::new(),
            dyn_len_vals: BTreeMap::new(),
        }
    }

    fn reachable_empty() -> Self {
        Self {
            reachable: true,
            intervals: BTreeMap::new(),
            strict_lt: BTreeMap::new(),
            le_rel: BTreeMap::new(),
            diff_rel: BTreeMap::new(),
            div_rel: BTreeMap::new(),
            mul_rel: BTreeMap::new(),
            field_vals: BTreeMap::new(),
            dyn_len_vals: BTreeMap::new(),
        }
    }

    fn invalidate_ptr_fields(&mut self, value_types: &BTreeMap<ValueId, MirType>) {
        self.field_vals.retain(|(base, _), _| {
            matches!(
                value_types.get(base),
                Some(MirType::Struct(_) | MirType::Tuple(_))
            )
        });
    }

    fn interval_of(&self, v: ValueId, value_types: &BTreeMap<ValueId, MirType>) -> IntervalFact {
        if let Some(&f) = self.intervals.get(&v) {
            return f;
        }
        value_types
            .get(&v)
            .and_then(type_bounds)
            .unwrap_or_else(IntervalFact::unbounded)
    }

    fn interval_of_ctx(&self, v: ValueId, ctx: &AnalysisCtx<'_>) -> IntervalFact {
        if let Some(&f) = self.intervals.get(&v) {
            return f;
        }
        if let Some(&c) = ctx.const_ints.get(&v) {
            return IntervalFact::exact(c);
        }
        ctx.value_types
            .get(&v)
            .and_then(type_bounds)
            .unwrap_or_else(IntervalFact::unbounded)
    }

    fn collect_strict_upper_bounds(&self, a: ValueId) -> BTreeSet<ValueId> {
        let mut out = BTreeSet::new();
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert((a, false));
        queue.push_back((a, false));
        while let Some((cur, strict)) = queue.pop_front() {
            if let Some(lt_nexts) = self.strict_lt.get(&cur) {
                for &n in lt_nexts {
                    out.insert(n);
                    if visited.insert((n, true)) {
                        queue.push_back((n, true));
                    }
                }
            }
            if let Some(le_nexts) = self.le_rel.get(&cur) {
                for &n in le_nexts {
                    if strict {
                        out.insert(n);
                    }
                    if visited.insert((n, strict)) {
                        queue.push_back((n, strict));
                    }
                }
            }
        }
        out
    }

    fn tighten_interval(&mut self, v: ValueId, fact: IntervalFact) {
        if !self.reachable {
            return;
        }
        let next = match self.intervals.get(&v) {
            Some(&prev) => prev.intersect(fact),
            None => fact,
        };
        if !next.is_valid() {
            self.reachable = false;
        } else {
            self.intervals.insert(v, next);
        }
    }

    fn add_le(&mut self, a: ValueId, b: ValueId) {
        if a != b {
            self.le_rel.entry(a).or_default().insert(b);
        }
    }

    fn add_lt(&mut self, a: ValueId, b: ValueId) {
        if a == b {
            self.reachable = false;
            return;
        }
        self.strict_lt.entry(a).or_default().insert(b);
        self.le_rel.entry(a).or_default().insert(b);
    }

    fn proves_le(&self, a: ValueId, b: ValueId) -> bool {
        if a == b {
            return true;
        }
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(a);
        queue.push_back(a);
        while let Some(cur) = queue.pop_front() {
            if let Some(nexts) = self.le_rel.get(&cur) {
                for &n in nexts {
                    if n == b {
                        return true;
                    }
                    if visited.insert(n) {
                        queue.push_back(n);
                    }
                }
            }
        }
        false
    }

    fn proves_lt(&self, a: ValueId, b: ValueId, value_types: &BTreeMap<ValueId, MirType>) -> bool {
        if a == b {
            return false;
        }
        // Check concrete interval separation first.
        let fa = self.interval_of(a, value_types);
        let fb = self.interval_of(b, value_types);
        if let (Some(a_hi), Some(b_lo)) = (fa.max, fb.min) {
            if a_hi < b_lo {
                return true;
            }
        }

        // BFS over (node, seen_strict_edge) looking for (b, true).
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert((a, false));
        queue.push_back((a, false));
        while let Some((cur, strict)) = queue.pop_front() {
            if let Some(lt_nexts) = self.strict_lt.get(&cur) {
                for &n in lt_nexts {
                    if n == b {
                        return true;
                    }
                    if visited.insert((n, true)) {
                        queue.push_back((n, true));
                    }
                }
            }
            if let Some(le_nexts) = self.le_rel.get(&cur) {
                for &n in le_nexts {
                    if strict && n == b {
                        return true;
                    }
                    if visited.insert((n, strict)) {
                        queue.push_back((n, strict));
                    }
                }
            }
        }
        false
    }
}

fn join_states(states: &[&BceState]) -> BceState {
    debug_assert!(!states.is_empty());
    let first = states[0];
    let mut out = BceState::reachable_empty();

    // Intervals: hull over keys present in ALL incoming reachable states.
    for (&v, &f0) in &first.intervals {
        let mut acc = f0;
        let mut all_have = true;
        for st in &states[1..] {
            match st.intervals.get(&v) {
                Some(&f) => acc = interval_join(acc, f),
                None => {
                    all_have = false;
                    break;
                }
            }
        }
        if all_have {
            out.intervals.insert(v, acc);
        }
    }

    // Symbolic relations: strict intersection across all incoming reachable states.
    for (&k, s0) in &first.strict_lt {
        let mut inter: BTreeSet<ValueId> = s0.clone();
        for st in &states[1..] {
            match st.strict_lt.get(&k) {
                Some(sk) => inter.retain(|x| sk.contains(x)),
                None => {
                    inter.clear();
                    break;
                }
            }
        }
        if !inter.is_empty() {
            out.strict_lt.insert(k, inter);
        }
    }
    for (&k, s0) in &first.le_rel {
        let mut inter: BTreeSet<ValueId> = s0.clone();
        for st in &states[1..] {
            match st.le_rel.get(&k) {
                Some(sk) => inter.retain(|x| sk.contains(x)),
                None => {
                    inter.clear();
                    break;
                }
            }
        }
        if !inter.is_empty() {
            out.le_rel.insert(k, inter);
        }
    }
    for (&k, &v0) in &first.diff_rel {
        if states[1..].iter().all(|st| st.diff_rel.get(&k) == Some(&v0)) {
            out.diff_rel.insert(k, v0);
        }
    }
    for (&k, &v0) in &first.div_rel {
        if states[1..].iter().all(|st| st.div_rel.get(&k) == Some(&v0)) {
            out.div_rel.insert(k, v0);
        }
    }
    for (&k, &v0) in &first.mul_rel {
        if states[1..].iter().all(|st| st.mul_rel.get(&k) == Some(&v0)) {
            out.mul_rel.insert(k, v0);
        }
    }
    for (k, &v0) in &first.field_vals {
        if states[1..]
            .iter()
            .all(|st| st.field_vals.get(k) == Some(&v0))
        {
            out.field_vals.insert(k.clone(), v0);
        }
    }
    for (&k, s0) in &first.dyn_len_vals {
        let mut inter: BTreeSet<ValueId> = s0.clone();
        for st in &states[1..] {
            match st.dyn_len_vals.get(&k) {
                Some(sk) => inter.retain(|x| sk.contains(x)),
                None => {
                    inter.clear();
                    break;
                }
            }
        }
        if !inter.is_empty() {
            out.dyn_len_vals.insert(k, inter);
        }
    }

    out
}

fn widen_state(
    old: &BceState,
    new: &BceState,
    value_types: &BTreeMap<ValueId, MirType>,
) -> BceState {
    let mut out = new.clone();
    for (&v, &new_f) in &new.intervals {
        if let Some(&old_f) = old.intervals.get(&v) {
            let tb = value_types
                .get(&v)
                .and_then(type_bounds)
                .unwrap_or_else(IntervalFact::unbounded);
            let widened = widen_interval(old_f, new_f, tb);
            out.intervals.insert(v, widened);
        }
    }
    out
}

fn widen_interval(old: IntervalFact, new: IntervalFact, type_b: IntervalFact) -> IntervalFact {
    let min = match (old.min, new.min) {
        (Some(o), Some(n)) if n < o => type_b.min,
        (None, _) | (_, None) => type_b.min,
        (Some(o), Some(_)) => Some(o),
    };
    let max = match (old.max, new.max) {
        (Some(o), Some(n)) if n > o => type_b.max,
        (None, _) | (_, None) => type_b.max,
        (Some(o), Some(_)) => Some(o),
    };
    IntervalFact { min, max }
}

fn interval_join(a: IntervalFact, b: IntervalFact) -> IntervalFact {
    let min = match (a.min, b.min) {
        (Some(x), Some(y)) => Some(x.min(y)),
        _ => None,
    };
    let max = match (a.max, b.max) {
        (Some(x), Some(y)) => Some(x.max(y)),
        _ => None,
    };
    IntervalFact { min, max }
}

#[allow(clippy::too_many_arguments)]
fn step_phi(
    dest: ValueId,
    ty: &MirType,
    entries: &[(BlockId, ValueId)],
    bb_id: BlockId,
    edge_states: &BTreeMap<(BlockId, BlockId), BceState>,
    prev_in: &BceState,
    widen: bool,
    state: &mut BceState,
    ctx: &AnalysisCtx<'_>,
) {
    let reachable_edges: Vec<(BlockId, ValueId, &BceState)> = entries
        .iter()
        .filter_map(|&(pred_bb, val)| {
            let est = edge_states.get(&(pred_bb, bb_id))?;
            if est.reachable {
                Some((pred_bb, val, est))
            } else {
                None
            }
        })
        .collect();

    if reachable_edges.is_empty() {
        if let Some(tb) = type_bounds(ty) {
            state.intervals.insert(dest, tb);
        }
        return;
    }

    if let Some(tb) = type_bounds(ty) {
        let mut joined: Option<IntervalFact> = None;
        for &(_, val, est) in &reachable_edges {
            if val == dest {
                continue;
            }
            let f = est.interval_of(val, ctx.value_types);
            joined = Some(match joined {
                None => f,
                Some(acc) => interval_join(acc, f),
            });
        }
        let mut fact = joined.unwrap_or(tb).intersect(tb);
        if !fact.is_valid() {
            fact = tb;
        }
        if widen {
            if let Some(&old_f) = prev_in.intervals.get(&dest) {
                fact = widen_interval(old_f, fact, tb);
            }
        }
        state.intervals.insert(dest, fact);

        // Symbolic upper-bound inference for Phi (e.g. `let n = if a.len < b.len { a.len } else { b.len }`).
        // Candidate upper bounds `z` come from the full transitive `le_rel` closure of `v0`
        // on the first non-self edge (handles multi-hop equivalences like `%la2 <= %la1 < %lb1`).
        let non_self: Vec<(ValueId, &BceState)> = reachable_edges
            .iter()
            .filter(|&&(_, v, _)| v != dest)
            .map(|&(_, v, est)| (v, est))
            .collect();
        if let Some(&(v0, est0)) = non_self.first() {
            let mut candidates: BTreeSet<ValueId> = BTreeSet::new();
            let mut bfs: VecDeque<ValueId> = VecDeque::new();
            candidates.insert(v0);
            bfs.push_back(v0);
            while let Some(cur) = bfs.pop_front() {
                if let Some(s) = est0.le_rel.get(&cur) {
                    for &nxt in s {
                        if candidates.insert(nxt) {
                            bfs.push_back(nxt);
                        }
                    }
                }
                if let Some(s) = est0.strict_lt.get(&cur) {
                    for &nxt in s {
                        if candidates.insert(nxt) {
                            bfs.push_back(nxt);
                        }
                    }
                }
            }
            for z in candidates {
                if z == dest {
                    continue;
                }
                if non_self
                    .iter()
                    .all(|&(vk, estk)| estk.proves_lt(vk, z, ctx.value_types))
                {
                    state.add_lt(dest, z);
                } else if non_self.iter().all(|&(vk, estk)| estk.proves_le(vk, z)) {
                    state.add_le(dest, z);
                }
            }
        }
    }
}

fn step_inst(inst: &MirInst, state: &mut BceState, ctx: &AnalysisCtx<'_>) {
    match &inst.op {
        MirOp::Const(cv) => {
            if let Some(dest) = inst.dest {
                if let Some(tb) = type_bounds(&inst.ty) {
                    let f = match cv {
                        ConstVal::Int(v) => IntervalFact::exact(*v),
                        ConstVal::UInt(v) if *v <= i128::MAX as u128 => {
                            IntervalFact::exact(*v as i128)
                        }
                        _ => tb,
                    };
                    state.intervals.insert(dest, f.intersect(tb));
                }
            }
        }
        MirOp::Copy(src) => {
            if let Some(dest) = inst.dest {
                if inst.ty.is_int() {
                    let f = state.interval_of(*src, ctx.value_types);
                    state.intervals.insert(dest, f);
                    state.add_le(dest, *src);
                    state.add_le(*src, dest);
                }
            }
        }
        MirOp::Select {
            cond,
            then_val,
            else_val,
        } => {
            if let Some(dest) = inst.dest {
                if let Some(tb) = type_bounds(&inst.ty) {
                    let mut then_st = state.clone();
                    refine_for_cond(&mut then_st, *cond, true, ctx, 0);
                    let mut else_st = state.clone();
                    refine_for_cond(&mut else_st, *cond, false, ctx, 0);

                    let f1 = then_st.interval_of(*then_val, ctx.value_types);
                    let f2 = else_st.interval_of(*else_val, ctx.value_types);
                    let joined = match (then_st.reachable, else_st.reachable) {
                        (true, true) => interval_join(f1, f2),
                        (true, false) => f1,
                        (false, true) => f2,
                        (false, false) => tb,
                    };
                    state.intervals.insert(dest, joined.intersect(tb));

                    // Symbolic upper bounds for Select (e.g. `min(a, b)`).
                    let active: Vec<(ValueId, &BceState)> = [
                        (then_st.reachable, *then_val, &then_st),
                        (else_st.reachable, *else_val, &else_st),
                    ]
                    .into_iter()
                    .filter_map(|(r, v, st)| r.then_some((v, st)))
                    .collect();
                    if let Some(&(v0, est0)) = active.first() {
                        let mut candidates: BTreeSet<ValueId> = BTreeSet::new();
                        let mut bfs: VecDeque<ValueId> = VecDeque::new();
                        candidates.insert(v0);
                        bfs.push_back(v0);
                        while let Some(cur) = bfs.pop_front() {
                            if let Some(s) = est0.le_rel.get(&cur) {
                                for &nxt in s {
                                    if candidates.insert(nxt) {
                                        bfs.push_back(nxt);
                                    }
                                }
                            }
                            if let Some(s) = est0.strict_lt.get(&cur) {
                                for &nxt in s {
                                    if candidates.insert(nxt) {
                                        bfs.push_back(nxt);
                                    }
                                }
                            }
                        }
                        for z in candidates {
                            if z == dest {
                                continue;
                            }
                            if active
                                .iter()
                                .all(|&(vk, estk)| estk.proves_lt(vk, z, ctx.value_types))
                            {
                                state.add_lt(dest, z);
                            } else if active.iter().all(|&(vk, estk)| estk.proves_le(vk, z)) {
                                state.add_le(dest, z);
                            }
                        }
                    }
                }
            }
        }
        MirOp::BinOp { op, lhs, rhs } => {
            if let Some(dest) = inst.dest {
                if let Some(tb) = type_bounds(&inst.ty) {
                    let lf = state.interval_of(*lhs, ctx.value_types);
                    let rf = state.interval_of(*rhs, ctx.value_types);
                    let res = eval_binop_interval(*op, lf, rf, tb, &inst.ty);
                    state.intervals.insert(dest, res);

                    // Sound relational & affine rules for Sub / Add / Mul / Div / Rem:
                    match op {
                        MirBinOp::Sub => {
                            let rhs_nonneg = rf.min.is_some_and(|rlo| rlo >= 0);
                            let rhs_strict_lt_lhs = state.proves_lt(*rhs, *lhs, ctx.value_types);
                            let no_underflow_zero = rhs_nonneg
                                && (match (lf.min, rf.max) {
                                    (Some(llo), Some(rhi)) => {
                                        llo.checked_sub(rhi).is_some_and(|d| d >= 0)
                                    }
                                    _ => false,
                                } || state.proves_le(*rhs, *lhs)
                                    || rhs_strict_lt_lhs);
                            if no_underflow_zero {
                                // `dest = lhs - rhs` with `0 <= rhs <= lhs`: mathematically non-negative,
                                // zero underflow in both signed and unsigned integer types.
                                // If `rhs < lhs`, then `lhs - rhs >= 1`!
                                let lb = if rhs_strict_lt_lhs { 1 } else { 0 };
                                state.tighten_interval(dest, IntervalFact::at_least(lb));
                                if let (Some(c1), Some(c2)) = (rf.min, rf.max) {
                                    if c1 == c2 && c1 >= 0 {
                                        state.diff_rel.insert(dest, (*lhs, DiffRhs::Const(c1)));
                                    } else {
                                        state.diff_rel.insert(dest, (*lhs, DiffRhs::Var(*rhs)));
                                    }
                                } else {
                                    state.diff_rel.insert(dest, (*lhs, DiffRhs::Var(*rhs)));
                                }
                            }
                            if let Some(rlo) = rf.min {
                                if rlo >= 1 {
                                    let no_underflow = match (lf.min, rf.max, tb.min) {
                                        (Some(llo), Some(rhi), Some(tmin)) => {
                                            llo.checked_sub(rhi).is_some_and(|d| d >= tmin)
                                        }
                                        _ => false,
                                    } || no_underflow_zero;
                                    if no_underflow {
                                        state.add_lt(dest, *lhs);
                                    }
                                } else if rlo >= 0 {
                                    let no_underflow = match (lf.min, rf.max, tb.min) {
                                        (Some(llo), Some(rhi), Some(tmin)) => {
                                            llo.checked_sub(rhi).is_some_and(|d| d >= tmin)
                                        }
                                        _ => false,
                                    } || no_underflow_zero;
                                    if no_underflow {
                                        state.add_le(dest, *lhs);
                                    }
                                }
                            }
                        }
                        MirBinOp::Add => {
                            // Theorem 1: if rhs == 1 and lhs < y (same integer type), then
                            // lhs <= t_max - 1 so lhs + 1 cannot overflow and lhs + 1 <= y.
                            if rf == IntervalFact::exact(1) {
                                let lt_targets: Vec<ValueId> = state
                                    .strict_lt
                                    .get(lhs)
                                    .map(|s| s.iter().copied().collect())
                                    .unwrap_or_default();
                                for y in lt_targets {
                                    if ctx.value_types.get(&y) == Some(&inst.ty) {
                                        state.add_le(dest, y);
                                    }
                                }
                            }
                            if lf == IntervalFact::exact(1) {
                                let lt_targets: Vec<ValueId> = state
                                    .strict_lt
                                    .get(rhs)
                                    .map(|s| s.iter().copied().collect())
                                    .unwrap_or_default();
                                for y in lt_targets {
                                    if ctx.value_types.get(&y) == Some(&inst.ty) {
                                        state.add_le(dest, y);
                                    }
                                }
                            }

                            // Theorem 2: Overflow-free monotonicity when `lhs >= 0, rhs >= 0`
                            // and `lhs.max + rhs.max <= T::MAX`.
                            if let (Some(llo), Some(lhi), Some(rlo), Some(rhi), Some(tmax)) =
                                (lf.min, lf.max, rf.min, rf.max, tb.max)
                            {
                                if llo >= 0
                                    && rlo >= 0
                                    && lhi.checked_add(rhi).is_some_and(|s| s <= tmax)
                                {
                                    if rlo >= 1 {
                                        state.add_lt(*lhs, dest);
                                    } else {
                                        state.add_le(*lhs, dest);
                                    }
                                    if llo >= 1 {
                                        state.add_lt(*rhs, dest);
                                    } else {
                                        state.add_le(*rhs, dest);
                                    }
                                }
                            }

                            // Theorem 3: Affine gap closure (`base + k < target` / `base + off < target`)
                            // and 2D strided indexing (`r * cols + c < rows * cols` / `< len`)
                            // when mathematically overflow-free.
                            let lhs_nonneg = lf.min.is_some_and(|v| v >= 0);
                            let rhs_nonneg = rf.min.is_some_and(|v| v >= 0);
                            if lhs_nonneg && rhs_nonneg {
                                if let (Some(c1), Some(c2)) = (rf.min, rf.max) {
                                    if c1 == c2 {
                                        apply_add_const_gap(
                                            *lhs, c1, dest, &inst.ty, state, ctx,
                                        );
                                    }
                                }
                                if let (Some(c1), Some(c2)) = (lf.min, lf.max) {
                                    if c1 == c2 {
                                        apply_add_const_gap(
                                            *rhs, c1, dest, &inst.ty, state, ctx,
                                        );
                                    }
                                }
                                apply_add_var_gap(*lhs, *rhs, dest, &inst.ty, state, ctx);
                                apply_add_var_gap(*rhs, *lhs, dest, &inst.ty, state, ctx);
                                apply_strided_2d(*lhs, *rhs, dest, &inst.ty, state, ctx);
                                apply_strided_2d(*rhs, *lhs, dest, &inst.ty, state, ctx);
                            }
                        }
                        MirBinOp::Mul => {
                            // Record exact overflow-free product `dest == lhs * rhs` when
                            // `lhs >= 0, rhs >= 0` and `lhs.max * rhs.max <= T::MAX`.
                            if let (Some(llo), Some(lhi), Some(rlo), Some(rhi), Some(tmax)) =
                                (lf.min, lf.max, rf.min, rf.max, tb.max)
                            {
                                if llo >= 0
                                    && rlo >= 0
                                    && lhi.checked_mul(rhi).is_some_and(|p| p <= tmax)
                                {
                                    state.mul_rel.insert(dest, (*lhs, *rhs));
                                }
                            }
                        }
                        MirBinOp::Div => {
                            if let (Some(llo), Some(rlo)) = (lf.min, rf.min) {
                                if llo >= 0 && rlo >= 1 {
                                    state.div_rel.insert(dest, (*lhs, *rhs));
                                    state.add_le(dest, *lhs);
                                    if llo >= 1 && rlo >= 2 {
                                        state.add_lt(dest, *lhs);
                                    }
                                }
                            }
                        }
                        MirBinOp::Rem => {
                            if let (Some(llo), Some(rlo)) = (lf.min, rf.min) {
                                if llo >= 0 && rlo >= 1 {
                                    state.tighten_interval(dest, IntervalFact::at_least(0));
                                    state.add_lt(dest, *rhs);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        MirOp::UnOp { op, operand } => {
            if let Some(dest) = inst.dest {
                if let Some(tb) = type_bounds(&inst.ty) {
                    let of = state.interval_of(*operand, ctx.value_types);
                    let res = match op {
                        MirUnOp::Neg => match (of.min, of.max, tb.min, tb.max) {
                            (Some(lo), Some(hi), Some(tmin), Some(tmax)) => {
                                match (hi.checked_neg(), lo.checked_neg()) {
                                    (Some(nlo), Some(nhi)) if nlo >= tmin && nhi <= tmax => {
                                        IntervalFact::range(nlo, nhi)
                                    }
                                    _ => tb,
                                }
                            }
                            _ => tb,
                        },
                        MirUnOp::BitNot | MirUnOp::Not => tb,
                    };
                    state.intervals.insert(dest, res);
                }
            }
        }
        MirOp::Cast { value, target } => {
            if let Some(dest) = inst.dest {
                if let Some(tb) = type_bounds(target) {
                    let src_ty = ctx.value_types.get(value);
                    let res = match src_ty {
                        Some(st) if st.is_int() => {
                            let sf = state.interval_of(*value, ctx.value_types);
                            // Soundness: ONLY preserve interval across Cast when ALL possible
                            // values of `value` fit inside `target`'s exact range (zero truncation,
                            // zero sign-reinterpretation!).
                            let fits = match (sf.min, sf.max, tb.min, tb.max) {
                                (Some(lo), Some(hi), Some(tmin), Some(tmax)) => {
                                    lo >= tmin && hi <= tmax
                                }
                                (Some(lo), _, Some(tmin), None) => lo >= tmin,
                                _ => false,
                            };
                            if fits {
                                // Also propagate relational bounds when cast is lossless!
                                state.add_le(dest, *value);
                                state.add_le(*value, dest);
                                if let Some(lt_set) = state.strict_lt.get(value).cloned() {
                                    for t in lt_set {
                                        state.add_lt(dest, t);
                                    }
                                }
                                if let Some(le_set) = state.le_rel.get(value).cloned() {
                                    for t in le_set {
                                        state.add_le(dest, t);
                                    }
                                }
                                sf.intersect(tb)
                            } else {
                                tb
                            }
                        }
                        Some(MirType::Char) => {
                            let char_range = IntervalFact::range(0, 0x10FFFF);
                            match (tb.min, tb.max) {
                                (Some(tmin), Some(tmax)) if 0 >= tmin && 0x10FFFF <= tmax => {
                                    char_range
                                }
                                _ => tb,
                            }
                        }
                        Some(MirType::Bool) => {
                            let bool_range = IntervalFact::range(0, 1);
                            match (tb.min, tb.max) {
                                (Some(tmin), Some(tmax)) if 0 >= tmin && 1 <= tmax => bool_range,
                                _ => tb,
                            }
                        }
                        _ => tb,
                    };
                    state.intervals.insert(dest, res);
                }
            }
        }
        MirOp::MakeAggregate {
            kind: AggregateKind::Struct(sname),
            elems,
        } => {
            if let Some(dest) = inst.dest {
                if let Some(fdefs) = ctx.structs.get(sname) {
                    for ((fname, _), &eval) in fdefs.iter().zip(elems.iter()) {
                        state.field_vals.insert((dest, fname.clone()), eval);
                    }
                }
            }
        }
        MirOp::SliceView { base, .. } => {
            if let Some(dest) = inst.dest {
                if let Some(lvs) = state.dyn_len_vals.get(base).cloned() {
                    state.dyn_len_vals.entry(dest).or_default().extend(lvs);
                }
                if let Some(lvs) = ctx.containers.len_vals.get(base) {
                    state
                        .dyn_len_vals
                        .entry(dest)
                        .or_default()
                        .extend(lvs.iter().copied());
                }
            }
        }
        MirOp::FieldGet { base, field } if field == "len" => {
            if let Some(dest) = inst.dest {
                if let Some(&n) = ctx.containers.const_len.get(base) {
                    if n as i128 >= 0 {
                        state
                            .intervals
                            .insert(dest, IntervalFact::exact(n as i128));
                    }
                } else if let Some(tb) = type_bounds(&inst.ty) {
                    state.intervals.insert(dest, tb);
                }
                // Relate `dest` with any other known length SSA values for the same container,
                // inheriting tightened intervals (e.g. `s.len >= 3` from an earlier guard).
                let mut known_lens: BTreeSet<ValueId> = BTreeSet::new();
                if let Some(lvs) = ctx.containers.len_vals.get(base) {
                    known_lens.extend(lvs.iter().copied());
                }
                if let Some(lvs) = state.dyn_len_vals.get(base) {
                    known_lens.extend(lvs.iter().copied());
                }
                if let Some(canon_container) = canonical_field_container(*base, state, ctx) {
                    if canon_container != *base {
                        if let Some(lvs) = ctx.containers.len_vals.get(&canon_container) {
                            known_lens.extend(lvs.iter().copied());
                        }
                        if let Some(lvs) = state.dyn_len_vals.get(&canon_container) {
                            known_lens.extend(lvs.iter().copied());
                        }
                        state
                            .dyn_len_vals
                            .entry(canon_container)
                            .or_default()
                            .insert(dest);
                    }
                }
                for other_len in known_lens {
                    if other_len != dest {
                        state.add_le(dest, other_len);
                        state.add_le(other_len, dest);
                        if let Some(&of) = state.intervals.get(&other_len) {
                            state.tighten_interval(dest, of);
                        }
                    }
                }
                state.dyn_len_vals.entry(*base).or_default().insert(dest);
            }
        }
        MirOp::FieldGet { base, field } => {
            if let Some(dest) = inst.dest {
                let key = (*base, field.clone());
                if let Some(&prev) = state.field_vals.get(&key) {
                    if inst.ty.is_int() {
                        let pf = state.interval_of(prev, ctx.value_types);
                        state.intervals.insert(dest, pf);
                        state.add_le(dest, prev);
                        state.add_le(prev, dest);
                    } else {
                        // Container field equivalence: inherit both static and dynamic len links.
                        let mut lvs: BTreeSet<ValueId> = BTreeSet::new();
                        if let Some(s) = ctx.containers.len_vals.get(&prev) {
                            lvs.extend(s.iter().copied());
                        }
                        if let Some(s) = state.dyn_len_vals.get(&prev) {
                            lvs.extend(s.iter().copied());
                        }
                        if !lvs.is_empty() {
                            state.dyn_len_vals.entry(dest).or_default().extend(lvs);
                        }
                    }
                } else {
                    if let Some(tb) = type_bounds(&inst.ty) {
                        state.intervals.insert(dest, tb);
                    }
                    let trackable = matches!(
                        ctx.value_types.get(base),
                        Some(MirType::Struct(_) | MirType::Tuple(_) | MirType::Ptr { .. })
                    );
                    if trackable {
                        state.field_vals.insert(key, dest);
                    }
                }
            }
        }
        MirOp::Store { ptr, .. } => {
            // Only stores to non-escaping local scalar slots are guaranteed not to alias struct fields.
            if !ctx.containers.local_scalar_slots.contains(ptr) {
                state.invalidate_ptr_fields(ctx.value_types);
            }
        }
        MirOp::Call { .. } | MirOp::ParFor { .. } => {
            state.invalidate_ptr_fields(ctx.value_types);
            if let Some(dest) = inst.dest {
                if let Some(tb) = type_bounds(&inst.ty) {
                    let f = match inst.fact {
                        Some(f) if f.is_valid() => tb.intersect(f),
                        _ => tb,
                    };
                    if f.is_valid() {
                        state.intervals.insert(dest, f);
                    } else {
                        state.intervals.insert(dest, tb);
                    }
                }
            }
        }
        MirOp::Intrinsic { name, .. } => {
            if name != "subslice" && name != "subslice_mut" {
                state.invalidate_ptr_fields(ctx.value_types);
            }
            if let Some(dest) = inst.dest {
                if let Some(tb) = type_bounds(&inst.ty) {
                    state.intervals.insert(dest, tb);
                }
            }
        }
        MirOp::AssumeFact { value, fact } => {
            if fact.is_valid() && ctx.value_types.get(value).is_some_and(MirType::is_int) {
                state.tighten_interval(*value, *fact);
            }
        }
        MirOp::Assert { cond, .. } => {
            refine_for_cond(state, *cond, true, ctx, 0);
        }
        _ => {
            if let Some(dest) = inst.dest {
                if let Some(tb) = type_bounds(&inst.ty) {
                    let f = match inst.fact {
                        Some(f) if f.is_valid() => tb.intersect(f),
                        _ => tb,
                    };
                    if f.is_valid() {
                        state.intervals.insert(dest, f);
                    } else {
                        state.intervals.insert(dest, tb);
                    }
                }
            }
        }
    }
}

fn eval_binop_interval(
    op: MirBinOp,
    lhs: IntervalFact,
    rhs: IntervalFact,
    tb: IntervalFact,
    ty: &MirType,
) -> IntervalFact {
    let (Some(tmin), Some(tmax)) = (tb.min, tb.max) else {
        return tb;
    };
    let in_type = |lo: i128, hi: i128| -> IntervalFact {
        if lo <= hi && lo >= tmin && hi <= tmax {
            IntervalFact::range(lo, hi)
        } else {
            tb
        }
    };

    match op {
        MirBinOp::Add => match (lhs.min, lhs.max, rhs.min, rhs.max) {
            (Some(alo), Some(ahi), Some(blo), Some(bhi)) => {
                match (alo.checked_add(blo), ahi.checked_add(bhi)) {
                    (Some(lo), Some(hi)) => in_type(lo, hi),
                    _ => tb,
                }
            }
            _ => tb,
        },
        MirBinOp::Sub => match (lhs.min, lhs.max, rhs.min, rhs.max) {
            (Some(alo), Some(ahi), Some(blo), Some(bhi)) => {
                match (alo.checked_sub(bhi), ahi.checked_sub(blo)) {
                    (Some(lo), Some(hi)) => in_type(lo, hi),
                    _ => tb,
                }
            }
            _ => tb,
        },
        MirBinOp::Mul => match (lhs.min, lhs.max, rhs.min, rhs.max) {
            (Some(alo), Some(ahi), Some(blo), Some(bhi)) => {
                let c1 = alo.checked_mul(blo);
                let c2 = alo.checked_mul(bhi);
                let c3 = ahi.checked_mul(blo);
                let c4 = ahi.checked_mul(bhi);
                match (c1, c2, c3, c4) {
                    (Some(p1), Some(p2), Some(p3), Some(p4)) => {
                        let lo = p1.min(p2).min(p3).min(p4);
                        let hi = p1.max(p2).max(p3).max(p4);
                        in_type(lo, hi)
                    }
                    _ => tb,
                }
            }
            _ => tb,
        },
        MirBinOp::Div => match (lhs.min, lhs.max, rhs.min, rhs.max) {
            (Some(alo), Some(ahi), Some(blo), Some(bhi)) if blo > 0 => {
                let lo = if alo >= 0 { alo / bhi } else { alo / blo };
                let hi = if ahi >= 0 { ahi / blo } else { ahi / bhi };
                in_type(lo, hi)
            }
            _ => tb,
        },
        MirBinOp::Rem => match (lhs.min, lhs.max, rhs.min, rhs.max) {
            (Some(alo), Some(ahi), Some(blo), Some(bhi)) if blo > 0 => {
                let max_rem = bhi.saturating_sub(1);
                if alo >= 0 {
                    in_type(0, ahi.min(max_rem))
                } else {
                    in_type(-max_rem, max_rem)
                }
            }
            _ => tb,
        },
        MirBinOp::BitAnd => match (lhs.min, lhs.max, rhs.min, rhs.max) {
            (Some(alo), Some(ahi), Some(blo), Some(bhi)) if alo >= 0 && blo >= 0 => {
                in_type(0, ahi.min(bhi))
            }
            _ => tb,
        },
        MirBinOp::Shr => {
            let bits = match ty {
                MirType::Int(b) | MirType::UInt(b) => *b as i128,
                _ => return tb,
            };
            match (lhs.min, lhs.max, rhs.min, rhs.max) {
                (Some(alo), Some(ahi), Some(blo), Some(bhi))
                    if alo >= 0 && blo >= 0 && bhi < bits =>
                {
                    let lo = alo >> (bhi as u32);
                    let hi = ahi >> (blo as u32);
                    in_type(lo, hi)
                }
                _ => tb,
            }
        }
        _ => tb,
    }
}

fn compute_outgoing_edges(
    term: &MirTerm,
    state: &BceState,
    ctx: &AnalysisCtx<'_>,
) -> Vec<(BlockId, BceState)> {
    match term {
        MirTerm::Goto { target } => vec![(*target, state.clone())],
        MirTerm::Branch {
            cond,
            then_bb,
            else_bb,
        } => {
            if then_bb == else_bb {
                return vec![(*then_bb, state.clone())];
            }
            let mut then_st = state.clone();
            refine_for_cond(&mut then_st, *cond, true, ctx, 0);
            let mut else_st = state.clone();
            refine_for_cond(&mut else_st, *cond, false, ctx, 0);
            vec![(*then_bb, then_st), (*else_bb, else_st)]
        }
        MirTerm::Return(_) | MirTerm::Trap { .. } | MirTerm::Unreachable => Vec::new(),
    }
}

fn refine_for_cond(
    state: &mut BceState,
    cond_val: ValueId,
    truth: bool,
    ctx: &AnalysisCtx<'_>,
    depth: usize,
) {
    if !state.reachable || depth > 16 {
        return;
    }
    let Some(inst) = ctx.def_inst(cond_val) else {
        return;
    };
    match &inst.op {
        MirOp::Const(ConstVal::Bool(b)) => {
            if *b != truth {
                state.reachable = false;
            }
        }
        MirOp::Copy(src) => {
            refine_for_cond(state, *src, truth, ctx, depth + 1);
        }
        MirOp::UnOp {
            op: MirUnOp::Not,
            operand,
        } => {
            refine_for_cond(state, *operand, !truth, ctx, depth + 1);
        }
        MirOp::BinOp {
            op: MirBinOp::And,
            lhs,
            rhs,
        } => {
            if truth {
                refine_for_cond(state, *lhs, true, ctx, depth + 1);
                refine_for_cond(state, *rhs, true, ctx, depth + 1);
            }
        }
        MirOp::BinOp {
            op: MirBinOp::Or,
            lhs,
            rhs,
        } => {
            if !truth {
                refine_for_cond(state, *lhs, false, ctx, depth + 1);
                refine_for_cond(state, *rhs, false, ctx, depth + 1);
            }
        }
        MirOp::Phi(entries) if entries.len() == 2 => {
            // Recognize sound short-circuit `&&` / `||` Phi patterns emitted by lowering:
            //   b0: branch c0, rhs_entry, phi_bb
            //   rhs_entry ... -> b1: goto phi_bb
            //   phi_bb: %p = phi [b0: c0, b1: c1]
            // When `preds[rhs_entry] == [b0]` and `rhs_entry` dominates `b1`,
            // `%p == true` implies BOTH `c0 == true` and `c1 == true`.
            if let Some((phi_bb, _)) = ctx.def_inst_loc.get(&cond_val) {
                for &(idx0, idx1) in &[(0usize, 1usize), (1usize, 0usize)] {
                    let (b0, c0) = entries[idx0];
                    let (b1, c1) = entries[idx1];
                    let Some(&b0_idx) = ctx.block_map.get(&b0) else {
                        continue;
                    };
                    if let MirTerm::Branch {
                        cond,
                        then_bb,
                        else_bb,
                    } = ctx.func.blocks[b0_idx].term
                    {
                        if cond == c0 {
                            if truth
                                && else_bb == *phi_bb
                                && then_bb != *phi_bb
                                && ctx.preds.get(&then_bb).is_some_and(|ps| ps == &[b0])
                                && ctx.dominates(then_bb, b1)
                            {
                                refine_for_cond(state, c0, true, ctx, depth + 1);
                                refine_for_cond(state, c1, true, ctx, depth + 1);
                                return;
                            }
                            if !truth
                                && then_bb == *phi_bb
                                && else_bb != *phi_bb
                                && ctx.preds.get(&else_bb).is_some_and(|ps| ps == &[b0])
                                && ctx.dominates(else_bb, b1)
                            {
                                refine_for_cond(state, c0, false, ctx, depth + 1);
                                refine_for_cond(state, c1, false, ctx, depth + 1);
                                return;
                            }
                        }
                    }
                }
            }
        }
        MirOp::BinOp { op, lhs, rhs } if op.is_comparison() => {
            let Some(lty) = ctx.value_types.get(lhs) else {
                return;
            };
            if !lty.is_int() {
                return;
            }
            let eff = if truth { *op } else { negate_cmp(*op) };
            let lf = state.interval_of_ctx(*lhs, ctx);
            let rf = state.interval_of_ctx(*rhs, ctx);

            match eff {
                MirBinOp::Lt => {
                    state.add_lt(*lhs, *rhs);
                    if let Some(src) = lossless_cast_source(*lhs, state, ctx) {
                        state.add_lt(src, *rhs);
                    }
                    if let Some(rhi) = rf.max {
                        match rhi.checked_sub(1) {
                            Some(ub) => state.tighten_interval(*lhs, IntervalFact::at_most(ub)),
                            None => state.reachable = false,
                        }
                    }
                    if let Some(llo) = lf.min {
                        match llo.checked_add(1) {
                            Some(lb) => state.tighten_interval(*rhs, IntervalFact::at_least(lb)),
                            None => state.reachable = false,
                        }
                    }
                }
                MirBinOp::Le => {
                    state.add_le(*lhs, *rhs);
                    if let Some(src) = lossless_cast_source(*lhs, state, ctx) {
                        state.add_le(src, *rhs);
                    }
                    if let Some(rhi) = rf.max {
                        state.tighten_interval(*lhs, IntervalFact::at_most(rhi));
                    }
                    if let Some(llo) = lf.min {
                        state.tighten_interval(*rhs, IntervalFact::at_least(llo));
                    }
                }
                MirBinOp::Gt => {
                    state.add_lt(*rhs, *lhs);
                    if let Some(src) = lossless_cast_source(*rhs, state, ctx) {
                        state.add_lt(src, *lhs);
                    }
                    if let Some(rlo) = rf.min {
                        match rlo.checked_add(1) {
                            Some(lb) => state.tighten_interval(*lhs, IntervalFact::at_least(lb)),
                            None => state.reachable = false,
                        }
                    }
                    if let Some(lhi) = lf.max {
                        match lhi.checked_sub(1) {
                            Some(ub) => state.tighten_interval(*rhs, IntervalFact::at_most(ub)),
                            None => state.reachable = false,
                        }
                    }
                }
                MirBinOp::Ge => {
                    state.add_le(*rhs, *lhs);
                    if let Some(src) = lossless_cast_source(*rhs, state, ctx) {
                        state.add_le(src, *lhs);
                    }
                    if let Some(rlo) = rf.min {
                        state.tighten_interval(*lhs, IntervalFact::at_least(rlo));
                    }
                    if let Some(lhi) = lf.max {
                        state.tighten_interval(*rhs, IntervalFact::at_most(lhi));
                    }
                }
                MirBinOp::Eq => {
                    state.add_le(*lhs, *rhs);
                    state.add_le(*rhs, *lhs);
                    let inter = lf.intersect(rf);
                    state.tighten_interval(*lhs, inter);
                    state.tighten_interval(*rhs, inter);
                }
                MirBinOp::Ne => {
                    if let (Some(c1), Some(c2)) = (rf.min, rf.max) {
                        if c1 == c2 {
                            if lf.min == Some(c1) {
                                match c1.checked_add(1) {
                                    Some(lb) => {
                                        state.tighten_interval(*lhs, IntervalFact::at_least(lb))
                                    }
                                    None => state.reachable = false,
                                }
                            } else if lf.max == Some(c1) {
                                match c1.checked_sub(1) {
                                    Some(ub) => {
                                        state.tighten_interval(*lhs, IntervalFact::at_most(ub))
                                    }
                                    None => state.reachable = false,
                                }
                            }
                        }
                    }
                    if let (Some(c1), Some(c2)) = (lf.min, lf.max) {
                        if c1 == c2 {
                            if rf.min == Some(c1) {
                                match c1.checked_add(1) {
                                    Some(lb) => {
                                        state.tighten_interval(*rhs, IntervalFact::at_least(lb))
                                    }
                                    None => state.reachable = false,
                                }
                            } else if rf.max == Some(c1) {
                                match c1.checked_sub(1) {
                                    Some(ub) => {
                                        state.tighten_interval(*rhs, IntervalFact::at_most(ub))
                                    }
                                    None => state.reachable = false,
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        _ => {}
    }
}

fn negate_cmp(op: MirBinOp) -> MirBinOp {
    match op {
        MirBinOp::Eq => MirBinOp::Ne,
        MirBinOp::Ne => MirBinOp::Eq,
        MirBinOp::Lt => MirBinOp::Ge,
        MirBinOp::Le => MirBinOp::Gt,
        MirBinOp::Gt => MirBinOp::Le,
        MirBinOp::Ge => MirBinOp::Lt,
        other => other,
    }
}

/// If `val` is defined as `Cast { value: src, target }` and `src`'s current interval
/// fits losslessly inside `target`, return `Some(src)`.
fn lossless_cast_source(
    val: ValueId,
    state: &BceState,
    ctx: &AnalysisCtx<'_>,
) -> Option<ValueId> {
    let inst = ctx.def_inst(val)?;
    let MirOp::Cast { value: src, target } = &inst.op else {
        return None;
    };
    let tb = type_bounds(target)?;
    let src_ty = ctx.value_types.get(src)?;
    if !src_ty.is_int() {
        return None;
    }
    let sf = state.interval_of(*src, ctx.value_types);
    let fits = match (sf.min, sf.max, tb.min, tb.max) {
        (Some(lo), Some(hi), Some(tmin), Some(tmax)) => lo >= tmin && hi <= tmax,
        (Some(lo), _, Some(tmin), None) => lo >= tmin,
        _ => false,
    };
    fits.then_some(*src)
}

/// Fail-closed soundness check: returns `true` ONLY when `0 <= index < len(base)`
/// is mathematically guaranteed.
fn is_provably_in_bounds(
    base: ValueId,
    index: ValueId,
    state: &BceState,
    ctx: &AnalysisCtx<'_>,
) -> bool {
    let idx_fact = state.interval_of(index, ctx.value_types);
    // 1. Must prove non-negative lower bound `index >= 0`.
    let Some(idx_lo) = idx_fact.min else {
        return false;
    };
    if idx_lo < 0 {
        return false;
    }

    // 2A. Concrete constant container length (fixed `[T; N]`).
    if let Some(&const_n) = ctx.containers.const_len.get(&base) {
        if let Some(idx_hi) = idx_fact.max {
            if idx_hi < const_n as i128 {
                return true;
            }
        }
    }

    // 2B. Symbolic container length (`len(base) == len_val`) via static or path-sensitive proof.
    if let Some(len_vals) = ctx.containers.len_vals.get(&base) {
        for &len_val in len_vals {
            let len_fact = state.interval_of(len_val, ctx.value_types);
            if let (Some(idx_hi), Some(len_lo)) = (idx_fact.max, len_fact.min) {
                if len_lo >= 0 && idx_hi < len_lo {
                    return true;
                }
            }
            if state.proves_lt(index, len_val, ctx.value_types) {
                return true;
            }
        }
    }
    if let Some(len_vals) = state.dyn_len_vals.get(&base) {
        for &len_val in len_vals {
            let len_fact = state.interval_of(len_val, ctx.value_types);
            if let (Some(idx_hi), Some(len_lo)) = (idx_fact.max, len_fact.min) {
                if len_lo >= 0 && idx_hi < len_lo {
                    return true;
                }
            }
            if state.proves_lt(index, len_val, ctx.value_types) {
                return true;
            }
        }
    }

    false
}

/// If `container` is a `FieldGet(sbase, fname)` (or `SliceView` of one), return the
/// canonical SSA value currently tracked for `(sbase, fname)` in `state.field_vals`.
fn canonical_field_container(
    container: ValueId,
    state: &BceState,
    ctx: &AnalysisCtx<'_>,
) -> Option<ValueId> {
    let inst = ctx.def_inst(container)?;
    match &inst.op {
        MirOp::FieldGet { base, field } if field != "len" => {
            state.field_vals.get(&(*base, field.clone())).copied()
        }
        MirOp::SliceView { base, .. } => canonical_field_container(*base, state, ctx),
        _ => None,
    }
}

/// Overflow-free affine constant-offset gap closure:
/// If `diff_val == target - k` (non-underflowing, `k >= 0`) and `base >= 0, c >= 0`:
/// - `base < diff_val && c <= k`  => `base + c < target <= T::MAX`
/// - `base <= diff_val && c < k`  => `base + c < target <= T::MAX`
/// - `base <= diff_val && c <= k` => `base + c <= target <= T::MAX`
fn apply_add_const_gap(
    base: ValueId,
    c: i128,
    dest: ValueId,
    ty: &MirType,
    state: &mut BceState,
    ctx: &AnalysisCtx<'_>,
) {
    if c < 0 {
        return;
    }
    let diffs: Vec<(ValueId, ValueId, i128)> = state
        .diff_rel
        .iter()
        .filter_map(|(&dv, &(target, rhs))| match rhs {
            DiffRhs::Const(k) if k >= 0 => Some((dv, target, k)),
            _ => None,
        })
        .collect();
    for (diff_val, target, k) in diffs {
        if ctx.value_types.get(&target) != Some(ty) {
            continue;
        }
        if c <= k && state.proves_lt(base, diff_val, ctx.value_types) {
            state.tighten_interval(dest, IntervalFact::at_least(c));
            state.add_lt(dest, target);
        } else if c < k && state.proves_le(base, diff_val) {
            state.tighten_interval(dest, IntervalFact::at_least(c));
            state.add_lt(dest, target);
        } else if c <= k && state.proves_le(base, diff_val) {
            state.tighten_interval(dest, IntervalFact::at_least(c));
            state.add_le(dest, target);
        }
    }
}

/// Overflow-free affine variable-offset gap closure:
/// If `diff_val == target - v` (non-underflowing, `0 <= v <= target`) and `a >= 0, b >= 0`:
/// - `a <= v && b < diff_val`  => `a + b < target <= T::MAX`
/// - `a <= v && b <= diff_val` => `a + b <= target <= T::MAX`
fn apply_add_var_gap(
    a: ValueId,
    b: ValueId,
    dest: ValueId,
    ty: &MirType,
    state: &mut BceState,
    ctx: &AnalysisCtx<'_>,
) {
    let diffs: Vec<(ValueId, ValueId, ValueId)> = state
        .diff_rel
        .iter()
        .filter_map(|(&dv, &(target, rhs))| match rhs {
            DiffRhs::Var(v) => Some((dv, target, v)),
            _ => None,
        })
        .collect();
    for (diff_val, target, v) in diffs {
        if ctx.value_types.get(&target) != Some(ty) {
            continue;
        }
        if state.proves_le(a, v) {
            if state.proves_lt(b, diff_val, ctx.value_types) {
                state.tighten_interval(dest, IntervalFact::at_least(0));
                state.add_lt(dest, target);
            } else if state.proves_le(b, diff_val) {
                state.tighten_interval(dest, IntervalFact::at_least(0));
                state.add_le(dest, target);
            }
        }
    }
}

/// Overflow-free 2D strided affine bound:
/// For `dest = prod + c` where `prod = r * cols` (`r >= 0, cols >= 0, c >= 0`) and `c < cols`:
/// - Path 1 (division-guarded): if `q = bound / cols` (`cols >= 1`) and `r < q`,
///   then `r * cols + c <= (q - 1) * cols + (cols - 1) = q * cols - 1 < bound <= T::MAX`.
/// - Path 2 (interval-safe product): if `total = rows * cols` is proven overflow-free
///   (`rows.max * cols.max <= T::MAX`) and `r < rows`, then `r * cols + c < total <= T::MAX`.
fn apply_strided_2d(
    prod: ValueId,
    c: ValueId,
    dest: ValueId,
    ty: &MirType,
    state: &mut BceState,
    ctx: &AnalysisCtx<'_>,
) {
    let Some(pinst) = ctx.def_inst(prod) else {
        return;
    };
    let MirOp::BinOp {
        op: MirBinOp::Mul,
        lhs: m1,
        rhs: m2,
    } = pinst.op
    else {
        return;
    };
    if &pinst.ty != ty {
        return;
    }
    let f1 = state.interval_of(m1, ctx.value_types);
    let f2 = state.interval_of(m2, ctx.value_types);
    if !f1.min.is_some_and(|v| v >= 0) || !f2.min.is_some_and(|v| v >= 0) {
        return;
    }

    let divs: Vec<(ValueId, ValueId, ValueId)> = state
        .div_rel
        .iter()
        .map(|(&q, &(num, den))| (q, num, den))
        .collect();
    let muls: Vec<(ValueId, ValueId, ValueId)> = state
        .mul_rel
        .iter()
        .map(|(&tot, &(a, b))| (tot, a, b))
        .collect();

    for &(r, cols) in &[(m1, m2), (m2, m1)] {
        if !state.proves_lt(c, cols, ctx.value_types) {
            continue;
        }
        // Path 1: division-guarded `r < bound / cols` => `r * cols + c < bound`.
        for &(q, bound, den) in &divs {
            if ctx.value_types.get(&bound) != Some(ty) {
                continue;
            }
            let same_cols = den == cols || (state.proves_le(cols, den) && state.proves_le(den, cols));
            if same_cols && state.proves_lt(r, q, ctx.value_types) {
                state.tighten_interval(dest, IntervalFact::at_least(0));
                state.add_lt(dest, bound);
            }
        }
        // Path 1b: SSA def inspection for `q = bound / cols` (handles short-circuit `||`
        // guards like `cols == 0 || rows > buf.len / cols` where `q` was defined in RHS).
        // Sound because `c < cols` proves `cols >= 1` and `bound >= 0` is verified below.
        for q in state.collect_strict_upper_bounds(r) {
            if let Some(qinst) = ctx.def_inst(q) {
                if let MirOp::BinOp {
                    op: MirBinOp::Div,
                    lhs: bound,
                    rhs: den,
                } = qinst.op
                {
                    if ctx.value_types.get(&bound) == Some(ty) {
                        let bf = state.interval_of_ctx(bound, ctx);
                        let same_cols = den == cols
                            || (state.proves_le(cols, den) && state.proves_le(den, cols));
                        if same_cols && bf.min.is_some_and(|v| v >= 0) {
                            state.tighten_interval(dest, IntervalFact::at_least(0));
                            state.add_lt(dest, bound);
                        }
                    }
                }
            }
        }
        // Path 2: overflow-free `total = rows * cols` with `r < rows` => `r * cols + c < total`.
        for &(total, a, b) in &muls {
            if ctx.value_types.get(&total) != Some(ty) {
                continue;
            }
            for &(rows, mul_cols) in &[(a, b), (b, a)] {
                let same_cols = mul_cols == cols
                    || (state.proves_le(cols, mul_cols) && state.proves_le(mul_cols, cols));
                if same_cols && state.proves_lt(r, rows, ctx.value_types) {
                    state.tighten_interval(dest, IntervalFact::at_least(0));
                    state.add_lt(dest, total);
                }
            }
        }
    }
}

fn index_op_checked(op: &MirOp) -> Option<bool> {
    match op {
        MirOp::IndexGet { checked, .. }
        | MirOp::IndexSet { checked, .. }
        | MirOp::IndexAddr { checked, .. } => Some(*checked),
        _ => None,
    }
}

fn type_bounds(ty: &MirType) -> Option<IntervalFact> {
    match ty {
        MirType::Int(8) => Some(IntervalFact::range(i8::MIN as i128, i8::MAX as i128)),
        MirType::Int(16) => Some(IntervalFact::range(i16::MIN as i128, i16::MAX as i128)),
        MirType::Int(32) => Some(IntervalFact::range(i32::MIN as i128, i32::MAX as i128)),
        MirType::Int(64) => Some(IntervalFact::range(i64::MIN as i128, i64::MAX as i128)),
        MirType::Int(128) => Some(IntervalFact::range(i128::MIN, i128::MAX)),
        MirType::UInt(8) => Some(IntervalFact::range(0, u8::MAX as i128)),
        MirType::UInt(16) => Some(IntervalFact::range(0, u16::MAX as i128)),
        MirType::UInt(32) => Some(IntervalFact::range(0, u32::MAX as i128)),
        MirType::UInt(64) => Some(IntervalFact::range(0, u64::MAX as i128)),
        MirType::UInt(128) => Some(IntervalFact::at_least(0)),
        _ => None,
    }
}

fn is_meaningful_fact(fact: IntervalFact, ty: &MirType) -> bool {
    match type_bounds(ty) {
        Some(tb) => fact != tb && is_strictly_tighter(fact, tb),
        None => fact.min.is_some() || fact.max.is_some(),
    }
}

fn is_strictly_tighter(candidate: IntervalFact, baseline: IntervalFact) -> bool {
    let lo_ok = match (candidate.min, baseline.min) {
        (Some(c), Some(b)) => c >= b,
        (Some(_), None) => true,
        (None, None) => true,
        (None, Some(_)) => false,
    };
    let hi_ok = match (candidate.max, baseline.max) {
        (Some(c), Some(b)) => c <= b,
        (Some(_), None) => true,
        (None, None) => true,
        (None, Some(_)) => false,
    };
    lo_ok && hi_ok && candidate != baseline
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lower::lower_hir_to_mir;
    use crate::mem2reg::run_mem2reg;
    use crate::text::{format_mir, parse_mir};
    use phase_hir::check_program;
    use phase_lexer::tokenize;
    use phase_parser::parse_program;

    fn run_full_bce_pipeline(src: &str) -> (MirModule, BceStats) {
        let toks = tokenize(0, src).expect("tokenize");
        let prog = parse_program(&toks).expect("parse");
        let hir = check_program(&prog).expect("hir");
        let mut mir = lower_hir_to_mir(&prog, &hir).expect("lower");
        verify_mir(&mir).expect("verify pre-mem2reg");
        let _ = run_mem2reg(&mut mir).expect("mem2reg");
        let stats = run_wuffs_bce(&mut mir).expect("wuffs_bce + verify");
        let text = format_mir(&mir);
        assert!(text.is_ascii());
        let reparsed = parse_mir(&text).expect("reparse");
        assert_eq!(reparsed, mir);
        verify_mir(&reparsed).expect("verify reparsed");
        (mir, stats)
    }

    // --- Positive BCE proofs ---

    #[test]
    fn bce_elides_for_loop_and_min_len_slice_indexing() {
        let (_mir, stats) = run_full_bce_pipeline(
            r#"
fn dot_safe(a: &[i64], b: &mut [i64]) -> i64 {
    let mut sum: i64 = 0
    let n = if a.len < b.len { a.len } else { b.len }
    for i in 0..n {
        b[i] = a[i] * 2
        sum += b[i]
    }
    sum
}
"#,
        );
        assert_eq!(stats.total_index_ops, 3);
        assert_eq!(stats.elided_before, 0);
        assert_eq!(stats.elided_after, 3, "all 3 slice accesses provably in-bounds: {stats:?}");
        assert_eq!(stats.newly_elided, 3);
        assert_eq!(stats.remaining_checked, 0);
    }

    #[test]
    fn bce_elides_fixed_array_with_requires_and_mask_and_rem() {
        let (_mir, stats) = run_full_bce_pipeline(
            r#"
fn lookup_contract(idx: i64) -> i64
    requires idx >= 0 && idx < 4
{
    let tbl = [10, 20, 30, 40]
    tbl[idx as usize]
}

fn lookup_masked(x: usize) -> i64 {
    let tbl = [1, 2, 3, 4]
    tbl[x & 3] + tbl[x % 4]
}
"#,
        );
        assert_eq!(stats.total_index_ops, 3);
        assert_eq!(stats.elided_after, 3, "requires + bitand + rem all provably in-bounds: {stats:?}");
        assert_eq!(stats.remaining_checked, 0);
    }

    #[test]
    fn bce_elides_tensor_alloc_and_short_circuit_guard() {
        let (mir, stats) = run_full_bce_pipeline(
            r#"
fn fill_and_read(n: usize, k: i64) -> i64 {
    let mut buf = tensor<i64>[n](0)
    for i in 0..n {
        buf[i] = i as i64
    }
    if k >= 0 && (k as usize) < n {
        buf[k as usize]
    } else {
        0
    }
}
"#,
        );
        assert_eq!(stats.total_index_ops, 2);
        assert_eq!(
            stats.elided_after,
            2,
            "both tensor accesses provably in-bounds: {stats:?}\n{}",
            format_mir(&mir)
        );
        assert_eq!(stats.remaining_checked, 0);
    }

    #[test]
    fn bce_elides_while_loop_over_slice() {
        let (_mir, stats) = run_full_bce_pipeline(
            r#"
fn count_spaces(s: &[u8]) -> usize {
    let mut i: usize = 0
    let mut c: usize = 0
    while i < s.len {
        if s[i] == ' ' {
            c += 1
        }
        i += 1
    }
    c
}
"#,
        );
        assert_eq!(stats.total_index_ops, 1);
        assert_eq!(stats.elided_after, 1, "while i < s.len proves s[i] in-bounds: {stats:?}");
        assert_eq!(stats.remaining_checked, 0);
    }

    // --- Negative fail-closed soundness proofs (MUST stay checked = true!) ---

    #[test]
    fn bce_negative_out_of_bounds_index_stays_checked() {
        let (_mir, stats) = run_full_bce_pipeline(
            r#"
fn oob_fixed(idx: usize) -> i64 {
    let tbl = [1, 2, 3, 4]
    if idx <= 4 {
        tbl[idx]
    } else {
        0
    }
}
"#,
        );
        assert_eq!(stats.total_index_ops, 1);
        assert_eq!(
            stats.elided_after, 0,
            "idx <= 4 allows idx == 4 (OOB for len 4), MUST remain checked: {stats:?}"
        );
        assert_eq!(stats.remaining_checked, 1);
    }

    #[test]
    fn bce_negative_unknown_upper_bound_stays_checked() {
        let (_mir, stats) = run_full_bce_pipeline(
            r#"
fn unknown_ub(s: &[i64], idx: usize) -> i64 {
    s[idx]
}
"#,
        );
        assert_eq!(stats.total_index_ops, 1);
        assert_eq!(
            stats.elided_after, 0,
            "unchecked slice index with unknown upper bound MUST remain checked: {stats:?}"
        );
        assert_eq!(stats.remaining_checked, 1);
    }

    #[test]
    fn bce_negative_signed_possible_negative_index_stays_checked() {
        let (_mir, stats) = run_full_bce_pipeline(
            r#"
fn maybe_neg(idx: i64) -> i64 {
    let tbl = [10, 20, 30, 40]
    if idx < 4 {
        tbl[idx as usize]
    } else {
        0
    }
}
"#,
        );
        assert_eq!(stats.total_index_ops, 1);
        assert_eq!(
            stats.elided_after, 0,
            "idx < 4 allows negative idx which wraps on `as usize`, MUST remain checked: {stats:?}"
        );
        assert_eq!(stats.remaining_checked, 1);
    }

    #[test]
    fn bce_negative_overflow_possible_index_stays_checked() {
        let (_mir, stats) = run_full_bce_pipeline(
            r#"
fn overflow_add(s: &[i64], x: usize) -> i64 {
    let n = x + 1
    let mut buf = tensor<i64>[n](0)
    // If x == u64::MAX, n wraps to 0 so buf[x] (and even buf[0]) is OOB!
    buf[0] + s[x + 1]
}
"#,
        );
        assert_eq!(stats.total_index_ops, 2);
        assert_eq!(
            stats.elided_after, 0,
            "x + 1 can wrap to 0 in u64, so BOTH buf[0] and s[x + 1] MUST remain checked: {stats:?}"
        );
        assert_eq!(stats.remaining_checked, 2);
    }

    #[test]
    fn bce_negative_reassigned_tensor_slot_stays_checked() {
        let (_mir, stats) = run_full_bce_pipeline(
            r#"
fn reassigned_buf(n: usize, m: usize) -> i64 {
    let mut buf = tensor<i64>[n](0)
    buf = tensor<i64>[m](1)
    let mut acc: i64 = 0
    for i in 0..n {
        acc += buf[i]
    }
    acc
}
"#,
        );
        assert_eq!(stats.total_index_ops, 1);
        assert_eq!(
            stats.elided_after, 0,
            "reassigned tensor slot may have length m < n, MUST remain checked: {stats:?}"
        );
        assert_eq!(stats.remaining_checked, 1);
    }

    #[test]
    fn bce_negative_loop_unknown_upper_bound_against_fixed_array_stays_checked() {
        // Soundness test for loop Phi widening: `i` starts at 0 and increments by 1 up to
        // unknown `n`. Without proper widening, a naive 2-step pass could falsely believe
        // `i in [0..=1]` and elide `tbl[i]`! Must remain checked = true.
        let (_mir, stats) = run_full_bce_pipeline(
            r#"
fn loop_oob_fixed(n: usize) -> i64 {
    let tbl = [1, 2, 3, 4]
    let mut acc: i64 = 0
    for i in 0..n {
        acc += tbl[i]
    }
    acc
}
"#,
        );
        assert_eq!(stats.total_index_ops, 1);
        assert_eq!(
            stats.elided_after, 0,
            "for i in 0..n on [i64; 4] can exceed 4, MUST remain checked: {stats:?}"
        );
        assert_eq!(stats.remaining_checked, 1);
    }

    #[test]
    fn bce_elides_modulo_ring_buffer_loop() {
        let (mir, stats) = run_full_bce_pipeline(
            r#"
fn ring_walk(steps: usize) -> u8 {
    let mut tape = tensor<u8>[30000](0)
    let mut ptr: usize = 0
    for i in 0..steps {
        tape[ptr] = (i & 255) as u8
        ptr = (ptr + 1) % 30000
    }
    tape[ptr]
}
"#,
        );
        assert_eq!(stats.total_index_ops, 2);
        assert_eq!(
            stats.elided_after, 2,
            "ptr in [0..=29999] proves both tape[ptr] accesses in-bounds: {stats:?}\n{}",
            format_mir(&mir)
        );
        assert_eq!(stats.remaining_checked, 0);
    }

    // --- Step 6c: Affine index-expression bounds (positive + negative fail-closed) ---

    #[test]
    fn bce_elides_affine_base_plus_k_and_binary_search_mid() {
        let (mir, stats) = run_full_bce_pipeline(
            r#"
fn sliding_window_3(s: &[i64]) -> i64 {
    if s.len < 3 {
        return 0
    }
    let mut acc: i64 = 0
    let limit = s.len - 2
    for i in 0..limit {
        acc += s[i] + s[i + 1] + s[i + 2]
    }
    acc
}

fn bsearch_safe(d: &[i64], target: i64) -> i64 {
    let mut lo: usize = 0
    let mut hi: usize = d.len
    while lo < hi {
        let mid = lo + (hi - lo) / 2
        let cur = d[mid]
        if cur == target {
            return mid as i64
        } else if cur < target {
            lo = mid + 1
        } else {
            hi = mid
        }
    }
    -1
}
"#,
        );
        assert_eq!(stats.total_index_ops, 4);
        assert_eq!(
            stats.elided_after, 4,
            "sliding window s[i], s[i+1], s[i+2] and binary search d[lo + (hi - lo) / 2] must all elide: {stats:?}\n{}",
            format_mir(&mir)
        );
        assert_eq!(stats.remaining_checked, 0);
    }

    #[test]
    fn bce_elides_2d_strided_r_times_cols_plus_c_when_overflow_free() {
        let (mir, stats) = run_full_bce_pipeline(
            r#"
fn sum_grid_div_guarded(buf: &[i64], rows: usize, cols: usize) -> i64 {
    if cols == 0 || rows > buf.len / cols {
        return 0
    }
    let mut acc: i64 = 0
    for r in 0..rows {
        for c in 0..cols {
            acc += buf[r * cols + c]
        }
    }
    acc
}

fn sum_grid_bounded(rows: usize, cols: usize) -> i64
    requires rows <= 1024 && cols <= 1024
{
    let mut grid = tensor<i64>[rows * cols](1)
    let mut acc: i64 = 0
    for r in 0..rows {
        for c in 0..cols {
            acc += grid[r * cols + c]
        }
    }
    acc
}
"#,
        );
        assert_eq!(stats.total_index_ops, 2);
        assert_eq!(
            stats.elided_after, 2,
            "both overflow-free 2D strided accesses must elide: {stats:?}\n{}",
            format_mir(&mir)
        );
        assert_eq!(stats.remaining_checked, 0);
    }

    #[test]
    fn bce_elides_struct_field_length_invariant_when_proven() {
        let (mir, stats) = run_full_bce_pipeline(
            r#"
struct Buf {
    data: tensor<i64>[0],
    n: usize,
}

fn sum_guarded_struct(v: &Buf) -> i64 {
    if v.n <= v.data.len {
        let mut acc: i64 = 0
        for i in 0..v.n {
            acc += v.data[i]
        }
        acc
    } else {
        0
    }
}

fn sum_constructed_struct(k: usize) -> i64 {
    let v = Buf(tensor<i64>[k](1), k)
    let mut acc: i64 = 0
    for i in 0..v.n {
        acc += v.data[i]
    }
    acc
}
"#,
        );
        assert_eq!(stats.total_index_ops, 2);
        assert_eq!(
            stats.elided_after, 2,
            "both proven struct-field length accesses must elide: {stats:?}\n{}",
            format_mir(&mir)
        );
        assert_eq!(stats.remaining_checked, 0);
    }

    #[test]
    fn bce_negative_unsafe_affine_and_2d_overflow_stay_checked() {
        let (_mir, stats) = run_full_bce_pipeline(
            r#"
fn unsafe_sliding_oob(s: &[i64]) -> i64 {
    if s.len < 3 {
        return 0
    }
    let mut acc: i64 = 0
    let limit = s.len - 2
    for i in 0..limit {
        // i + 3 can equal s.len (OOB!) -> MUST stay checked!
        acc += s[i + 3]
    }
    acc
}

fn unsafe_2d_possible_mul_overflow(rows: usize, cols: usize) -> i64 {
    // Without upper bounds on rows/cols, `rows * cols` can wrap in u64!
    let mut grid = tensor<i64>[rows * cols](0)
    let mut acc: i64 = 0
    for r in 0..rows {
        for c in 0..cols {
            acc += grid[r * cols + c]
        }
    }
    acc
}

fn unsafe_2d_col_off_by_one(buf: &[i64], rows: usize, cols: usize) -> i64 {
    if cols == 0 || rows > buf.len / cols {
        return 0
    }
    let mut acc: i64 = 0
    for r in 0..rows {
        for c in 0..=cols {
            // c == cols reaches next row / OOB -> MUST stay checked!
            acc += buf[r * cols + c]
        }
    }
    acc
}
"#,
        );
        assert_eq!(stats.total_index_ops, 3);
        assert_eq!(
            stats.elided_after, 0,
            "all 3 unsafe affine/2D accesses MUST remain checked: {stats:?}"
        );
        assert_eq!(stats.remaining_checked, 3);
    }

    #[test]
    fn bce_negative_unguarded_or_mutated_struct_field_stays_checked() {
        let (_mir, stats) = run_full_bce_pipeline(
            r#"
struct Buf {
    data: tensor<i64>[0],
    n: usize,
}

fn mutate_buf(v: &mut Buf) {
    v.n = 999999
}

fn unsafe_unguarded_struct(v: &Buf) -> i64 {
    let mut acc: i64 = 0
    for i in 0..v.n {
        acc += v.data[i]
    }
    acc
}

fn unsafe_mutated_struct_after_guard(v: &mut Buf) -> i64 {
    if v.n <= v.data.len {
        mutate_buf(v)
        let mut acc: i64 = 0
        for i in 0..v.n {
            acc += v.data[i]
        }
        acc
    } else {
        0
    }
}

fn unsafe_field_store_invalidates_guard(v: &mut Buf) -> i64 {
    if v.n <= v.data.len {
        v.n = v.n + 10
        let mut acc: i64 = 0
        for i in 0..v.n {
            acc += v.data[i]
        }
        acc
    } else {
        0
    }
}
"#,
        );
        assert_eq!(stats.total_index_ops, 3);
        assert_eq!(
            stats.elided_after, 0,
            "unguarded, call-mutated, and field-mutated struct accesses MUST stay checked: {stats:?}"
        );
        assert_eq!(stats.remaining_checked, 3);
    }
}
