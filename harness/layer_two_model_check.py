#!/usr/bin/env python3
"""Bounded exhaustive BFS pre-screen mirroring BarrierWallLayerTwo.tla.
Note: Under Doctrine P24, this Python check is a pre-screen of the transition graph;
local Java TLC execution over BarrierWallLayerTwo.tla remains the canonical TLA+ check.
"""
from collections import deque
from itertools import combinations

QUORUM_THRESHOLD = 3
EPOCH_LIMIT = 2
MAX_CAROUSEL_LAG_TICKS = 1
MAX_DIRECT_SLOTS = 2
MAX_RECOVERY_DEPTH = 1
VETO_REASONS = ("VETO_DIGEST_MISMATCH", "VETO_OBSERVER_DIVERGENCE")
STATE_VALUES = ("STATE_ALPHA", "STATE_BRAVO")
SIDECAR_OUTPUTS = ("SIDECAR_NO_OBJECTION", "SIDECAR_TIGHTEN_ENVELOPE", "SIDECAR_PROTECTIVE_HOLD", "UNAVAILABLE_FEED")

def check_invariants(st):
    (ep, lag, cstat, phase, gate, cause, sidecar, vetoes, intent, c_obs, m_obs,
     dtable, next_slot, cref, rdepth, origins_alive) = st
    assert 1 <= ep <= EPOCH_LIMIT
    assert 0 <= lag <= MAX_CAROUSEL_LAG_TICKS + 1
    assert 0 <= rdepth <= MAX_RECOVERY_DEPTH
    if lag > MAX_CAROUSEL_LAG_TICKS:
        assert gate != "PROCEED_ELIGIBLE", f"ZeroGrace violated: {st}"
    if len(vetoes) > 0:
        assert gate in ("SAFETY_HOLD_PERSISTENT", "CELL_HALT"), f"OpenVeto violated: {st}"
    if sidecar in ("SIDECAR_PROTECTIVE_HOLD", "UNAVAILABLE_FEED"):
        assert gate != "PROCEED_ELIGIBLE", f"SidecarHold violated: {st}"
    if phase == "CHECKPOINT_RECOVERY_QUARANTINED":
        assert gate in ("SAFETY_HOLD_PERSISTENT", "CELL_HALT"), f"CrashQuarantine violated: {st}"
    if phase == "CHECKPOINT_CONTRADICTED_HALTED":
        assert gate == "CELL_HALT", f"ContradictionHalt violated: {st}"
    if cref != "INDIRECT_REFERENCE_ORIGIN_NO_PRIOR":
        d_idx, e_gen = cref
        assert 0 <= d_idx < MAX_DIRECT_SLOTS
        assert dtable[d_idx] != "DIRECT_REFERENCE_SLOT_UNALLOCATED"
        assert e_gen <= ep
        assert dtable[d_idx][0] == e_gen

def check_transition_properties(prev_st, next_st, action):
    # PropertySealedMastersImmutable
    for slot in range(MAX_DIRECT_SLOTS):
        if prev_st[11][slot] != "DIRECT_REFERENCE_SLOT_UNALLOCATED":
            assert next_st[11][slot] == prev_st[11][slot], "Sealed master mutated!"
    # PropertySameEpochVetoMonotonic
    if prev_st[0] == next_st[0]:
        assert prev_st[7].issubset(next_st[7]), "Veto silently cleared in same epoch!"
    # PropertyRecoveryNeverReinstates
    if action == "GoldenImageRecovery":
        assert next_st[7] == prev_st[7], "Recovery cleared vetoes!"
        assert next_st[4] in ("SAFETY_HOLD_PERSISTENT", "CELL_HALT"), "Recovery reinstated PROCEED!"

def successors(st):
    (ep, lag, cstat, phase, gate, cause, sidecar, vetoes, intent, c_obs, m_obs,
     dtable, next_slot, cref, rdepth, origins_alive) = st
    sidecar_ok = sidecar in ("SIDECAR_NO_OBJECTION", "SIDECAR_TIGHTEN_ENVELOPE")
    quorum_ok = origins_alive >= QUORUM_THRESHOLD

    # 1. CarouselTickSilence
    if lag <= MAX_CAROUSEL_LAG_TICKS:
        nlag = lag + 1
        if nlag > MAX_CAROUSEL_LAG_TICKS:
            ng = gate if gate in ("SAFETY_HOLD_PERSISTENT", "CELL_HALT") else "SAFETY_HOLD_LOCAL"
            nc = cause if gate in ("SAFETY_HOLD_PERSISTENT", "CELL_HALT") else "STALE_EPOCH"
            yield ("CarouselTickSilence", (ep, nlag, "STALE_EPOCH", phase, ng, nc, sidecar, vetoes, intent, c_obs, m_obs, dtable, next_slot, cref, rdepth, origins_alive))
        else:
            yield ("CarouselTickSilence", (ep, nlag, cstat, phase, gate, cause, sidecar, vetoes, intent, c_obs, m_obs, dtable, next_slot, cref, rdepth, origins_alive))

    # 2. CarouselRefreshFresh
    if quorum_ok and lag > 0:
        if gate == "SAFETY_HOLD_LOCAL" and cause in ("STALE_EPOCH", "UNAVAILABLE_FEED") and sidecar_ok and not vetoes and phase in ("CHECKPOINT_UNOPENED", "CHECKPOINT_COMMIT_SEALED"):
            ng, nc = "PROCEED_ELIGIBLE", "VERIFIED"
        else:
            ng, nc = gate, cause
        yield ("CarouselRefreshFresh", (ep, 0, "TRUST_FEED_FRESH", phase, ng, nc, sidecar, vetoes, intent, c_obs, m_obs, dtable, next_slot, cref, rdepth, origins_alive))

    # 3. SidecarUpdate
    for ns in SIDECAR_OUTPUTS:
        if ns != sidecar:
            if ns in ("SIDECAR_PROTECTIVE_HOLD", "UNAVAILABLE_FEED"):
                ng = gate if gate in ("SAFETY_HOLD_PERSISTENT", "CELL_HALT") else "SAFETY_HOLD_LOCAL"
                nc = cause if gate in ("SAFETY_HOLD_PERSISTENT", "CELL_HALT") else ns
            else:
                if gate == "SAFETY_HOLD_LOCAL" and cause in ("SIDECAR_PROTECTIVE_HOLD", "UNAVAILABLE_FEED") and cstat == "TRUST_FEED_FRESH" and lag <= MAX_CAROUSEL_LAG_TICKS and not vetoes and phase in ("CHECKPOINT_UNOPENED", "CHECKPOINT_COMMIT_SEALED"):
                    ng, nc = "PROCEED_ELIGIBLE", "VERIFIED"
                else:
                    ng, nc = gate, cause
            yield ("SidecarUpdate", (ep, lag, cstat, phase, ng, nc, ns, vetoes, intent, c_obs, m_obs, dtable, next_slot, cref, rdepth, origins_alive))

    # 4. PhaseOneSealIntent
    if phase in ("CHECKPOINT_UNOPENED", "CHECKPOINT_COMMIT_SEALED") and gate == "PROCEED_ELIGIBLE" and cstat == "TRUST_FEED_FRESH" and lag <= MAX_CAROUSEL_LAG_TICKS and sidecar_ok and not vetoes and next_slot < MAX_DIRECT_SLOTS and dtable[next_slot] == "DIRECT_REFERENCE_SLOT_UNALLOCATED":
        for sv in STATE_VALUES:
            nd = list(dtable)
            nd[next_slot] = (ep, sv, "SEALED_READ_ONLY_MASTER")
            ni = (ep, next_slot, sv, vetoes)
            yield ("PhaseOneSealIntent", (ep, lag, cstat, "CHECKPOINT_INTENT_SEALED", gate, cause, sidecar, vetoes, ni, "OBSERVATION_PENDING", "OBSERVATION_PENDING", tuple(nd), next_slot + 1, cref, rdepth, origins_alive))

    # 5. WatermarkIngressCutoff
    if next_slot >= MAX_DIRECT_SLOTS and gate != "CELL_HALT" and cause != "BOUND_FORENSIC_WATERMARK_CUTOFF":
        yield ("WatermarkIngressCutoff", (ep, lag, cstat, phase, "SAFETY_HOLD_PERSISTENT", "BOUND_FORENSIC_WATERMARK_CUTOFF", sidecar, vetoes, intent, c_obs, m_obs, dtable, next_slot, cref, rdepth, origins_alive))

    # 6. PhaseTwoActuateAndObserve
    if phase == "CHECKPOINT_INTENT_SEALED" and gate == "PROCEED_ELIGIBLE":
        for co in STATE_VALUES:
            for mo in STATE_VALUES:
                yield ("PhaseTwoActuateAndObserve", (ep, lag, cstat, "CHECKPOINT_ACTUATED_PENDING_OBSERVATION", gate, cause, sidecar, vetoes, intent, co, mo, dtable, next_slot, cref, rdepth, origins_alive))

    # 7. PhaseThreeReconcileCommit
    if phase == "CHECKPOINT_ACTUATED_PENDING_OBSERVATION" and intent != "INTENT_ABSENT_UNINITIALIZED" and gate == "PROCEED_ELIGIBLE" and cstat == "TRUST_FEED_FRESH" and lag <= MAX_CAROUSEL_LAG_TICKS and sidecar_ok and not vetoes and c_obs == m_obs and c_obs == intent[2] and intent[0] == ep:
        yield ("PhaseThreeReconcileCommit", (ep, lag, cstat, "CHECKPOINT_COMMIT_SEALED", gate, cause, sidecar, vetoes, intent, c_obs, m_obs, dtable, next_slot, (intent[1], ep), rdepth, origins_alive))

    # 8. PhaseThreeContradictionLatch
    if phase == "CHECKPOINT_ACTUATED_PENDING_OBSERVATION" and intent != "INTENT_ABSENT_UNINITIALIZED" and (c_obs != m_obs or c_obs != intent[2]):
        nv = vetoes | frozenset(["VETO_OBSERVER_DIVERGENCE"])
        yield ("PhaseThreeContradictionLatch", (ep, lag, cstat, "CHECKPOINT_CONTRADICTED_HALTED", "CELL_HALT", "TRUST_CONTRADICTED", sidecar, nv, intent, c_obs, m_obs, dtable, next_slot, cref, rdepth, origins_alive))

    # 9. InjectUnilateralVeto
    for vr in VETO_REASONS:
        if vr not in vetoes:
            nv = vetoes | frozenset([vr])
            ng = "CELL_HALT" if gate == "CELL_HALT" else "SAFETY_HOLD_PERSISTENT"
            nc = cause if gate == "CELL_HALT" else "EXPLICIT_VETO"
            yield ("InjectUnilateralVeto", (ep, lag, cstat, phase, ng, nc, sidecar, nv, intent, c_obs, m_obs, dtable, next_slot, cref, rdepth, origins_alive))

    # 10. CrashMidCommit
    if phase in ("CHECKPOINT_INTENT_SEALED", "CHECKPOINT_ACTUATED_PENDING_OBSERVATION"):
        ng = "CELL_HALT" if gate == "CELL_HALT" else "SAFETY_HOLD_PERSISTENT"
        nc = cause if gate == "CELL_HALT" else "POST_RECOVERY_HOLD"
        yield ("CrashMidCommit", (ep, lag, cstat, "CHECKPOINT_RECOVERY_QUARANTINED", ng, nc, sidecar, vetoes, intent, "OBSERVATION_PENDING", "OBSERVATION_PENDING", dtable, next_slot, cref, rdepth, origins_alive))

    # 11. GoldenImageRecovery
    if gate in ("SAFETY_HOLD_PERSISTENT", "CELL_HALT") and cause != "BOUND_RECOVERY_TERMINATED":
        if (not quorum_ok) or (rdepth >= MAX_RECOVERY_DEPTH):
            yield ("GoldenImageRecovery", (ep, lag, cstat, "CHECKPOINT_RECOVERY_QUARANTINED", "CELL_HALT", "BOUND_RECOVERY_TERMINATED", sidecar, vetoes, intent, "OBSERVATION_PENDING", "OBSERVATION_PENDING", dtable, next_slot, cref, rdepth, origins_alive))
        else:
            yield ("GoldenImageRecovery", (ep, lag, cstat, "CHECKPOINT_RECOVERY_QUARANTINED", "SAFETY_HOLD_PERSISTENT", "POST_RECOVERY_HOLD", sidecar, vetoes, intent, "OBSERVATION_PENDING", "OBSERVATION_PENDING", dtable, next_slot, cref, rdepth + 1, origins_alive))

    # 12. ThresholdEpochAdvance
    if quorum_ok and ep < EPOCH_LIMIT:
        vlist = list(vetoes)
        for r in range(len(vlist) + 1):
            for sub in combinations(vlist, r):
                carried = frozenset(sub)
                if carried:
                    ng, nc = "SAFETY_HOLD_PERSISTENT", "EXPLICIT_VETO"
                elif next_slot >= MAX_DIRECT_SLOTS:
                    ng, nc = "SAFETY_HOLD_PERSISTENT", "BOUND_FORENSIC_WATERMARK_CUTOFF"
                elif not sidecar_ok:
                    ng, nc = "SAFETY_HOLD_LOCAL", sidecar
                else:
                    ng, nc = "PROCEED_ELIGIBLE", "VERIFIED"
                yield ("ThresholdEpochAdvance", (ep + 1, 0, "TRUST_FEED_FRESH", "CHECKPOINT_UNOPENED", ng, nc, sidecar, carried, "INTENT_ABSENT_UNINITIALIZED", "OBSERVATION_PENDING", "OBSERVATION_PENDING", dtable, next_slot, cref, 0, origins_alive))

    # 13. OriginLossFault (symmetry-reduced by count of alive honest origins)
    if origins_alive > 2:
        yield ("OriginLossFault", (ep, lag, cstat, phase, gate, cause, sidecar, vetoes, intent, c_obs, m_obs, dtable, next_slot, cref, rdepth, origins_alive - 1))

def main():
    init = (1, 0, "TRUST_FEED_FRESH", "CHECKPOINT_UNOPENED", "PROCEED_ELIGIBLE", "VERIFIED",
            "SIDECAR_NO_OBJECTION", frozenset(), "INTENT_ABSENT_UNINITIALIZED",
            "OBSERVATION_PENDING", "OBSERVATION_PENDING",
            tuple(["DIRECT_REFERENCE_SLOT_UNALLOCATED"] * MAX_DIRECT_SLOTS),
            0, "INDIRECT_REFERENCE_ORIGIN_NO_PRIOR", 0, 4)
    check_invariants(init)
    visited = {init}
    q = deque([init])
    transitions = 0
    while q:
        cur = q.popleft()
        for act, nxt in successors(cur):
            transitions += 1
            check_invariants(nxt)
            check_transition_properties(cur, nxt, act)
            if nxt not in visited:
                visited.add(nxt)
                q.append(nxt)
    print(f"LAYER_TWO_BFS_PRECHECK_PASS | distinct_states={len(visited)} | transitions_checked={transitions} | invariant_violations=0")

if __name__ == "__main__":
    main()
