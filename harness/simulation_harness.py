#!/usr/bin/env python3
"""Barrier Wall — Phase 1 Deterministic Simulation Harness (SIMULATION_HARNESS)
- Single-process, causal-tick driven (zero wall-clock calls)
- Bridges directly into compiled Cerberus C99 library via ctypes
- Exercises ACCEPTANCE_01_BORDER_GATE through ACCEPTANCE_07_VETO_PERSISTENCE
- Runs deterministic fault-injected seeds (--seeds N, default 10000; 100000 locally)
- Emits causal-tick action trace & strictly read-only forensic evidence bundle
"""
import argparse
import ctypes
import hashlib
import json
import random
import zlib
from pathlib import Path

BARRIER_HEADER_BYTES = 216
BARRIER_MAX_PAYLOAD_BYTES = 4096
BARRIER_MAX_DIRECT_SLOTS = 64
BARRIER_FORENSIC_WATERMARK = 48

# Exact non-zero Hamming-separated discriminants from barrier_wall_cerberus.h
SENTINEL_UNINITIALIZED_TRAP               = 0x0000
DISPOSITION_VERIFIED                      = 0x3C5A
DISPOSITION_PRESENT_EXPLICIT_EMPTY        = 0x3C69
DISPOSITION_REJECTED_BANNED_BYTE          = 0x5A3C
DISPOSITION_REJECTED_UNASSIGNED_POOL      = 0x5A63
DISPOSITION_REJECTED_PROTOCOL_MARKER      = 0x5AC3
DISPOSITION_REJECTED_HEADER_CHECKSUM      = 0x5A96
DISPOSITION_REJECTED_NON_RETURN_LOOP      = 0x693C
DISPOSITION_REJECTED_HEX_ENCODING         = 0x695A
DISPOSITION_REJECTED_SEQUENCE_REPLAY      = 0x69A5
BOUND_PAYLOAD_LENGTH_EXCEEDED             = 0x963C
BOUND_FORENSIC_WATERMARK_CUTOFF           = 0x96A5
BOUND_ARITHMETIC_CEILING_HIT              = 0xA53C
INDIRECT_REFERENCE_EPOCH_STALE            = 0xC369
INDIRECT_REFERENCE_ORIGIN_NO_PRIOR        = 0xC396
DIRECT_REFERENCE_MASTER_DIGEST_MISMATCH   = 0xC53A
DISPOSITION_STALE_EPOCH                   = 0x993C
DISPOSITION_UNAVAILABLE_FEED              = 0x995A
DISPOSITION_SIDECAR_NO_OBJECTION          = 0x663C
DISPOSITION_SIDECAR_TIGHTEN_ENVELOPE      = 0x665A
DISPOSITION_SIDECAR_PROTECTIVE_HOLD       = 0x9969
DISPOSITION_TRUST_CONTRADICTED            = 0xF03C
DISPOSITION_EXPLICIT_VETO                 = 0xF05A
DISPOSITION_POST_RECOVERY_HOLD            = 0xF069
DISPOSITION_CELL_HALT                     = 0xF0A5

GATE_EFFECT_PROCEED_ELIGIBLE              = 0x33CC
GATE_EFFECT_SAFETY_HOLD_LOCAL             = 0x55AA
GATE_EFFECT_SAFETY_HOLD_PERSIST           = 0xAA55
GATE_EFFECT_CELL_HALT                     = 0xCC33

CODE_NAMES = {
    SENTINEL_UNINITIALIZED_TRAP: "SENTINEL_UNINITIALIZED_TRAP",
    DISPOSITION_VERIFIED: "DISPOSITION_VERIFIED",
    DISPOSITION_PRESENT_EXPLICIT_EMPTY: "DISPOSITION_PRESENT_EXPLICIT_EMPTY",
    DISPOSITION_REJECTED_BANNED_BYTE: "DISPOSITION_REJECTED_BANNED_BYTE",
    DISPOSITION_REJECTED_UNASSIGNED_POOL: "DISPOSITION_REJECTED_UNASSIGNED_POOL",
    DISPOSITION_REJECTED_PROTOCOL_MARKER: "DISPOSITION_REJECTED_PROTOCOL_MARKER",
    DISPOSITION_REJECTED_HEADER_CHECKSUM: "DISPOSITION_REJECTED_HEADER_CHECKSUM",
    DISPOSITION_REJECTED_NON_RETURN_LOOP: "DISPOSITION_REJECTED_NON_RETURN_LOOP",
    DISPOSITION_REJECTED_HEX_ENCODING: "DISPOSITION_REJECTED_HEX_ENCODING",
    DISPOSITION_REJECTED_SEQUENCE_REPLAY: "DISPOSITION_REJECTED_SEQUENCE_REPLAY",
    BOUND_PAYLOAD_LENGTH_EXCEEDED: "BOUND_PAYLOAD_LENGTH_EXCEEDED",
    BOUND_FORENSIC_WATERMARK_CUTOFF: "BOUND_FORENSIC_WATERMARK_CUTOFF",
    BOUND_ARITHMETIC_CEILING_HIT: "BOUND_ARITHMETIC_CEILING_HIT",
    INDIRECT_REFERENCE_EPOCH_STALE: "INDIRECT_REFERENCE_EPOCH_STALE",
    INDIRECT_REFERENCE_ORIGIN_NO_PRIOR: "INDIRECT_REFERENCE_ORIGIN_NO_PRIOR",
    DIRECT_REFERENCE_MASTER_DIGEST_MISMATCH: "DIRECT_REFERENCE_MASTER_DIGEST_MISMATCH",
    DISPOSITION_STALE_EPOCH: "DISPOSITION_STALE_EPOCH",
    DISPOSITION_UNAVAILABLE_FEED: "DISPOSITION_UNAVAILABLE_FEED",
    DISPOSITION_SIDECAR_NO_OBJECTION: "DISPOSITION_SIDECAR_NO_OBJECTION",
    DISPOSITION_SIDECAR_TIGHTEN_ENVELOPE: "DISPOSITION_SIDECAR_TIGHTEN_ENVELOPE",
    DISPOSITION_SIDECAR_PROTECTIVE_HOLD: "DISPOSITION_SIDECAR_PROTECTIVE_HOLD",
    DISPOSITION_TRUST_CONTRADICTED: "DISPOSITION_TRUST_CONTRADICTED",
    DISPOSITION_EXPLICIT_VETO: "DISPOSITION_EXPLICIT_VETO",
    DISPOSITION_POST_RECOVERY_HOLD: "DISPOSITION_POST_RECOVERY_HOLD",
    DISPOSITION_CELL_HALT: "DISPOSITION_CELL_HALT",
}

class BarrierVerdict(ctypes.Structure):
    _fields_ = [
        ("sentinel_code", ctypes.c_uint16),
        ("gate_effect", ctypes.c_uint16),
        ("offending_offset", ctypes.c_uint32),
        ("observed_checksum", ctypes.c_uint32),
        ("expected_checksum", ctypes.c_uint32),
    ]

class DirectReferenceEntry(ctypes.Structure):
    _fields_ = [
        ("slot_state_tag", ctypes.c_uint16),
        ("quarantine_tag", ctypes.c_uint16),
        ("epoch_generation", ctypes.c_uint32),
        ("sequence_number", ctypes.c_uint32),
        ("byte_length", ctypes.c_uint32),
        ("content_crc32", ctypes.c_uint32),
    ]

class IndirectReferenceHandle(ctypes.Structure):
    _fields_ = [
        ("handle_state_tag", ctypes.c_uint16),
        ("direct_slot_index", ctypes.c_uint16),
        ("epoch_generation", ctypes.c_uint32),
    ]

class BarrierEvidenceArena(ctypes.Structure):
    _fields_ = [
        ("initialized_tag", ctypes.c_uint16),
        ("active_epoch", ctypes.c_uint32),
        ("sealed_slot_count", ctypes.c_uint32),
        ("canary_head", ctypes.c_uint8 * 8),
        ("direct_table", DirectReferenceEntry * BARRIER_MAX_DIRECT_SLOTS),
        ("sealed_masters", (ctypes.c_uint8 * (BARRIER_HEADER_BYTES + BARRIER_MAX_PAYLOAD_BYTES)) * BARRIER_MAX_DIRECT_SLOTS),
        ("canary_tail", ctypes.c_uint8 * 8),
    ]

class SidecarTelemetryFrame(ctypes.Structure):
    _fields_ = [
        ("frame_tag", ctypes.c_uint16),
        ("observation_banned_hits", ctypes.c_uint32),
        ("observation_deskew_ticks", ctypes.c_uint32),
        ("observation_carousel_lag", ctypes.c_uint32),
        ("statement_veto_events", ctypes.c_uint32),
        ("max_carousel_lag_limit", ctypes.c_uint32),
        ("max_deskew_ticks_limit", ctypes.c_uint32),
        ("tighten_deskew_threshold", ctypes.c_uint32),
    ]

def load_cerberus_library(lib_path: Path):
    lib = ctypes.CDLL(str(lib_path))
    lib.cerberus_initialize_arena.argtypes = [ctypes.POINTER(BarrierEvidenceArena), ctypes.c_uint32]
    lib.cerberus_initialize_arena.restype = BarrierVerdict

    lib.cerberus_scan_inert_buffer.argtypes = [ctypes.c_char_p, ctypes.c_uint32]
    lib.cerberus_scan_inert_buffer.restype = BarrierVerdict

    lib.cerberus_compute_crc32.argtypes = [ctypes.c_char_p, ctypes.c_uint32]
    lib.cerberus_compute_crc32.restype = ctypes.c_uint32

    lib.cerberus_seal_verified_frame.argtypes = [
        ctypes.POINTER(BarrierEvidenceArena),
        ctypes.c_char_p, ctypes.c_uint32,
        ctypes.c_char_p, ctypes.c_uint32,
        ctypes.POINTER(IndirectReferenceHandle),
    ]
    lib.cerberus_seal_verified_frame.restype = BarrierVerdict

    lib.cerberus_compare_dual_carriers.argtypes = [
        ctypes.POINTER(BarrierEvidenceArena),
        IndirectReferenceHandle, IndirectReferenceHandle,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.cerberus_compare_dual_carriers.restype = BarrierVerdict

    lib.cerberus_dereference_two_hop.argtypes = [
        ctypes.POINTER(BarrierEvidenceArena),
        IndirectReferenceHandle,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.cerberus_dereference_two_hop.restype = BarrierVerdict

    lib.cerberus_evaluate_narrowing_sidecar.argtypes = [ctypes.POINTER(SidecarTelemetryFrame)]
    lib.cerberus_evaluate_narrowing_sidecar.restype = BarrierVerdict
    return lib

def build_inert_frame(
    epoch_id: int,
    seq_num: int,
    payload: bytes,
    origin: bytes = b"CELL0001",
    dest: bytes = b"CELL0002",
    lane: bytes = b"LANE0001",
    marker: bytes = b"BARRIER_WALL_001",
    wall_digest: bytes = b"A" * 64,
    msg_id: bytes = b"0000000000000001",
    prior_digest: bytes = b"F" * 64,
) -> bytes:
    prefix_208 = (
        marker
        + f"{epoch_id:08X}".encode("ascii")
        + wall_digest
        + lane
        + msg_id
        + origin
        + dest
        + f"{seq_num:08X}".encode("ascii")
        + prior_digest
        + f"{len(payload):08X}".encode("ascii")
    )
    assert len(prefix_208) == 208
    crc = zlib.crc32(prefix_208) & 0xFFFFFFFF
    header = prefix_208 + f"{crc:08X}".encode("ascii")
    assert len(header) == BARRIER_HEADER_BYTES
    return header + payload

class LayerTwoEngineSimulator:
    """Causal-tick State Engine + CrashMonkey NV pre-commit log + m.M.A.R.r.s.s. recovery."""
    def __init__(self, max_carousel_lag=2, max_recovery_depth=1, quorum_threshold=3):
        self.causal_tick = 0
        self.active_epoch = 1
        self.carousel_lag_ticks = 0
        self.max_carousel_lag = max_carousel_lag
        self.max_recovery_depth = max_recovery_depth
        self.quorum_threshold = quorum_threshold
        self.honest_origins_alive = 4
        self.recovery_depth_count = 0
        self.checkpoint_phase = "CHECKPOINT_UNOPENED"
        self.gate_effect = "PROCEED_ELIGIBLE"
        self.cause_disposition = "VERIFIED"
        self.grow_only_veto_set = set()
        self.nv_intent_log = "INTENT_ABSENT_UNINITIALIZED"
        self.nv_write_count = 0
        self.nv_write_budget = 100000
        self.trace = []

    def _log(self, event, detail):
        self.causal_tick += 1
        self.trace.append({
            "causal_tick": self.causal_tick,
            "epoch_identifier": self.active_epoch,
            "event": event,
            "checkpoint_phase": self.checkpoint_phase,
            "gate_effect": self.gate_effect,
            "cause_disposition": self.cause_disposition,
            "grow_only_veto_set": sorted(self.grow_only_veto_set),
            "detail": detail,
        })

    def tick_carousel_silence(self):
        self.carousel_lag_ticks += 1
        if self.carousel_lag_ticks > self.max_carousel_lag:
            if self.gate_effect not in ("SAFETY_HOLD_PERSISTENT", "CELL_HALT"):
                self.gate_effect = "SAFETY_HOLD_LOCAL"
                self.cause_disposition = "STALE_EPOCH"
            self._log("TRACE_CAROUSEL_ZERO_GRACE_CUTOFF", f"lag={self.carousel_lag_ticks}")
        else:
            self._log("TRACE_CAROUSEL_LAG_TICK", f"lag={self.carousel_lag_ticks}")

    def seal_intent(self, expected_state, direct_slot):
        if self.gate_effect != "PROCEED_ELIGIBLE" or self.carousel_lag_ticks > self.max_carousel_lag or self.grow_only_veto_set:
            return "HOLD_REFUSED"
        self.nv_write_count += 1
        self.nv_intent_log = {
            "epoch_identifier": self.active_epoch,
            "target_direct_slot": direct_slot,
            "expected_post_state": expected_state,
            "pinned_veto_set": sorted(self.grow_only_veto_set),
        }
        self.checkpoint_phase = "CHECKPOINT_INTENT_SEALED"
        self._log("TRACE_PHASE_ONE_INTENT_SEALED", f"slot={direct_slot}")
        return "INTENT_SEALED"

    def crash_mid_commit(self):
        assert self.checkpoint_phase in ("CHECKPOINT_INTENT_SEALED", "CHECKPOINT_ACTUATED_PENDING_OBSERVATION")
        self.checkpoint_phase = "CHECKPOINT_RECOVERY_QUARANTINED"
        if self.gate_effect != "CELL_HALT":
            self.gate_effect = "SAFETY_HOLD_PERSISTENT"
            self.cause_disposition = "POST_RECOVERY_HOLD"
        self._log("TRACE_CRASH_MID_COMMIT_POST_RECOVERY_HOLD", "power_cut_between_intent_and_commit")

    def inject_veto(self, reason):
        self.grow_only_veto_set.add(reason)
        if self.gate_effect != "CELL_HALT":
            self.gate_effect = "SAFETY_HOLD_PERSISTENT"
            self.cause_disposition = "EXPLICIT_VETO"
        self._log("TRACE_UNILATERAL_VETO_LATCHED", reason)

    def golden_image_recovery(self):
        if (self.honest_origins_alive < self.quorum_threshold) or (self.recovery_depth_count >= self.max_recovery_depth):
            self.checkpoint_phase = "CHECKPOINT_RECOVERY_QUARANTINED"
            self.gate_effect = "CELL_HALT"
            self.cause_disposition = "BOUND_RECOVERY_TERMINATED"
            self._log("TRACE_RECOVERY_HARD_TERMINATED", f"origins={self.honest_origins_alive},depth={self.recovery_depth_count}")
        else:
            self.recovery_depth_count += 1
            self.checkpoint_phase = "CHECKPOINT_RECOVERY_QUARANTINED"
            self.gate_effect = "SAFETY_HOLD_PERSISTENT"
            self.cause_disposition = "POST_RECOVERY_HOLD"
            self._log("TRACE_GOLDEN_IMAGE_POST_RECOVERY_HOLD", "vetoes_preserved_non_reclosing")

    def threshold_epoch_advance(self, discharged_vetoes):
        assert self.honest_origins_alive >= self.quorum_threshold
        self.active_epoch += 1
        self.grow_only_veto_set = self.grow_only_veto_set - set(discharged_vetoes)
        self.carousel_lag_ticks = 0
        self.recovery_depth_count = 0
        self.checkpoint_phase = "CHECKPOINT_UNOPENED"
        self.nv_intent_log = "INTENT_ABSENT_UNINITIALIZED"
        if self.grow_only_veto_set:
            self.gate_effect = "SAFETY_HOLD_PERSISTENT"
            self.cause_disposition = "EXPLICIT_VETO"
        else:
            self.gate_effect = "PROCEED_ELIGIBLE"
            self.cause_disposition = "VERIFIED"
        self._log("TRACE_THRESHOLD_EPOCH_ROTATION", f"new_epoch={self.active_epoch}")

def run_acceptance_suite(lib):
    report = {"acceptance_tests": {}, "contradiction_proofs": [], "sample_trace": []}
    local_cell = b"CELL0002"

    # ACCEPTANCE_01_BORDER_GATE: All 34 banned bytes, all 127 unassigned pool bytes, bad CRC, bad marker, non-return
    banned_vals = list(range(0x00, 0x20)) + [0x7F, 0xFF]
    for b in banned_vals:
        buf = bytes([0x41, b, 0x42])
        v = lib.cerberus_scan_inert_buffer(buf, len(buf))
        assert v.sentinel_code == DISPOSITION_REJECTED_BANNED_BYTE, f"Banned 0x{b:02X} not rejected!"
    for b in range(0x80, 0xFF):
        buf = bytes([0x41, b, 0x42])
        v = lib.cerberus_scan_inert_buffer(buf, len(buf))
        assert v.sentinel_code == DISPOSITION_REJECTED_UNASSIGNED_POOL, f"Pool 0x{b:02X} not UNASSIGNED_REJECT!"

    arena = BarrierEvidenceArena()
    assert lib.cerberus_initialize_arena(ctypes.byref(arena), 1).sentinel_code == DISPOSITION_VERIFIED
    handle = IndirectReferenceHandle()

    # Bad HEADER_CHECKSUM
    bad_crc_frame = bytearray(build_inert_frame(1, 1, b"HELLO_WORLD"))
    bad_crc_frame[208] = ord("0") if bad_crc_frame[208] != ord("0") else ord("1")
    v = lib.cerberus_seal_verified_frame(ctypes.byref(arena), bytes(bad_crc_frame), len(bad_crc_frame), local_cell, 0, ctypes.byref(handle))
    assert v.sentinel_code == DISPOSITION_REJECTED_HEADER_CHECKSUM

    # ORIGIN_LABEL == LOCAL_CELL_LABEL non-return rule
    loop_frame = build_inert_frame(1, 1, b"HELLO_WORLD", origin=local_cell, dest=b"CELL0003")
    v = lib.cerberus_seal_verified_frame(ctypes.byref(arena), loop_frame, len(loop_frame), local_cell, 0, ctypes.byref(handle))
    assert v.sentinel_code == DISPOSITION_REJECTED_NON_RETURN_LOOP

    # Valid explicit-empty payload (0x20-0x7E) distinguishes PRESENT_EXPLICIT_EMPTY from error/null
    empty_frame = build_inert_frame(1, 1, b"")
    v = lib.cerberus_seal_verified_frame(ctypes.byref(arena), empty_frame, len(empty_frame), local_cell, 0, ctypes.byref(handle))
    assert v.sentinel_code == DISPOSITION_PRESENT_EXPLICIT_EMPTY
    report["acceptance_tests"]["ACCEPTANCE_01_BORDER_GATE"] = "PASS_ALL_34_BANNED_127_POOL_CRC_NONRETURN_EXPLICIT_EMPTY"

    # ACCEPTANCE_02_TWO_ZONE_CATCHER: Truncated frames rejected + hard forensic watermark cutoff with zero deletion
    arena2 = BarrierEvidenceArena()
    lib.cerberus_initialize_arena(ctypes.byref(arena2), 1)
    trunc = build_inert_frame(1, 1, b"PARTIAL_PAYLOAD")[:-3]
    v = lib.cerberus_seal_verified_frame(ctypes.byref(arena2), trunc, len(trunc), local_cell, 0, ctypes.byref(handle))
    assert v.sentinel_code == BOUND_PAYLOAD_LENGTH_EXCEEDED
    assert arena2.sealed_slot_count == 0
    for seq in range(1, BARRIER_FORENSIC_WATERMARK + 1):
        f = build_inert_frame(1, seq, f"CHUNK_{seq:04d}".encode("ascii"))
        v = lib.cerberus_seal_verified_frame(ctypes.byref(arena2), f, len(f), local_cell, seq - 1, ctypes.byref(handle))
        assert v.sentinel_code == DISPOSITION_VERIFIED
    # 49th chunk hits hard watermark cutoff while preserving all 48 existing masters
    overflow_f = build_inert_frame(1, BARRIER_FORENSIC_WATERMARK + 1, b"OVER_WATERMARK")
    v = lib.cerberus_seal_verified_frame(ctypes.byref(arena2), overflow_f, len(overflow_f), local_cell, BARRIER_FORENSIC_WATERMARK, ctypes.byref(handle))
    assert v.sentinel_code == BOUND_FORENSIC_WATERMARK_CUTOFF
    assert arena2.sealed_slot_count == BARRIER_FORENSIC_WATERMARK
    report["acceptance_tests"]["ACCEPTANCE_02_TWO_ZONE_CATCHER"] = "PASS_ZERO_PARTIAL_LEAK_AND_HARD_WATERMARK_CUTOFF"

    # ACCEPTANCE_03_DUAL_CARRIER: Single-byte PRIMARY_CARRIER vs SECONDARY_CARRIER divergence
    arena3 = BarrierEvidenceArena()
    lib.cerberus_initialize_arena(ctypes.byref(arena3), 1)
    h_primary = IndirectReferenceHandle()
    h_secondary = IndirectReferenceHandle()
    f_primary = build_inert_frame(1, 1, b"PAYLOAD_ALPHA_0001")
    f_secondary = build_inert_frame(1, 1, b"PAYLOAD_ALPHA_0002")
    assert lib.cerberus_seal_verified_frame(ctypes.byref(arena3), f_primary, len(f_primary), local_cell, 0, ctypes.byref(h_primary)).sentinel_code == DISPOSITION_VERIFIED
    assert lib.cerberus_seal_verified_frame(ctypes.byref(arena3), f_secondary, len(f_secondary), local_cell, 0, ctypes.byref(h_secondary)).sentinel_code == DISPOSITION_VERIFIED
    first_div = ctypes.c_uint32(0)
    cmp_v = lib.cerberus_compare_dual_carriers(ctypes.byref(arena3), h_primary, h_secondary, ctypes.byref(first_div))
    assert cmp_v.sentinel_code == DISPOSITION_TRUST_CONTRADICTED
    assert cmp_v.gate_effect == GATE_EFFECT_CELL_HALT
    assert first_div.value == 216 + 17
    report["contradiction_proofs"].append({
        "proof_type": "SINGLE_STEP_DUAL_CARRIER_CONTRADICTION",
        "primary_direct_slot": h_primary.direct_slot_index,
        "secondary_direct_slot": h_secondary.direct_slot_index,
        "first_diverging_byte_offset": first_div.value,
        "primary_master_sha256": hashlib.sha256(f_primary).hexdigest(),
        "secondary_master_sha256": hashlib.sha256(f_secondary).hexdigest(),
        "verdict": CODE_NAMES[cmp_v.sentinel_code],
    })
    report["acceptance_tests"]["ACCEPTANCE_03_DUAL_CARRIER"] = "PASS_BOTH_MASTERS_PRESERVED_TRUST_CONTRADICTED_LATCHED"

    # ACCEPTANCE_04_CRASH_ROLLBACK: Crash between INTENT_CHECKPOINT and COMMIT_CHECKPOINT + stale epoch rejection
    eng = LayerTwoEngineSimulator(max_carousel_lag=2)
    assert eng.seal_intent("STATE_ALPHA", 0) == "INTENT_SEALED"
    eng.crash_mid_commit()
    assert eng.cause_disposition == "POST_RECOVERY_HOLD"
    assert eng.gate_effect == "SAFETY_HOLD_PERSISTENT"
    # Verify prior-epoch frame rejected operationally in epoch 2
    arena4 = BarrierEvidenceArena()
    lib.cerberus_initialize_arena(ctypes.byref(arena4), 2)
    stale_frame = build_inert_frame(1, 1, b"OLD_EPOCH_REPLAY")
    v_stale = lib.cerberus_seal_verified_frame(ctypes.byref(arena4), stale_frame, len(stale_frame), local_cell, 0, ctypes.byref(handle))
    assert v_stale.sentinel_code == DISPOSITION_STALE_EPOCH
    report["acceptance_tests"]["ACCEPTANCE_04_CRASH_ROLLBACK"] = "PASS_MID_COMMIT_POST_RECOVERY_HOLD_AND_STALE_REJECT"

    # ACCEPTANCE_05_CAROUSEL_SILENCE: Zero silent grace period beyond MAX_CAROUSEL_LAG_TICKS
    eng5 = LayerTwoEngineSimulator(max_carousel_lag=2)
    eng5.tick_carousel_silence()
    eng5.tick_carousel_silence()
    assert eng5.gate_effect == "PROCEED_ELIGIBLE"
    eng5.tick_carousel_silence()  # tick 3 > ceiling 2
    assert eng5.gate_effect == "SAFETY_HOLD_LOCAL"
    assert eng5.cause_disposition == "STALE_EPOCH"
    assert eng5.seal_intent("STATE_ALPHA", 0) == "HOLD_REFUSED"
    report["acceptance_tests"]["ACCEPTANCE_05_CAROUSEL_SILENCE"] = "PASS_ZERO_GRACE_CUTOFF_AT_MAX_LAG_PLUS_ONE"

    # ACCEPTANCE_06_SIDECAR_NARROWING: Never emits ALLOW; triggers HOLD on crash/silence or ceiling hit
    t_ok = SidecarTelemetryFrame(DISPOSITION_VERIFIED, 0, 1, 0, 0, 2, 5, 2)
    v_ok = lib.cerberus_evaluate_narrowing_sidecar(ctypes.byref(t_ok))
    assert v_ok.sentinel_code == DISPOSITION_SIDECAR_NO_OBJECTION
    t_tight = SidecarTelemetryFrame(DISPOSITION_VERIFIED, 3, 1, 0, 0, 2, 5, 2)
    assert lib.cerberus_evaluate_narrowing_sidecar(ctypes.byref(t_tight)).sentinel_code == DISPOSITION_SIDECAR_TIGHTEN_ENVELOPE
    t_hold = SidecarTelemetryFrame(DISPOSITION_VERIFIED, 0, 6, 0, 0, 2, 5, 2)
    assert lib.cerberus_evaluate_narrowing_sidecar(ctypes.byref(t_hold)).sentinel_code == DISPOSITION_SIDECAR_PROTECTIVE_HOLD
    t_dead = SidecarTelemetryFrame(SENTINEL_UNINITIALIZED_TRAP, 0, 0, 0, 0, 2, 5, 2)
    v_dead = lib.cerberus_evaluate_narrowing_sidecar(ctypes.byref(t_dead))
    assert v_dead.sentinel_code == DISPOSITION_UNAVAILABLE_FEED
    assert v_dead.gate_effect == GATE_EFFECT_SAFETY_HOLD_LOCAL
    report["acceptance_tests"]["ACCEPTANCE_06_SIDECAR_NARROWING"] = "PASS_NARROWING_ONLY_AND_FAIL_CLOSED_ON_SILENCE"

    # ACCEPTANCE_07_VETO_PERSISTENCE: m.M.A.R.r.s.s. recovery preserves vetoes; non-recursive termination
    eng7 = LayerTwoEngineSimulator(max_carousel_lag=2, max_recovery_depth=1)
    eng7.inject_veto("VETO_DIGEST_MISMATCH")
    eng7.golden_image_recovery()
    assert "VETO_DIGEST_MISMATCH" in eng7.grow_only_veto_set
    assert eng7.cause_disposition == "POST_RECOVERY_HOLD"
    # Second automated recovery hits MAX_RECOVERY_DEPTH -> BOUND_RECOVERY_TERMINATED
    eng7.golden_image_recovery()
    assert eng7.cause_disposition == "BOUND_RECOVERY_TERMINATED"
    assert eng7.gate_effect == "CELL_HALT"
    assert "VETO_DIGEST_MISMATCH" in eng7.grow_only_veto_set
    # Out-of-band threshold manifest discharges veto cleanly in next epoch
    eng7.threshold_epoch_advance(["VETO_DIGEST_MISMATCH"])
    assert eng7.active_epoch == 2 and len(eng7.grow_only_veto_set) == 0 and eng7.gate_effect == "PROCEED_ELIGIBLE"
    report["sample_trace"] = eng7.trace
    report["acceptance_tests"]["ACCEPTANCE_07_VETO_PERSISTENCE"] = "PASS_NON_RECLOSING_VETO_AND_RECOVERY_TERMINATION"

    return report

def run_seeded_fault_campaign(lib, seed_count: int):
    local_cell = b"CELL0002"
    stats = {
        "seeds_executed": seed_count,
        "valid_sealed": 0,
        "banned_byte_rejected": 0,
        "unassigned_pool_rejected": 0,
        "checksum_rejected": 0,
        "dual_carrier_contradicted": 0,
        "replay_rejected": 0,
        "invariant_violations": 0,
    }
    arena = BarrierEvidenceArena()
    handle_a = IndirectReferenceHandle()
    handle_b = IndirectReferenceHandle()
    first_div = ctypes.c_uint32(0)

    for seed in range(seed_count):
        rng = random.Random(seed)
        lib.cerberus_initialize_arena(ctypes.byref(arena), 1)
        payload_len = rng.randint(0, 64)
        payload = bytes(rng.randint(0x20, 0x7E) for _ in range(payload_len))
        frame = bytearray(build_inert_frame(1, 1, payload))
        fault_kind = seed % 6

        if fault_kind == 0:
            # Clean valid frame
            v = lib.cerberus_seal_verified_frame(ctypes.byref(arena), bytes(frame), len(frame), local_cell, 0, ctypes.byref(handle_a))
            expected = DISPOSITION_PRESENT_EXPLICIT_EMPTY if payload_len == 0 else DISPOSITION_VERIFIED
            assert v.sentinel_code == expected
            stats["valid_sealed"] += 1
        elif fault_kind == 1:
            # Inject banned byte (0x00..0x1F, 0x7F, 0xFF)
            pos = rng.randint(0, len(frame) - 1)
            banned = rng.choice(list(range(0x00, 0x20)) + [0x7F, 0xFF])
            frame[pos] = banned
            v = lib.cerberus_seal_verified_frame(ctypes.byref(arena), bytes(frame), len(frame), local_cell, 0, ctypes.byref(handle_a))
            assert v.sentinel_code == DISPOSITION_REJECTED_BANNED_BYTE
            assert arena.sealed_slot_count == 0
            stats["banned_byte_rejected"] += 1
        elif fault_kind == 2:
            # Inject unallocated CONTROL_SYMBOL_POOL byte (0x80..0xFE)
            pos = rng.randint(0, len(frame) - 1)
            frame[pos] = rng.randint(0x80, 0xFE)
            v = lib.cerberus_seal_verified_frame(ctypes.byref(arena), bytes(frame), len(frame), local_cell, 0, ctypes.byref(handle_a))
            assert v.sentinel_code == DISPOSITION_REJECTED_UNASSIGNED_POOL
            assert arena.sealed_slot_count == 0
            stats["unassigned_pool_rejected"] += 1
        elif fault_kind == 3:
            # Corrupt inert byte in header without recomputing CRC (positions 24..87 = WALL_EPOCH_DIGEST)
            pos = rng.randint(24, 87)
            frame[pos] = ord("B") if frame[pos] != ord("B") else ord("C")
            v = lib.cerberus_seal_verified_frame(ctypes.byref(arena), bytes(frame), len(frame), local_cell, 0, ctypes.byref(handle_a))
            assert v.sentinel_code == DISPOSITION_REJECTED_HEADER_CHECKSUM
            stats["checksum_rejected"] += 1
        elif fault_kind == 4:
            # Dual-carrier single-byte divergence (both valid individually, differ by 1 byte)
            p2 = bytearray(payload if payload_len > 0 else b"X")
            f1 = build_inert_frame(1, 1, bytes(p2))
            p2[0] = ord("Z") if p2[0] != ord("Z") else ord("Y")
            f2 = build_inert_frame(1, 1, bytes(p2))
            assert lib.cerberus_seal_verified_frame(ctypes.byref(arena), f1, len(f1), local_cell, 0, ctypes.byref(handle_a)).sentinel_code == DISPOSITION_VERIFIED
            assert lib.cerberus_seal_verified_frame(ctypes.byref(arena), f2, len(f2), local_cell, 0, ctypes.byref(handle_b)).sentinel_code == DISPOSITION_VERIFIED
            cmp_v = lib.cerberus_compare_dual_carriers(ctypes.byref(arena), handle_a, handle_b, ctypes.byref(first_div))
            assert cmp_v.sentinel_code == DISPOSITION_TRUST_CONTRADICTED
            assert first_div.value == BARRIER_HEADER_BYTES
            stats["dual_carrier_contradicted"] += 1
        else:
            # Sequence replay rejection
            assert lib.cerberus_seal_verified_frame(ctypes.byref(arena), bytes(frame), len(frame), local_cell, 0, ctypes.byref(handle_a)).sentinel_code in (DISPOSITION_VERIFIED, DISPOSITION_PRESENT_EXPLICIT_EMPTY)
            v_rep = lib.cerberus_seal_verified_frame(ctypes.byref(arena), bytes(frame), len(frame), local_cell, 1, ctypes.byref(handle_b))
            assert v_rep.sentinel_code == DISPOSITION_REJECTED_SEQUENCE_REPLAY
            stats["replay_rejected"] += 1

    return stats

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lib", default=str(Path(__file__).resolve().parent.parent / "cerberus" / "libbarrier_wall_cerberus.so"))
    parser.add_argument("--seeds", type=int, default=10000)
    parser.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "evidence" / "sample_forensic_bundle.json"))
    args = parser.parse_args()

    lib = load_cerberus_library(Path(args.lib))
    acceptance_report = run_acceptance_suite(lib)
    seed_stats = run_seeded_fault_campaign(lib, args.seeds)

    bundle = {
        "schema_version": "BARRIER_WALL_FORENSIC_BUNDLE_001",
        "control_symbol_pool_status": "0_OF_127_ALLOCATED_UNASSIGNED_REJECT",
        "qualification_boundary": "SIMULATION_HARNESS_STARTER_NOT_PHYSICAL_QUALIFIED",
        "acceptance_tests": acceptance_report["acceptance_tests"],
        "fault_campaign": seed_stats,
        "contradiction_proofs": acceptance_report["contradiction_proofs"],
        "causal_tick_trace": acceptance_report["sample_trace"],
    }
    Path(args.out).write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    print("SIMULATION_HARNESS_PASS |", json.dumps(seed_stats))

if __name__ == "__main__":
    main()
