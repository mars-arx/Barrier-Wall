#ifndef BARRIER_WALL_CERBERUS_HEADER
#define BARRIER_WALL_CERBERUS_HEADER

#include <stdint.h>
#include <stddef.h>

/* ==========================================================================
 * BARRIER WALL — CERBERUS PRIMARY SENTINEL (C99, ZERO HEAP, ZERO RECURSION)
 * Profile: BARRIER_WALL_PROFILE_001 | 216-Byte BARRIER_WALL_001 Header
 * Naming Standard: Human-Readable Words Only, 5-Character Minimum
 * Control Symbol Pool (0x80-0xFE): 0 / 127 Allocated (UNASSIGNED_REJECT)
 * ========================================================================== */

#define BARRIER_HEADER_BYTES          216u
#define BARRIER_MARKER_BYTES          16u
#define BARRIER_MAX_PAYLOAD_BYTES     4096u
#define BARRIER_MAX_PAYLOAD_STRIDES   512u   /* 512 * 8-byte tiles = 4096 bytes */
#define BARRIER_MAX_DIRECT_SLOTS      64u
#define BARRIER_FORENSIC_WATERMARK    48u    /* Hard ingress cutoff watermark */
#define BARRIER_MAX_VETO_SLOTS        32u
#define BARRIER_GUARD_CANARY_PATTERN  0xFFu  /* Banned byte canary bracketing buffers */

/* Non-Zero Hamming-Separated Sentinel Discriminants
 * 0x0000 is PERMANENTLY RESERVED for SENTINEL_UNINITIALIZED_TRAP. */
typedef enum BarrierSentinelCode {
    SENTINEL_UNINITIALIZED_TRAP                 = 0x0000u,

    /* Positive & Valid Ordinary States */
    DISPOSITION_VERIFIED                        = 0x3C5Au,
    DISPOSITION_PRESENT_EXPLICIT_EMPTY          = 0x3C69u,

    /* Border Grammar & Framing Rejections (Layer 0/1) */
    DISPOSITION_REJECTED_BANNED_BYTE            = 0x5A3Cu,
    DISPOSITION_REJECTED_UNASSIGNED_POOL        = 0x5A63u,
    DISPOSITION_REJECTED_PROTOCOL_MARKER        = 0x5AC3u,
    DISPOSITION_REJECTED_HEADER_CHECKSUM        = 0x5A96u,
    DISPOSITION_REJECTED_NON_RETURN_LOOP        = 0x693Cu,
    DISPOSITION_REJECTED_HEX_ENCODING           = 0x695Au,
    DISPOSITION_REJECTED_SEQUENCE_REPLAY        = 0x69A5u,

    /* Universal Boundedness Exhaustion Sentinels (K-BUDGET) */
    BOUND_PAYLOAD_LENGTH_EXCEEDED               = 0x963Cu,
    BOUND_QUEUE_CAPACITY_FULL                   = 0x965Au,
    BOUND_FORENSIC_WATERMARK_CUTOFF             = 0x96A5u,
    BOUND_STATIC_TABLE_EXHAUSTED                = 0x96C3u,
    BOUND_ARITHMETIC_CEILING_HIT                = 0xA53Cu,
    BOUND_LOOP_ITERATION_EXHAUSTED              = 0xA569u,
    BOUND_CANARY_CORRUPTION_TRAP                = 0xA596u,

    /* Reference-of-Reference Sentinels (K-REFERENCE: INDIRECT -> DIRECT -> Master) */
    INDIRECT_REFERENCE_UNINITIALIZED_TRAP       = 0xC33Cu,
    INDIRECT_REFERENCE_INDEX_OUT_OF_BOUNDS      = 0xC35Au,
    INDIRECT_REFERENCE_EPOCH_STALE              = 0xC369u,
    INDIRECT_REFERENCE_ORIGIN_NO_PRIOR          = 0xC396u,
    DIRECT_REFERENCE_SLOT_UNALLOCATED           = 0xC3A5u,
    DIRECT_REFERENCE_TARGET_QUARANTINED         = 0xC3C3u,
    DIRECT_REFERENCE_MASTER_DIGEST_MISMATCH     = 0xC53Au,
    DIRECT_REFERENCE_SLICE_OUT_OF_BOUNDS        = 0xC565u,

    /* Operational Holds, Contradictions & Constitutional Latches */
    DISPOSITION_STALE_EPOCH                     = 0x993Cu,
    DISPOSITION_UNAVAILABLE_FEED                = 0x995Au,
    DISPOSITION_SIDECAR_NO_OBJECTION            = 0x663Cu,
    DISPOSITION_SIDECAR_TIGHTEN_ENVELOPE        = 0x665Au,
    DISPOSITION_SIDECAR_PROTECTIVE_HOLD         = 0x9969u,
    DISPOSITION_TRUST_CONTRADICTED              = 0xF03Cu,
    DISPOSITION_EXPLICIT_VETO                   = 0xF05Au,
    DISPOSITION_POST_RECOVERY_HOLD              = 0xF069u,
    DISPOSITION_CELL_HALT                       = 0xF0A5u
} BarrierSentinelCode;

/* Orthogonal Operational Gate Effect (EFFECT != CATEGORY) */
typedef enum BarrierGateEffect {
    GATE_EFFECT_UNINITIALIZED_TRAP   = 0x0000u,
    GATE_EFFECT_PROCEED_ELIGIBLE     = 0x33CCu,
    GATE_EFFECT_SAFETY_HOLD_LOCAL    = 0x55AAu,
    GATE_EFFECT_SAFETY_HOLD_PERSIST  = 0xAA55u,
    GATE_EFFECT_CELL_HALT            = 0xCC33u
} BarrierGateEffect;

/* Closed Tagged Verdict Returned Across All Sentinel Boundaries */
typedef struct BarrierVerdict {
    uint16_t sentinel_code;
    uint16_t gate_effect;
    uint32_t offending_offset;
    uint32_t observed_checksum;
    uint32_t expected_checksum;
} BarrierVerdict;

/* Parsed 216-Byte Inert Bootstrap Header */
typedef struct BarrierHeaderFields {
    uint16_t validity_tag;
    uint32_t epoch_identifier;
    uint32_t sequence_number;
    uint32_t payload_length;
    uint32_t header_checksum;
    uint8_t  wall_epoch_digest[64];
    uint8_t  cell_lane_identifier[8];
    uint8_t  message_identifier[16];
    uint8_t  origin_label[8];
    uint8_t  destination_label[8];
    uint8_t  prior_chunk_digest[64];
} BarrierHeaderFields;

/* Level-1 Direct Reference Descriptor (Immutable Once Sealed) */
typedef struct DirectReferenceEntry {
    uint16_t slot_state_tag;
    uint16_t quarantine_tag;
    uint32_t epoch_generation;
    uint32_t sequence_number;
    uint32_t byte_length;
    uint32_t content_crc32;
} DirectReferenceEntry;

/* Level-2 Indirect Reference Handle (Reference of a Reference) */
typedef struct IndirectReferenceHandle {
    uint16_t handle_state_tag;
    uint16_t direct_slot_index;
    uint32_t epoch_generation;
} IndirectReferenceHandle;

/* Guarded Two-Zone Receive Catcher & Sealed Evidence Arena (Option B Pure C Twin) */
typedef struct BarrierEvidenceArena {
    uint16_t initialized_tag;
    uint32_t active_epoch;
    uint32_t sealed_slot_count;
    uint8_t  canary_head[8];
    DirectReferenceEntry direct_table[BARRIER_MAX_DIRECT_SLOTS];
    uint8_t  sealed_masters[BARRIER_MAX_DIRECT_SLOTS][BARRIER_HEADER_BYTES + BARRIER_MAX_PAYLOAD_BYTES];
    uint8_t  canary_tail[8];
} BarrierEvidenceArena;

/* One-Way Epistemic Telemetry Input to NARROWING_SIDECAR (Zero ALLOW Variant) */
typedef struct SidecarTelemetryFrame {
    uint16_t frame_tag;
    uint32_t observation_banned_hits;
    uint32_t observation_deskew_ticks;
    uint32_t observation_carousel_lag;
    uint32_t statement_veto_events;
    uint32_t max_carousel_lag_limit;
    uint32_t max_deskew_ticks_limit;
    uint32_t tighten_deskew_threshold;
} SidecarTelemetryFrame;

/* Public Cerberus C API (Exported for Python ctypes & Direct C Linking) */
BarrierVerdict cerberus_initialize_arena(BarrierEvidenceArena *arena_ptr, uint32_t initial_epoch);
BarrierVerdict cerberus_scan_inert_buffer(const uint8_t *buffer_ptr, uint32_t byte_length);
uint32_t       cerberus_compute_crc32(const uint8_t *buffer_ptr, uint32_t byte_length);

BarrierVerdict cerberus_parse_and_verify_header(
    const uint8_t       *frame_ptr,
    uint32_t             frame_length,
    const uint8_t       *local_cell_label_eight,
    uint32_t             expected_epoch,
    uint32_t             last_sequence_number,
    BarrierHeaderFields *out_header_ptr
);

BarrierVerdict cerberus_seal_verified_frame(
    BarrierEvidenceArena    *arena_ptr,
    const uint8_t           *frame_ptr,
    uint32_t                 frame_length,
    const uint8_t           *local_cell_label_eight,
    uint32_t                 last_sequence_number,
    IndirectReferenceHandle *out_handle_ptr
);

BarrierVerdict cerberus_compare_dual_carriers(
    const BarrierEvidenceArena    *arena_ptr,
    IndirectReferenceHandle        primary_handle,
    IndirectReferenceHandle        secondary_handle,
    uint32_t                      *out_first_divergence
);

BarrierVerdict cerberus_dereference_two_hop(
    const BarrierEvidenceArena *arena_ptr,
    IndirectReferenceHandle     indirect_handle,
    uint32_t                   *out_direct_slot,
    uint32_t                   *out_byte_length
);

BarrierVerdict cerberus_evaluate_narrowing_sidecar(
    const SidecarTelemetryFrame *telemetry_ptr
);

#endif /* BARRIER_WALL_CERBERUS_HEADER */
