#include "barrier_wall_cerberus.h"

/* ==========================================================================
 * BARRIER WALL — CERBERUS PRIMARY SENTINEL IMPLEMENTATION (C99)
 * - Zero dynamic heap allocation (no malloc/calloc/realloc/free, no VLAs)
 * - Zero recursion (statically acyclic call graph)
 * - Zero bare boolean / NULL returns on sentinel boundaries
 * - Tier-1 straight-line unrolled header & 2-hop reference checks
 * - Tier-2 fixed 8-byte tiled unrolling bounded by BARRIER_MAX_PAYLOAD_STRIDES
 * ========================================================================== */

static const uint8_t EXPECTED_PROTOCOL_MARKER[16] = {
    'B','A','R','R','I','E','R','_','W','A','L','L','_','0','0','1'
};

static BarrierVerdict make_verdict(
    uint16_t sentinel_code,
    uint16_t gate_effect,
    uint32_t offending_offset,
    uint32_t observed_checksum,
    uint32_t expected_checksum
) {
    BarrierVerdict result;
    result.sentinel_code = sentinel_code;
    result.gate_effect = gate_effect;
    result.offending_offset = offending_offset;
    result.observed_checksum = observed_checksum;
    result.expected_checksum = expected_checksum;
    return result;
}

/* Classify a single wire byte strictly on Bit-7 & banned control ranges */
static uint16_t classify_wire_byte(uint8_t value) {
    if (value >= 0x20u && value <= 0x7Eu) {
        return DISPOSITION_VERIFIED;
    }
    if (value >= 0x80u && value <= 0xFEu) {
        /* CONTROL_SYMBOL_POOL: 0 / 127 allocated -> UNASSIGNED_REJECT */
        return DISPOSITION_REJECTED_UNASSIGNED_POOL;
    }
    /* 0x00-0x1F, 0x7F, 0xFF permanently banned */
    return DISPOSITION_REJECTED_BANNED_BYTE;
}

/* Parse a single uppercase hex ASCII character (0-9, A-F) without silent fallback */
static uint16_t decode_hex_nibble(uint8_t ascii_byte, uint8_t *out_nibble) {
    if (ascii_byte >= '0' && ascii_byte <= '9') {
        *out_nibble = (uint8_t)(ascii_byte - '0');
        return DISPOSITION_VERIFIED;
    }
    if (ascii_byte >= 'A' && ascii_byte <= 'F') {
        *out_nibble = (uint8_t)(ascii_byte - 'A' + 10u);
        return DISPOSITION_VERIFIED;
    }
    *out_nibble = 0u;
    return DISPOSITION_REJECTED_HEX_ENCODING;
}

/* Tier-1 Fully Unrolled 8-Hex-Char Uppercase -> uint32_t Parser (Zero Loops) */
static uint16_t parse_unrolled_hex32(const uint8_t *eight_bytes, uint32_t *out_value) {
    uint8_t n0 = 0u, n1 = 0u, n2 = 0u, n3 = 0u;
    uint8_t n4 = 0u, n5 = 0u, n6 = 0u, n7 = 0u;
    uint16_t v0 = decode_hex_nibble(eight_bytes[0], &n0);
    uint16_t v1 = decode_hex_nibble(eight_bytes[1], &n1);
    uint16_t v2 = decode_hex_nibble(eight_bytes[2], &n2);
    uint16_t v3 = decode_hex_nibble(eight_bytes[3], &n3);
    uint16_t v4 = decode_hex_nibble(eight_bytes[4], &n4);
    uint16_t v5 = decode_hex_nibble(eight_bytes[5], &n5);
    uint16_t v6 = decode_hex_nibble(eight_bytes[6], &n6);
    uint16_t v7 = decode_hex_nibble(eight_bytes[7], &n7);

    if (v0 != DISPOSITION_VERIFIED || v1 != DISPOSITION_VERIFIED ||
        v2 != DISPOSITION_VERIFIED || v3 != DISPOSITION_VERIFIED ||
        v4 != DISPOSITION_VERIFIED || v5 != DISPOSITION_VERIFIED ||
        v6 != DISPOSITION_VERIFIED || v7 != DISPOSITION_VERIFIED) {
        *out_value = 0u;
        return DISPOSITION_REJECTED_HEX_ENCODING;
    }

    *out_value = ((uint32_t)n0 << 28) | ((uint32_t)n1 << 24) |
                 ((uint32_t)n2 << 20) | ((uint32_t)n3 << 16) |
                 ((uint32_t)n4 << 12) | ((uint32_t)n5 << 8)  |
                 ((uint32_t)n6 << 4)  | ((uint32_t)n7);
    return DISPOSITION_VERIFIED;
}

/* Tier-1 Unrolled 8-Byte Guard Canary Verification (Zero Loops) */
static uint16_t verify_arena_canaries(const BarrierEvidenceArena *arena_ptr) {
    if (arena_ptr == 0) {
        return SENTINEL_UNINITIALIZED_TRAP;
    }
    if (arena_ptr->initialized_tag != DISPOSITION_VERIFIED) {
        return SENTINEL_UNINITIALIZED_TRAP;
    }
    if (arena_ptr->canary_head[0] != BARRIER_GUARD_CANARY_PATTERN ||
        arena_ptr->canary_head[1] != BARRIER_GUARD_CANARY_PATTERN ||
        arena_ptr->canary_head[2] != BARRIER_GUARD_CANARY_PATTERN ||
        arena_ptr->canary_head[3] != BARRIER_GUARD_CANARY_PATTERN ||
        arena_ptr->canary_head[4] != BARRIER_GUARD_CANARY_PATTERN ||
        arena_ptr->canary_head[5] != BARRIER_GUARD_CANARY_PATTERN ||
        arena_ptr->canary_head[6] != BARRIER_GUARD_CANARY_PATTERN ||
        arena_ptr->canary_head[7] != BARRIER_GUARD_CANARY_PATTERN) {
        return BOUND_CANARY_CORRUPTION_TRAP;
    }
    if (arena_ptr->canary_tail[0] != BARRIER_GUARD_CANARY_PATTERN ||
        arena_ptr->canary_tail[1] != BARRIER_GUARD_CANARY_PATTERN ||
        arena_ptr->canary_tail[2] != BARRIER_GUARD_CANARY_PATTERN ||
        arena_ptr->canary_tail[3] != BARRIER_GUARD_CANARY_PATTERN ||
        arena_ptr->canary_tail[4] != BARRIER_GUARD_CANARY_PATTERN ||
        arena_ptr->canary_tail[5] != BARRIER_GUARD_CANARY_PATTERN ||
        arena_ptr->canary_tail[6] != BARRIER_GUARD_CANARY_PATTERN ||
        arena_ptr->canary_tail[7] != BARRIER_GUARD_CANARY_PATTERN) {
        return BOUND_CANARY_CORRUPTION_TRAP;
    }
    return DISPOSITION_VERIFIED;
}

/* Deterministic IEEE 802.3 CRC-32 (Bitwise, Zero Mutable Global State, Bounded) */
static uint32_t crc32_step_byte(uint32_t crc_state, uint8_t byte_value) {
    uint32_t acc = crc_state ^ (uint32_t)byte_value;
    /* Tier-1 Fully Unrolled 8-Bit Polynomial Step */
    acc = (acc >> 1) ^ (0xEDB88320u & (0u - (acc & 1u)));
    acc = (acc >> 1) ^ (0xEDB88320u & (0u - (acc & 1u)));
    acc = (acc >> 1) ^ (0xEDB88320u & (0u - (acc & 1u)));
    acc = (acc >> 1) ^ (0xEDB88320u & (0u - (acc & 1u)));
    acc = (acc >> 1) ^ (0xEDB88320u & (0u - (acc & 1u)));
    acc = (acc >> 1) ^ (0xEDB88320u & (0u - (acc & 1u)));
    acc = (acc >> 1) ^ (0xEDB88320u & (0u - (acc & 1u)));
    acc = (acc >> 1) ^ (0xEDB88320u & (0u - (acc & 1u)));
    return acc;
}

uint32_t cerberus_compute_crc32(const uint8_t *buffer_ptr, uint32_t byte_length) {
    uint32_t crc = 0xFFFFFFFFu;
    uint32_t max_bytes = BARRIER_HEADER_BYTES + BARRIER_MAX_PAYLOAD_BYTES;
    uint32_t bounded_len = (byte_length <= max_bytes) ? byte_length : max_bytes;
    uint32_t full_tiles = bounded_len / 8u;
    uint32_t tail_bytes = bounded_len % 8u;
    uint32_t tile_idx = 0u;
    uint32_t offset = 0u;

    if (buffer_ptr == 0) {
        return 0u;
    }

    /* Tier-2 Fixed 8-Byte Tile Strided Unrolling */
    for (tile_idx = 0u; tile_idx < full_tiles && tile_idx <= (BARRIER_MAX_PAYLOAD_STRIDES + 27u); ++tile_idx) {
        crc = crc32_step_byte(crc, buffer_ptr[offset + 0u]);
        crc = crc32_step_byte(crc, buffer_ptr[offset + 1u]);
        crc = crc32_step_byte(crc, buffer_ptr[offset + 2u]);
        crc = crc32_step_byte(crc, buffer_ptr[offset + 3u]);
        crc = crc32_step_byte(crc, buffer_ptr[offset + 4u]);
        crc = crc32_step_byte(crc, buffer_ptr[offset + 5u]);
        crc = crc32_step_byte(crc, buffer_ptr[offset + 6u]);
        crc = crc32_step_byte(crc, buffer_ptr[offset + 7u]);
        offset += 8u;
    }

    /* Unrolled Fixed Tail Block (0..7 bytes) */
    if (tail_bytes >= 1u) { crc = crc32_step_byte(crc, buffer_ptr[offset + 0u]); }
    if (tail_bytes >= 2u) { crc = crc32_step_byte(crc, buffer_ptr[offset + 1u]); }
    if (tail_bytes >= 3u) { crc = crc32_step_byte(crc, buffer_ptr[offset + 2u]); }
    if (tail_bytes >= 4u) { crc = crc32_step_byte(crc, buffer_ptr[offset + 3u]); }
    if (tail_bytes >= 5u) { crc = crc32_step_byte(crc, buffer_ptr[offset + 4u]); }
    if (tail_bytes >= 6u) { crc = crc32_step_byte(crc, buffer_ptr[offset + 5u]); }
    if (tail_bytes >= 7u) { crc = crc32_step_byte(crc, buffer_ptr[offset + 6u]); }

    return ~crc;
}

/* Pre-CPU Bit-7 Allowlist Gate (Tier-2 Fixed 8-Byte Tiled Unrolling) */
BarrierVerdict cerberus_scan_inert_buffer(const uint8_t *buffer_ptr, uint32_t byte_length) {
    uint32_t max_bytes = BARRIER_HEADER_BYTES + BARRIER_MAX_PAYLOAD_BYTES;
    uint32_t full_tiles = 0u;
    uint32_t tail_bytes = 0u;
    uint32_t tile_idx = 0u;
    uint32_t offset = 0u;

    if (buffer_ptr == 0) {
        return make_verdict(SENTINEL_UNINITIALIZED_TRAP, GATE_EFFECT_CELL_HALT, 0u, 0u, 0u);
    }
    if (byte_length > max_bytes) {
        return make_verdict(BOUND_PAYLOAD_LENGTH_EXCEEDED, GATE_EFFECT_SAFETY_HOLD_LOCAL, byte_length, 0u, 0u);
    }

    full_tiles = byte_length / 8u;
    tail_bytes = byte_length % 8u;

    for (tile_idx = 0u; tile_idx < full_tiles; ++tile_idx) {
        if (tile_idx > (BARRIER_MAX_PAYLOAD_STRIDES + 27u)) {
            return make_verdict(BOUND_LOOP_ITERATION_EXHAUSTED, GATE_EFFECT_CELL_HALT, offset, 0u, 0u);
        }
        uint16_t c0 = classify_wire_byte(buffer_ptr[offset + 0u]);
        uint16_t c1 = classify_wire_byte(buffer_ptr[offset + 1u]);
        uint16_t c2 = classify_wire_byte(buffer_ptr[offset + 2u]);
        uint16_t c3 = classify_wire_byte(buffer_ptr[offset + 3u]);
        uint16_t c4 = classify_wire_byte(buffer_ptr[offset + 4u]);
        uint16_t c5 = classify_wire_byte(buffer_ptr[offset + 5u]);
        uint16_t c6 = classify_wire_byte(buffer_ptr[offset + 6u]);
        uint16_t c7 = classify_wire_byte(buffer_ptr[offset + 7u]);

        if (c0 != DISPOSITION_VERIFIED) { return make_verdict(c0, GATE_EFFECT_SAFETY_HOLD_LOCAL, offset + 0u, 0u, 0u); }
        if (c1 != DISPOSITION_VERIFIED) { return make_verdict(c1, GATE_EFFECT_SAFETY_HOLD_LOCAL, offset + 1u, 0u, 0u); }
        if (c2 != DISPOSITION_VERIFIED) { return make_verdict(c2, GATE_EFFECT_SAFETY_HOLD_LOCAL, offset + 2u, 0u, 0u); }
        if (c3 != DISPOSITION_VERIFIED) { return make_verdict(c3, GATE_EFFECT_SAFETY_HOLD_LOCAL, offset + 3u, 0u, 0u); }
        if (c4 != DISPOSITION_VERIFIED) { return make_verdict(c4, GATE_EFFECT_SAFETY_HOLD_LOCAL, offset + 4u, 0u, 0u); }
        if (c5 != DISPOSITION_VERIFIED) { return make_verdict(c5, GATE_EFFECT_SAFETY_HOLD_LOCAL, offset + 5u, 0u, 0u); }
        if (c6 != DISPOSITION_VERIFIED) { return make_verdict(c6, GATE_EFFECT_SAFETY_HOLD_LOCAL, offset + 6u, 0u, 0u); }
        if (c7 != DISPOSITION_VERIFIED) { return make_verdict(c7, GATE_EFFECT_SAFETY_HOLD_LOCAL, offset + 7u, 0u, 0u); }
        offset += 8u;
    }

    if (tail_bytes >= 1u) { uint16_t c = classify_wire_byte(buffer_ptr[offset + 0u]); if (c != DISPOSITION_VERIFIED) return make_verdict(c, GATE_EFFECT_SAFETY_HOLD_LOCAL, offset + 0u, 0u, 0u); }
    if (tail_bytes >= 2u) { uint16_t c = classify_wire_byte(buffer_ptr[offset + 1u]); if (c != DISPOSITION_VERIFIED) return make_verdict(c, GATE_EFFECT_SAFETY_HOLD_LOCAL, offset + 1u, 0u, 0u); }
    if (tail_bytes >= 3u) { uint16_t c = classify_wire_byte(buffer_ptr[offset + 2u]); if (c != DISPOSITION_VERIFIED) return make_verdict(c, GATE_EFFECT_SAFETY_HOLD_LOCAL, offset + 2u, 0u, 0u); }
    if (tail_bytes >= 4u) { uint16_t c = classify_wire_byte(buffer_ptr[offset + 3u]); if (c != DISPOSITION_VERIFIED) return make_verdict(c, GATE_EFFECT_SAFETY_HOLD_LOCAL, offset + 3u, 0u, 0u); }
    if (tail_bytes >= 5u) { uint16_t c = classify_wire_byte(buffer_ptr[offset + 4u]); if (c != DISPOSITION_VERIFIED) return make_verdict(c, GATE_EFFECT_SAFETY_HOLD_LOCAL, offset + 4u, 0u, 0u); }
    if (tail_bytes >= 6u) { uint16_t c = classify_wire_byte(buffer_ptr[offset + 5u]); if (c != DISPOSITION_VERIFIED) return make_verdict(c, GATE_EFFECT_SAFETY_HOLD_LOCAL, offset + 5u, 0u, 0u); }
    if (tail_bytes >= 7u) { uint16_t c = classify_wire_byte(buffer_ptr[offset + 6u]); if (c != DISPOSITION_VERIFIED) return make_verdict(c, GATE_EFFECT_SAFETY_HOLD_LOCAL, offset + 6u, 0u, 0u); }

    return make_verdict(DISPOSITION_VERIFIED, GATE_EFFECT_PROCEED_ELIGIBLE, 0u, 0u, 0u);
}

BarrierVerdict cerberus_initialize_arena(BarrierEvidenceArena *arena_ptr, uint32_t initial_epoch) {
    uint32_t slot = 0u;
    uint32_t i = 0u;

    if (arena_ptr == 0 || initial_epoch == 0u) {
        return make_verdict(SENTINEL_UNINITIALIZED_TRAP, GATE_EFFECT_CELL_HALT, 0u, 0u, 0u);
    }

    arena_ptr->initialized_tag = DISPOSITION_VERIFIED;
    arena_ptr->active_epoch = initial_epoch;
    arena_ptr->sealed_slot_count = 0u;

    /* Unrolled Canary Initialization */
    arena_ptr->canary_head[0] = BARRIER_GUARD_CANARY_PATTERN;
    arena_ptr->canary_head[1] = BARRIER_GUARD_CANARY_PATTERN;
    arena_ptr->canary_head[2] = BARRIER_GUARD_CANARY_PATTERN;
    arena_ptr->canary_head[3] = BARRIER_GUARD_CANARY_PATTERN;
    arena_ptr->canary_head[4] = BARRIER_GUARD_CANARY_PATTERN;
    arena_ptr->canary_head[5] = BARRIER_GUARD_CANARY_PATTERN;
    arena_ptr->canary_head[6] = BARRIER_GUARD_CANARY_PATTERN;
    arena_ptr->canary_head[7] = BARRIER_GUARD_CANARY_PATTERN;

    arena_ptr->canary_tail[0] = BARRIER_GUARD_CANARY_PATTERN;
    arena_ptr->canary_tail[1] = BARRIER_GUARD_CANARY_PATTERN;
    arena_ptr->canary_tail[2] = BARRIER_GUARD_CANARY_PATTERN;
    arena_ptr->canary_tail[3] = BARRIER_GUARD_CANARY_PATTERN;
    arena_ptr->canary_tail[4] = BARRIER_GUARD_CANARY_PATTERN;
    arena_ptr->canary_tail[5] = BARRIER_GUARD_CANARY_PATTERN;
    arena_ptr->canary_tail[6] = BARRIER_GUARD_CANARY_PATTERN;
    arena_ptr->canary_tail[7] = BARRIER_GUARD_CANARY_PATTERN;

    for (slot = 0u; slot < BARRIER_MAX_DIRECT_SLOTS; ++slot) {
        arena_ptr->direct_table[slot].slot_state_tag = DIRECT_REFERENCE_SLOT_UNALLOCATED;
        arena_ptr->direct_table[slot].quarantine_tag = DISPOSITION_VERIFIED;
        arena_ptr->direct_table[slot].epoch_generation = 0u;
        arena_ptr->direct_table[slot].sequence_number = 0u;
        arena_ptr->direct_table[slot].byte_length = 0u;
        arena_ptr->direct_table[slot].content_crc32 = 0u;
        for (i = 0u; i < 8u; ++i) {
            arena_ptr->sealed_masters[slot][i] = BARRIER_GUARD_CANARY_PATTERN;
        }
    }

    return make_verdict(DISPOSITION_VERIFIED, GATE_EFFECT_PROCEED_ELIGIBLE, 0u, 0u, 0u);
}

/* Cheap-First Sound Elimination Order (Doctrine P20 / M10):
 * (1) Bit-7 Allowlist -> (2) PROTOCOL_MARKER & PAYLOAD_LENGTH ->
 * (3) HEADER_CHECKSUM -> (4) Epoch, Non-Return & Sequence Continuity */
BarrierVerdict cerberus_parse_and_verify_header(
    const uint8_t       *frame_ptr,
    uint32_t             frame_length,
    const uint8_t       *local_cell_label_eight,
    uint32_t             expected_epoch,
    uint32_t             last_sequence_number,
    BarrierHeaderFields *out_header_ptr
) {
    BarrierVerdict scan_verdict;
    uint32_t computed_crc = 0u;
    uint32_t declared_crc = 0u;
    uint32_t parsed_epoch = 0u;
    uint32_t parsed_seq = 0u;
    uint32_t parsed_len = 0u;
    uint16_t rc = 0u;
    uint32_t idx = 0u;
    uint8_t  same_origin = 1u;

    if (frame_ptr == 0 || local_cell_label_eight == 0 || out_header_ptr == 0) {
        return make_verdict(SENTINEL_UNINITIALIZED_TRAP, GATE_EFFECT_CELL_HALT, 0u, 0u, 0u);
    }

    out_header_ptr->validity_tag = SENTINEL_UNINITIALIZED_TRAP;

    if (frame_length < BARRIER_HEADER_BYTES ||
        frame_length > (BARRIER_HEADER_BYTES + BARRIER_MAX_PAYLOAD_BYTES)) {
        return make_verdict(BOUND_PAYLOAD_LENGTH_EXCEEDED, GATE_EFFECT_SAFETY_HOLD_LOCAL, frame_length, 0u, 0u);
    }

    /* Step 1: Pre-CPU Bit-7 Allowlist Gate over entire frame */
    scan_verdict = cerberus_scan_inert_buffer(frame_ptr, frame_length);
    if (scan_verdict.sentinel_code != DISPOSITION_VERIFIED) {
        return scan_verdict;
    }

    /* Step 2: Tier-1 Straight-Line Unrolled PROTOCOL_MARKER Check (Bytes 0..15) */
    if (frame_ptr[0]  != EXPECTED_PROTOCOL_MARKER[0]  || frame_ptr[1]  != EXPECTED_PROTOCOL_MARKER[1]  ||
        frame_ptr[2]  != EXPECTED_PROTOCOL_MARKER[2]  || frame_ptr[3]  != EXPECTED_PROTOCOL_MARKER[3]  ||
        frame_ptr[4]  != EXPECTED_PROTOCOL_MARKER[4]  || frame_ptr[5]  != EXPECTED_PROTOCOL_MARKER[5]  ||
        frame_ptr[6]  != EXPECTED_PROTOCOL_MARKER[6]  || frame_ptr[7]  != EXPECTED_PROTOCOL_MARKER[7]  ||
        frame_ptr[8]  != EXPECTED_PROTOCOL_MARKER[8]  || frame_ptr[9]  != EXPECTED_PROTOCOL_MARKER[9]  ||
        frame_ptr[10] != EXPECTED_PROTOCOL_MARKER[10] || frame_ptr[11] != EXPECTED_PROTOCOL_MARKER[11] ||
        frame_ptr[12] != EXPECTED_PROTOCOL_MARKER[12] || frame_ptr[13] != EXPECTED_PROTOCOL_MARKER[13] ||
        frame_ptr[14] != EXPECTED_PROTOCOL_MARKER[14] || frame_ptr[15] != EXPECTED_PROTOCOL_MARKER[15]) {
        return make_verdict(DISPOSITION_REJECTED_PROTOCOL_MARKER, GATE_EFFECT_SAFETY_HOLD_LOCAL, 0u, 0u, 0u);
    }

    /* Step 3: Parse PAYLOAD_LENGTH (Bytes 200..207) and HEADER_CHECKSUM (Bytes 208..215) */
    rc = parse_unrolled_hex32(&frame_ptr[200], &parsed_len);
    if (rc != DISPOSITION_VERIFIED) {
        return make_verdict(rc, GATE_EFFECT_SAFETY_HOLD_LOCAL, 200u, 0u, 0u);
    }
    if (parsed_len > BARRIER_MAX_PAYLOAD_BYTES || (BARRIER_HEADER_BYTES + parsed_len) != frame_length) {
        return make_verdict(BOUND_PAYLOAD_LENGTH_EXCEEDED, GATE_EFFECT_SAFETY_HOLD_LOCAL, 200u, frame_length, parsed_len);
    }

    rc = parse_unrolled_hex32(&frame_ptr[208], &declared_crc);
    if (rc != DISPOSITION_VERIFIED) {
        return make_verdict(rc, GATE_EFFECT_SAFETY_HOLD_LOCAL, 208u, 0u, 0u);
    }
    computed_crc = cerberus_compute_crc32(frame_ptr, 208u);
    if (computed_crc != declared_crc) {
        return make_verdict(DISPOSITION_REJECTED_HEADER_CHECKSUM, GATE_EFFECT_SAFETY_HOLD_LOCAL, 208u, computed_crc, declared_crc);
    }

    /* Step 4: Parse EPOCH_IDENTIFIER (16..23) & SEQUENCE_NUMBER (128..135) */
    rc = parse_unrolled_hex32(&frame_ptr[16], &parsed_epoch);
    if (rc != DISPOSITION_VERIFIED) {
        return make_verdict(rc, GATE_EFFECT_SAFETY_HOLD_LOCAL, 16u, 0u, 0u);
    }
    if (parsed_epoch != expected_epoch) {
        return make_verdict(DISPOSITION_STALE_EPOCH, GATE_EFFECT_SAFETY_HOLD_LOCAL, 16u, parsed_epoch, expected_epoch);
    }

    rc = parse_unrolled_hex32(&frame_ptr[128], &parsed_seq);
    if (rc != DISPOSITION_VERIFIED) {
        return make_verdict(rc, GATE_EFFECT_SAFETY_HOLD_LOCAL, 128u, 0u, 0u);
    }
    if (parsed_seq == 0xFFFFFFFFu) {
        return make_verdict(BOUND_ARITHMETIC_CEILING_HIT, GATE_EFFECT_SAFETY_HOLD_PERSIST, 128u, parsed_seq, 0xFFFFFFFFu);
    }
    if (parsed_seq <= last_sequence_number) {
        return make_verdict(DISPOSITION_REJECTED_SEQUENCE_REPLAY, GATE_EFFECT_SAFETY_HOLD_LOCAL, 128u, parsed_seq, last_sequence_number);
    }

    /* Step 5: Circular Non-Return Rule (ORIGIN_LABEL Bytes 112..119 != LOCAL_CELL_LABEL) — Unrolled */
    same_origin = (uint8_t)(
        (frame_ptr[112] == local_cell_label_eight[0]) &&
        (frame_ptr[113] == local_cell_label_eight[1]) &&
        (frame_ptr[114] == local_cell_label_eight[2]) &&
        (frame_ptr[115] == local_cell_label_eight[3]) &&
        (frame_ptr[116] == local_cell_label_eight[4]) &&
        (frame_ptr[117] == local_cell_label_eight[5]) &&
        (frame_ptr[118] == local_cell_label_eight[6]) &&
        (frame_ptr[119] == local_cell_label_eight[7])
    );
    if (same_origin != 0u) {
        return make_verdict(DISPOSITION_REJECTED_NON_RETURN_LOOP, GATE_EFFECT_SAFETY_HOLD_LOCAL, 112u, 0u, 0u);
    }

    /* Populate Verified Header Struct */
    out_header_ptr->epoch_identifier = parsed_epoch;
    out_header_ptr->sequence_number  = parsed_seq;
    out_header_ptr->payload_length   = parsed_len;
    out_header_ptr->header_checksum  = declared_crc;
    for (idx = 0u; idx < 64u; ++idx) { out_header_ptr->wall_epoch_digest[idx] = frame_ptr[24u + idx]; }
    for (idx = 0u; idx < 8u;  ++idx) { out_header_ptr->cell_lane_identifier[idx] = frame_ptr[88u + idx]; }
    for (idx = 0u; idx < 16u; ++idx) { out_header_ptr->message_identifier[idx] = frame_ptr[96u + idx]; }
    for (idx = 0u; idx < 8u;  ++idx) { out_header_ptr->origin_label[idx] = frame_ptr[112u + idx]; }
    for (idx = 0u; idx < 8u;  ++idx) { out_header_ptr->destination_label[idx] = frame_ptr[120u + idx]; }
    for (idx = 0u; idx < 64u; ++idx) { out_header_ptr->prior_chunk_digest[idx] = frame_ptr[136u + idx]; }
    out_header_ptr->validity_tag = DISPOSITION_VERIFIED;

    if (parsed_len == 0u) {
        return make_verdict(DISPOSITION_PRESENT_EXPLICIT_EMPTY, GATE_EFFECT_PROCEED_ELIGIBLE, 0u, computed_crc, declared_crc);
    }
    return make_verdict(DISPOSITION_VERIFIED, GATE_EFFECT_PROCEED_ELIGIBLE, 0u, computed_crc, declared_crc);
}

/* Seal Verified Atomic Frame Into Immutable SEALED_EVIDENCE_ZONE & Return INDIRECT_REFERENCE */
BarrierVerdict cerberus_seal_verified_frame(
    BarrierEvidenceArena    *arena_ptr,
    const uint8_t           *frame_ptr,
    uint32_t                 frame_length,
    const uint8_t           *local_cell_label_eight,
    uint32_t                 last_sequence_number,
    IndirectReferenceHandle *out_handle_ptr
) {
    uint16_t canary_status = verify_arena_canaries(arena_ptr);
    BarrierHeaderFields header;
    BarrierVerdict header_verdict;
    uint32_t slot_idx = 0u;
    uint32_t i = 0u;

    if (out_handle_ptr != 0) {
        out_handle_ptr->handle_state_tag  = INDIRECT_REFERENCE_UNINITIALIZED_TRAP;
        out_handle_ptr->direct_slot_index = 0u;
        out_handle_ptr->epoch_generation  = 0u;
    }

    if (canary_status != DISPOSITION_VERIFIED || out_handle_ptr == 0) {
        return make_verdict(canary_status == DISPOSITION_VERIFIED ? SENTINEL_UNINITIALIZED_TRAP : canary_status,
                            GATE_EFFECT_CELL_HALT, 0u, 0u, 0u);
    }

    /* Hard Forensic Watermark Cutoff (ACCEPTANCE_02_TWO_ZONE_CATCHER — Zero Silent Deletion) */
    if (arena_ptr->sealed_slot_count >= BARRIER_FORENSIC_WATERMARK) {
        return make_verdict(BOUND_FORENSIC_WATERMARK_CUTOFF, GATE_EFFECT_SAFETY_HOLD_PERSIST, arena_ptr->sealed_slot_count, 0u, 0u);
    }
    if (arena_ptr->sealed_slot_count >= BARRIER_MAX_DIRECT_SLOTS) {
        return make_verdict(BOUND_STATIC_TABLE_EXHAUSTED, GATE_EFFECT_CELL_HALT, arena_ptr->sealed_slot_count, 0u, 0u);
    }

    header_verdict = cerberus_parse_and_verify_header(
        frame_ptr, frame_length, local_cell_label_eight,
        arena_ptr->active_epoch, last_sequence_number, &header
    );
    if (header_verdict.sentinel_code != DISPOSITION_VERIFIED &&
        header_verdict.sentinel_code != DISPOSITION_PRESENT_EXPLICIT_EMPTY) {
        return header_verdict;
    }

    slot_idx = arena_ptr->sealed_slot_count;
    for (i = 0u; i < frame_length && i < (BARRIER_HEADER_BYTES + BARRIER_MAX_PAYLOAD_BYTES); ++i) {
        arena_ptr->sealed_masters[slot_idx][i] = frame_ptr[i];
    }

    arena_ptr->direct_table[slot_idx].slot_state_tag   = DISPOSITION_VERIFIED;
    arena_ptr->direct_table[slot_idx].quarantine_tag   = DISPOSITION_VERIFIED;
    arena_ptr->direct_table[slot_idx].epoch_generation = arena_ptr->active_epoch;
    arena_ptr->direct_table[slot_idx].sequence_number  = header.sequence_number;
    arena_ptr->direct_table[slot_idx].byte_length      = frame_length;
    arena_ptr->direct_table[slot_idx].content_crc32    = cerberus_compute_crc32(arena_ptr->sealed_masters[slot_idx], frame_length);
    arena_ptr->sealed_slot_count = slot_idx + 1u;

    out_handle_ptr->handle_state_tag  = DISPOSITION_VERIFIED;
    out_handle_ptr->direct_slot_index = (uint16_t)slot_idx;
    out_handle_ptr->epoch_generation  = arena_ptr->active_epoch;

    return header_verdict;
}

/* Tier-1 Fully Unrolled Two-Hop Dereference: INDIRECT_REFERENCE -> DIRECT_REFERENCE -> Master */
BarrierVerdict cerberus_dereference_two_hop(
    const BarrierEvidenceArena *arena_ptr,
    IndirectReferenceHandle     indirect_handle,
    uint32_t                   *out_direct_slot,
    uint32_t                   *out_byte_length
) {
    uint16_t canary_status = verify_arena_canaries(arena_ptr);
    const DirectReferenceEntry *direct_entry = 0;
    uint32_t recomputed_crc = 0u;

    if (out_direct_slot != 0) { *out_direct_slot = 0u; }
    if (out_byte_length != 0) { *out_byte_length = 0u; }

    if (canary_status != DISPOSITION_VERIFIED) {
        return make_verdict(canary_status, GATE_EFFECT_CELL_HALT, 0u, 0u, 0u);
    }

    /* Hop 1: Validate INDIRECT_REFERENCE Handle */
    if (indirect_handle.handle_state_tag == INDIRECT_REFERENCE_ORIGIN_NO_PRIOR) {
        return make_verdict(INDIRECT_REFERENCE_ORIGIN_NO_PRIOR, GATE_EFFECT_PROCEED_ELIGIBLE, 0u, 0u, 0u);
    }
    if (indirect_handle.handle_state_tag != DISPOSITION_VERIFIED) {
        return make_verdict(INDIRECT_REFERENCE_UNINITIALIZED_TRAP, GATE_EFFECT_CELL_HALT, 0u, 0u, 0u);
    }
    if ((uint32_t)indirect_handle.direct_slot_index >= BARRIER_MAX_DIRECT_SLOTS) {
        return make_verdict(INDIRECT_REFERENCE_INDEX_OUT_OF_BOUNDS, GATE_EFFECT_CELL_HALT, indirect_handle.direct_slot_index, 0u, 0u);
    }
    if (indirect_handle.epoch_generation != arena_ptr->active_epoch) {
        return make_verdict(INDIRECT_REFERENCE_EPOCH_STALE, GATE_EFFECT_SAFETY_HOLD_LOCAL, indirect_handle.epoch_generation, 0u, arena_ptr->active_epoch);
    }

    /* Hop 2: Validate DIRECT_REFERENCE Descriptor & Level-0 Integrity */
    direct_entry = &arena_ptr->direct_table[indirect_handle.direct_slot_index];
    if (direct_entry->slot_state_tag != DISPOSITION_VERIFIED) {
        return make_verdict(DIRECT_REFERENCE_SLOT_UNALLOCATED, GATE_EFFECT_SAFETY_HOLD_LOCAL, indirect_handle.direct_slot_index, 0u, 0u);
    }
    if (direct_entry->quarantine_tag != DISPOSITION_VERIFIED) {
        return make_verdict(DIRECT_REFERENCE_TARGET_QUARANTINED, GATE_EFFECT_SAFETY_HOLD_PERSIST, indirect_handle.direct_slot_index, 0u, 0u);
    }
    if (direct_entry->byte_length < BARRIER_HEADER_BYTES ||
        direct_entry->byte_length > (BARRIER_HEADER_BYTES + BARRIER_MAX_PAYLOAD_BYTES)) {
        return make_verdict(DIRECT_REFERENCE_SLICE_OUT_OF_BOUNDS, GATE_EFFECT_CELL_HALT, direct_entry->byte_length, 0u, 0u);
    }

    recomputed_crc = cerberus_compute_crc32(
        arena_ptr->sealed_masters[indirect_handle.direct_slot_index],
        direct_entry->byte_length
    );
    if (recomputed_crc != direct_entry->content_crc32) {
        return make_verdict(DIRECT_REFERENCE_MASTER_DIGEST_MISMATCH, GATE_EFFECT_CELL_HALT,
                            indirect_handle.direct_slot_index, recomputed_crc, direct_entry->content_crc32);
    }

    if (out_direct_slot != 0) { *out_direct_slot = indirect_handle.direct_slot_index; }
    if (out_byte_length != 0) { *out_byte_length = direct_entry->byte_length; }
    return make_verdict(DISPOSITION_VERIFIED, GATE_EFFECT_PROCEED_ELIGIBLE, 0u, recomputed_crc, direct_entry->content_crc32);
}

/* ACCEPTANCE_03_DUAL_CARRIER: Compare PRIMARY_CARRIER vs SECONDARY_CARRIER
 * Leaving BOTH unmodified SEALED_EVIDENCE_ZONE masters intact and locating exact first diverging byte */
BarrierVerdict cerberus_compare_dual_carriers(
    const BarrierEvidenceArena *arena_ptr,
    IndirectReferenceHandle     primary_handle,
    IndirectReferenceHandle     secondary_handle,
    uint32_t                   *out_first_divergence
) {
    uint32_t slot_a = 0u, len_a = 0u;
    uint32_t slot_b = 0u, len_b = 0u;
    BarrierVerdict va, vb;
    uint32_t min_len = 0u;
    uint32_t i = 0u;

    if (out_first_divergence != 0) { *out_first_divergence = 0u; }

    va = cerberus_dereference_two_hop(arena_ptr, primary_handle, &slot_a, &len_a);
    if (va.sentinel_code != DISPOSITION_VERIFIED) { return va; }

    vb = cerberus_dereference_two_hop(arena_ptr, secondary_handle, &slot_b, &len_b);
    if (vb.sentinel_code != DISPOSITION_VERIFIED) { return vb; }

    min_len = (len_a < len_b) ? len_a : len_b;
    for (i = 0u; i < min_len && i < (BARRIER_HEADER_BYTES + BARRIER_MAX_PAYLOAD_BYTES); ++i) {
        if (arena_ptr->sealed_masters[slot_a][i] != arena_ptr->sealed_masters[slot_b][i]) {
            if (out_first_divergence != 0) { *out_first_divergence = i; }
            return make_verdict(DISPOSITION_TRUST_CONTRADICTED, GATE_EFFECT_CELL_HALT, i,
                                arena_ptr->sealed_masters[slot_a][i],
                                arena_ptr->sealed_masters[slot_b][i]);
        }
    }

    if (len_a != len_b) {
        if (out_first_divergence != 0) { *out_first_divergence = min_len; }
        return make_verdict(DISPOSITION_TRUST_CONTRADICTED, GATE_EFFECT_CELL_HALT, min_len, len_a, len_b);
    }

    return make_verdict(DISPOSITION_VERIFIED, GATE_EFFECT_PROCEED_ELIGIBLE, 0u, len_a, len_b);
}

/* ACCEPTANCE_06_SIDECAR_NARROWING: Constant-Time Narrowing-Only Sidecar (ZERO ALLOW VARIANT)
 * Straight-line unrolled detector bank keeping OBSERVATION_BLOCK separate from STATEMENT_BLOCK */
BarrierVerdict cerberus_evaluate_narrowing_sidecar(const SidecarTelemetryFrame *telemetry_ptr) {
    if (telemetry_ptr == 0 || telemetry_ptr->frame_tag != DISPOSITION_VERIFIED) {
        return make_verdict(DISPOSITION_UNAVAILABLE_FEED, GATE_EFFECT_SAFETY_HOLD_LOCAL, 0u, 0u, 0u);
    }

    /* Detector 1: Zero-Grace Carousel Lag Ceiling (OBSERVATION_BLOCK) */
    if (telemetry_ptr->observation_carousel_lag > telemetry_ptr->max_carousel_lag_limit) {
        return make_verdict(DISPOSITION_SIDECAR_PROTECTIVE_HOLD, GATE_EFFECT_SAFETY_HOLD_LOCAL,
                            telemetry_ptr->observation_carousel_lag, 0u, telemetry_ptr->max_carousel_lag_limit);
    }

    /* Detector 2: Dual-Carrier Deskew Ceiling (OBSERVATION_BLOCK) */
    if (telemetry_ptr->observation_deskew_ticks > telemetry_ptr->max_deskew_ticks_limit) {
        return make_verdict(DISPOSITION_SIDECAR_PROTECTIVE_HOLD, GATE_EFFECT_SAFETY_HOLD_LOCAL,
                            telemetry_ptr->observation_deskew_ticks, 0u, telemetry_ptr->max_deskew_ticks_limit);
    }

    /* Detector 3: Veto-Attrition / Persistent Veto Flags (STATEMENT_BLOCK) */
    if (telemetry_ptr->statement_veto_events > 0u) {
        return make_verdict(DISPOSITION_SIDECAR_PROTECTIVE_HOLD, GATE_EFFECT_SAFETY_HOLD_PERSIST,
                            telemetry_ptr->statement_veto_events, 0u, 0u);
    }

    /* Detector 4: Border Noise / Early Deskew Narrowing */
    if (telemetry_ptr->observation_banned_hits > 0u ||
        telemetry_ptr->observation_deskew_ticks > telemetry_ptr->tighten_deskew_threshold) {
        return make_verdict(DISPOSITION_SIDECAR_TIGHTEN_ENVELOPE, GATE_EFFECT_PROCEED_ELIGIBLE,
                            telemetry_ptr->observation_banned_hits, 0u, 0u);
    }

    /* Maximum permissible output is SIDECAR_NO_OBJECTION (Absence of Veto != Authorization) */
    return make_verdict(DISPOSITION_SIDECAR_NO_OBJECTION, GATE_EFFECT_PROCEED_ELIGIBLE, 0u, 0u, 0u);
}
