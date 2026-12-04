------------------------ MODULE BarrierWallLayerTwo ------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS
    ORIGIN_IDENTIFIERS,
    QUORUM_THRESHOLD,
    MAX_FAULT_ORIGINS,
    EPOCH_LIMIT,
    MAX_CAROUSEL_LAG_TICKS,
    MAX_DIRECT_SLOTS,
    MAX_RECOVERY_DEPTH,
    VETO_REASON_DOMAIN,
    STATE_VALUE_DOMAIN

ASSUME
    /\ IsFiniteSet(ORIGIN_IDENTIFIERS)
    /\ Cardinality(ORIGIN_IDENTIFIERS) >= 1
    /\ 2 * QUORUM_THRESHOLD - Cardinality(ORIGIN_IDENTIFIERS) > MAX_FAULT_ORIGINS
    /\ QUORUM_THRESHOLD <= Cardinality(ORIGIN_IDENTIFIERS) - MAX_FAULT_ORIGINS
    /\ EPOCH_LIMIT >= 2
    /\ MAX_CAROUSEL_LAG_TICKS >= 1
    /\ MAX_DIRECT_SLOTS >= 2
    /\ MAX_RECOVERY_DEPTH = 1

VARIABLES
    active_epoch, carousel_lag_ticks, carousel_status, checkpoint_phase,
    gate_effect, cause_disposition, sidecar_disposition, grow_only_veto_set,
    intent_log_sealed, cerberus_observation, minerva_observation,
    direct_reference_table, next_direct_slot, committed_indirect_ref,
    recovery_depth_count, honest_origins_alive, trace_last_event

all_variables == <<
    active_epoch, carousel_lag_ticks, carousel_status, checkpoint_phase,
    gate_effect, cause_disposition, sidecar_disposition, grow_only_veto_set,
    intent_log_sealed, cerberus_observation, minerva_observation,
    direct_reference_table, next_direct_slot, committed_indirect_ref,
    recovery_depth_count, honest_origins_alive, trace_last_event
>>

CarouselStatusDomain == {"TRUST_FEED_FRESH", "STALE_EPOCH", "UNAVAILABLE_FEED"}
CheckpointPhaseDomain == {
    "CHECKPOINT_UNOPENED", "CHECKPOINT_INTENT_SEALED",
    "CHECKPOINT_ACTUATED_PENDING_OBSERVATION", "CHECKPOINT_COMMIT_SEALED",
    "CHECKPOINT_CONTRADICTED_HALTED", "CHECKPOINT_RECOVERY_QUARANTINED"
}
GateEffectDomain == {"PROCEED_ELIGIBLE", "SAFETY_HOLD_LOCAL", "SAFETY_HOLD_PERSISTENT", "CELL_HALT"}
CauseDispositionDomain == {
    "VERIFIED", "STALE_EPOCH", "UNAVAILABLE_FEED", "SIDECAR_PROTECTIVE_HOLD",
    "TRUST_CONTRADICTED", "EXPLICIT_VETO", "COMPROMISED", "POST_RECOVERY_HOLD",
    "BOUND_FORENSIC_WATERMARK_CUTOFF", "BOUND_RECOVERY_TERMINATED"
}
SidecarDispositionDomain == {
    "SIDECAR_NO_OBJECTION", "SIDECAR_TIGHTEN_ENVELOPE",
    "SIDECAR_PROTECTIVE_HOLD", "UNAVAILABLE_FEED"
}
ObservationDomain == {"OBSERVATION_PENDING"} \cup STATE_VALUE_DOMAIN
DirectSlotRecordDomain ==
    {"DIRECT_REFERENCE_SLOT_UNALLOCATED"} \cup
    [epoch_generation : 1..EPOCH_LIMIT, state_tag : STATE_VALUE_DOMAIN, master_status : {"SEALED_READ_ONLY_MASTER"}]
IndirectReferenceDomain ==
    {"INDIRECT_REFERENCE_ORIGIN_NO_PRIOR"} \cup
    [direct_index : 1..MAX_DIRECT_SLOTS, epoch_generation : 1..EPOCH_LIMIT]
IntentRecordDomain ==
    {"INTENT_ABSENT_UNINITIALIZED"} \cup
    [epoch_identifier : 1..EPOCH_LIMIT, target_direct_slot : 1..MAX_DIRECT_SLOTS,
     expected_post_state : STATE_VALUE_DOMAIN, pinned_veto_set : SUBSET VETO_REASON_DOMAIN]

SidecarPermitsProgress == sidecar_disposition \in {"SIDECAR_NO_OBJECTION", "SIDECAR_TIGHTEN_ENVELOPE"}
QuorumSurvives == Cardinality(honest_origins_alive) >= QUORUM_THRESHOLD

InitialState ==
    /\ active_epoch = 1 /\ carousel_lag_ticks = 0 /\ carousel_status = "TRUST_FEED_FRESH"
    /\ checkpoint_phase = "CHECKPOINT_UNOPENED" /\ gate_effect = "PROCEED_ELIGIBLE"
    /\ cause_disposition = "VERIFIED" /\ sidecar_disposition = "SIDECAR_NO_OBJECTION"
    /\ grow_only_veto_set = {} /\ intent_log_sealed = "INTENT_ABSENT_UNINITIALIZED"
    /\ cerberus_observation = "OBSERVATION_PENDING" /\ minerva_observation = "OBSERVATION_PENDING"
    /\ direct_reference_table = [slot \in 1..MAX_DIRECT_SLOTS |-> "DIRECT_REFERENCE_SLOT_UNALLOCATED"]
    /\ next_direct_slot = 1 /\ committed_indirect_ref = "INDIRECT_REFERENCE_ORIGIN_NO_PRIOR"
    /\ recovery_depth_count = 0 /\ honest_origins_alive = ORIGIN_IDENTIFIERS
    /\ trace_last_event = "TRACE_SYSTEM_INITIALIZED"

CarouselTickSilence ==
    /\ carousel_lag_ticks <= MAX_CAROUSEL_LAG_TICKS
    /\ carousel_lag_ticks' = carousel_lag_ticks + 1
    /\ IF carousel_lag_ticks + 1 > MAX_CAROUSEL_LAG_TICKS
       THEN /\ carousel_status' = "STALE_EPOCH"
            /\ gate_effect' = IF gate_effect \in {"SAFETY_HOLD_PERSISTENT", "CELL_HALT"} THEN gate_effect ELSE "SAFETY_HOLD_LOCAL"
            /\ cause_disposition' = IF gate_effect \in {"SAFETY_HOLD_PERSISTENT", "CELL_HALT"} THEN cause_disposition ELSE "STALE_EPOCH"
            /\ trace_last_event' = "TRACE_CAROUSEL_ZERO_GRACE_CUTOFF"
       ELSE /\ carousel_status' = carousel_status /\ gate_effect' = gate_effect
            /\ cause_disposition' = cause_disposition /\ trace_last_event' = "TRACE_CAROUSEL_LAG_TICK"
    /\ UNCHANGED <<active_epoch, checkpoint_phase, sidecar_disposition, grow_only_veto_set,
                   intent_log_sealed, cerberus_observation, minerva_observation,
                   direct_reference_table, next_direct_slot, committed_indirect_ref,
                   recovery_depth_count, honest_origins_alive>>

CarouselRefreshFresh ==
    /\ QuorumSurvives /\ carousel_lag_ticks > 0
    /\ carousel_lag_ticks' = 0 /\ carousel_status' = "TRUST_FEED_FRESH"
    /\ IF /\ gate_effect = "SAFETY_HOLD_LOCAL" /\ cause_disposition \in {"STALE_EPOCH", "UNAVAILABLE_FEED"}
          /\ SidecarPermitsProgress /\ grow_only_veto_set = {}
          /\ checkpoint_phase \in {"CHECKPOINT_UNOPENED", "CHECKPOINT_COMMIT_SEALED"}
       THEN /\ gate_effect' = "PROCEED_ELIGIBLE" /\ cause_disposition' = "VERIFIED"
       ELSE /\ gate_effect' = gate_effect /\ cause_disposition' = cause_disposition
    /\ trace_last_event' = "TRACE_CAROUSEL_REFRESH_FRESH"
    /\ UNCHANGED <<active_epoch, checkpoint_phase, sidecar_disposition, grow_only_veto_set,
                   intent_log_sealed, cerberus_observation, minerva_observation,
                   direct_reference_table, next_direct_slot, committed_indirect_ref,
                   recovery_depth_count, honest_origins_alive>>

SidecarUpdate(next_sidecar_output) ==
    /\ next_sidecar_output \in SidecarDispositionDomain /\ next_sidecar_output /= sidecar_disposition
    /\ sidecar_disposition' = next_sidecar_output
    /\ IF next_sidecar_output \in {"SIDECAR_PROTECTIVE_HOLD", "UNAVAILABLE_FEED"}
       THEN /\ gate_effect' = IF gate_effect \in {"SAFETY_HOLD_PERSISTENT", "CELL_HALT"} THEN gate_effect ELSE "SAFETY_HOLD_LOCAL"
            /\ cause_disposition' = IF gate_effect \in {"SAFETY_HOLD_PERSISTENT", "CELL_HALT"} THEN cause_disposition ELSE next_sidecar_output
            /\ trace_last_event' = "TRACE_SIDECAR_NARROWED_TO_HOLD"
       ELSE /\ IF /\ gate_effect = "SAFETY_HOLD_LOCAL" /\ cause_disposition \in {"SIDECAR_PROTECTIVE_HOLD", "UNAVAILABLE_FEED"}
                  /\ carousel_status = "TRUST_FEED_FRESH" /\ carousel_lag_ticks <= MAX_CAROUSEL_LAG_TICKS
                  /\ grow_only_veto_set = {} /\ checkpoint_phase \in {"CHECKPOINT_UNOPENED", "CHECKPOINT_COMMIT_SEALED"}
               THEN /\ gate_effect' = "PROCEED_ELIGIBLE" /\ cause_disposition' = "VERIFIED"
               ELSE /\ gate_effect' = gate_effect /\ cause_disposition' = cause_disposition
            /\ trace_last_event' = "TRACE_SIDECAR_NO_OBJECTION"
    /\ UNCHANGED <<active_epoch, carousel_lag_ticks, carousel_status, checkpoint_phase,
                   grow_only_veto_set, intent_log_sealed, cerberus_observation,
                   minerva_observation, direct_reference_table, next_direct_slot,
                   committed_indirect_ref, recovery_depth_count, honest_origins_alive>>

PhaseOneSealIntent(expected_state) ==
    /\ expected_state \in STATE_VALUE_DOMAIN
    /\ checkpoint_phase \in {"CHECKPOINT_UNOPENED", "CHECKPOINT_COMMIT_SEALED"}
    /\ gate_effect = "PROCEED_ELIGIBLE" /\ carousel_status = "TRUST_FEED_FRESH"
    /\ carousel_lag_ticks <= MAX_CAROUSEL_LAG_TICKS /\ SidecarPermitsProgress
    /\ grow_only_veto_set = {} /\ next_direct_slot <= MAX_DIRECT_SLOTS
    /\ direct_reference_table[next_direct_slot] = "DIRECT_REFERENCE_SLOT_UNALLOCATED"
    /\ direct_reference_table' = [direct_reference_table EXCEPT
         ![next_direct_slot] = [epoch_generation |-> active_epoch, state_tag |-> expected_state, master_status |-> "SEALED_READ_ONLY_MASTER"]]
    /\ intent_log_sealed' = [epoch_identifier |-> active_epoch, target_direct_slot |-> next_direct_slot,
                             expected_post_state |-> expected_state, pinned_veto_set |-> grow_only_veto_set]
    /\ next_direct_slot' = next_direct_slot + 1 /\ checkpoint_phase' = "CHECKPOINT_INTENT_SEALED"
    /\ cerberus_observation' = "OBSERVATION_PENDING" /\ minerva_observation' = "OBSERVATION_PENDING"
    /\ trace_last_event' = "TRACE_PHASE_ONE_INTENT_SEALED"
    /\ UNCHANGED <<active_epoch, carousel_lag_ticks, carousel_status, gate_effect, cause_disposition,
                   sidecar_disposition, grow_only_veto_set, committed_indirect_ref,
                   recovery_depth_count, honest_origins_alive>>

WatermarkIngressCutoff ==
    /\ next_direct_slot > MAX_DIRECT_SLOTS /\ gate_effect /= "CELL_HALT"
    /\ cause_disposition /= "BOUND_FORENSIC_WATERMARK_CUTOFF"
    /\ gate_effect' = "SAFETY_HOLD_PERSISTENT" /\ cause_disposition' = "BOUND_FORENSIC_WATERMARK_CUTOFF"
    /\ trace_last_event' = "TRACE_FORENSIC_WATERMARK_CUTOFF"
    /\ UNCHANGED <<active_epoch, carousel_lag_ticks, carousel_status, checkpoint_phase,
                   sidecar_disposition, grow_only_veto_set, intent_log_sealed,
                   cerberus_observation, minerva_observation, direct_reference_table,
                   next_direct_slot, committed_indirect_ref, recovery_depth_count, honest_origins_alive>>

PhaseTwoActuateAndObserve(cerberus_obs, minerva_obs) ==
    /\ cerberus_obs \in STATE_VALUE_DOMAIN /\ minerva_obs \in STATE_VALUE_DOMAIN
    /\ checkpoint_phase = "CHECKPOINT_INTENT_SEALED" /\ gate_effect = "PROCEED_ELIGIBLE"
    /\ checkpoint_phase' = "CHECKPOINT_ACTUATED_PENDING_OBSERVATION"
    /\ cerberus_observation' = cerberus_obs /\ minerva_observation' = minerva_obs
    /\ trace_last_event' = "TRACE_PHASE_TWO_OBSERVED"
    /\ UNCHANGED <<active_epoch, carousel_lag_ticks, carousel_status, gate_effect, cause_disposition,
                   sidecar_disposition, grow_only_veto_set, intent_log_sealed, direct_reference_table,
                   next_direct_slot, committed_indirect_ref, recovery_depth_count, honest_origins_alive>>

PhaseThreeReconcileCommit ==
    /\ checkpoint_phase = "CHECKPOINT_ACTUATED_PENDING_OBSERVATION"
    /\ intent_log_sealed /= "INTENT_ABSENT_UNINITIALIZED" /\ gate_effect = "PROCEED_ELIGIBLE"
    /\ carousel_status = "TRUST_FEED_FRESH" /\ carousel_lag_ticks <= MAX_CAROUSEL_LAG_TICKS
    /\ SidecarPermitsProgress /\ grow_only_veto_set = {}
    /\ cerberus_observation = minerva_observation
    /\ cerberus_observation = intent_log_sealed.expected_post_state
    /\ intent_log_sealed.epoch_identifier = active_epoch
    /\ checkpoint_phase' = "CHECKPOINT_COMMIT_SEALED"
    /\ committed_indirect_ref' = [direct_index |-> intent_log_sealed.target_direct_slot, epoch_generation |-> active_epoch]
    /\ trace_last_event' = "TRACE_PHASE_THREE_COMMIT_SEALED"
    /\ UNCHANGED <<active_epoch, carousel_lag_ticks, carousel_status, gate_effect, cause_disposition,
                   sidecar_disposition, grow_only_veto_set, intent_log_sealed, cerberus_observation,
                   minerva_observation, direct_reference_table, next_direct_slot,
                   recovery_depth_count, honest_origins_alive>>

PhaseThreeContradictionLatch ==
    /\ checkpoint_phase = "CHECKPOINT_ACTUATED_PENDING_OBSERVATION"
    /\ intent_log_sealed /= "INTENT_ABSENT_UNINITIALIZED"
    /\ \/ cerberus_observation /= minerva_observation \/ cerberus_observation /= intent_log_sealed.expected_post_state
    /\ checkpoint_phase' = "CHECKPOINT_CONTRADICTED_HALTED" /\ gate_effect' = "CELL_HALT"
    /\ cause_disposition' = "TRUST_CONTRADICTED"
    /\ grow_only_veto_set' = grow_only_veto_set \cup {"VETO_OBSERVER_DIVERGENCE"}
    /\ trace_last_event' = "TRACE_PHASE_THREE_CONTRADICTED_HALT"
    /\ UNCHANGED <<active_epoch, carousel_lag_ticks, carousel_status, sidecar_disposition,
                   intent_log_sealed, cerberus_observation, minerva_observation, direct_reference_table,
                   next_direct_slot, committed_indirect_ref, recovery_depth_count, honest_origins_alive>>

InjectUnilateralVeto(veto_reason) ==
    /\ veto_reason \in VETO_REASON_DOMAIN /\ veto_reason \notin grow_only_veto_set
    /\ grow_only_veto_set' = grow_only_veto_set \cup {veto_reason}
    /\ gate_effect' = IF gate_effect = "CELL_HALT" THEN "CELL_HALT" ELSE "SAFETY_HOLD_PERSISTENT"
    /\ cause_disposition' = IF gate_effect = "CELL_HALT" THEN cause_disposition ELSE "EXPLICIT_VETO"
    /\ trace_last_event' = "TRACE_UNILATERAL_VETO_LATCHED"
    /\ UNCHANGED <<active_epoch, carousel_lag_ticks, carousel_status, checkpoint_phase,
                   sidecar_disposition, intent_log_sealed, cerberus_observation, minerva_observation,
                   direct_reference_table, next_direct_slot, committed_indirect_ref,
                   recovery_depth_count, honest_origins_alive>>

CrashMidCommit ==
    /\ checkpoint_phase \in {"CHECKPOINT_INTENT_SEALED", "CHECKPOINT_ACTUATED_PENDING_OBSERVATION"}
    /\ checkpoint_phase' = "CHECKPOINT_RECOVERY_QUARANTINED"
    /\ gate_effect' = IF gate_effect = "CELL_HALT" THEN "CELL_HALT" ELSE "SAFETY_HOLD_PERSISTENT"
    /\ cause_disposition' = IF gate_effect = "CELL_HALT" THEN cause_disposition ELSE "POST_RECOVERY_HOLD"
    /\ cerberus_observation' = "OBSERVATION_PENDING" /\ minerva_observation' = "OBSERVATION_PENDING"
    /\ trace_last_event' = "TRACE_CRASH_MID_COMMIT_POST_RECOVERY_HOLD"
    /\ UNCHANGED <<active_epoch, carousel_lag_ticks, carousel_status, sidecar_disposition,
                   grow_only_veto_set, intent_log_sealed, direct_reference_table, next_direct_slot,
                   committed_indirect_ref, recovery_depth_count, honest_origins_alive>>

GoldenImageRecovery ==
    /\ gate_effect \in {"SAFETY_HOLD_PERSISTENT", "CELL_HALT"}
    /\ cause_disposition /= "BOUND_RECOVERY_TERMINATED"
    /\ IF (~QuorumSurvives) \/ (recovery_depth_count >= MAX_RECOVERY_DEPTH)
       THEN /\ gate_effect' = "CELL_HALT" /\ cause_disposition' = "BOUND_RECOVERY_TERMINATED"
            /\ recovery_depth_count' = recovery_depth_count /\ checkpoint_phase' = "CHECKPOINT_RECOVERY_QUARANTINED"
            /\ trace_last_event' = "TRACE_RECOVERY_HARD_TERMINATED"
       ELSE /\ recovery_depth_count' = recovery_depth_count + 1 /\ checkpoint_phase' = "CHECKPOINT_RECOVERY_QUARANTINED"
            /\ gate_effect' = "SAFETY_HOLD_PERSISTENT" /\ cause_disposition' = "POST_RECOVERY_HOLD"
            /\ trace_last_event' = "TRACE_GOLDEN_IMAGE_POST_RECOVERY_HOLD"
    /\ cerberus_observation' = "OBSERVATION_PENDING" /\ minerva_observation' = "OBSERVATION_PENDING"
    /\ UNCHANGED <<active_epoch, carousel_lag_ticks, carousel_status, sidecar_disposition,
                   grow_only_veto_set, intent_log_sealed, direct_reference_table, next_direct_slot,
                   committed_indirect_ref, honest_origins_alive>>

ThresholdEpochAdvance(carried_vetoes) ==
    /\ QuorumSurvives /\ active_epoch < EPOCH_LIMIT /\ carried_vetoes \subseteq grow_only_veto_set
    /\ active_epoch' = active_epoch + 1 /\ grow_only_veto_set' = carried_vetoes
    /\ carousel_lag_ticks' = 0 /\ carousel_status' = "TRUST_FEED_FRESH" /\ recovery_depth_count' = 0
    /\ checkpoint_phase' = "CHECKPOINT_UNOPENED" /\ intent_log_sealed' = "INTENT_ABSENT_UNINITIALIZED"
    /\ cerberus_observation' = "OBSERVATION_PENDING" /\ minerva_observation' = "OBSERVATION_PENDING"
    /\ IF carried_vetoes /= {} THEN /\ gate_effect' = "SAFETY_HOLD_PERSISTENT" /\ cause_disposition' = "EXPLICIT_VETO"
       ELSE IF next_direct_slot > MAX_DIRECT_SLOTS THEN /\ gate_effect' = "SAFETY_HOLD_PERSISTENT" /\ cause_disposition' = "BOUND_FORENSIC_WATERMARK_CUTOFF"
       ELSE IF ~SidecarPermitsProgress THEN /\ gate_effect' = "SAFETY_HOLD_LOCAL" /\ cause_disposition' = sidecar_disposition
       ELSE /\ gate_effect' = "PROCEED_ELIGIBLE" /\ cause_disposition' = "VERIFIED"
    /\ trace_last_event' = "TRACE_THRESHOLD_EPOCH_ROTATION"
    /\ UNCHANGED <<sidecar_disposition, direct_reference_table, next_direct_slot,
                   committed_indirect_ref, honest_origins_alive>>

OriginLossFault(failed_origin) ==
    /\ failed_origin \in honest_origins_alive /\ Cardinality(honest_origins_alive) > 1
    /\ honest_origins_alive' = honest_origins_alive \ {failed_origin}
    /\ trace_last_event' = "TRACE_EXTERNAL_ORIGIN_LOST"
    /\ UNCHANGED <<active_epoch, carousel_lag_ticks, carousel_status, checkpoint_phase, gate_effect,
                   cause_disposition, sidecar_disposition, grow_only_veto_set, intent_log_sealed,
                   cerberus_observation, minerva_observation, direct_reference_table, next_direct_slot,
                   committed_indirect_ref, recovery_depth_count>>

NextTransition ==
    \/ CarouselTickSilence \/ CarouselRefreshFresh
    \/ \E output \in SidecarDispositionDomain : SidecarUpdate(output)
    \/ \E state_val \in STATE_VALUE_DOMAIN : PhaseOneSealIntent(state_val)
    \/ WatermarkIngressCutoff
    \/ \E c_obs, m_obs \in STATE_VALUE_DOMAIN : PhaseTwoActuateAndObserve(c_obs, m_obs)
    \/ PhaseThreeReconcileCommit \/ PhaseThreeContradictionLatch
    \/ \E reason \in VETO_REASON_DOMAIN : InjectUnilateralVeto(reason)
    \/ CrashMidCommit \/ GoldenImageRecovery
    \/ \E carried \in SUBSET grow_only_veto_set : ThresholdEpochAdvance(carried)
    \/ \E origin \in honest_origins_alive : OriginLossFault(origin)

Specification == InitialState /\ [][NextTransition]_all_variables

InvariantTypeSafety ==
    /\ active_epoch \in 1..EPOCH_LIMIT /\ carousel_lag_ticks \in 0..(MAX_CAROUSEL_LAG_TICKS + 1)
    /\ carousel_status \in CarouselStatusDomain /\ checkpoint_phase \in CheckpointPhaseDomain
    /\ gate_effect \in GateEffectDomain /\ cause_disposition \in CauseDispositionDomain
    /\ sidecar_disposition \in SidecarDispositionDomain /\ grow_only_veto_set \subseteq VETO_REASON_DOMAIN
    /\ intent_log_sealed \in IntentRecordDomain /\ cerberus_observation \in ObservationDomain
    /\ minerva_observation \in ObservationDomain
    /\ direct_reference_table \in [1..MAX_DIRECT_SLOTS -> DirectSlotRecordDomain]
    /\ next_direct_slot \in 1..(MAX_DIRECT_SLOTS + 1) /\ committed_indirect_ref \in IndirectReferenceDomain
    /\ recovery_depth_count \in 0..MAX_RECOVERY_DEPTH /\ honest_origins_alive \subseteq ORIGIN_IDENTIFIERS

InvariantZeroGraceCarousel == (carousel_lag_ticks > MAX_CAROUSEL_LAG_TICKS) => (gate_effect /= "PROCEED_ELIGIBLE")
InvariantOpenVetoForcesHold == (grow_only_veto_set /= {}) => (gate_effect \in {"SAFETY_HOLD_PERSISTENT", "CELL_HALT"})
InvariantSidecarHoldBlocksProceed == (sidecar_disposition \in {"SIDECAR_PROTECTIVE_HOLD", "UNAVAILABLE_FEED"}) => (gate_effect /= "PROCEED_ELIGIBLE")
InvariantCrashQuarantineHolds == (checkpoint_phase = "CHECKPOINT_RECOVERY_QUARANTINED") => (gate_effect \in {"SAFETY_HOLD_PERSISTENT", "CELL_HALT"})
InvariantContradictionHaltsCell == (checkpoint_phase = "CHECKPOINT_CONTRADICTED_HALTED") => (gate_effect = "CELL_HALT")
InvariantIndirectRefBounded ==
    (committed_indirect_ref /= "INDIRECT_REFERENCE_ORIGIN_NO_PRIOR") =>
        /\ committed_indirect_ref.direct_index \in 1..MAX_DIRECT_SLOTS
        /\ direct_reference_table[committed_indirect_ref.direct_index] /= "DIRECT_REFERENCE_SLOT_UNALLOCATED"
        /\ committed_indirect_ref.epoch_generation <= active_epoch
        /\ direct_reference_table[committed_indirect_ref.direct_index].epoch_generation = committed_indirect_ref.epoch_generation

PropertySealedMastersImmutable ==
    [][\A slot \in 1..MAX_DIRECT_SLOTS :
        direct_reference_table[slot] /= "DIRECT_REFERENCE_SLOT_UNALLOCATED"
            => direct_reference_table'[slot] = direct_reference_table[slot]]_all_variables
PropertySameEpochVetoMonotonic ==
    [][(active_epoch' = active_epoch) => (grow_only_veto_set \subseteq grow_only_veto_set')]_all_variables
PropertyRecoveryNeverReinstates ==
    [][GoldenImageRecovery => /\ grow_only_veto_set' = grow_only_veto_set /\ gate_effect' \in {"SAFETY_HOLD_PERSISTENT", "CELL_HALT"}]_all_variables
=============================================================================
