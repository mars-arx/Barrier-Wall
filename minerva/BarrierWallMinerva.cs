#nullable enable
using System;

namespace BarrierWall.Minerva
{
    /* ==========================================================================
     * BARRIER WALL — MINERVA INDEPENDENT BACKUP SENTINEL (C# .NET 8)
     * Dissimilar twin to Cerberus (C99) under HARDWALL_03_INDEPENDENCE.
     * - Zero null / bool / Nullable<T> on sentinel boundary returns
     * - Checked arithmetic enabled project-wide (BOUND_ARITHMETIC_CEILING_HIT)
     * - Static pre-allocated ReadOnlySpan<byte> / Span<byte>, zero LINQ, zero boxing
     * - Identical non-zero Hamming-separated ushort discriminants (0x0000 = TRAP)
     * ========================================================================== */

    public enum BarrierSentinelCode : ushort
    {
        SentinelUninitializedTrap               = 0x0000,
        DispositionVerified                     = 0x3C5A,
        DispositionPresentExplicitEmpty         = 0x3C69,
        DispositionRejectedBannedByte           = 0x5A3C,
        DispositionRejectedUnassignedPool       = 0x5A63,
        DispositionRejectedProtocolMarker       = 0x5AC3,
        DispositionRejectedHeaderChecksum       = 0x5A96,
        DispositionRejectedNonReturnLoop        = 0x693C,
        DispositionRejectedHexEncoding          = 0x695A,
        DispositionRejectedSequenceReplay       = 0x69A5,
        BoundPayloadLengthExceeded              = 0x963C,
        BoundQueueCapacityFull                  = 0x965A,
        BoundForensicWatermarkCutoff            = 0x96A5,
        BoundStaticTableExhausted               = 0x96C3,
        BoundArithmeticCeilingHit               = 0xA53C,
        BoundLoopIterationExhausted             = 0xA569,
        BoundCanaryCorruptionTrap               = 0xA596,
        IndirectReferenceUninitializedTrap      = 0xC33C,
        IndirectReferenceIndexOutOfBounds       = 0xC35A,
        IndirectReferenceEpochStale             = 0xC369,
        IndirectReferenceOriginNoPrior          = 0xC396,
        DirectReferenceSlotUnallocated          = 0xC3A5,
        DirectReferenceTargetQuarantined        = 0xC3C3,
        DirectReferenceMasterDigestMismatch     = 0xC53A,
        DirectReferenceSliceOutOfBounds         = 0xC565,
        DispositionStaleEpoch                   = 0x993C,
        DispositionUnavailableFeed              = 0x995A,
        DispositionSidecarNoObjection           = 0x663C,
        DispositionSidecarTightenEnvelope       = 0x665A,
        DispositionSidecarProtectiveHold        = 0x9969,
        DispositionTrustContradicted            = 0xF03C,
        DispositionExplicitVeto                 = 0xF05A,
        DispositionPostRecoveryHold             = 0xF069,
        DispositionCellHalt                     = 0xF0A5
    }

    public enum BarrierGateEffect : ushort
    {
        GateEffectUninitializedTrap     = 0x0000,
        GateEffectProceedEligible       = 0x33CC,
        GateEffectSafetyHoldLocal       = 0x55AA,
        GateEffectSafetyHoldPersistent  = 0xAA55,
        GateEffectCellHalt              = 0xCC33
    }

    public readonly struct BarrierVerdict
    {
        public BarrierSentinelCode SentinelCode { get; }
        public BarrierGateEffect GateEffect { get; }
        public uint OffendingOffset { get; }
        public uint ObservedChecksum { get; }
        public uint ExpectedChecksum { get; }

        public BarrierVerdict(
            BarrierSentinelCode sentinelCode,
            BarrierGateEffect gateEffect,
            uint offendingOffset = 0u,
            uint observedChecksum = 0u,
            uint expectedChecksum = 0u)
        {
            SentinelCode = sentinelCode;
            GateEffect = gateEffect;
            OffendingOffset = offendingOffset;
            ObservedChecksum = observedChecksum;
            ExpectedChecksum = expectedChecksum;
        }
    }

    public readonly struct SidecarTelemetryFrame
    {
        public BarrierSentinelCode FrameTag { get; }
        public uint ObservationBannedHits { get; }
        public uint ObservationDeskewTicks { get; }
        public uint ObservationCarouselLag { get; }
        public uint StatementVetoEvents { get; }
        public uint MaxCarouselLagLimit { get; }
        public uint MaxDeskewTicksLimit { get; }
        public uint TightenDeskewThreshold { get; }

        public SidecarTelemetryFrame(
            BarrierSentinelCode frameTag,
            uint observationBannedHits,
            uint observationDeskewTicks,
            uint observationCarouselLag,
            uint statementVetoEvents,
            uint maxCarouselLagLimit,
            uint maxDeskewTicksLimit,
            uint tightenDeskewThreshold)
        {
            FrameTag = frameTag;
            ObservationBannedHits = observationBannedHits;
            ObservationDeskewTicks = observationDeskewTicks;
            ObservationCarouselLag = observationCarouselLag;
            StatementVetoEvents = statementVetoEvents;
            MaxCarouselLagLimit = maxCarouselLagLimit;
            MaxDeskewTicksLimit = maxDeskewTicksLimit;
            TightenDeskewThreshold = tightenDeskewThreshold;
        }
    }

    public static class MinervaSentinelCore
    {
        public const uint BarrierHeaderBytes = 216u;
        public const uint BarrierMaxPayloadBytes = 4096u;
        public const uint BarrierMaxPayloadStrides = 512u;

        private static ReadOnlySpan<byte> ExpectedProtocolMarker => "BARRIER_WALL_001"u8;

        private static BarrierSentinelCode ClassifyWireByte(byte value)
        {
            if (value >= 0x20 && value <= 0x7E) return BarrierSentinelCode.DispositionVerified;
            if (value >= 0x80 && value <= 0xFE) return BarrierSentinelCode.DispositionRejectedUnassignedPool;
            return BarrierSentinelCode.DispositionRejectedBannedByte;
        }

        private static BarrierSentinelCode DecodeHexNibble(byte asciiByte, out byte nibble)
        {
            if (asciiByte >= (byte)'0' && asciiByte <= (byte)'9')
            {
                nibble = checked((byte)(asciiByte - (byte)'0'));
                return BarrierSentinelCode.DispositionVerified;
            }
            if (asciiByte >= (byte)'A' && asciiByte <= (byte)'F')
            {
                nibble = checked((byte)(asciiByte - (byte)'A' + 10));
                return BarrierSentinelCode.DispositionVerified;
            }
            nibble = 0;
            return BarrierSentinelCode.DispositionRejectedHexEncoding;
        }

        /* Tier-1 Fully Unrolled 8-Hex-Char Uppercase -> uint Parser (Zero Loops) */
        private static BarrierSentinelCode ParseUnrolledHex32(ReadOnlySpan<byte> eightBytes, out uint value)
        {
            if (eightBytes.Length < 8)
            {
                value = 0u;
                return BarrierSentinelCode.DispositionRejectedHexEncoding;
            }
            BarrierSentinelCode v0 = DecodeHexNibble(eightBytes[0], out byte n0);
            BarrierSentinelCode v1 = DecodeHexNibble(eightBytes[1], out byte n1);
            BarrierSentinelCode v2 = DecodeHexNibble(eightBytes[2], out byte n2);
            BarrierSentinelCode v3 = DecodeHexNibble(eightBytes[3], out byte n3);
            BarrierSentinelCode v4 = DecodeHexNibble(eightBytes[4], out byte n4);
            BarrierSentinelCode v5 = DecodeHexNibble(eightBytes[5], out byte n5);
            BarrierSentinelCode v6 = DecodeHexNibble(eightBytes[6], out byte n6);
            BarrierSentinelCode v7 = DecodeHexNibble(eightBytes[7], out byte n7);

            if (v0 != BarrierSentinelCode.DispositionVerified || v1 != BarrierSentinelCode.DispositionVerified ||
                v2 != BarrierSentinelCode.DispositionVerified || v3 != BarrierSentinelCode.DispositionVerified ||
                v4 != BarrierSentinelCode.DispositionVerified || v5 != BarrierSentinelCode.DispositionVerified ||
                v6 != BarrierSentinelCode.DispositionVerified || v7 != BarrierSentinelCode.DispositionVerified)
            {
                value = 0u;
                return BarrierSentinelCode.DispositionRejectedHexEncoding;
            }

            value = ((uint)n0 << 28) | ((uint)n1 << 24) |
                    ((uint)n2 << 20) | ((uint)n3 << 16) |
                    ((uint)n4 << 12) | ((uint)n5 << 8)  |
                    ((uint)n6 << 4)  | (uint)n7;
            return BarrierSentinelCode.DispositionVerified;
        }

        private static uint Crc32StepByte(uint crcState, byte byteValue)
        {
            unchecked
            {
                uint acc = crcState ^ byteValue;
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
        }

        public static uint ComputeCrc32(ReadOnlySpan<byte> buffer)
        {
            uint crc = 0xFFFFFFFFu;
            uint maxBytes = BarrierHeaderBytes + BarrierMaxPayloadBytes;
            uint boundedLen = (uint)buffer.Length <= maxBytes ? (uint)buffer.Length : maxBytes;
            uint fullTiles = boundedLen / 8u;
            uint tailBytes = boundedLen % 8u;
            int offset = 0;

            for (uint tile = 0u; tile < fullTiles && tile <= (BarrierMaxPayloadStrides + 27u); tile = checked(tile + 1u))
            {
                crc = Crc32StepByte(crc, buffer[offset + 0]);
                crc = Crc32StepByte(crc, buffer[offset + 1]);
                crc = Crc32StepByte(crc, buffer[offset + 2]);
                crc = Crc32StepByte(crc, buffer[offset + 3]);
                crc = Crc32StepByte(crc, buffer[offset + 4]);
                crc = Crc32StepByte(crc, buffer[offset + 5]);
                crc = Crc32StepByte(crc, buffer[offset + 6]);
                crc = Crc32StepByte(crc, buffer[offset + 7]);
                offset = checked(offset + 8);
            }

            if (tailBytes >= 1u) crc = Crc32StepByte(crc, buffer[offset + 0]);
            if (tailBytes >= 2u) crc = Crc32StepByte(crc, buffer[offset + 1]);
            if (tailBytes >= 3u) crc = Crc32StepByte(crc, buffer[offset + 2]);
            if (tailBytes >= 4u) crc = Crc32StepByte(crc, buffer[offset + 3]);
            if (tailBytes >= 5u) crc = Crc32StepByte(crc, buffer[offset + 4]);
            if (tailBytes >= 6u) crc = Crc32StepByte(crc, buffer[offset + 5]);
            if (tailBytes >= 7u) crc = Crc32StepByte(crc, buffer[offset + 6]);
            return ~crc;
        }

        public static BarrierVerdict ScanInertBuffer(ReadOnlySpan<byte> buffer)
        {
            uint maxBytes = BarrierHeaderBytes + BarrierMaxPayloadBytes;
            if ((uint)buffer.Length > maxBytes)
            {
                return new BarrierVerdict(BarrierSentinelCode.BoundPayloadLengthExceeded,
                                          BarrierGateEffect.GateEffectSafetyHoldLocal,
                                          (uint)buffer.Length);
            }

            uint fullTiles = (uint)buffer.Length / 8u;
            uint tailBytes = (uint)buffer.Length % 8u;
            int offset = 0;

            for (uint tile = 0u; tile < fullTiles; tile = checked(tile + 1u))
            {
                if (tile > (BarrierMaxPayloadStrides + 27u))
                {
                    return new BarrierVerdict(BarrierSentinelCode.BoundLoopIterationExhausted,
                                              BarrierGateEffect.GateEffectCellHalt,
                                              (uint)offset);
                }
                for (int lane = 0; lane < 8; lane++)
                {
                    BarrierSentinelCode cls = ClassifyWireByte(buffer[offset + lane]);
                    if (cls != BarrierSentinelCode.DispositionVerified)
                    {
                        return new BarrierVerdict(cls, BarrierGateEffect.GateEffectSafetyHoldLocal, (uint)(offset + lane));
                    }
                }
                offset = checked(offset + 8);
            }

            for (int lane = 0; lane < (int)tailBytes; lane++)
            {
                BarrierSentinelCode cls = ClassifyWireByte(buffer[offset + lane]);
                if (cls != BarrierSentinelCode.DispositionVerified)
                {
                    return new BarrierVerdict(cls, BarrierGateEffect.GateEffectSafetyHoldLocal, (uint)(offset + lane));
                }
            }
            return new BarrierVerdict(BarrierSentinelCode.DispositionVerified, BarrierGateEffect.GateEffectProceedEligible);
        }

        public static BarrierVerdict VerifyHeaderFrame(
            ReadOnlySpan<byte> frame,
            ReadOnlySpan<byte> localCellLabelEight,
            uint expectedEpoch,
            uint lastSequenceNumber)
        {
            if (localCellLabelEight.Length != 8)
            {
                return new BarrierVerdict(BarrierSentinelCode.SentinelUninitializedTrap, BarrierGateEffect.GateEffectCellHalt);
            }
            if ((uint)frame.Length < BarrierHeaderBytes || (uint)frame.Length > (BarrierHeaderBytes + BarrierMaxPayloadBytes))
            {
                return new BarrierVerdict(BarrierSentinelCode.BoundPayloadLengthExceeded,
                                          BarrierGateEffect.GateEffectSafetyHoldLocal,
                                          (uint)frame.Length);
            }

            BarrierVerdict scanVerdict = ScanInertBuffer(frame);
            if (scanVerdict.SentinelCode != BarrierSentinelCode.DispositionVerified)
            {
                return scanVerdict;
            }

            ReadOnlySpan<byte> marker = ExpectedProtocolMarker;
            for (int i = 0; i < 16; i++)
            {
                if (frame[i] != marker[i])
                {
                    return new BarrierVerdict(BarrierSentinelCode.DispositionRejectedProtocolMarker,
                                              BarrierGateEffect.GateEffectSafetyHoldLocal,
                                              (uint)i);
                }
            }

            BarrierSentinelCode lenCode = ParseUnrolledHex32(frame.Slice(200, 8), out uint payloadLength);
            if (lenCode != BarrierSentinelCode.DispositionVerified)
            {
                return new BarrierVerdict(lenCode, BarrierGateEffect.GateEffectSafetyHoldLocal, 200u);
            }
            if (payloadLength > BarrierMaxPayloadBytes || checked(BarrierHeaderBytes + payloadLength) != (uint)frame.Length)
            {
                return new BarrierVerdict(BarrierSentinelCode.BoundPayloadLengthExceeded,
                                          BarrierGateEffect.GateEffectSafetyHoldLocal,
                                          200u, (uint)frame.Length, payloadLength);
            }

            BarrierSentinelCode crcCode = ParseUnrolledHex32(frame.Slice(208, 8), out uint declaredCrc);
            if (crcCode != BarrierSentinelCode.DispositionVerified)
            {
                return new BarrierVerdict(crcCode, BarrierGateEffect.GateEffectSafetyHoldLocal, 208u);
            }
            uint computedCrc = ComputeCrc32(frame.Slice(0, 208));
            if (computedCrc != declaredCrc)
            {
                return new BarrierVerdict(BarrierSentinelCode.DispositionRejectedHeaderChecksum,
                                          BarrierGateEffect.GateEffectSafetyHoldLocal,
                                          208u, computedCrc, declaredCrc);
            }

            BarrierSentinelCode epCode = ParseUnrolledHex32(frame.Slice(16, 8), out uint parsedEpoch);
            if (epCode != BarrierSentinelCode.DispositionVerified)
            {
                return new BarrierVerdict(epCode, BarrierGateEffect.GateEffectSafetyHoldLocal, 16u);
            }
            if (parsedEpoch != expectedEpoch)
            {
                return new BarrierVerdict(BarrierSentinelCode.DispositionStaleEpoch,
                                          BarrierGateEffect.GateEffectSafetyHoldLocal,
                                          16u, parsedEpoch, expectedEpoch);
            }

            BarrierSentinelCode seqCode = ParseUnrolledHex32(frame.Slice(128, 8), out uint parsedSeq);
            if (seqCode != BarrierSentinelCode.DispositionVerified)
            {
                return new BarrierVerdict(seqCode, BarrierGateEffect.GateEffectSafetyHoldLocal, 128u);
            }
            if (parsedSeq == 0xFFFFFFFFu)
            {
                return new BarrierVerdict(BarrierSentinelCode.BoundArithmeticCeilingHit,
                                          BarrierGateEffect.GateEffectSafetyHoldPersistent,
                                          128u, parsedSeq, 0xFFFFFFFFu);
            }
            if (parsedSeq <= lastSequenceNumber)
            {
                return new BarrierVerdict(BarrierSentinelCode.DispositionRejectedSequenceReplay,
                                          BarrierGateEffect.GateEffectSafetyHoldLocal,
                                          128u, parsedSeq, lastSequenceNumber);
            }

            uint sameOriginCount = 0u;
            for (int i = 0; i < 8; i++)
            {
                if (frame[112 + i] == localCellLabelEight[i]) sameOriginCount++;
            }
            if (sameOriginCount == 8u)
            {
                return new BarrierVerdict(BarrierSentinelCode.DispositionRejectedNonReturnLoop,
                                          BarrierGateEffect.GateEffectSafetyHoldLocal,
                                          112u);
            }

            if (payloadLength == 0u)
            {
                return new BarrierVerdict(BarrierSentinelCode.DispositionPresentExplicitEmpty,
                                          BarrierGateEffect.GateEffectProceedEligible,
                                          0u, computedCrc, declaredCrc);
            }
            return new BarrierVerdict(BarrierSentinelCode.DispositionVerified,
                                      BarrierGateEffect.GateEffectProceedEligible,
                                      0u, computedCrc, declaredCrc);
        }

        public static BarrierVerdict EvaluateNarrowingSidecar(in SidecarTelemetryFrame telemetry)
        {
            if (telemetry.FrameTag != BarrierSentinelCode.DispositionVerified)
            {
                return new BarrierVerdict(BarrierSentinelCode.DispositionUnavailableFeed,
                                          BarrierGateEffect.GateEffectSafetyHoldLocal);
            }
            if (telemetry.ObservationCarouselLag > telemetry.MaxCarouselLagLimit)
            {
                return new BarrierVerdict(BarrierSentinelCode.DispositionSidecarProtectiveHold,
                                          BarrierGateEffect.GateEffectSafetyHoldLocal,
                                          telemetry.ObservationCarouselLag);
            }
            if (telemetry.ObservationDeskewTicks > telemetry.MaxDeskewTicksLimit)
            {
                return new BarrierVerdict(BarrierSentinelCode.DispositionSidecarProtectiveHold,
                                          BarrierGateEffect.GateEffectSafetyHoldLocal,
                                          telemetry.ObservationDeskewTicks);
            }
            if (telemetry.StatementVetoEvents > 0u)
            {
                return new BarrierVerdict(BarrierSentinelCode.DispositionSidecarProtectiveHold,
                                          BarrierGateEffect.GateEffectSafetyHoldPersistent,
                                          telemetry.StatementVetoEvents);
            }
            if (telemetry.ObservationBannedHits > 0u || telemetry.ObservationDeskewTicks > telemetry.TightenDeskewThreshold)
            {
                return new BarrierVerdict(BarrierSentinelCode.DispositionSidecarTightenEnvelope,
                                          BarrierGateEffect.GateEffectProceedEligible,
                                          telemetry.ObservationBannedHits);
            }
            return new BarrierVerdict(BarrierSentinelCode.DispositionSidecarNoObjection,
                                      BarrierGateEffect.GateEffectProceedEligible);
        }
    }

    public static class Program
    {
        public static int Main()
        {
            Span<byte> sample = stackalloc byte[220];
            ReadOnlySpan<byte> prefix = "BARRIER_WALL_00100000001"u8;
            prefix.CopyTo(sample);
            for (int i = 24; i < 88; i++) sample[i] = (byte)'A';
            "LANE00010000000000000001CELL0001CELL000200000001"u8.CopyTo(sample.Slice(88));
            for (int i = 136; i < 200; i++) sample[i] = (byte)'F';
            "00000004"u8.CopyTo(sample.Slice(200));
            uint crc = MinervaSentinelCore.ComputeCrc32(sample.Slice(0, 208));
            Span<byte> hex = stackalloc byte[8];
            const string HexChars = "0123456789ABCDEF";
            for (int i = 0; i < 8; i++)
            {
                hex[i] = (byte)HexChars[(int)((crc >> ((7 - i) * 4)) & 0xFu)];
            }
            hex.CopyTo(sample.Slice(208));
            "DATA"u8.CopyTo(sample.Slice(216));

            BarrierVerdict v = MinervaSentinelCore.VerifyHeaderFrame(sample, "CELL0002"u8, 1u, 0u);
            Console.WriteLine($"MINERVA_SELF_CHECK: Sentinel={v.SentinelCode} Gate={v.GateEffect} CRC=0x{v.ObservedChecksum:X8}");
            return v.SentinelCode == BarrierSentinelCode.DispositionVerified ? 0 : 1;
        }
    }
}
