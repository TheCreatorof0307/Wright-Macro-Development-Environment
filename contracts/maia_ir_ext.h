/*
 * maia_ir_ext.h - Self-contained C11 ABI contract for the proof-carrying
 * Maia binary extension format.
 *
 * The extension is a sectioned binary envelope attached to a Maia IR module.
 * Every section is referenced by a fixed-width MaiaIrSectionRef record with
 * a 32-byte digest. All multi-byte integer fields are fixed-width types;
 * timestamps are Unix epoch nanoseconds unless noted otherwise.
 *
 * Contract contents:
 *   - extension header and section table entry
 *   - proof-carrying execution witness descriptor
 *   - WCET (worst-case execution time) bound
 *   - conservation-law and dimensional metadata tags
 *   - numeric precision bounds (FP64/FP32/BF16/fixed/INT8 and related)
 *   - AIR/STARK proof descriptor
 *   - RTL lowering tag
 *   - capability and non-interference proof descriptors
 *
 * No dynamic memory, pointers, or implementation code is part of this ABI.
 * Hardware-gated claims remain explicitly tagged and must not be interpreted
 * as hardware-verified without out-of-band hardware attestation.
 */

#ifndef CONTRACTS_MAIA_IR_EXT_H
#define CONTRACTS_MAIA_IR_EXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MAIA_IR_EXT_ABI_VERSION 1u
#define MAIA_IR_EXT_MAGIC 0x4D414941u /* ASCII "MAIA" (big-endian word value) */
#define MAIA_IR_DIGEST_BYTES 32u

/* Section kinds present in the extension section table. */
typedef enum MaiaIrSectionKind {
    MAIA_IR_SECTION_UNKNOWN = 0,
    MAIA_IR_SECTION_EXTENSION_HEADER = 1,
    MAIA_IR_SECTION_WITNESS = 2,
    MAIA_IR_SECTION_WCET_BOUND = 3,
    MAIA_IR_SECTION_CONSERVATION_LAW = 4,
    MAIA_IR_SECTION_DIMENSIONAL_TAG = 5,
    MAIA_IR_SECTION_PRECISION_BOUND = 6,
    MAIA_IR_SECTION_AIR_STARK_PROOF = 7,
    MAIA_IR_SECTION_RTL_LOWERING = 8,
    MAIA_IR_SECTION_CAPABILITY_PROOF = 9,
    MAIA_IR_SECTION_NON_INTERFERENCE_PROOF = 10
} MaiaIrSectionKind;

/* Extension header flags; stored in a fixed-width uint32_t field. */
typedef enum MaiaIrExtFlags {
    MAIA_IR_EXT_FLAG_NONE = 0,
    MAIA_IR_EXT_FLAG_PROOF_CARRYING = 1u << 0,
    MAIA_IR_EXT_FLAG_WITNESS_PRESENT = 1u << 1,
    MAIA_IR_EXT_FLAG_WCET_PRESENT = 1u << 2,
    MAIA_IR_EXT_FLAG_CONSERVATION_PRESENT = 1u << 3,
    MAIA_IR_EXT_FLAG_DIMENSIONAL_PRESENT = 1u << 4,
    MAIA_IR_EXT_FLAG_PRECISION_PRESENT = 1u << 5,
    MAIA_IR_EXT_FLAG_AIR_STARK_PRESENT = 1u << 6,
    MAIA_IR_EXT_FLAG_RTL_LOWERING_PRESENT = 1u << 7,
    MAIA_IR_EXT_FLAG_CAPABILITY_PRESENT = 1u << 8,
    MAIA_IR_EXT_FLAG_NON_INTERFERENCE_PRESENT = 1u << 9,
    MAIA_IR_EXT_FLAG_HARDWARE_GATED = 1u << 10,
    MAIA_IR_EXT_FLAG_DETERMINISTIC = 1u << 11
} MaiaIrExtFlags;

/* Reference to one extension section inside the binary envelope. */
typedef struct MaiaIrSectionRef {
    MaiaIrSectionKind kind;
    uint32_t          flags;
    uint64_t          offset_bytes;
    uint64_t          size_bytes;
    uint8_t           section_digest[MAIA_IR_DIGEST_BYTES];
} MaiaIrSectionRef;

/* Top-level proof-carrying Maia binary extension header. */
typedef struct MaiaIrExtensionHeader {
    uint32_t          magic;                    /* MAIA_IR_EXT_MAGIC */
    uint16_t          abi_version;              /* MAIA_IR_EXT_ABI_VERSION */
    uint16_t          header_size_bytes;        /* sizeof(MaiaIrExtensionHeader) */
    uint32_t          flags;                    /* MaiaIrExtFlags */
    uint32_t          section_count;            /* entries in section table */
    uint32_t          ir_format_version;
    uint32_t          reserved0;
    uint64_t          total_size_bytes;
    uint64_t          section_table_offset_bytes;
    uint64_t          issued_unix_ns;
    uint64_t          expires_unix_ns;
    uint8_t           module_digest[MAIA_IR_DIGEST_BYTES];
    uint8_t           proof_root[MAIA_IR_DIGEST_BYTES];
    uint8_t           section_table_digest[MAIA_IR_DIGEST_BYTES];
} MaiaIrExtensionHeader;

/* -------------------------------------------------------------------------- */
/* Proof-carrying witness descriptor                                          */
/* -------------------------------------------------------------------------- */

typedef enum MaiaIrWitnessKind {
    MAIA_IR_WITNESS_NONE = 0,
    MAIA_IR_WITNESS_EXECUTION_TRACE = 1,
    MAIA_IR_WITNESS_SYMBOLIC_MODEL = 2,
    MAIA_IR_WITNESS_SMT_PROOF = 3,
    MAIA_IR_WITNESS_DEDUCTIVE_CERTIFICATE = 4,
    MAIA_IR_WITNESS_INVARIANT_CHECK = 5
} MaiaIrWitnessKind;

typedef enum MaiaIrWitnessFlags {
    MAIA_IR_WITNESS_FLAG_NONE = 0,
    MAIA_IR_WITNESS_FLAG_MACHINE_CHECKED = 1u << 0,
    MAIA_IR_WITNESS_FLAG_TOTAL_FUNCTION = 1u << 1,
    MAIA_IR_WITNESS_FLAG_MEMORY_SAFE = 1u << 2,
    MAIA_IR_WITNESS_FLAG_NO_UNDEFINED_BEHAVIOR = 1u << 3,
    MAIA_IR_WITNESS_FLAG_DETERMINISTIC = 1u << 4,
    MAIA_IR_WITNESS_FLAG_BOUNDED_TRACE = 1u << 5,
    MAIA_IR_WITNESS_FLAG_HARDWARE_GATED = 1u << 6
} MaiaIrWitnessFlags;

typedef struct MaiaIrWitnessDescriptor {
    uint32_t           witness_version;
    MaiaIrWitnessKind  witness_kind;
    uint32_t           flags;                  /* MaiaIrWitnessFlags */
    uint32_t           checkpoint_count;
    uint64_t           step_count;
    uint64_t           trace_offset_bytes;
    uint64_t           trace_length_bytes;
    uint64_t           input_count;
    uint64_t           output_count;
    uint64_t           memory_footprint_bound_bytes;
    uint8_t            input_digest[MAIA_IR_DIGEST_BYTES];
    uint8_t            output_digest[MAIA_IR_DIGEST_BYTES];
    uint8_t            witness_digest[MAIA_IR_DIGEST_BYTES];
} MaiaIrWitnessDescriptor;

/* -------------------------------------------------------------------------- */
/* WCET bound                                                                 */
/* -------------------------------------------------------------------------- */

typedef enum MaiaIrWcetDomain {
    MAIA_IR_WCET_DOMAIN_UNSPECIFIED = 0,
    MAIA_IR_WCET_DOMAIN_CPU_CYCLES = 1,
    MAIA_IR_WCET_DOMAIN_WALL_NANOSECONDS = 2,
    MAIA_IR_WCET_DOMAIN_RETIRED_INSTRUCTIONS = 3,
    MAIA_IR_WCET_DOMAIN_ENERGY_MICROJOULES = 4
} MaiaIrWcetDomain;

typedef enum MaiaIrWcetFlags {
    MAIA_IR_WCET_FLAG_NONE = 0,
    MAIA_IR_WCET_FLAG_HARD_REALTIME = 1u << 0,
    MAIA_IR_WCET_FLAG_STATIC_ANALYSIS = 1u << 1,
    MAIA_IR_WCET_FLAG_MEASURED_SUPERSET = 1u << 2,
    MAIA_IR_WCET_FLAG_CACHE_AWARE = 1u << 3,
    MAIA_IR_WCET_FLAG_THERMAL_THROTTLE_INCLUDED = 1u << 4,
    MAIA_IR_WCET_FLAG_ASSUMPTION_DISCHARGED = 1u << 5
} MaiaIrWcetFlags;

typedef struct MaiaIrWcetBound {
    MaiaIrWcetDomain domain;
    uint32_t         flags;                    /* MaiaIrWcetFlags */
    uint32_t         max_call_depth;
    uint32_t         max_loop_nesting;
    uint64_t         upper_bound;              /* bound in domain units */
    uint64_t         observed_max;
    uint64_t         loop_bound_total;
    uint64_t         max_stack_bytes;
    uint64_t         max_heap_bytes;
    uint64_t         cache_penalty_bound;
    uint64_t         timing_model_id;
    uint8_t          analysis_digest[MAIA_IR_DIGEST_BYTES];
} MaiaIrWcetBound;

/* -------------------------------------------------------------------------- */
/* Dimensional and conservation-law metadata                                  */
/* -------------------------------------------------------------------------- */

typedef enum MaiaIrDimensionalFlags {
    MAIA_IR_DIM_FLAG_NONE = 0,
    MAIA_IR_DIM_FLAG_SI_BASE = 1u << 0,
    MAIA_IR_DIM_FLAG_DIMENSIONLESS = 1u << 1,
    MAIA_IR_DIM_FLAG_ANGLE_RADIAN = 1u << 2,
    MAIA_IR_DIM_FLAG_INFORMATION_BIT = 1u << 3,
    MAIA_IR_DIM_FLAG_SCALE_EXACT = 1u << 4,
    MAIA_IR_DIM_FLAG_ZERO_AFFINE_OFFSET = 1u << 5
} MaiaIrDimensionalFlags;

/* Dimension vector: exponents of SI base units plus radian and bit. */
typedef struct MaiaIrDimensionalTag {
    double   scale_to_si;
    uint32_t tag_id;
    uint32_t flags;                            /* MaiaIrDimensionalFlags */
    int8_t   exponent_m;
    int8_t   exponent_kg;
    int8_t   exponent_s;
    int8_t   exponent_a;
    int8_t   exponent_k;
    int8_t   exponent_mol;
    int8_t   exponent_cd;
    int8_t   exponent_rad;
    int8_t   exponent_bit;
    uint8_t  reserved[7];
} MaiaIrDimensionalTag;

typedef enum MaiaIrConservationKind {
    MAIA_IR_CONSERVATION_UNSPECIFIED = 0,
    MAIA_IR_CONSERVATION_MASS = 1,
    MAIA_IR_CONSERVATION_ENERGY = 2,
    MAIA_IR_CONSERVATION_MOMENTUM = 3,
    MAIA_IR_CONSERVATION_CHARGE = 4,
    MAIA_IR_CONSERVATION_PROBABILITY = 5,
    MAIA_IR_CONSERVATION_SYMPLECTIC = 6,
    MAIA_IR_CONSERVATION_ENTROPY_NON_DECREASING = 7,
    MAIA_IR_CONSERVATION_CUSTOM = 8
} MaiaIrConservationKind;

typedef enum MaiaIrConservationFlags {
    MAIA_IR_CONSERVATION_FLAG_NONE = 0,
    MAIA_IR_CONSERVATION_FLAG_EXACT = 1u << 0,
    MAIA_IR_CONSERVATION_FLAG_RATIONAL_RESIDUAL_BOUND = 1u << 1,
    MAIA_IR_CONSERVATION_FLAG_LOCAL_STEP = 1u << 2,
    MAIA_IR_CONSERVATION_FLAG_GLOBAL_INVARIANT = 1u << 3,
    MAIA_IR_CONSERVATION_FLAG_DISCRETE_CONSERVED = 1u << 4,
    MAIA_IR_CONSERVATION_FLAG_MACHINE_CHECKED = 1u << 5
} MaiaIrConservationFlags;

/*
 * Conservation metadata. The exact residual bound is the rational value
 * residual_bound_numerator / residual_bound_denominator; the denominator is
 * required to be non-zero when RATIONAL_RESIDUAL_BOUND is set. The double
 * field is a diagnostic only and never replaces the exact bound.
 */
typedef struct MaiaIrConservationLaw {
    MaiaIrConservationKind kind;
    uint32_t               flags;              /* MaiaIrConservationFlags */
    uint32_t               quantity_count;
    uint32_t               reserved0;
    uint64_t               residual_bound_numerator;
    uint64_t               residual_bound_denominator;
    double                 diagnostic_residual_abs;
    uint64_t               step_horizon;
    uint8_t                quantity_digest[MAIA_IR_DIGEST_BYTES];
    uint8_t                law_digest[MAIA_IR_DIGEST_BYTES];
} MaiaIrConservationLaw;

/* -------------------------------------------------------------------------- */
/* Numeric precision bounds                                                   */
/* -------------------------------------------------------------------------- */

typedef enum MaiaIrPrecisionKind {
    MAIA_IR_PRECISION_UNSPECIFIED = 0,
    MAIA_IR_PRECISION_FP64 = 1,
    MAIA_IR_PRECISION_FP32 = 2,
    MAIA_IR_PRECISION_BF16 = 3,
    MAIA_IR_PRECISION_FIXED = 4,
    MAIA_IR_PRECISION_INT8 = 5,
    MAIA_IR_PRECISION_INT16 = 6,
    MAIA_IR_PRECISION_INT32 = 7,
    MAIA_IR_PRECISION_INT64 = 8,
    MAIA_IR_PRECISION_BOOL = 9,
    MAIA_IR_PRECISION_OPAQUE = 10
} MaiaIrPrecisionKind;

typedef enum MaiaIrRoundingMode {
    MAIA_IR_ROUND_UNSPECIFIED = 0,
    MAIA_IR_ROUND_TO_NEAREST_EVEN = 1,
    MAIA_IR_ROUND_TO_ZERO = 2,
    MAIA_IR_ROUND_TOWARD_POSITIVE = 3,
    MAIA_IR_ROUND_TOWARD_NEGATIVE = 4,
    MAIA_IR_ROUND_TO_NEAREST_AWAY = 5
} MaiaIrRoundingMode;

typedef enum MaiaIrOverflowMode {
    MAIA_IR_OVERFLOW_UNSPECIFIED = 0,
    MAIA_IR_OVERFLOW_TRAP = 1,
    MAIA_IR_OVERFLOW_SATURATE = 2,
    MAIA_IR_OVERFLOW_WRAP = 3
} MaiaIrOverflowMode;

typedef enum MaiaIrPrecisionFlags {
    MAIA_IR_PRECISION_FLAG_NONE = 0,
    MAIA_IR_PRECISION_FLAG_EXACT = 1u << 0,
    MAIA_IR_PRECISION_FLAG_DETERMINISTIC = 1u << 1,
    MAIA_IR_PRECISION_FLAG_NO_NAN = 1u << 2,
    MAIA_IR_PRECISION_FLAG_NO_INF = 1u << 3,
    MAIA_IR_PRECISION_FLAG_NO_SUBNORMAL = 1u << 4,
    MAIA_IR_PRECISION_FLAG_ERROR_BOUND_PROVEN = 1u << 5,
    MAIA_IR_PRECISION_FLAG_FIXED_POINT_EXACT = 1u << 6
} MaiaIrPrecisionFlags;

/*
 * Precision contract. For FP64/FP32/BF16, mantissa_bits and exponent_bits
 * include the implicit leading bit conventions of the named format and
 * abs_error_bound/rel_error_bound bound the accepted rounding error. For
 * FIXED, values are scaled integers with denominator fixed_denominator and
 * inclusive scaled bounds. For INT8 and other integer kinds, min/max scaled
 * fields express the representable range and overflow_mode applies.
 */
typedef struct MaiaIrPrecisionBound {
    MaiaIrPrecisionKind precision_kind;
    MaiaIrRoundingMode  rounding_mode;
    MaiaIrOverflowMode  overflow_mode;
    uint32_t            flags;                 /* MaiaIrPrecisionFlags */
    uint32_t            mantissa_bits;
    uint32_t            exponent_bits;
    uint32_t            fractional_bits;
    uint32_t            is_signed;
    uint32_t            byte_width;
    uint32_t            reserved0;
    uint64_t            fixed_denominator;
    int64_t             min_representable_scaled;
    int64_t             max_representable_scaled;
    double              abs_error_bound;
    double              rel_error_bound;
    uint64_t            max_exact_ulps;
} MaiaIrPrecisionBound;

/* -------------------------------------------------------------------------- */
/* AIR / STARK proof descriptor                                               */
/* -------------------------------------------------------------------------- */

typedef enum MaiaIrProofSystem {
    MAIA_IR_PROOF_SYSTEM_UNSPECIFIED = 0,
    MAIA_IR_PROOF_SYSTEM_AIR = 1,
    MAIA_IR_PROOF_SYSTEM_STARK = 2,
    MAIA_IR_PROOF_SYSTEM_AIR_STARK_FRI = 3,
    MAIA_IR_PROOF_SYSTEM_MIXED = 4
} MaiaIrProofSystem;

typedef enum MaiaIrProofHash {
    MAIA_IR_PROOF_HASH_UNSPECIFIED = 0,
    MAIA_IR_PROOF_HASH_BLAKE3 = 1,
    MAIA_IR_PROOF_HASH_SHA3_256 = 2,
    MAIA_IR_PROOF_HASH_POSEIDON = 3,
    MAIA_IR_PROOF_HASH_RESCUE = 4
} MaiaIrProofHash;

typedef enum MaiaIrProofField {
    MAIA_IR_PROOF_FIELD_UNSPECIFIED = 0,
    MAIA_IR_PROOF_FIELD_GOLDILOCKS64 = 1,
    MAIA_IR_PROOF_FIELD_BABYBEAR = 2,
    MAIA_IR_PROOF_FIELD_MERSENNE31 = 3,
    MAIA_IR_PROOF_FIELD_BN254 = 4
} MaiaIrProofField;

/* Descriptor for an AIR/STARK execution proof over a committed trace. */
typedef struct MaiaIrAirStarkProofDescriptor {
    MaiaIrProofSystem proof_system;
    MaiaIrProofHash   hash_function;
    MaiaIrProofField  field_id;
    uint32_t          security_level_bits;
    uint32_t          trace_cols;
    uint32_t          transition_degree;
    uint32_t          blowup_log2;
    uint32_t          query_count;
    uint32_t          grind_bits;
    uint32_t          fri_folding_factor;
    uint32_t          fri_rounds;
    uint32_t          reserved0;
    uint64_t          trace_rows;
    uint64_t          constraint_count;
    uint64_t          public_input_count;
    uint64_t          proof_bytes;
    uint64_t          proof_offset_bytes;
    uint8_t           air_digest[MAIA_IR_DIGEST_BYTES];
    uint8_t           public_inputs_digest[MAIA_IR_DIGEST_BYTES];
    uint8_t           proof_digest[MAIA_IR_DIGEST_BYTES];
} MaiaIrAirStarkProofDescriptor;

/* -------------------------------------------------------------------------- */
/* RTL lowering tags                                                          */
/* -------------------------------------------------------------------------- */

typedef enum MaiaIrRtlTarget {
    MAIA_IR_RTL_TARGET_UNSPECIFIED = 0,
    MAIA_IR_RTL_TARGET_VERILOG = 1,
    MAIA_IR_RTL_TARGET_SYSTEMVERILOG = 2,
    MAIA_IR_RTL_TARGET_VHDL = 3,
    MAIA_IR_RTL_TARGET_FIRRTL = 4,
    MAIA_IR_RTL_TARGET_RTLIL = 5,
    MAIA_IR_RTL_TARGET_GATE_NETLIST = 6
} MaiaIrRtlTarget;

typedef enum MaiaIrRtlResetKind {
    MAIA_IR_RTL_RESET_NONE = 0,
    MAIA_IR_RTL_RESET_SYNCHRONOUS_ACTIVE_HIGH = 1,
    MAIA_IR_RTL_RESET_SYNCHRONOUS_ACTIVE_LOW = 2,
    MAIA_IR_RTL_RESET_ASYNCHRONOUS_ACTIVE_HIGH = 3,
    MAIA_IR_RTL_RESET_ASYNCHRONOUS_ACTIVE_LOW = 4
} MaiaIrRtlResetKind;

typedef enum MaiaIrRtlFlags {
    MAIA_IR_RTL_FLAG_NONE = 0,
    MAIA_IR_RTL_FLAG_LATCH_FREE = 1u << 0,
    MAIA_IR_RTL_FLAG_CLOCK_DOMAIN_CROSSING_GUARDED = 1u << 1,
    MAIA_IR_RTL_FLAG_RESET_SYNCHRONIZED = 1u << 2,
    MAIA_IR_RTL_FLAG_EQUIVALENCE_CHECKED = 1u << 3,
    MAIA_IR_RTL_FLAG_SYNTHESIS_SAFE = 1u << 4,
    MAIA_IR_RTL_FLAG_MULTICYCLE_PATHS_DECLARED = 1u << 5,
    MAIA_IR_RTL_FLAG_FORMAL_LIVENESS = 1u << 6,
    MAIA_IR_RTL_FLAG_HARDWARE_GATED = 1u << 7
} MaiaIrRtlFlags;

typedef struct MaiaIrRtlLoweringTag {
    MaiaIrRtlTarget    target;
    MaiaIrRtlResetKind reset_kind;
    uint32_t           flags;                  /* MaiaIrRtlFlags */
    uint32_t           pipeline_stages;
    uint32_t           clock_domains;
    uint32_t           handshake_kind;
    uint32_t           equivalence_proof_kind;
    uint32_t           reserved0;
    uint64_t           target_clock_hz;
    uint64_t           target_latency_cycles;
    uint64_t           throughput_numerator;
    uint64_t           throughput_denominator;
    uint64_t           area_lut_budget;
    uint64_t           area_ff_budget;
    uint8_t            rtl_digest[MAIA_IR_DIGEST_BYTES];
    uint8_t            equivalence_proof_digest[MAIA_IR_DIGEST_BYTES];
} MaiaIrRtlLoweringTag;

/* -------------------------------------------------------------------------- */
/* Capability and non-interference proof fields                               */
/* -------------------------------------------------------------------------- */

typedef enum MaiaIrCapabilityProofKind {
    MAIA_IR_CAP_PROOF_UNSPECIFIED = 0,
    MAIA_IR_CAP_PROOF_MAC = 1,
    MAIA_IR_CAP_PROOF_SIGNATURE = 2,
    MAIA_IR_CAP_PROOF_MONOTONIC_AUTHORITY = 3,
    MAIA_IR_CAP_PROOF_ATTENUATION_CHAIN = 4,
    MAIA_IR_CAP_PROOF_HARDWARE_ROOTED = 5
} MaiaIrCapabilityProofKind;

typedef enum MaiaIrCapabilityFlags {
    MAIA_IR_CAP_FLAG_NONE = 0,
    MAIA_IR_CAP_FLAG_ATTENUATED_ONLY = 1u << 0,
    MAIA_IR_CAP_FLAG_REVOCABLE = 1u << 1,
    MAIA_IR_CAP_FLAG_HARDWARE_ROOTED = 1u << 2,
    MAIA_IR_CAP_FLAG_OFFLINE_VERIFIABLE = 1u << 3,
    MAIA_IR_CAP_FLAG_NON_DELEGABLE = 1u << 4,
    MAIA_IR_CAP_FLAG_EPOCH_BOUND = 1u << 5,
    MAIA_IR_CAP_FLAG_FAIL_CLOSED = 1u << 6
} MaiaIrCapabilityFlags;

typedef struct MaiaIrCapabilityProof {
    MaiaIrCapabilityProofKind proof_kind;
    uint32_t                  flags;           /* MaiaIrCapabilityFlags */
    uint32_t                  authority_count;
    uint32_t                  reserved0;
    uint64_t                  capability_epoch;
    uint64_t                  permitted_action_mask;
    uint64_t                  forbidden_action_mask;
    uint64_t                  attenuation_depth_bound;
    uint64_t                  root_of_trust_generation;
    uint8_t                   authority_set_digest[MAIA_IR_DIGEST_BYTES];
    uint8_t                   proof_digest[MAIA_IR_DIGEST_BYTES];
    uint8_t                   root_of_trust_digest[MAIA_IR_DIGEST_BYTES];
} MaiaIrCapabilityProof;

typedef enum MaiaIrNonInterferenceKind {
    MAIA_IR_NI_PROOF_UNSPECIFIED = 0,
    MAIA_IR_NI_PROOF_SYSTEM = 1,
    MAIA_IR_NI_PROOF_PER_BIT = 2,
    MAIA_IR_NI_PROOF_CONSTANT_TIME = 3,
    MAIA_IR_NI_PROOF_TRACE_EQUIVALENCE = 4,
    MAIA_IR_NI_PROOF_PROBABILISTIC = 5
} MaiaIrNonInterferenceKind;

typedef enum MaiaIrSchedulerModel {
    MAIA_IR_SCHEDULER_UNSPECIFIED = 0,
    MAIA_IR_SCHEDULER_SEQUENTIAL = 1,
    MAIA_IR_SCHEDULER_ARBITRARY_INTERLEAVING = 2,
    MAIA_IR_SCHEDULER_PROBABILISTIC = 3,
    MAIA_IR_SCHEDULER_FIXED_PRIORITY = 4
} MaiaIrSchedulerModel;

typedef enum MaiaIrNonInterferenceFlags {
    MAIA_IR_NI_FLAG_NONE = 0,
    MAIA_IR_NI_FLAG_CONSTANT_TIME = 1u << 0,
    MAIA_IR_NI_FLAG_NO_TIMING_LEAKAGE = 1u << 1,
    MAIA_IR_NI_FLAG_NO_CACHE_LEAKAGE = 1u << 2,
    MAIA_IR_NI_FLAG_NO_SPECULATIVE_LEAKAGE = 1u << 3,
    MAIA_IR_NI_FLAG_MEMORY_SAFE = 1u << 4,
    MAIA_IR_NI_FLAG_MACHINE_CHECKED = 1u << 5,
    MAIA_IR_NI_FLAG_HARDWARE_GATED = 1u << 6
} MaiaIrNonInterferenceFlags;

typedef struct MaiaIrNonInterferenceProof {
    MaiaIrNonInterferenceKind proof_kind;
    MaiaIrSchedulerModel      scheduler_model;
    uint32_t                  flags;           /* MaiaIrNonInterferenceFlags */
    uint32_t                  reserved0;
    uint64_t                  observation_steps;
    uint64_t                  leakage_bits_numerator;
    uint64_t                  leakage_bits_denominator;
    uint64_t                  timing_leakage_cycles_bound;
    uint8_t                   secret_partition_digest[MAIA_IR_DIGEST_BYTES];
    uint8_t                   public_partition_digest[MAIA_IR_DIGEST_BYTES];
    uint8_t                   equivalence_proof_digest[MAIA_IR_DIGEST_BYTES];
} MaiaIrNonInterferenceProof;

#ifdef __cplusplus
}
#endif

#endif /* CONTRACTS_MAIA_IR_EXT_H */
