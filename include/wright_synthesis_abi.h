#ifndef WRIGHT_SYNTHESIS_ABI_H
#define WRIGHT_SYNTHESIS_ABI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WRIGHT_SYNTHESIS_ABI_VERSION 1u

typedef enum WrightHopKind {
    WRIGHT_HOP_LOCAL_BODY = 0,
    WRIGHT_HOP_MODULE_SIG = 1,
    WRIGHT_HOP_CROSS_FFI  = 2
} WrightHopKind;

typedef enum WrightInvariantKind {
    WRIGHT_INV_QUAD_PRECISION_F128 = 1,
    WRIGHT_INV_KAHAN_SUMMATION     = 2,
    WRIGHT_INV_FIXED_DECIMAL       = 3,
    WRIGHT_INV_HASH_CHAIN          = 4
} WrightInvariantKind;

/* Read-only AST/text projection passed from wright-kerneld to optional plugins. */
typedef struct ProximitySlice {
    const char    *file_path;
    const char    *symbol_name;
    const char    *utf8_slice;
    size_t         slice_len;
    uint64_t       start_byte;
    uint64_t       end_byte;
    WrightHopKind  hop_kind;
    uint8_t        ast_sha256[32];
} ProximitySlice;

/* Immutable premise invariant that synthesized patches must never downgrade. */
typedef struct PremiseLock {
    const char          *invariant_id;
    WrightInvariantKind  kind;
    bool                 locked;
    const char          *constraint_expr;
} PremiseLock;

/* Staging-only diff output; plugins never write directly to workspace files. */
typedef struct QuarantinedPatch {
    const char *target_path;
    const char *unified_diff;
    size_t      diff_len;
    uint8_t     expected_base_sha256[32];
    bool        requires_ast_grep_gate;
    bool        requires_operator_commit;
} QuarantinedPatch;

typedef struct WrightSynthesisPluginVTable {
    uint32_t    abi_version;
    const char *plugin_name;
    int  (*init)(const char *config_json);
    int  (*synthesize_patch)(
        const ProximitySlice *slices,
        size_t                slice_count,
        const PremiseLock    *locks,
        size_t                lock_count,
        QuarantinedPatch     *out_patch
    );
    void (*release_patch)(QuarantinedPatch *patch);
    void (*shutdown)(void);
} WrightSynthesisPluginVTable;

typedef const WrightSynthesisPluginVTable *(*WrightSynthesisEntryFn)(void);

#ifdef __cplusplus
}
#endif

#endif /* WRIGHT_SYNTHESIS_ABI_H */
