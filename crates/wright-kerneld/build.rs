use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

const URING_SHIM_C: &str = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/wait.h>
#include <liburing.h>

int wright_uring_read_fd(int fd, void *buf, unsigned int nbytes, uint64_t offset, int32_t *out_res) {
    if (!buf || !out_res) {
        return -EINVAL;
    }
    struct io_uring ring;
    int rc = io_uring_queue_init(2, &ring, 0);
    if (rc < 0) {
        return rc;
    }
    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
    if (!sqe) {
        io_uring_queue_exit(&ring);
        return -EAGAIN;
    }
    io_uring_prep_read(sqe, fd, buf, nbytes, (__u64)offset);
    rc = io_uring_submit(&ring);
    if (rc < 0) {
        io_uring_queue_exit(&ring);
        return rc;
    }
    struct io_uring_cqe *cqe = NULL;
    rc = io_uring_wait_cqe(&ring, &cqe);
    if (rc < 0) {
        io_uring_queue_exit(&ring);
        return rc;
    }
    *out_res = cqe->res;
    io_uring_cqe_seen(&ring, cqe);
    io_uring_queue_exit(&ring);
    return 0;
}
"#;

const VCS_SHIM_C: &str = r#"
#include <stddef.h>
#include <stdint.h>
#include <blake3.h>
#include <zstd.h>

void wright_blake3_hash(const uint8_t *data, size_t len, uint8_t out[32]) {
    if (!out) {
        return;
    }
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    if (data && len > 0) {
        blake3_hasher_update(&hasher, data, len);
    }
    blake3_hasher_finalize(&hasher, out, BLAKE3_OUT_LEN);
}

void wright_blake3_hash_parts(const uint8_t *const *parts, const size_t *lens, size_t count, uint8_t out[32]) {
    if (!out) {
        return;
    }
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    if (parts && lens) {
        for (size_t i = 0; i < count; ++i) {
            if (parts[i] && lens[i] > 0) {
                blake3_hasher_update(&hasher, parts[i], lens[i]);
            }
        }
    }
    blake3_hasher_finalize(&hasher, out, BLAKE3_OUT_LEN);
}

size_t wright_zstd_compress_bound(size_t src_size) {
    return ZSTD_compressBound(src_size);
}

size_t wright_zstd_compress(void *dst, size_t dst_cap, const void *src, size_t src_size, int level) {
    return ZSTD_compress(dst, dst_cap, src, src_size, level);
}

unsigned long long wright_zstd_content_size(const void *src, size_t src_size) {
    return ZSTD_getFrameContentSize(src, src_size);
}

int wright_zstd_content_size_checked(const void *src, size_t src_size, size_t *out_size) {
    if (!out_size) {
        return -1;
    }
    unsigned long long sz = ZSTD_getFrameContentSize(src, src_size);
    if (sz == ZSTD_CONTENTSIZE_ERROR) {
        return -1;
    }
    if (sz == ZSTD_CONTENTSIZE_UNKNOWN) {
        return -2;
    }
    *out_size = (size_t)sz;
    return 0;
}

size_t wright_zstd_decompress(void *dst, size_t dst_cap, const void *src, size_t src_size) {
    return ZSTD_decompress(dst, dst_cap, src, src_size);
}

int wright_zstd_is_error(size_t code) {
    return (int)ZSTD_isError(code);
}
"#;

const GIT2_SHIM_C: &str = r#"
#include <git2.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static pthread_once_t wright_git2_once = PTHREAD_ONCE_INIT;

static void wright_git2_do_init(void) {
    git_libgit2_init();
}

static void wright_set_err(char *err_buf, size_t err_cap, const char *fallback) {
    if (!err_buf || err_cap == 0) {
        return;
    }
    const git_error *e = git_error_last();
    const char *msg = (e && e->message) ? e->message : (fallback ? fallback : "libgit2 error");
    snprintf(err_buf, err_cap, "%s", msg);
}

typedef struct {
    git_repository *repo;
} wright_git_repo;

typedef struct {
    const char *name;
    uint8_t oid[20];
    uint32_t is_dir;
    uint32_t posix_mode;
} wright_git_tree_item;

typedef struct {
    char *rel_path;
    uint32_t posix_mode;
    uint8_t *data;
    size_t len;
} wright_git_file_entry;

typedef struct {
    uint8_t oid[20];
    char *message;
    int64_t timestamp_sec;
    uint8_t *parent_oids;
    size_t parent_count;
    wright_git_file_entry *files;
    size_t file_count;
} wright_git_commit_record;

typedef struct {
    git_repository *repo;
    wright_git_file_entry *files;
    size_t count;
    size_t cap;
} wright_walk_ctx;

int wright_git_open(const char *path, wright_git_repo **out, char *err_buf, size_t err_cap) {
    pthread_once(&wright_git2_once, wright_git2_do_init);
    if (!path || !out) {
        return -1;
    }
    git_repository *repo = NULL;
    int rc = git_repository_open(&repo, path);
    if (rc < 0) {
        wright_set_err(err_buf, err_cap, "git_repository_open failed");
        return rc;
    }
    wright_git_repo *h = (wright_git_repo *)calloc(1, sizeof(wright_git_repo));
    if (!h) {
        git_repository_free(repo);
        return -1;
    }
    h->repo = repo;
    *out = h;
    return 0;
}

int wright_git_init(const char *path, int bare, wright_git_repo **out, char *err_buf, size_t err_cap) {
    pthread_once(&wright_git2_once, wright_git2_do_init);
    if (!path || !out) {
        return -1;
    }
    git_repository *repo = NULL;
    int rc = git_repository_open(&repo, path);
    if (rc != 0) {
        rc = git_repository_init(&repo, path, bare ? 1U : 0U);
        if (rc < 0) {
            wright_set_err(err_buf, err_cap, "git_repository_init failed");
            return rc;
        }
    }
    wright_git_repo *h = (wright_git_repo *)calloc(1, sizeof(wright_git_repo));
    if (!h) {
        git_repository_free(repo);
        return -1;
    }
    h->repo = repo;
    *out = h;
    return 0;
}

void wright_git_close(wright_git_repo *h) {
    if (!h) {
        return;
    }
    if (h->repo) {
        git_repository_free(h->repo);
    }
    free(h);
}

int wright_git_blob_create(
    wright_git_repo *h,
    const uint8_t *data,
    size_t len,
    uint8_t out_oid[20],
    char *err_buf,
    size_t err_cap
) {
    if (!h || !h->repo || !out_oid) {
        return -1;
    }
    git_oid oid;
    const void *buf = data ? (const void *)data : (const void *)"";
    int rc = git_blob_create_frombuffer(&oid, h->repo, buf, len);
    if (rc < 0) {
        wright_set_err(err_buf, err_cap, "git_blob_create_frombuffer failed");
        return rc;
    }
    memcpy(out_oid, oid.id, GIT_OID_SHA1_SIZE);
    return 0;
}

int wright_git_tree_write(
    wright_git_repo *h,
    const wright_git_tree_item *items,
    size_t count,
    uint8_t out_tree_oid[20],
    char *err_buf,
    size_t err_cap
) {
    if (!h || !h->repo || !out_tree_oid) {
        return -1;
    }
    git_treebuilder *bld = NULL;
    int rc = git_treebuilder_new(&bld, h->repo, NULL);
    if (rc < 0) {
        wright_set_err(err_buf, err_cap, "git_treebuilder_new failed");
        return rc;
    }
    for (size_t i = 0; i < count; ++i) {
        git_oid oid;
        memset(&oid, 0, sizeof(oid));
        memcpy(oid.id, items[i].oid, GIT_OID_SHA1_SIZE);
        git_filemode_t fm = GIT_FILEMODE_BLOB;
        if (items[i].is_dir) {
            fm = GIT_FILEMODE_TREE;
        } else if ((items[i].posix_mode & 0111U) != 0) {
            fm = GIT_FILEMODE_BLOB_EXECUTABLE;
        }
        rc = git_treebuilder_insert(NULL, bld, items[i].name, &oid, fm);
        if (rc < 0) {
            wright_set_err(err_buf, err_cap, "git_treebuilder_insert failed");
            git_treebuilder_free(bld);
            return rc;
        }
    }
    git_oid tree_oid;
    rc = git_treebuilder_write(&tree_oid, bld);
    git_treebuilder_free(bld);
    if (rc < 0) {
        wright_set_err(err_buf, err_cap, "git_treebuilder_write failed");
        return rc;
    }
    memcpy(out_tree_oid, tree_oid.id, GIT_OID_SHA1_SIZE);
    return 0;
}

int wright_git_commit_create(
    wright_git_repo *h,
    const char *branch_name,
    const char *author_name,
    const char *author_email,
    int64_t timestamp_sec,
    const char *message,
    const uint8_t tree_oid_raw[20],
    const uint8_t *parent_oids_flat,
    size_t parent_count,
    uint8_t out_commit_oid[20],
    char *err_buf,
    size_t err_cap
) {
    if (!h || !h->repo || !branch_name || !message || !tree_oid_raw || !out_commit_oid) {
        return -1;
    }
    git_oid tree_oid;
    memset(&tree_oid, 0, sizeof(tree_oid));
    memcpy(tree_oid.id, tree_oid_raw, GIT_OID_SHA1_SIZE);

    git_tree *tree = NULL;
    int rc = git_tree_lookup(&tree, h->repo, &tree_oid);
    if (rc < 0) {
        wright_set_err(err_buf, err_cap, "git_tree_lookup failed");
        return rc;
    }

    const git_commit **parents = NULL;
    if (parent_count > 0) {
        parents = (const git_commit **)calloc(parent_count, sizeof(git_commit *));
        if (!parents) {
            git_tree_free(tree);
            return -1;
        }
        for (size_t i = 0; i < parent_count; ++i) {
            git_oid poid;
            memset(&poid, 0, sizeof(poid));
            memcpy(poid.id, parent_oids_flat + (i * 20), GIT_OID_SHA1_SIZE);
            git_commit *pc = NULL;
            rc = git_commit_lookup(&pc, h->repo, &poid);
            if (rc < 0) {
                wright_set_err(err_buf, err_cap, "git_commit_lookup parent failed");
                for (size_t j = 0; j < i; ++j) {
                    git_commit_free((git_commit *)parents[j]);
                }
                free(parents);
                git_tree_free(tree);
                return rc;
            }
            parents[i] = pc;
        }
    }

    git_signature *sig = NULL;
    rc = git_signature_new(
        &sig,
        author_name ? author_name : "WrightVCS",
        author_email ? author_email : "wright@polyarch.local",
        (git_time_t)timestamp_sec,
        0
    );
    if (rc < 0) {
        wright_set_err(err_buf, err_cap, "git_signature_new failed");
        for (size_t i = 0; i < parent_count; ++i) {
            git_commit_free((git_commit *)parents[i]);
        }
        free(parents);
        git_tree_free(tree);
        return rc;
    }

    git_oid commit_oid;
    rc = git_commit_create(
        &commit_oid,
        h->repo,
        NULL,
        sig,
        sig,
        "UTF-8",
        message,
        tree,
        parent_count,
        parents
    );

    git_signature_free(sig);
    for (size_t i = 0; i < parent_count; ++i) {
        git_commit_free((git_commit *)parents[i]);
    }
    free(parents);
    git_tree_free(tree);

    if (rc < 0) {
        wright_set_err(err_buf, err_cap, "git_commit_create failed");
        return rc;
    }

    char ref_buf[512];
    if (strncmp(branch_name, "refs/", 5) == 0) {
        snprintf(ref_buf, sizeof(ref_buf), "%s", branch_name);
    } else {
        snprintf(ref_buf, sizeof(ref_buf), "refs/heads/%s", branch_name);
    }
    git_reference *ref = NULL;
    rc = git_reference_create(&ref, h->repo, ref_buf, &commit_oid, 1, "wright-vcs export");
    if (ref) {
        git_reference_free(ref);
    }
    if (rc < 0) {
        wright_set_err(err_buf, err_cap, "git_reference_create failed");
        return rc;
    }
    git_repository_set_head(h->repo, ref_buf);

    memcpy(out_commit_oid, commit_oid.id, GIT_OID_SHA1_SIZE);
    return 0;
}

static int wright_tree_walk_cb(const char *root, const git_tree_entry *entry, void *payload) {
    wright_walk_ctx *ctx = (wright_walk_ctx *)payload;
    if (git_tree_entry_type(entry) != GIT_OBJECT_BLOB) {
        return 0;
    }
    const char *name = git_tree_entry_name(entry);
    size_t root_len = root ? strlen(root) : 0;
    size_t name_len = name ? strlen(name) : 0;
    char *rel = (char *)malloc(root_len + name_len + 1);
    if (!rel) {
        return -1;
    }
    if (root_len > 0) {
        memcpy(rel, root, root_len);
    }
    if (name_len > 0) {
        memcpy(rel + root_len, name, name_len);
    }
    rel[root_len + name_len] = '\0';

    git_blob *blob = NULL;
    if (git_blob_lookup(&blob, ctx->repo, git_tree_entry_id(entry)) < 0) {
        free(rel);
        return -1;
    }
    size_t raw_sz = (size_t)git_blob_rawsize(blob);
    uint8_t *copy = NULL;
    if (raw_sz > 0) {
        copy = (uint8_t *)malloc(raw_sz);
        if (!copy) {
            git_blob_free(blob);
            free(rel);
            return -1;
        }
        memcpy(copy, git_blob_rawcontent(blob), raw_sz);
    }
    git_blob_free(blob);

    if (ctx->count == ctx->cap) {
        size_t next_cap = ctx->cap == 0 ? 16 : ctx->cap * 2;
        wright_git_file_entry *next = (wright_git_file_entry *)realloc(
            ctx->files, next_cap * sizeof(wright_git_file_entry)
        );
        if (!next) {
            free(copy);
            free(rel);
            return -1;
        }
        ctx->files = next;
        ctx->cap = next_cap;
    }

    git_filemode_t fm = git_tree_entry_filemode(entry);
    ctx->files[ctx->count].rel_path = rel;
    ctx->files[ctx->count].posix_mode = (fm == GIT_FILEMODE_BLOB_EXECUTABLE) ? 0100755U : 0100644U;
    ctx->files[ctx->count].data = copy;
    ctx->files[ctx->count].len = raw_sz;
    ctx->count += 1;
    return 0;
}

void wright_git_commits_free(wright_git_commit_record *records, size_t count) {
    if (!records) {
        return;
    }
    for (size_t i = 0; i < count; ++i) {
        free(records[i].message);
        free(records[i].parent_oids);
        for (size_t j = 0; j < records[i].file_count; ++j) {
            free(records[i].files[j].rel_path);
            free(records[i].files[j].data);
        }
        free(records[i].files);
    }
    free(records);
}

int wright_git_walk_branch(
    wright_git_repo *h,
    const char *branch_name,
    wright_git_commit_record **out_records,
    size_t *out_count,
    char *err_buf,
    size_t err_cap
) {
    if (!h || !h->repo || !branch_name || !out_records || !out_count) {
        return -1;
    }
    *out_records = NULL;
    *out_count = 0;

    char ref_buf[512];
    if (strncmp(branch_name, "refs/", 5) == 0 || strcmp(branch_name, "HEAD") == 0) {
        snprintf(ref_buf, sizeof(ref_buf), "%s", branch_name);
    } else {
        snprintf(ref_buf, sizeof(ref_buf), "refs/heads/%s", branch_name);
    }

    git_oid tip_oid;
    int rc = git_reference_name_to_id(&tip_oid, h->repo, ref_buf);
    if (rc < 0) {
        wright_set_err(err_buf, err_cap, "git_reference_name_to_id failed");
        return rc;
    }

    git_revwalk *walk = NULL;
    rc = git_revwalk_new(&walk, h->repo);
    if (rc < 0) {
        wright_set_err(err_buf, err_cap, "git_revwalk_new failed");
        return rc;
    }
    git_revwalk_sorting(walk, GIT_SORT_TOPOLOGICAL | GIT_SORT_REVERSE);
    rc = git_revwalk_push(walk, &tip_oid);
    if (rc < 0) {
        wright_set_err(err_buf, err_cap, "git_revwalk_push failed");
        git_revwalk_free(walk);
        return rc;
    }

    wright_git_commit_record *records = NULL;
    size_t count = 0;
    size_t cap = 0;
    git_oid cid;

    while ((rc = git_revwalk_next(&cid, walk)) == 0) {
        git_commit *commit = NULL;
        rc = git_commit_lookup(&commit, h->repo, &cid);
        if (rc < 0) {
            wright_set_err(err_buf, err_cap, "git_commit_lookup failed");
            wright_git_commits_free(records, count);
            git_revwalk_free(walk);
            return rc;
        }

        git_tree *tree = NULL;
        rc = git_commit_tree(&tree, commit);
        if (rc < 0) {
            wright_set_err(err_buf, err_cap, "git_commit_tree failed");
            git_commit_free(commit);
            wright_git_commits_free(records, count);
            git_revwalk_free(walk);
            return rc;
        }

        wright_walk_ctx wctx = { h->repo, NULL, 0, 0 };
        rc = git_tree_walk(tree, GIT_TREEWALK_PRE, wright_tree_walk_cb, &wctx);
        git_tree_free(tree);
        if (rc < 0) {
            wright_set_err(err_buf, err_cap, "git_tree_walk failed");
            for (size_t k = 0; k < wctx.count; ++k) {
                free(wctx.files[k].rel_path);
                free(wctx.files[k].data);
            }
            free(wctx.files);
            git_commit_free(commit);
            wright_git_commits_free(records, count);
            git_revwalk_free(walk);
            return rc;
        }

        const char *msg = git_commit_message(commit);
        size_t msg_len = msg ? strlen(msg) : 0;
        char *msg_copy = (char *)malloc(msg_len + 1);
        if (!msg_copy) {
            git_commit_free(commit);
            wright_git_commits_free(records, count);
            git_revwalk_free(walk);
            return -1;
        }
        if (msg_len > 0) {
            memcpy(msg_copy, msg, msg_len);
        }
        msg_copy[msg_len] = '\0';

        unsigned int pcount = git_commit_parentcount(commit);
        uint8_t *poids = NULL;
        if (pcount > 0) {
            poids = (uint8_t *)malloc((size_t)pcount * 20);
            if (!poids) {
                free(msg_copy);
                git_commit_free(commit);
                wright_git_commits_free(records, count);
                git_revwalk_free(walk);
                return -1;
            }
            for (unsigned int p = 0; p < pcount; ++p) {
                const git_oid *pid = git_commit_parent_id(commit, p);
                memcpy(poids + ((size_t)p * 20), pid->id, GIT_OID_SHA1_SIZE);
            }
        }

        if (count == cap) {
            size_t next_cap = cap == 0 ? 8 : cap * 2;
            wright_git_commit_record *next = (wright_git_commit_record *)realloc(
                records, next_cap * sizeof(wright_git_commit_record)
            );
            if (!next) {
                free(poids);
                free(msg_copy);
                git_commit_free(commit);
                wright_git_commits_free(records, count);
                git_revwalk_free(walk);
                return -1;
            }
            records = next;
            cap = next_cap;
        }

        memcpy(records[count].oid, cid.id, GIT_OID_SHA1_SIZE);
        records[count].message = msg_copy;
        records[count].timestamp_sec = (int64_t)git_commit_time(commit);
        records[count].parent_oids = poids;
        records[count].parent_count = (size_t)pcount;
        records[count].files = wctx.files;
        records[count].file_count = wctx.count;
        count += 1;

        git_commit_free(commit);
    }

    git_revwalk_free(walk);
    if (rc != GIT_ITEROVER && rc < 0) {
        wright_set_err(err_buf, err_cap, "git_revwalk_next failed");
        wright_git_commits_free(records, count);
        return rc;
    }

    *out_records = records;
    *out_count = count;
    return 0;
}
"#;

const TS_QUERY_SHIM_C: &str = r#"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <tree_sitter/api.h>

typedef struct {
    uint32_t start_byte;
    uint32_t end_byte;
    uint32_t start_row;
    uint32_t end_row;
    const char *capture_name;
    const char *node_type;
} WrightTsCapture;

static char *wright_dup_n(const char *s, size_t n) {
    char *out = (char *)malloc(n + 1);
    if (!out) {
        return NULL;
    }
    if (s && n > 0) {
        memcpy(out, s, n);
    }
    out[n] = '\0';
    return out;
}

void wright_ts_captures_free(WrightTsCapture *caps, size_t count) {
    if (!caps) {
        return;
    }
    for (size_t i = 0; i < count; ++i) {
        free((void *)caps[i].capture_name);
        free((void *)caps[i].node_type);
    }
    free(caps);
}

int wright_ts_query_exec_root(
    const TSLanguage *lang,
    TSNode root,
    const char *query_src,
    uint32_t query_len,
    WrightTsCapture **out_caps,
    size_t *out_count,
    uint32_t *out_err_offset,
    uint32_t *out_err_type
) {
    if (!lang || ts_node_is_null(root) || !query_src || !out_caps || !out_count) {
        return -1;
    }
    *out_caps = NULL;
    *out_count = 0;
    if (out_err_offset) {
        *out_err_offset = 0;
    }
    if (out_err_type) {
        *out_err_type = 0;
    }

    uint32_t err_off = 0;
    TSQueryError err_type = TSQueryErrorNone;
    TSQuery *query = ts_query_new(lang, query_src, query_len, &err_off, &err_type);
    if (!query) {
        if (out_err_offset) {
            *out_err_offset = err_off;
        }
        if (out_err_type) {
            *out_err_type = (uint32_t)err_type;
        }
        return -2;
    }

    TSQueryCursor *cursor = ts_query_cursor_new();
    if (!cursor) {
        ts_query_delete(query);
        return -1;
    }
    ts_query_cursor_exec(cursor, query, root);

    WrightTsCapture *caps = NULL;
    size_t count = 0;
    size_t cap = 0;
    TSQueryMatch match;

    while (ts_query_cursor_next_match(cursor, &match)) {
        for (uint16_t i = 0; i < match.capture_count; ++i) {
            const TSQueryCapture *c = &match.captures[i];
            if (ts_node_is_null(c->node)) {
                continue;
            }
            uint32_t cname_len = 0;
            const char *cname = ts_query_capture_name_for_id(query, c->index, &cname_len);
            const char *ntype = ts_node_type(c->node);
            size_t ntype_len = ntype ? strlen(ntype) : 0;

            char *cname_copy = wright_dup_n(cname ? cname : "", cname_len);
            char *ntype_copy = wright_dup_n(ntype ? ntype : "unknown", ntype_len);
            if (!cname_copy || !ntype_copy) {
                free(cname_copy);
                free(ntype_copy);
                wright_ts_captures_free(caps, count);
                ts_query_cursor_delete(cursor);
                ts_query_delete(query);
                return -1;
            }

            if (count == cap) {
                size_t next_cap = cap == 0 ? 16 : cap * 2;
                WrightTsCapture *next = (WrightTsCapture *)realloc(
                    caps, next_cap * sizeof(WrightTsCapture)
                );
                if (!next) {
                    free(cname_copy);
                    free(ntype_copy);
                    wright_ts_captures_free(caps, count);
                    ts_query_cursor_delete(cursor);
                    ts_query_delete(query);
                    return -1;
                }
                caps = next;
                cap = next_cap;
            }

            TSPoint sp = ts_node_start_point(c->node);
            TSPoint ep = ts_node_end_point(c->node);
            caps[count].start_byte = ts_node_start_byte(c->node);
            caps[count].end_byte = ts_node_end_byte(c->node);
            caps[count].start_row = sp.row;
            caps[count].end_row = ep.row;
            caps[count].capture_name = cname_copy;
            caps[count].node_type = ntype_copy;
            count += 1;
        }
    }

    ts_query_cursor_delete(cursor);
    ts_query_delete(query);
    *out_caps = caps;
    *out_count = count;
    return 0;
}

int wright_ts_query_exec_tree(
    const TSLanguage *lang,
    const TSTree *tree,
    const char *query_src,
    uint32_t query_len,
    WrightTsCapture **out_caps,
    size_t *out_count,
    uint32_t *out_err_offset,
    uint32_t *out_err_type
) {
    if (!tree) {
        return -1;
    }
    return wright_ts_query_exec_root(
        lang,
        ts_tree_root_node(tree),
        query_src,
        query_len,
        out_caps,
        out_count,
        out_err_offset,
        out_err_type
    );
}
"#;

const PTY_SHIM_C: &str = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static void wright_close_fds_from_3(void) {
    if (close_range(3U, ~0U, 0) == 0) {
        return;
    }
    long max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 256 || max_fd > 65536) {
        max_fd = 4096;
    }
    for (int fd = 3; fd < (int)max_fd; ++fd) {
        close(fd);
    }
}

static int wright_set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -errno;
    }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return -errno;
    }
    return 0;
}

int wright_spawn_job(
    const char *exec_path,
    const char *const *argv,
    const char *const *envp,
    const char *cwd,
    int use_pty,
    uint16_t cols,
    uint16_t rows,
    int *out_pid,
    int *out_master_or_stdout_fd,
    int *out_stdin_fd
) {
    if (!exec_path || !argv || !envp || !out_pid || !out_master_or_stdout_fd || !out_stdin_fd) {
        return -EINVAL;
    }
    *out_pid = -1;
    *out_master_or_stdout_fd = -1;
    *out_stdin_fd = -1;

    if (use_pty) {
        int master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (master < 0) {
            return -errno;
        }
        if (grantpt(master) != 0 || unlockpt(master) != 0) {
            int err = -errno;
            close(master);
            return err;
        }
        char pts_buf[256];
        memset(pts_buf, 0, sizeof(pts_buf));
        if (ptsname_r(master, pts_buf, sizeof(pts_buf)) != 0) {
            int err = -errno;
            close(master);
            return err;
        }
        struct winsize ws;
        memset(&ws, 0, sizeof(ws));
        ws.ws_col = cols > 0 ? cols : 80;
        ws.ws_row = rows > 0 ? rows : 24;
        (void)ioctl(master, TIOCSWINSZ, &ws);
        if (wright_set_nonblock(master) != 0) {
            int err = -errno;
            close(master);
            return err;
        }

        pid_t pid = fork();
        if (pid < 0) {
            int err = -errno;
            close(master);
            return err;
        }
        if (pid == 0) {
            close(master);
            if (setsid() < 0) {
                _exit(126);
            }
            if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) < 0) {
                _exit(126);
            }
            int slave = open(pts_buf, O_RDWR);
            if (slave < 0) {
                _exit(126);
            }
            (void)ioctl(slave, TIOCSCTTY, 0);
            if (dup2(slave, STDIN_FILENO) < 0 ||
                dup2(slave, STDOUT_FILENO) < 0 ||
                dup2(slave, STDERR_FILENO) < 0) {
                _exit(126);
            }
            wright_close_fds_from_3();
            if (cwd && cwd[0] != '\0') {
                if (chdir(cwd) != 0) {
                    _exit(126);
                }
            }
            execve(exec_path, (char *const *)argv, (char *const *)envp);
            _exit(127);
        }

        *out_pid = (int)pid;
        *out_master_or_stdout_fd = master;
        *out_stdin_fd = -1;
        return 0;
    } else {
        int in_pipe[2] = {-1, -1};
        int out_pipe[2] = {-1, -1};
        if (pipe2(in_pipe, O_CLOEXEC) != 0) {
            return -errno;
        }
        if (pipe2(out_pipe, O_CLOEXEC) != 0) {
            int err = -errno;
            close(in_pipe[0]);
            close(in_pipe[1]);
            return err;
        }

        pid_t pid = fork();
        if (pid < 0) {
            int err = -errno;
            close(in_pipe[0]);
            close(in_pipe[1]);
            close(out_pipe[0]);
            close(out_pipe[1]);
            return err;
        }
        if (pid == 0) {
            if (setsid() < 0) {
                _exit(126);
            }
            if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) < 0) {
                _exit(126);
            }
            if (dup2(in_pipe[0], STDIN_FILENO) < 0 ||
                dup2(out_pipe[1], STDOUT_FILENO) < 0 ||
                dup2(out_pipe[1], STDERR_FILENO) < 0) {
                _exit(126);
            }
            wright_close_fds_from_3();
            if (cwd && cwd[0] != '\0') {
                if (chdir(cwd) != 0) {
                    _exit(126);
                }
            }
            execve(exec_path, (char *const *)argv, (char *const *)envp);
            _exit(127);
        }

        close(in_pipe[0]);
        close(out_pipe[1]);
        (void)wright_set_nonblock(out_pipe[0]);
        (void)wright_set_nonblock(in_pipe[1]);

        *out_pid = (int)pid;
        *out_master_or_stdout_fd = out_pipe[0];
        *out_stdin_fd = in_pipe[1];
        return 0;
    }
}

int wright_pty_resize(int master_fd, int pgid, uint16_t cols, uint16_t rows) {
    if (master_fd < 0) {
        return -EINVAL;
    }
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = cols > 0 ? cols : 80;
    ws.ws_row = rows > 0 ? rows : 24;
    if (ioctl(master_fd, TIOCSWINSZ, &ws) != 0) {
        return -errno;
    }
    if (pgid > 1) {
        (void)kill(-(pid_t)pgid, SIGWINCH);
    }
    return 0;
}

int wright_kill_pgroup(int pgid, int sig) {
    if (pgid <= 1) {
        errno = EINVAL;
        return -EINVAL;
    }
    if (kill(-(pid_t)pgid, sig) != 0) {
        return -errno;
    }
    return 0;
}

int wright_waitpid_nohang(int pid, int *out_exited, int *out_exit_code, int *out_signal) {
    if (pid <= 1 || !out_exited || !out_exit_code || !out_signal) {
        return -EINVAL;
    }
    *out_exited = 0;
    *out_exit_code = 0;
    *out_signal = 0;
    int status = 0;
    pid_t rc = waitpid((pid_t)pid, &status, WNOHANG);
    if (rc < 0) {
        return -errno;
    }
    if (rc == 0) {
        return 0;
    }
    *out_exited = 1;
    if (WIFEXITED(status)) {
        *out_exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        *out_signal = WTERMSIG(status);
        *out_exit_code = 128 + (*out_signal);
    }
    return 1;
}
"#;

fn compile_c_shim(
    out_dir: &PathBuf,
    ar_bin: &str,
    stem: &str,
    source: &str,
) {
    let c_path = out_dir.join(format!("{stem}.c"));
    let obj_path = out_dir.join(format!("{stem}.o"));
    let lib_path = out_dir.join(format!("lib{stem}.a"));

    fs::write(&c_path, source).expect("failed to write C shim");

    let cc_status = Command::new("clang")
        .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC", "-c"])
        .arg(&c_path)
        .arg("-o")
        .arg(&obj_path)
        .status()
        .expect("failed to invoke clang");
    assert!(cc_status.success(), "clang failed compiling {stem}.c");

    let ar_status = Command::new(ar_bin)
        .arg("rcs")
        .arg(&lib_path)
        .arg(&obj_path)
        .status()
        .expect("failed to invoke archiver");
    assert!(ar_status.success(), "archiver failed building lib{stem}.a");
}

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    let ar_bin = if Command::new("llvm-ar").arg("--version").output().is_ok() {
        "llvm-ar"
    } else {
        "ar"
    };

    compile_c_shim(&out_dir, ar_bin, "uring_shim", URING_SHIM_C);
    compile_c_shim(&out_dir, ar_bin, "vcs_shim", VCS_SHIM_C);
    compile_c_shim(&out_dir, ar_bin, "git2_shim", GIT2_SHIM_C);
    compile_c_shim(&out_dir, ar_bin, "ts_query_shim", TS_QUERY_SHIM_C);
    compile_c_shim(&out_dir, ar_bin, "pty_shim", PTY_SHIM_C);

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=uring_shim");
    println!("cargo:rustc-link-lib=static=vcs_shim");
    println!("cargo:rustc-link-lib=static=git2_shim");
    println!("cargo:rustc-link-lib=static=ts_query_shim");
    println!("cargo:rustc-link-lib=static=pty_shim");
    println!("cargo:rustc-link-lib=uring");
    println!("cargo:rustc-link-lib=tree-sitter");
    println!("cargo:rustc-link-lib=blake3");
    println!("cargo:rustc-link-lib=zstd");
    println!("cargo:rustc-link-lib=git2");
}
