/* Wright SDE post-quantum shim.
 *
 * One narrow C boundary over OpenSSL 4.x:
 *   - ML-DSA-65 key generation, signing and verification for provenance receipts
 *   - TLS 1.3 transport pinned to X25519MLKEM768 + ML-DSA-65, with SPKI pinning
 *
 * All security policy lives here, in a single choke point: protocol floor and
 * ceiling, group list, cipher suites, mutual verification, ticket suppression,
 * and post-handshake assertions. The Rust side cannot loosen any of it.
 *
 * Ownership: every pointer returned through an out-parameter is malloc'd and
 * must be released with wright_pq_free(). No OpenSSL object ever escapes.
 */
#define _GNU_SOURCE
#include <blake3.h>
#include <limits.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "wright pq shim requires OpenSSL >= 3.5 (ML-KEM, ML-DSA, X25519MLKEM768)"
#endif

#define WQ_ERR_CAP 512

static void wq_err(char *err, size_t cap, const char *fallback) {
    if (!err || cap == 0) {
        ERR_clear_error();
        return;
    }
    unsigned long e = ERR_get_error();
    if (e != 0) {
        ERR_error_string_n(e, err, cap);
    } else {
        snprintf(err, cap, "%s", fallback ? fallback : "pq operation failed");
    }
    ERR_clear_error();
}

static char *wq_bio_take_string(BIO *b) {
    char *data = NULL;
    long n = BIO_get_mem_data(b, &data);
    if (n < 0 || !data) {
        return NULL;
    }
    char *out = (char *)malloc((size_t)n + 1);
    if (!out) {
        return NULL;
    }
    memcpy(out, data, (size_t)n);
    out[n] = '\0';
    return out;
}

static int wq_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int wq_hex_32(const char *hex, unsigned char out[32]) {
    if (!hex || strlen(hex) != 64) {
        return -1;
    }
    for (int i = 0; i < 32; ++i) {
        int hi = wq_hex_nibble(hex[i * 2]);
        int lo = wq_hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 0;
}

static void wq_hex_32_out(const unsigned char in[32], char out[65]) {
    static const char digits[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        out[i * 2] = digits[in[i] >> 4];
        out[i * 2 + 1] = digits[in[i] & 0x0f];
    }
    out[64] = '\0';
}

static int wq_spki_der(X509 *cert, unsigned char **out, int *out_len) {
    if (!cert || !out || !out_len) {
        return -1;
    }
    *out = NULL;
    *out_len = 0;
    const X509_PUBKEY *spki = X509_get_X509_PUBKEY(cert);
    if (!spki) {
        return -1;
    }
    int n = i2d_X509_PUBKEY(spki, out);
    if (n <= 0) {
        *out = NULL;
        return -1;
    }
    *out_len = n;
    return 0;
}

int wright_pq_selftest(char *err, size_t err_cap) {
    ERR_clear_error();

    /* ML-DSA-65 resolves by long name; its short-name table entry is absent in
     * OpenSSL 4.1, which is why OBJ_ln2nid is used rather than OBJ_sn2nid. */
    if (OBJ_ln2nid("ML-DSA-65") == NID_undef) {
        wq_err(err, err_cap, "ML-DSA-65 unavailable");
        return -1;
    }

    /* The hybrid group is a TLS group, not a KEM algorithm object, so the only
     * honest availability probe is asking a real context to accept it. */
    SSL_CTX *probe = SSL_CTX_new(TLS_server_method());
    if (!probe) {
        wq_err(err, err_cap, "SSL_CTX_new failed in self-test");
        return -1;
    }
    int group_ok = SSL_CTX_set1_groups_list(probe, "X25519MLKEM768") == 1;
    SSL_CTX_free(probe);
    if (!group_ok) {
        wq_err(err, err_cap, "hybrid group X25519MLKEM768 unavailable");
        return -1;
    }

    EVP_PKEY *kem = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
    if (!kem) {
        wq_err(err, err_cap, "ML-KEM-768 keygen failed");
        return -1;
    }
    EVP_PKEY_free(kem);

    EVP_PKEY *dsa = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
    if (!dsa) {
        wq_err(err, err_cap, "ML-DSA-65 keygen failed");
        return -1;
    }

    unsigned char msg[32];
    memset(msg, 0x5a, sizeof(msg));
    unsigned char sig[8192];
    size_t siglen = sizeof(sig);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int rc = -1;
    if (md && EVP_DigestSignInit(md, NULL, NULL, NULL, dsa) == 1 &&
        EVP_DigestSign(md, sig, &siglen, msg, sizeof(msg)) == 1) {
        EVP_MD_CTX_reset(md);
        if (EVP_DigestVerifyInit(md, NULL, NULL, NULL, dsa) == 1 &&
            EVP_DigestVerify(md, sig, siglen, msg, sizeof(msg)) == 1) {
            rc = 0;
        }
    }
    if (rc != 0) {
        wq_err(err, err_cap, "ML-DSA-65 sign/verify self-test failed");
    }
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(dsa);
    return rc;
}

int wright_pq_keygen(
    const char *alg,
    char **out_priv_pem,
    char **out_pub_pem,
    char *err,
    size_t err_cap
) {
    if (!alg || !out_priv_pem || !out_pub_pem) {
        wq_err(err, err_cap, "invalid argument");
        return -1;
    }
    *out_priv_pem = NULL;
    *out_pub_pem = NULL;
    ERR_clear_error();

    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, alg);
    if (!key) {
        wq_err(err, err_cap, "EVP_PKEY_Q_keygen failed");
        return -1;
    }

    BIO *pb = BIO_new(BIO_s_mem());
    BIO *ub = BIO_new(BIO_s_mem());
    char *priv = NULL;
    char *pub = NULL;
    if (pb && ub &&
        PEM_write_bio_PrivateKey(pb, key, NULL, NULL, 0, NULL, NULL) == 1 &&
        PEM_write_bio_PUBKEY(ub, key) == 1) {
        priv = wq_bio_take_string(pb);
        pub = wq_bio_take_string(ub);
    }
    BIO_free(pb);
    BIO_free(ub);
    EVP_PKEY_free(key);

    if (!priv || !pub) {
        free(priv);
        free(pub);
        wq_err(err, err_cap, "PEM serialization failed");
        return -1;
    }
    *out_priv_pem = priv;
    *out_pub_pem = pub;
    return 0;
}

int wright_pq_sign(
    const char *priv_pem,
    const unsigned char *msg,
    size_t msg_len,
    unsigned char **out_sig,
    size_t *out_sig_len,
    char *err,
    size_t err_cap
) {
    if (!priv_pem || (!msg && msg_len > 0) || !out_sig || !out_sig_len) {
        wq_err(err, err_cap, "invalid argument");
        return -1;
    }
    *out_sig = NULL;
    *out_sig_len = 0;
    ERR_clear_error();

    BIO *b = BIO_new_mem_buf(priv_pem, -1);
    EVP_PKEY *key = b ? PEM_read_bio_PrivateKey(b, NULL, NULL, NULL) : NULL;
    BIO_free(b);
    if (!key) {
        wq_err(err, err_cap, "private key parse failed");
        return -1;
    }

    EVP_MD_CTX *md = EVP_MD_CTX_new();
    size_t siglen = 0;
    int rc = -1;
    unsigned char *sig = NULL;
    if (md && EVP_DigestSignInit(md, NULL, NULL, NULL, key) == 1 &&
        EVP_DigestSign(md, NULL, &siglen, msg, msg_len) == 1 && siglen > 0) {
        sig = (unsigned char *)malloc(siglen);
        if (sig) {
            size_t n = siglen;
            if (EVP_DigestSign(md, sig, &n, msg, msg_len) == 1) {
                *out_sig = sig;
                *out_sig_len = n;
                sig = NULL;
                rc = 0;
            }
        }
    }
    if (rc != 0) {
        wq_err(err, err_cap, "ML-DSA signing failed");
    }
    free(sig);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    return rc;
}

int wright_pq_verify(
    const char *pub_pem,
    const unsigned char *msg,
    size_t msg_len,
    const unsigned char *sig,
    size_t sig_len,
    char *err,
    size_t err_cap
) {
    if (!pub_pem || (!msg && msg_len > 0) || !sig || sig_len == 0) {
        wq_err(err, err_cap, "invalid argument");
        return -1;
    }
    ERR_clear_error();

    BIO *b = BIO_new_mem_buf(pub_pem, -1);
    EVP_PKEY *key = b ? PEM_read_bio_PUBKEY(b, NULL, NULL, NULL) : NULL;
    BIO_free(b);
    if (!key) {
        wq_err(err, err_cap, "public key parse failed");
        return -1;
    }

    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int rc;
    if (!md || EVP_DigestVerifyInit(md, NULL, NULL, NULL, key) != 1) {
        wq_err(err, err_cap, "verify init failed");
        rc = -1;
    } else {
        int v = EVP_DigestVerify(md, sig, sig_len, msg, msg_len);
        if (v == 1) {
            rc = 0;
        } else if (v == 0) {
            ERR_clear_error();
            rc = 1;
        } else {
            wq_err(err, err_cap, "signature verification error");
            rc = -1;
        }
    }
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    return rc;
}

void wright_pq_free(void *p) {
    free(p);
}

/* --------------------------------------------------------------------------
 * Operator credential vault.
 *
 * Sealed blob layout: "WVLT1" | salt(16) | iv(12) | ciphertext | tag(16)
 * Key: scrypt(passphrase, salt, N=2^15, r=8, p=1) -> 32 bytes.
 * Cipher: AES-256-GCM with the 5-byte magic as additional authenticated data,
 * so a truncated, reordered or version-swapped blob fails authentication.
 * -------------------------------------------------------------------------- */
#define WVLT_MAGIC "WVLT1"
#define WVLT_MAGIC_LEN 5
#define WVLT_SALT_LEN 16
#define WVLT_IV_LEN 12
#define WVLT_TAG_LEN 16
#define WVLT_KEY_LEN 32
#define WVLT_SCRYPT_N 32768
#define WVLT_SCRYPT_R 8
#define WVLT_SCRYPT_P 1
#define WVLT_SCRYPT_MAXMEM (128ull * 1024 * 1024)

static int wq_vault_key(
    const char *passphrase,
    const unsigned char *salt,
    unsigned char key[WVLT_KEY_LEN],
    char *err,
    size_t err_cap
) {
    if (!passphrase || passphrase[0] == '\0') {
        if (err && err_cap) {
            snprintf(err, err_cap, "vault passphrase must not be empty");
        }
        return -1;
    }
    if (EVP_PBE_scrypt(
            passphrase,
            strlen(passphrase),
            salt,
            WVLT_SALT_LEN,
            WVLT_SCRYPT_N,
            WVLT_SCRYPT_R,
            WVLT_SCRYPT_P,
            WVLT_SCRYPT_MAXMEM,
            key,
            WVLT_KEY_LEN
        ) != 1) {
        wq_err(err, err_cap, "scrypt key derivation failed");
        return -1;
    }
    return 0;
}

int wright_vault_seal(
    const char *passphrase,
    const unsigned char *plain,
    size_t plain_len,
    unsigned char **out_blob,
    size_t *out_len,
    char *err,
    size_t err_cap
) {
    if (!out_blob || !out_len || (!plain && plain_len)) {
        wq_err(err, err_cap, "invalid argument");
        return -1;
    }
    *out_blob = NULL;
    *out_len = 0;
    if (plain_len > (size_t)64 * 1024 * 1024) {
        wq_err(err, err_cap, "vault plaintext exceeds the 64 MiB cap");
        return -1;
    }
    ERR_clear_error();
    const size_t total =
        WVLT_MAGIC_LEN + WVLT_SALT_LEN + WVLT_IV_LEN + plain_len + WVLT_TAG_LEN;
    unsigned char *blob = (unsigned char *)malloc(total);
    if (!blob) {
        wq_err(err, err_cap, "out of memory");
        return -1;
    }
    memcpy(blob, WVLT_MAGIC, WVLT_MAGIC_LEN);
    unsigned char *salt = blob + WVLT_MAGIC_LEN;
    unsigned char *iv = salt + WVLT_SALT_LEN;
    unsigned char *ct = iv + WVLT_IV_LEN;
    unsigned char *tag = ct + plain_len;
    unsigned char key[WVLT_KEY_LEN];
    int rc = -1;
    EVP_CIPHER_CTX *ctx = NULL;
    if (RAND_bytes(salt, WVLT_SALT_LEN) != 1 || RAND_bytes(iv, WVLT_IV_LEN) != 1) {
        wq_err(err, err_cap, "entropy source failed");
        goto done;
    }
    if (wq_vault_key(passphrase, salt, key, err, err_cap) != 0) {
        goto done;
    }
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        wq_err(err, err_cap, "cipher context allocation failed");
        goto done;
    }
    int outl = 0;
    int fl = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1
        || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, WVLT_IV_LEN, NULL) != 1
        || EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1
        || EVP_EncryptUpdate(ctx, NULL, &outl, blob, WVLT_MAGIC_LEN) != 1
        || EVP_EncryptUpdate(ctx, ct, &outl, plain, (int)plain_len) != 1
        || (size_t)outl != plain_len
        || EVP_EncryptFinal_ex(ctx, ct + outl, &fl) != 1
        || fl != 0
        || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, WVLT_TAG_LEN, tag) != 1) {
        wq_err(err, err_cap, "vault seal failed");
        goto done;
    }
    *out_blob = blob;
    *out_len = total;
    blob = NULL;
    rc = 0;
done:
    OPENSSL_cleanse(key, sizeof(key));
    EVP_CIPHER_CTX_free(ctx);
    free(blob);
    return rc;
}

int wright_vault_open(
    const char *passphrase,
    const unsigned char *blob,
    size_t blob_len,
    unsigned char **out_plain,
    size_t *out_len,
    char *err,
    size_t err_cap
) {
    if (!blob || !out_plain || !out_len) {
        wq_err(err, err_cap, "invalid argument");
        return -1;
    }
    *out_plain = NULL;
    *out_len = 0;
    const size_t overhead = WVLT_MAGIC_LEN + WVLT_SALT_LEN + WVLT_IV_LEN + WVLT_TAG_LEN;
    if (blob_len < overhead) {
        wq_err(err, err_cap, "vault blob is truncated");
        return -1;
    }
    ERR_clear_error();
    if (memcmp(blob, WVLT_MAGIC, WVLT_MAGIC_LEN) != 0) {
        wq_err(err, err_cap, "vault blob has an unknown format version");
        return -1;
    }
    const unsigned char *salt = blob + WVLT_MAGIC_LEN;
    const unsigned char *iv = salt + WVLT_SALT_LEN;
    const unsigned char *ct = iv + WVLT_IV_LEN;
    const size_t ct_len = blob_len - overhead;
    const unsigned char *tag = ct + ct_len;
    unsigned char key[WVLT_KEY_LEN];
    int rc = -1;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char *plain = NULL;
    if (wq_vault_key(passphrase, salt, key, err, err_cap) != 0) {
        goto done;
    }
    plain = (unsigned char *)malloc(ct_len ? ct_len : 1);
    ctx = EVP_CIPHER_CTX_new();
    if (!plain || !ctx) {
        wq_err(err, err_cap, "out of memory");
        goto done;
    }
    int outl = 0;
    int fl = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1
        || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, WVLT_IV_LEN, NULL) != 1
        || EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1
        || EVP_DecryptUpdate(ctx, NULL, &outl, blob, WVLT_MAGIC_LEN) != 1
        || EVP_DecryptUpdate(ctx, plain, &outl, ct, (int)ct_len) != 1
        || (size_t)outl != ct_len
        || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, WVLT_TAG_LEN, (void *)tag) != 1) {
        wq_err(err, err_cap, "vault open failed");
        goto done;
    }
    if (EVP_DecryptFinal_ex(ctx, plain + outl, &fl) != 1) {
        ERR_clear_error();
        if (err && err_cap) {
            snprintf(err, err_cap, "vault authentication failed (wrong passphrase or tampered blob)");
        }
        goto done;
    }
    *out_plain = plain;
    *out_len = ct_len;
    plain = NULL;
    rc = 0;
done:
    OPENSSL_cleanse(key, sizeof(key));
    EVP_CIPHER_CTX_free(ctx);
    if (plain) {
        OPENSSL_cleanse(plain, ct_len ? ct_len : 1);
        free(plain);
    }
    return rc;
}

int wright_pq_spki_pin(
    const char *cert_pem,
    char out_hex[65],
    char *err,
    size_t err_cap
) {
    if (!cert_pem || !out_hex) {
        wq_err(err, err_cap, "invalid argument");
        return -1;
    }
    ERR_clear_error();
    BIO *b = BIO_new_mem_buf(cert_pem, -1);
    X509 *cert = b ? PEM_read_bio_X509(b, NULL, NULL, NULL) : NULL;
    BIO_free(b);
    if (!cert) {
        wq_err(err, err_cap, "certificate parse failed");
        return -1;
    }
    unsigned char *der = NULL;
    int der_len = 0;
    int rc = -1;
    if (wq_spki_der(cert, &der, &der_len) == 0) {
        unsigned char digest[32];
        blake3_hasher h;
        blake3_hasher_init(&h);
        blake3_hasher_update(&h, der, (size_t)der_len);
        blake3_hasher_finalize(&h, digest, sizeof(digest));
        wq_hex_32_out(digest, out_hex);
        rc = 0;
    } else {
        wq_err(err, err_cap, "SPKI encoding failed");
    }
    OPENSSL_free(der);
    X509_free(cert);
    return rc;
}

typedef struct {
    SSL_CTX *ctx;
    int is_server;
    unsigned char pin[32];
} WqTlsCtx;

typedef struct {
    SSL *ssl;
} WqTlsConn;

static int wq_load_cert(SSL_CTX *ctx, const char *pem) {
    BIO *b = BIO_new_mem_buf(pem, -1);
    X509 *cert = b ? PEM_read_bio_X509(b, NULL, NULL, NULL) : NULL;
    BIO_free(b);
    if (!cert) {
        return -1;
    }
    int rc = SSL_CTX_use_certificate(ctx, cert);
    X509_free(cert);
    return rc == 1 ? 0 : -1;
}

static int wq_load_key(SSL_CTX *ctx, const char *pem) {
    BIO *b = BIO_new_mem_buf(pem, -1);
    EVP_PKEY *key = b ? PEM_read_bio_PrivateKey(b, NULL, NULL, NULL) : NULL;
    BIO_free(b);
    if (!key) {
        return -1;
    }
    int rc = SSL_CTX_use_PrivateKey(ctx, key);
    EVP_PKEY_free(key);
    return rc == 1 ? 0 : -1;
}

static int wq_load_ca(SSL_CTX *ctx, const char *pem) {
    BIO *b = BIO_new_mem_buf(pem, -1);
    X509 *ca = b ? PEM_read_bio_X509(b, NULL, NULL, NULL) : NULL;
    BIO_free(b);
    if (!ca) {
        return -1;
    }
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    int rc = store ? X509_STORE_add_cert(store, ca) : 0;
    if (rc != 1) {
        unsigned long e = ERR_peek_last_error();
        /* Re-adding the same anchor is not an error condition. */
        if (ERR_GET_REASON(e) == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
            ERR_clear_error();
            rc = 1;
        }
    }
    X509_free(ca);
    return rc == 1 ? 0 : -1;
}

int wright_tls_ctx_new(
    int is_server,
    const char *cert_pem,
    const char *key_pem,
    const char *ca_pem,
    const char *peer_spki_pin_hex,
    WqTlsCtx **out,
    char *err,
    size_t err_cap
) {
    if (!cert_pem || !key_pem || !ca_pem || !peer_spki_pin_hex || !out) {
        wq_err(err, err_cap, "invalid argument");
        return -1;
    }
    *out = NULL;
    ERR_clear_error();

    unsigned char pin[32];
    if (wq_hex_32(peer_spki_pin_hex, pin) != 0) {
        wq_err(err, err_cap, "peer SPKI pin must be 64 hex characters");
        return -1;
    }

    const SSL_METHOD *method = is_server ? TLS_server_method() : TLS_client_method();
    SSL_CTX *ctx = SSL_CTX_new(method);
    if (!ctx) {
        wq_err(err, err_cap, "SSL_CTX_new failed");
        return -1;
    }

    int ok =
        SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) == 1 &&
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) == 1 &&
        SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768") == 1 &&
        SSL_CTX_set_ciphersuites(
            ctx,
            "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
        ) == 1;

    if (ok) {
        SSL_CTX_set_options(
            ctx,
            SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION | SSL_OP_NO_TICKET
        );
        /* No tickets means no PSK resumption and therefore no early data path:
         * 0-RTT is structurally impossible rather than merely disabled. */
        SSL_CTX_set_mode(ctx, SSL_MODE_AUTO_RETRY);
        SSL_CTX_set_verify_depth(ctx, 2);
        SSL_CTX_set_security_level(ctx, 2);
        long verify = SSL_VERIFY_PEER;
        if (is_server) {
            verify |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        }
        SSL_CTX_set_verify(ctx, (int)verify, NULL);
        ok = wq_load_cert(ctx, cert_pem) == 0 &&
             wq_load_key(ctx, key_pem) == 0 &&
             SSL_CTX_check_private_key(ctx) == 1 &&
             wq_load_ca(ctx, ca_pem) == 0;
    }

    if (!ok) {
        wq_err(err, err_cap, "TLS context policy setup failed");
        SSL_CTX_free(ctx);
        return -1;
    }

    WqTlsCtx *c = (WqTlsCtx *)calloc(1, sizeof(WqTlsCtx));
    if (!c) {
        SSL_CTX_free(ctx);
        wq_err(err, err_cap, "allocation failure");
        return -1;
    }
    c->ctx = ctx;
    c->is_server = is_server ? 1 : 0;
    memcpy(c->pin, pin, sizeof(pin));
    *out = c;
    return 0;
}

static int wq_verify_session(WqTlsCtx *c, SSL *ssl, char *err, size_t err_cap) {
    if (SSL_version(ssl) != TLS1_3_VERSION) {
        wq_err(err, err_cap, "negotiated protocol is not TLS 1.3");
        return -1;
    }

    const char *group = SSL_get0_group_name(ssl);
    if (!group || strcmp(group, "X25519MLKEM768") != 0) {
        wq_err(err, err_cap, "negotiated group is not X25519MLKEM768");
        return -1;
    }

    /* The NID accessor leaves this unset for ML-DSA in OpenSSL 4.x; the name
     * accessor is the populated one, and the leaf key type is checked
     * independently below. */
    const char *sig_name = NULL;
    if (SSL_get0_peer_signature_name(ssl, &sig_name) != 1 || !sig_name) {
        wq_err(err, err_cap, "peer certificate signature algorithm unavailable");
        return -1;
    }
    if (strcasecmp(sig_name, "ML-DSA-65") != 0 && strcasecmp(sig_name, "mldsa65") != 0) {
        char detail[160];
        snprintf(
            detail,
            sizeof(detail),
            "peer signature algorithm '%s' is not ML-DSA-65",
            sig_name
        );
        wq_err(err, err_cap, detail);
        return -1;
    }

    const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
    const char *cn = cipher ? SSL_CIPHER_get_name(cipher) : NULL;
    if (!cn ||
        (strcmp(cn, "TLS_AES_256_GCM_SHA384") != 0 &&
         strcmp(cn, "TLS_CHACHA20_POLY1305_SHA256") != 0)) {
        wq_err(err, err_cap, "negotiated cipher suite is outside policy");
        return -1;
    }

    if (SSL_get_verify_result(ssl) != X509_V_OK) {
        ERR_clear_error();
        wq_err(err, err_cap, "peer certificate chain verification failed");
        return -1;
    }

    X509 *leaf = SSL_get1_peer_certificate(ssl);
    if (!leaf) {
        wq_err(err, err_cap, "peer certificate missing");
        return -1;
    }
    EVP_PKEY *leaf_key = X509_get0_pubkey(leaf);
    if (!leaf_key || EVP_PKEY_is_a(leaf_key, "ML-DSA-65") != 1) {
        wq_err(err, err_cap, "peer leaf key is not ML-DSA-65");
        X509_free(leaf);
        return -1;
    }
    if (X509_get_signature_nid(leaf) != OBJ_ln2nid("ML-DSA-65")) {
        wq_err(err, err_cap, "peer leaf certificate is not signed with ML-DSA-65");
        X509_free(leaf);
        return -1;
    }
    unsigned char *der = NULL;
    int der_len = 0;
    int rc = -1;
    if (wq_spki_der(leaf, &der, &der_len) == 0) {
        unsigned char digest[32];
        blake3_hasher h;
        blake3_hasher_init(&h);
        blake3_hasher_update(&h, der, (size_t)der_len);
        blake3_hasher_finalize(&h, digest, sizeof(digest));
        if (CRYPTO_memcmp(digest, c->pin, sizeof(digest)) == 0) {
            rc = 0;
        } else {
            wq_err(err, err_cap, "peer SPKI pin mismatch");
        }
    } else {
        wq_err(err, err_cap, "peer SPKI encoding failed");
    }
    OPENSSL_free(der);
    X509_free(leaf);
    return rc;
}

int wright_tls_session(
    WqTlsCtx *c,
    int fd,
    WqTlsConn **out,
    char *err,
    size_t err_cap
) {
    if (!c || !c->ctx || fd < 0 || !out) {
        wq_err(err, err_cap, "invalid argument");
        return -1;
    }
    *out = NULL;
    ERR_clear_error();

    SSL *ssl = SSL_new(c->ctx);
    if (!ssl) {
        wq_err(err, err_cap, "SSL_new failed");
        return -1;
    }
    if (SSL_set_fd(ssl, fd) != 1) {
        wq_err(err, err_cap, "SSL_set_fd failed");
        SSL_free(ssl);
        return -1;
    }

    int rc = c->is_server ? SSL_accept(ssl) : SSL_connect(ssl);
    if (rc != 1) {
        wq_err(err, err_cap, c->is_server ? "TLS accept failed" : "TLS connect failed");
        SSL_free(ssl);
        return -1;
    }
    if (wq_verify_session(c, ssl, err, err_cap) != 0) {
        SSL_free(ssl);
        return -1;
    }

    WqTlsConn *conn = (WqTlsConn *)calloc(1, sizeof(WqTlsConn));
    if (!conn) {
        SSL_free(ssl);
        wq_err(err, err_cap, "allocation failure");
        return -1;
    }
    conn->ssl = ssl;
    *out = conn;
    return 0;
}

long wright_tls_read(WqTlsConn *c, void *buf, size_t len) {
    if (!c || !c->ssl || !buf || len == 0) {
        return -1;
    }
    int want = len > (size_t)INT_MAX ? INT_MAX : (int)len;
    int n = SSL_read(c->ssl, buf, want);
    if (n > 0) {
        return (long)n;
    }
    int e = SSL_get_error(c->ssl, n);
    if (e == SSL_ERROR_ZERO_RETURN) {
        ERR_clear_error();
        return 0;
    }
    ERR_clear_error();
    return -1;
}

long wright_tls_write(WqTlsConn *c, const void *buf, size_t len) {
    if (!c || !c->ssl || (!buf && len > 0)) {
        return -1;
    }
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > (size_t)INT_MAX) {
            chunk = (size_t)INT_MAX;
        }
        int n = SSL_write(c->ssl, (const char *)buf + off, (int)chunk);
        if (n <= 0) {
            ERR_clear_error();
            return -1;
        }
        off += (size_t)n;
    }
    return (long)len;
}

int wright_tls_describe(WqTlsConn *c, char *out, size_t cap) {
    if (!c || !c->ssl || !out || cap == 0) {
        return -1;
    }
    const char *version = SSL_get_version(c->ssl);
    const char *group = SSL_get0_group_name(c->ssl);
    const char *sig = NULL;
    (void)SSL_get0_peer_signature_name(c->ssl, &sig);
    if (sig && (strcasecmp(sig, "ML-DSA-65") == 0 || strcasecmp(sig, "mldsa65") == 0)) {
        sig = "ML-DSA-65";
    }
    const SSL_CIPHER *cipher = SSL_get_current_cipher(c->ssl);
    const char *cn = cipher ? SSL_CIPHER_get_name(cipher) : "?";
    int n = snprintf(
        out,
        cap,
        "%s|%s|%s|%s",
        version ? version : "?",
        group ? group : "?",
        sig ? sig : "?",
        cn ? cn : "?"
    );
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

void wright_tls_close(WqTlsConn *c) {
    if (!c) {
        return;
    }
    if (c->ssl) {
        (void)SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
    }
    free(c);
}

void wright_tls_ctx_free(WqTlsCtx *c) {
    if (!c) {
        return;
    }
    if (c->ctx) {
        SSL_CTX_free(c->ctx);
    }
    free(c);
}
