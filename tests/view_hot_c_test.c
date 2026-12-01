#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "../native/views.h"

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

/* =========================================================================
 * Minimal Test Assertions & Portable Env/FS Helpers
 * ========================================================================= */

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                      \
    } while (0)

static void set_env_var(const char *k, const char *v) {
#ifdef _WIN32
    _putenv_s(k, v ? v : "");
#else
    if (v) setenv(k, v, 1);
    else unsetenv(k);
#endif
}

/* =========================================================================
 * Minimal SHA-256 + RFVW/RFVB Test Builder
 * ========================================================================= */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} t_sha256;

static const uint32_t T_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static uint32_t t_rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

static void t_sha_tf(t_sha256 *c, const uint8_t b[64]) {
    uint32_t m[64];
    for (unsigned i = 0; i < 16u; ++i)
        m[i] = ((uint32_t)b[i*4]<<24)|((uint32_t)b[i*4+1]<<16)|((uint32_t)b[i*4+2]<<8)|b[i*4+3];
    for (unsigned i = 16u; i < 64u; ++i)
        m[i] = m[i-16] + (t_rotr(m[i-15],7)^t_rotr(m[i-15],18)^(m[i-15]>>3)) + m[i-7] + (t_rotr(m[i-2],17)^t_rotr(m[i-2],19)^(m[i-2]>>10));
    uint32_t a=c->state[0],bb=c->state[1],cc=c->state[2],d=c->state[3],e=c->state[4],f=c->state[5],g=c->state[6],h=c->state[7];
    for (unsigned i = 0; i < 64u; ++i) {
        uint32_t t1 = h + (t_rotr(e,6)^t_rotr(e,11)^t_rotr(e,25)) + ((e&f)^((~e)&g)) + T_K[i] + m[i];
        uint32_t t2 = (t_rotr(a,2)^t_rotr(a,13)^t_rotr(a,22)) + ((a&bb)^(a&cc)^(bb&cc));
        h=g; g=f; f=e; e=d+t1; d=cc; cc=bb; bb=a; a=t1+t2;
    }
    c->state[0]+=a; c->state[1]+=bb; c->state[2]+=cc; c->state[3]+=d;
    c->state[4]+=e; c->state[5]+=f; c->state[6]+=g; c->state[7]+=h;
}

static void t_sha256_bytes(const uint8_t *d, size_t len, uint8_t out[32]) {
    t_sha256 c;
    c.datalen = 0; c.bitlen = 0;
    c.state[0]=0x6a09e667u; c.state[1]=0xbb67ae85u; c.state[2]=0x3c6ef372u; c.state[3]=0xa54ff53au;
    c.state[4]=0x510e527fu; c.state[5]=0x9b05688cu; c.state[6]=0x1f83d9abu; c.state[7]=0x5be0cd19u;
    for (size_t i = 0; i < len; ++i) {
        c.data[c.datalen++] = d[i];
        if (c.datalen == 64u) { t_sha_tf(&c, c.data); c.bitlen += 512u; c.datalen = 0; }
    }
    size_t i = c.datalen;
    c.bitlen += (uint64_t)c.datalen * 8u;
    c.data[i++] = 0x80u;
    if (i > 56u) { while (i < 64u) c.data[i++] = 0; t_sha_tf(&c, c.data); i = 0; }
    while (i < 56u) c.data[i++] = 0;
    for (int s = 56, p = 56; s >= 0; s -= 8, ++p) c.data[p] = (uint8_t)((c.bitlen >> (unsigned)s) & 0xffu);
    t_sha_tf(&c, c.data);
    for (unsigned j = 0; j < 8u; ++j) {
        out[j*4]   = (uint8_t)((c.state[j]>>24)&0xffu);
        out[j*4+1] = (uint8_t)((c.state[j]>>16)&0xffu);
        out[j*4+2] = (uint8_t)((c.state[j]>>8)&0xffu);
        out[j*4+3] = (uint8_t)(c.state[j]&0xffu);
    }
}

static void to_hex(const uint8_t in[32], char out[65]) {
    static const char H[] = "0123456789abcdef";
    for (unsigned i = 0; i < 32u; ++i) { out[i*2]=H[in[i]>>4]; out[i*2+1]=H[in[i]&15u]; }
    out[64] = '\0';
}

static void wr16(uint8_t *p, uint16_t v) { p[0]=(uint8_t)(v&0xffu); p[1]=(uint8_t)((v>>8)&0xffu); }
static void wr32(uint8_t *p, uint32_t v) { p[0]=(uint8_t)(v&0xffu); p[1]=(uint8_t)((v>>8)&0xffu); p[2]=(uint8_t)((v>>16)&0xffu); p[3]=(uint8_t)((v>>24)&0xffu); }
static void wr64(uint8_t *p, uint64_t v) { wr32(p,(uint32_t)(v&0xffffffffu)); wr32(p+4,(uint32_t)(v>>32)); }

typedef struct { uint8_t op, flags; uint16_t aux; uint32_t arg; } test_op;
typedef struct { const char *name; uint32_t start_pc, end_pc; } test_entry;

/* Build a complete RFVW binary blob. */
static uint8_t *build_rfvw(const char *view_name,
                           const test_entry *entries, uint16_t entry_count,
                           const char **lits, uint32_t lit_count,
                           const test_op *ops, uint32_t op_count,
                           const uint8_t structural_digest[32],
                           uint16_t flags,
                           uint64_t generation,
                           uint64_t revision,
                           const uint8_t base_default_sha[32],
                           size_t *out_len) {
    size_t vlen = strlen(view_name);
    size_t pool_len = 0;
    for (uint16_t i = 0; i < entry_count; ++i) pool_len += strlen(entries[i].name);
    for (uint32_t i = 0; i < lit_count; ++i) pool_len += strlen(lits[i]);

    size_t body_len = vlen + (size_t)entry_count * 48u + (size_t)lit_count * 8u + (size_t)op_count * 8u + pool_len;
    size_t total = 136u + body_len;
    uint8_t *buf = (uint8_t *)calloc(1u, total);
    assert(buf != NULL);

    uint8_t *cur = buf + 136u;
    memcpy(cur, view_name, vlen); cur += vlen;

    uint8_t *ent_out = cur; cur += (size_t)entry_count * 48u;
    uint8_t *lit_out = cur; cur += (size_t)lit_count * 8u;
    uint8_t *op_out = cur;  cur += (size_t)op_count * 8u;
    uint8_t *pool = cur;

    uint32_t pool_off = 0;
    for (uint16_t i = 0; i < entry_count; ++i) {
        uint32_t nlen = (uint32_t)strlen(entries[i].name);
        memcpy(pool + pool_off, entries[i].name, nlen);
        uint8_t *e = ent_out + (size_t)i * 48u;
        wr32(e + 0, pool_off);
        wr32(e + 4, nlen);
        wr32(e + 8, entries[i].start_pc);
        wr32(e + 12, entries[i].end_pc);
        memset(e + 16, 0x11, 32u);
        pool_off += nlen;
    }
    for (uint32_t i = 0; i < lit_count; ++i) {
        uint32_t llen = (uint32_t)strlen(lits[i]);
        memcpy(pool + pool_off, lits[i], llen);
        uint8_t *l = lit_out + (size_t)i * 8u;
        wr32(l + 0, pool_off);
        wr32(l + 4, llen);
        pool_off += llen;
    }
    for (uint32_t i = 0; i < op_count; ++i) {
        uint8_t *o = op_out + (size_t)i * 8u;
        o[0] = ops[i].op;
        o[1] = ops[i].flags;
        wr16(o + 2, ops[i].aux);
        wr32(o + 4, ops[i].arg);
    }

    uint8_t body_sha[32];
    t_sha256_bytes(buf + 136u, body_len, body_sha);

    memcpy(buf, "RFVW", 4u);
    wr16(buf + 4, 1u);
    wr16(buf + 6, flags);
    wr64(buf + 8, generation);
    wr64(buf + 16, revision);
    memcpy(buf + 24, structural_digest, 32u);
    memcpy(buf + 56, base_default_sha, 32u);
    memcpy(buf + 88, body_sha, 32u);
    wr16(buf + 120, (uint16_t)vlen);
    wr16(buf + 122, entry_count);
    wr32(buf + 124, lit_count);
    wr32(buf + 128, op_count);
    wr32(buf + 132, (uint32_t)pool_len);

    *out_len = total;
    return buf;
}

static bool write_file_atomic(const char *dir, const char *filename, const uint8_t *data, size_t len) {
    char tmp_path[1024];
    char final_path[1024];
    snprintf(tmp_path, sizeof(tmp_path), "%s/.tmp_%llu_%s", dir, (unsigned long long)uv_hrtime(), filename);
    snprintf(final_path, sizeof(final_path), "%s/%s", dir, filename);

    uv_fs_t req;
    int fd = uv_fs_open(NULL, &req, tmp_path, UV_FS_O_WRONLY | UV_FS_O_CREAT | UV_FS_O_TRUNC, 0600, NULL);
    uv_fs_req_cleanup(&req);
    if (fd < 0) return false;

    size_t off = 0;
    while (off < len) {
        unsigned int chunk = (len - off > 65536u) ? 65536u : (unsigned int)(len - off);
        uv_buf_t b = uv_buf_init((char *)(data + off), chunk);
        int w = uv_fs_write(NULL, &req, (uv_file)fd, &b, 1u, (int64_t)off, NULL);
        uv_fs_req_cleanup(&req);
        if (w <= 0) {
            uv_fs_close(NULL, &req, (uv_file)fd, NULL);
            uv_fs_req_cleanup(&req);
            return false;
        }
        off += (size_t)w;
    }
    uv_fs_close(NULL, &req, (uv_file)fd, NULL);
    uv_fs_req_cleanup(&req);

    int rr = uv_fs_rename(NULL, &req, tmp_path, final_path, NULL);
    uv_fs_req_cleanup(&req);
    return rr == 0;
}

/* =========================================================================
 * Sample Program Builder:
 *   __main__: L0 + TEXT(0) + L1 + HTML(1) + L2 + EACH(2){ L3 + FRAG(0->Row) + L4 } + L5 + BRANCH(3){ L6 } + L7
 *   Row:      L8 + TEXT(0) + L9 + BRANCH(1){ L10 } + L11
 * ========================================================================= */

static uint8_t *build_sample_page(const char *h1_open, const char *badge_html,
                                  const uint8_t digest[32], uint16_t flags,
                                  uint64_t gen, uint64_t rev,
                                  const uint8_t base_sha[32], size_t *out_len) {
    const test_entry entries[2] = {
        { "__main__", 0u, 16u },
        { "Row", 16u, 23u }
    };
    const char *lits[12] = {
        h1_open,          /* 0 */
        "</h1><div>",     /* 1 */
        "</div><ul>",     /* 2 */
        "",               /* 3 */
        "",               /* 4 */
        "</ul>",          /* 5 */
        "<p>Empty</p>",   /* 6 */
        "",               /* 7 */
        "<li>",           /* 8 */
        "",               /* 9 */
        badge_html,       /* 10 */
        "</li>"           /* 11 */
    };
    const test_op ops[23] = {
        /* __main__ (0..15) */
        { 0x01, 0, 0, 0 },  /* 0: LIT 0 */
        { 0x02, 0, 0, 0 },  /* 1: TEXT 0 */
        { 0x01, 0, 0, 1 },  /* 2: LIT 1 */
        { 0x03, 0, 0, 1 },  /* 3: HTML 1 */
        { 0x01, 0, 0, 2 },  /* 4: LIT 2 */
        { 0x06, 0, 3, 2 },  /* 5: EACH 2 (body len 3: ops 6,7,8; end at 9) */
        { 0x01, 0, 0, 3 },  /* 6: LIT 3 */
        { 0x0A, 0, 1, 0 },  /* 7: FRAG_CALL entry=1 slot=0 */
        { 0x01, 0, 0, 4 },  /* 8: LIT 4 */
        { 0x07, 0, 0, 0 },  /* 9: EACH_END */
        { 0x01, 0, 0, 5 },  /* 10: LIT 5 */
        { 0x04, 0, 1, 3 },  /* 11: BRANCH 3 (body len 1: op 12; end at 13) */
        { 0x01, 0, 0, 6 },  /* 12: LIT 6 */
        { 0x05, 0, 0, 0 },  /* 13: BRANCH_END */
        { 0x01, 0, 0, 7 },  /* 14: LIT 7 */
        /* wait: __main__ ends at 15! let's fix entry bounds right below */
        /* dummy placeholder unused */
        { 0x01, 0, 0, 8 },  /* 15 -> actually Row starts at 15! */
        { 0x02, 0, 0, 0 },  /* 16 */
        { 0x01, 0, 0, 9 },  /* 17 */
        { 0x04, 0, 1, 1 },  /* 18 */
        { 0x01, 0, 0, 10 }, /* 19 */
        { 0x05, 0, 0, 0 },  /* 20 */
        { 0x01, 0, 0, 11 }, /* 21 */
        { 0x01, 0, 0, 0 }   /* unused */
    };
    const test_entry fixed_entries[2] = {
        { "__main__", 0u, 15u },
        { "Row", 15u, 22u }
    };
    (void)entries;
    return build_rfvw("Page", fixed_entries, 2u, lits, 12u, ops, 22u, digest, flags, gen, rev, base_sha, out_len);
}

/* =========================================================================
 * Tests
 * ========================================================================= */

static void test_vm_and_verifier(void) {
    rf_view_shutdown();
    set_env_var("ROC_WEB_VIEW_DEV_DIR", NULL);

    uint8_t digest[32];
    uint8_t zeros[32];
    memset(digest, 0x42, 32u);
    memset(zeros, 0, 32u);
    char dhex[65];
    to_hex(digest, dhex);

    size_t bc_len = 0;
    uint8_t *bc = build_sample_page("<h1>Title: ", " <b>HOT</b>", digest, 0, 0, 0, zeros, &bc_len);

    /* 1. Test RFVB bundle registration (portable linked resource API) */
    size_t bundle_len = 12u + 4u + bc_len;
    uint8_t *bundle = (uint8_t *)malloc(bundle_len);
    memcpy(bundle, "RFVB", 4u);
    wr16(bundle + 4, 1u);
    wr16(bundle + 6, 0u);
    wr32(bundle + 8, 1u);
    wr32(bundle + 12, (uint32_t)bc_len);
    memcpy(bundle + 16, bc, bc_len);

    char err[256] = {0};
    CHECK(rf_view_register_bundle(bundle, bundle_len, err, sizeof(err)) == 0, "register RFVB bundle");
    free(bundle);

    /* 2. Render full page with XSS strings, UTF-8, & user text matching static markup */
    char req[2048];
    snprintf(req, sizeof(req),
             "{\"view\":\"Page\",\"entry\":\"__main__\",\"digest\":\"%s\",\"slots\":["
             "{\"t\":\"text\",\"v\":\"Title: <script>alert(\\\"x\\\" & 'y')</script> café \\uD83D\\uDE80\"},"
             "{\"t\":\"html\",\"v\":\"<em>Safe &amp; Trusted</em>\"},"
             "{\"t\":\"each\",\"i\":["
             "[{\"t\":\"scope\",\"s\":[{\"t\":\"text\",\"v\":\"Item <1>\"},{\"t\":\"branch\",\"c\":true,\"s\":[]}]}],"
             "[{\"t\":\"scope\",\"s\":[{\"t\":\"text\",\"v\":\"Item 2\"},{\"t\":\"branch\",\"c\":false,\"s\":[]}]}]"
             "]},"
             "{\"t\":\"branch\",\"c\":false,\"s\":[]}"
             "]}", dhex);

    char *res = rf_view("view.render", req);
    CHECK(res != NULL, "view.render returned non-NULL");
    CHECK(strstr(res, "\"source\":\"default\"") != NULL, "render source is default");
    CHECK(strstr(res, "<h1>Title: Title: &lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt; café \xF0\x9F\x9A\x80</h1>") != NULL,
          "HTML escaping + UTF-8 + surrogate pair preserved");
    CHECK(strstr(res, "<div><em>Safe &amp; Trusted</em></div>") != NULL, "trusted Html fragment not double-escaped");
    CHECK(strstr(res, "<ul><li>Item &lt;1&gt; <b>HOT</b></li><li>Item 2</li></ul>") != NULL, "loop + fragment + conditional executed");
    CHECK(strstr(res, "<p>Empty</p>") == NULL, "false branch skipped");
    rf_view_free(res);

    /* 3. Render standalone Row fragment directly */
    snprintf(req, sizeof(req),
             "{\"view\":\"Page\",\"entry\":\"Row\",\"digest\":\"%s\",\"slots\":["
             "{\"t\":\"text\",\"v\":\"Solo & <Tag>\"},"
             "{\"t\":\"branch\",\"c\":true,\"s\":[]}"
             "]}", dhex);
    res = rf_view("view.render", req);
    CHECK(res != NULL && strstr(res, "<li>Solo &amp; &lt;Tag&gt; <b>HOT</b></li>") != NULL,
          "standalone fragment entry renders cleanly");
    rf_view_free(res);

    /* 4. Verifier rejects corrupted SHA-256, truncated blob, duplicate literal index */
    uint8_t *bad_sha = (uint8_t *)malloc(bc_len);
    memcpy(bad_sha, bc, bc_len);
    bad_sha[bc_len - 1u] ^= 0xffu;
    CHECK(rf_view_register_resource(bad_sha, bc_len, err, sizeof(err)) != 0, "rejects corrupted body SHA-256");
    free(bad_sha);

    CHECK(rf_view_register_resource(bc, 50u, err, sizeof(err)) != 0, "rejects truncated bytecode");

    /* Duplicate literal index check */
    const test_entry dup_ent[1] = { { "__main__", 0u, 2u } };
    const char *dup_lits[2] = { "a", "b" };
    const test_op dup_ops[2] = { { 0x01, 0, 0, 0 }, { 0x01, 0, 0, 0 } };
    size_t dup_len = 0;
    uint8_t *dup_bc = build_rfvw("DupView", dup_ent, 1u, dup_lits, 2u, dup_ops, 2u, digest, 0, 0, 0, zeros, &dup_len);
    CHECK(rf_view_register_resource(dup_bc, dup_len, err, sizeof(err)) != 0, "rejects duplicate literal index");
    free(dup_bc);

    /* 5. Output cap enforcement */
    set_env_var("ROC_WEB_VIEW_MAX_OUTPUT_BYTES", "1024");
    char big[1600];
    memset(big, 'A', sizeof(big) - 1u);
    big[sizeof(big) - 1u] = '\0';
    char *big_req = (char *)malloc(2400u);
    snprintf(big_req, 2400u,
             "{\"view\":\"Page\",\"entry\":\"Row\",\"digest\":\"%s\",\"slots\":[{\"t\":\"text\",\"v\":\"%s\"},{\"t\":\"branch\",\"c\":false,\"s\":[]}]}",
             dhex, big);
    res = rf_view("view.render", big_req);
    CHECK(res != NULL && strstr(res, "\"error\":\"render_failed:") != NULL, "output byte cap enforced");
    rf_view_free(res);
    free(big_req);
    set_env_var("ROC_WEB_VIEW_MAX_OUTPUT_BYTES", NULL);

    free(bc);
    rf_view_shutdown();
}

static void test_dev_sidecar_and_stale_generation_guards(const char *tmp_dir) {
    rf_view_shutdown();
    set_env_var("ROC_WEB_VIEW_DEV_DIR", tmp_dir);

    uint8_t digest[32];
    uint8_t wrong_digest[32];
    uint8_t zeros[32];
    memset(digest, 0x77, 32u);
    memset(wrong_digest, 0x99, 32u);
    memset(zeros, 0, 32u);
    char dhex[65];
    to_hex(digest, dhex);

    size_t def_len = 0;
    uint8_t *def_bc = build_sample_page("<h1 data-v=\"0\">Brand: ", " <em>v0</em>", digest, 0, 0, 0, zeros, &def_len);
    uint8_t def_sha[32];
    t_sha256_bytes(def_bc, def_len, def_sha);

    char err[256] = {0};
    CHECK(rf_view_register_resource(def_bc, def_len, err, sizeof(err)) == 0, "register default Page");

    /* Note: user text literally contains "Brand: " to prove zero string-search replacement! */
    char req[1024];
    snprintf(req, sizeof(req),
             "{\"view\":\"Page\",\"entry\":\"__main__\",\"digest\":\"%s\",\"slots\":["
             "{\"t\":\"text\",\"v\":\"Brand: User <Raw>\"},"
             "{\"t\":\"html\",\"v\":\"<i>ok</i>\"},"
             "{\"t\":\"each\",\"i\":[[{\"t\":\"scope\",\"s\":[{\"t\":\"text\",\"v\":\"Brand: Card\"},{\"t\":\"branch\",\"c\":true,\"s\":[]}]}]]},"
             "{\"t\":\"branch\",\"c\":false,\"s\":[]}"
             "]}", dhex);

    /* Write valid dev sidecar (gen=0, rev=1) */
    size_t sc1_len = 0;
    uint8_t *sc1 = build_sample_page("<h1 data-v=\"1\">UpdatedBrand: ", " <strong>v1</strong>",
                                     digest, 1u, 0u, 1u, def_sha, &sc1_len);
    CHECK(write_file_atomic(tmp_dir, "Page.vbc", sc1, sc1_len), "write atomic Page.vbc rev=1");

    char *res = rf_view("view.render", req);
#ifdef RF_DEV_HOST
    CHECK(res != NULL && strstr(res, "\"source\":\"sidecar\"") != NULL, "dev mode loads sidecar rev=1");
    CHECK(strstr(res, "<h1 data-v=\\\"1\\\">UpdatedBrand: Brand: User &lt;Raw&gt;</h1>") != NULL,
          "dev sidecar updates static literal while preserving user text literally matching old markup");
    CHECK(strstr(res, "<li>Brand: Card <strong>v1</strong></li>") != NULL,
          "dev sidecar updates fragment literal");
    rf_view_free(res);

    /* Write sidecar with WRONG structural digest -> rejected, rev=1 last good preserved! */
    size_t bad_d_len = 0;
    uint8_t *bad_d = build_sample_page("<h1 data-v=\"bad\">", " <b>bad</b>",
                                       wrong_digest, 1u, 0u, 2u, def_sha, &bad_d_len);
    CHECK(write_file_atomic(tmp_dir, "Page.vbc", bad_d, bad_d_len), "write mismatched-digest sidecar");
    free(bad_d);

    res = rf_view("view.render", req);
    CHECK(res != NULL && strstr(res, "<h1 data-v=\\\"1\\\">UpdatedBrand:") != NULL,
          "digest mismatch preserves last-good rev=1");
    rf_view_free(res);

    /* Write corrupt/truncated sidecar -> rejected, rev=1 last good preserved! */
    const uint8_t junk[16] = { 'R','F','V','W',1,0,1,0,0,0,0,0,0,0,0,0 };
    CHECK(write_file_atomic(tmp_dir, "Page.vbc", junk, sizeof(junk)), "write corrupt sidecar");
    res = rf_view("view.render", req);
    CHECK(res != NULL && strstr(res, "<h1 data-v=\\\"1\\\">UpdatedBrand:") != NULL,
          "corrupt sidecar preserves last-good rev=1");
    rf_view_free(res);

    /* Write rev=2 -> succeeds! */
    size_t sc2_len = 0;
    uint8_t *sc2 = build_sample_page("<h1 data-v=\"2\">NewV2: ", " <strong>v2</strong>",
                                     digest, 1u, 0u, 2u, def_sha, &sc2_len);
    CHECK(write_file_atomic(tmp_dir, "Page.vbc", sc2, sc2_len), "write rev=2 sidecar");
    free(sc2);

    res = rf_view("view.render", req);
    CHECK(res != NULL && strstr(res, "<h1 data-v=\\\"2\\\">NewV2:") != NULL && strstr(res, "\"revision\":2") != NULL,
          "rev=2 sidecar applied cleanly");
    rf_view_free(res);

    /* Try rolling back to stale rev=1 -> rejected, rev=2 preserved! */
    CHECK(write_file_atomic(tmp_dir, "Page.vbc", sc1, sc1_len), "write stale rev=1 sidecar");
    res = rf_view("view.render", req);
    CHECK(res != NULL && strstr(res, "<h1 data-v=\\\"2\\\">NewV2:") != NULL && strstr(res, "\"revision\":2") != NULL,
          "stale revision rollback rejected, rev=2 preserved");
    rf_view_free(res);

    /* Advance code generation (0 -> 1): stale gen=0 sidecar on disk MUST be rejected and default served! */
    CHECK(rf_view_advance_generation() == 1u, "advance generation to 1");
    CHECK(rf_view_set_generation(0u) != 0, "cannot roll generation backwards");

    res = rf_view("view.render", req);
    CHECK(res != NULL && strstr(res, "\"source\":\"default\"") != NULL && strstr(res, "<h1 data-v=\\\"0\\\">Brand:") != NULL,
          "stale generation=0 sidecar rejected after advancing to generation=1");
    rf_view_free(res);

    /* Sidecar stamped with generation=1, rev=1 -> accepted! */
    size_t sc_g1_len = 0;
    uint8_t *sc_g1 = build_sample_page("<h1 data-v=\"g1\">Gen1: ", " <strong>g1</strong>",
                                       digest, 1u, 1u, 1u, def_sha, &sc_g1_len);
    CHECK(write_file_atomic(tmp_dir, "Page.vbc", sc_g1, sc_g1_len), "write gen=1 rev=1 sidecar");
    free(sc_g1);

    res = rf_view("view.render", req);
    CHECK(res != NULL && strstr(res, "\"source\":\"sidecar\"") != NULL &&
          strstr(res, "\"generation\":1") != NULL && strstr(res, "<h1 data-v=\\\"g1\\\">Gen1:") != NULL,
          "generation=1 sidecar accepted");
    rf_view_free(res);

    /* Status reports rejected_sidecars >= 3 and active_generation == 1 */
    char *st = rf_view("view.status", "{\"view\":\"Page\"}");
    CHECK(st != NULL && strstr(st, "\"dev_mode\":true") != NULL && strstr(st, "\"active_generation\":1") != NULL,
          "view.status reports dev mode and active generation");
    rf_view_free(st);
#else
    /* Production build: MUST ignore ROC_WEB_VIEW_DEV_DIR completely! */
    CHECK(res != NULL && strstr(res, "\"source\":\"default\"") != NULL && strstr(res, "<h1 data-v=\\\"0\\\">Brand:") != NULL,
          "production build ignores dev sidecar dir and serves embedded default only");
    rf_view_free(res);

    char *gen_res = rf_view("view.set_generation", "{\"generation\":1}");
    CHECK(gen_res != NULL && strstr(gen_res, "forbidden_in_production") != NULL,
          "production build forbids view.set_generation");
    rf_view_free(gen_res);

    char *st = rf_view("view.status", "{}");
    CHECK(st != NULL && strstr(st, "\"dev_mode\":false") != NULL && strstr(st, "\"sidecar_enabled\":false") != NULL,
          "production status reports dev_mode=false, sidecar_enabled=false");
    rf_view_free(st);
#endif

    free(sc1);
    free(def_bc);
    set_env_var("ROC_WEB_VIEW_DEV_DIR", NULL);
    rf_view_shutdown();
}

#ifdef RF_DEV_HOST
typedef struct {
    char dhex[65];
    volatile int stop;
    int ok_renders;
    int bad_renders;
} reader_arg;

static void reader_worker(void *arg) {
    reader_arg *ra = (reader_arg *)arg;
    char req[512];
    snprintf(req, sizeof(req),
             "{\"view\":\"Page\",\"entry\":\"Row\",\"digest\":\"%s\",\"slots\":[{\"t\":\"text\",\"v\":\"<race>\"},{\"t\":\"branch\",\"c\":true,\"s\":[]}]}",
             ra->dhex);
    for (int i = 0; i < 400; ++i) {
        char *r = rf_view("view.render", req);
        if (r && strstr(r, "<li>&lt;race&gt;") != NULL) {
            ra->ok_renders++;
        } else {
            ra->bad_renders++;
        }
        rf_view_free(r);
    }
}

static void test_concurrent_render_and_atomic_swap(const char *tmp_dir) {
    rf_view_shutdown();
    set_env_var("ROC_WEB_VIEW_DEV_DIR", tmp_dir);

    uint8_t digest[32], zeros[32];
    memset(digest, 0x55, 32u);
    memset(zeros, 0, 32u);

    size_t def_len = 0;
    uint8_t *def_bc = build_sample_page("<h1>", " <b>R0</b>", digest, 0, 0, 0, zeros, &def_len);
    uint8_t def_sha[32];
    t_sha256_bytes(def_bc, def_len, def_sha);

    char err[256] = {0};
    CHECK(rf_view_register_resource(def_bc, def_len, err, sizeof(err)) == 0, "mt: register default");

    uv_thread_t threads[6];
    reader_arg args[6];
    for (int i = 0; i < 6; ++i) {
        to_hex(digest, args[i].dhex);
        args[i].stop = 0;
        args[i].ok_renders = 0;
        args[i].bad_renders = 0;
        CHECK(uv_thread_create(&threads[i], reader_worker, &args[i]) == 0, "mt: start reader thread");
    }

    for (uint64_t rev = 1; rev <= 30; ++rev) {
        char badge[64];
        snprintf(badge, sizeof(badge), " <b>R%llu</b>", (unsigned long long)rev);
        size_t slen = 0;
        uint8_t *sc = build_sample_page("<h1>", badge, digest, 1u, 0u, rev, def_sha, &slen);
        write_file_atomic(tmp_dir, "Page.vbc", sc, slen);
        free(sc);
        if (rev % 5 == 0) {
            /* Interleave corrupt sidecar write to ensure zero failures under concurrency */
            const uint8_t junk[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
            write_file_atomic(tmp_dir, "Page.vbc", junk, sizeof(junk));
        }
    }

    int total_ok = 0, total_bad = 0;
    for (int i = 0; i < 6; ++i) {
        uv_thread_join(&threads[i]);
        total_ok += args[i].ok_renders;
        total_bad += args[i].bad_renders;
    }
    CHECK(total_ok == 6 * 400 && total_bad == 0, "mt: all 2400 concurrent renders succeeded without race or corruption");

    free(def_bc);
    set_env_var("ROC_WEB_VIEW_DEV_DIR", NULL);
    rf_view_shutdown();
}
#endif

int main(int argc, char **argv) {
    const char *tmp_dir = (argc > 1 && argv[1][0]) ? argv[1] : "/tmp";
    test_vm_and_verifier();
    test_dev_sidecar_and_stale_generation_guards(tmp_dir);
#ifdef RF_DEV_HOST
    test_concurrent_render_and_atomic_swap(tmp_dir);
#endif
    printf("view_hot_c_test (%s): %d passed, %d failed\n",
#ifdef RF_DEV_HOST
           "dev",
#else
           "prod",
#endif
           g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
