#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#if !defined(__APPLE__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "phase_rt.h"

#ifdef __APPLE__
#include <dispatch/dispatch.h>
#include <pthread/qos.h>
#include <sys/sysctl.h>
#endif
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Guard against absurd slab sizes that exceed virtual address space or ASan limits */
#define PHASE_MAX_SLAB_BYTES ((size_t)1u << 34)

typedef struct phase_slab {
    struct phase_slab *next;
    size_t cap;
    size_t offset;
    _Alignas(128) uint8_t data[];
} phase_slab_t;

_Static_assert(sizeof(phase_slab_t) == 128, "phase_slab_t header must be 128 bytes");
_Static_assert(sizeof(phase_slice_t) == 16, "phase_slice_t ABI must be 16 bytes");
_Static_assert(sizeof(phase_mut_slice_t) == 16, "phase_mut_slice_t ABI must be 16 bytes");

#define PHASE_REGION_RETAIN_MAX_CAP ((size_t)4u << 20)
#define PHASE_REGION_TLS_RETAIN_MAX_CAP ((size_t)1u << 20)

struct phase_region {
    phase_slab_t *head;
    phase_slab_t *initial;
    phase_slab_t *retained_overflow;
    size_t next_slab_cap;
};

#define PHASE_MAX_TRACKED_SLABS ((size_t)512u)

typedef struct phase_slab_record {
    void *base;
    size_t total;
    uint64_t gen;
} phase_slab_record_t;

static pthread_mutex_t g_phase_slab_reg_mu = PTHREAD_MUTEX_INITIALIZER;
static phase_slab_record_t g_phase_slab_reg[PHASE_MAX_TRACKED_SLABS];
static size_t g_phase_slab_reg_count = 0u;
static uint64_t g_phase_slab_reg_next_gen = 1u;
static phase_slab_unmap_hook_t g_phase_slab_unmap_hook = NULL;

void phase_rt_set_slab_unmap_hook(phase_slab_unmap_hook_t hook) {
    pthread_mutex_lock(&g_phase_slab_reg_mu);
    g_phase_slab_unmap_hook = hook;
    pthread_mutex_unlock(&g_phase_slab_reg_mu);
}

static void phase_slab_register(void *base, size_t total) {
    if (base == NULL || total == 0u) {
        return;
    }
    pthread_mutex_lock(&g_phase_slab_reg_mu);
    if (g_phase_slab_reg_count < PHASE_MAX_TRACKED_SLABS) {
        g_phase_slab_reg[g_phase_slab_reg_count].base = base;
        g_phase_slab_reg[g_phase_slab_reg_count].total = total;
        g_phase_slab_reg[g_phase_slab_reg_count].gen = g_phase_slab_reg_next_gen++;
        g_phase_slab_reg_count++;
    }
    pthread_mutex_unlock(&g_phase_slab_reg_mu);
}

static void phase_slab_unregister(void *base) {
    if (base == NULL) {
        return;
    }
    phase_slab_unmap_hook_t hook = NULL;
    size_t total = 0u;
    uint64_t gen = 0u;
    int found = 0;

    pthread_mutex_lock(&g_phase_slab_reg_mu);
    for (size_t i = 0u; i < g_phase_slab_reg_count; ++i) {
        if (g_phase_slab_reg[i].base == base) {
            total = g_phase_slab_reg[i].total;
            gen = g_phase_slab_reg[i].gen;
            hook = g_phase_slab_unmap_hook;
            found = 1;
            g_phase_slab_reg[i] = g_phase_slab_reg[g_phase_slab_reg_count - 1u];
            g_phase_slab_reg_count--;
            break;
        }
    }
    pthread_mutex_unlock(&g_phase_slab_reg_mu);

    if (found && hook != NULL) {
        hook(base, total, gen);
    }
}

int phase_rt_find_slab(
    const void *ptr,
    size_t byte_len,
    void **out_base,
    size_t *out_total,
    uint64_t *out_gen
) {
    if (ptr == NULL || byte_len == 0u) {
        return 0;
    }
    uintptr_t p = (uintptr_t)ptr;
    if (p > UINTPTR_MAX - byte_len) {
        return 0;
    }
    uintptr_t pend = p + byte_len;

    pthread_mutex_lock(&g_phase_slab_reg_mu);
    for (size_t i = 0u; i < g_phase_slab_reg_count; ++i) {
        uintptr_t b = (uintptr_t)g_phase_slab_reg[i].base;
        size_t t = g_phase_slab_reg[i].total;
        if (p >= b && pend <= b + t) {
            if (out_base) {
                *out_base = g_phase_slab_reg[i].base;
            }
            if (out_total) {
                *out_total = t;
            }
            if (out_gen) {
                *out_gen = g_phase_slab_reg[i].gen;
            }
            pthread_mutex_unlock(&g_phase_slab_reg_mu);
            return 1;
        }
    }
    pthread_mutex_unlock(&g_phase_slab_reg_mu);
    return 0;
}

static size_t phase_slab_align_bytes(void) {
    static _Atomic size_t g_cached_slab_align = 0u;
    size_t cached = atomic_load_explicit(&g_cached_slab_align, memory_order_relaxed);
    if (cached != 0u) {
        return cached;
    }
    size_t align = PHASE_CACHELINE_ALIGN;
#ifdef __APPLE__
    long ps = sysconf(_SC_PAGESIZE);
    if (ps > (long)PHASE_CACHELINE_ALIGN && ((size_t)ps & ((size_t)ps - 1u)) == 0u) {
        align = (size_t)ps;
    }
#endif
    atomic_store_explicit(&g_cached_slab_align, align, memory_order_relaxed);
    return align;
}

static phase_slab_t *phase_slab_new(size_t min_cap) {
    if (min_cap == 0u) {
        min_cap = PHASE_CACHELINE_ALIGN;
    }
    if (min_cap > PHASE_MAX_SLAB_BYTES) {
        return NULL;
    }
    size_t slab_align = phase_slab_align_bytes();
    if (min_cap > SIZE_MAX - sizeof(phase_slab_t) - (slab_align - 1u)) {
        return NULL;
    }
    size_t raw = sizeof(phase_slab_t) + min_cap;
    size_t total = (raw + (slab_align - 1u)) & ~(slab_align - 1u);
    phase_slab_t *slab = (phase_slab_t *)aligned_alloc(slab_align, total);
    if (slab == NULL) {
        return NULL;
    }
    slab->next = NULL;
    slab->cap = total - sizeof(phase_slab_t);
    slab->offset = 0u;
    phase_slab_register(slab, total);
    return slab;
}

#define PHASE_REGION_TLS_CACHE_CAP ((size_t)4u)

typedef struct phase_region_tls_cache {
    phase_region_t *slots[PHASE_REGION_TLS_CACHE_CAP];
    size_t count;
} phase_region_tls_cache_t;

static _Thread_local phase_region_tls_cache_t *g_phase_region_tls_cache = NULL;
static pthread_key_t g_phase_region_tls_key;
static pthread_once_t g_phase_region_tls_once = PTHREAD_ONCE_INIT;
static int g_phase_region_key_ready = 0;

static void phase_region_destroy_raw(phase_region_t *r) {
    if (r == NULL) {
        return;
    }
    phase_slab_t *cur = r->head;
    while (cur != NULL) {
        phase_slab_t *next = cur->next;
        phase_slab_unregister(cur);
        free(cur);
        cur = next;
    }
    if (r->retained_overflow != NULL) {
        phase_slab_unregister(r->retained_overflow);
        free(r->retained_overflow);
        r->retained_overflow = NULL;
    }
    r->head = NULL;
    r->initial = NULL;
    free(r);
}

static void phase_region_tls_cache_drain(void *ptr) {
    phase_region_tls_cache_t *cache = (phase_region_tls_cache_t *)ptr;
    if (cache == NULL) {
        return;
    }
    while (cache->count > 0u) {
        phase_region_t *r = cache->slots[--cache->count];
        cache->slots[cache->count] = NULL;
        phase_region_destroy_raw(r);
    }
    if (cache == g_phase_region_tls_cache) {
        g_phase_region_tls_cache = NULL;
    }
    free(cache);
}

static void phase_region_tls_atexit(void) {
    phase_region_tls_cache_t *cache = g_phase_region_tls_cache;
    if (cache != NULL) {
        g_phase_region_tls_cache = NULL;
        if (g_phase_region_key_ready) {
            (void)pthread_setspecific(g_phase_region_tls_key, NULL);
        }
        phase_region_tls_cache_drain(cache);
    }
}

static void phase_region_tls_init_key(void) {
    if (pthread_key_create(&g_phase_region_tls_key, phase_region_tls_cache_drain) == 0) {
        g_phase_region_key_ready = 1;
        (void)atexit(phase_region_tls_atexit);
    }
}

static phase_region_tls_cache_t *phase_region_get_tls_cache(void) {
    phase_region_tls_cache_t *cache = g_phase_region_tls_cache;
    if (cache != NULL) {
        return cache;
    }
    (void)pthread_once(&g_phase_region_tls_once, phase_region_tls_init_key);
    if (!g_phase_region_key_ready) {
        return NULL;
    }
    cache = (phase_region_tls_cache_t *)calloc(1u, sizeof(phase_region_tls_cache_t));
    if (cache == NULL) {
        return NULL;
    }
    if (pthread_setspecific(g_phase_region_tls_key, cache) != 0) {
        free(cache);
        return NULL;
    }
    g_phase_region_tls_cache = cache;
    return cache;
}

phase_region_t *phase_region_enter(void) {
    phase_region_tls_cache_t *cache = g_phase_region_tls_cache;
    if (cache != NULL && cache->count > 0u) {
        phase_region_t *cached = cache->slots[--cache->count];
        cache->slots[cache->count] = NULL;
        if (cached != NULL) {
            return cached;
        }
    }
    phase_region_t *r = (phase_region_t *)malloc(sizeof(phase_region_t));
    if (r == NULL) {
        return NULL;
    }
    phase_slab_t *initial = phase_slab_new(PHASE_SLAB_INITIAL_CAP);
    if (initial == NULL) {
        free(r);
        return NULL;
    }
    r->head = initial;
    r->initial = initial;
    r->retained_overflow = NULL;
    r->next_slab_cap = PHASE_SLAB_INITIAL_CAP * 2u;
    return r;
}

void *phase_region_alloc(phase_region_t *r, size_t size, size_t align) {
    if (r == NULL) {
        return NULL;
    }
    if (align == 0u) {
        align = PHASE_CACHELINE_ALIGN;
    }
    if ((align & (align - 1u)) != 0u) {
        return NULL;
    }

    size_t eff_align = align < PHASE_CACHELINE_ALIGN ? PHASE_CACHELINE_ALIGN : align;
    size_t eff_size = size == 0u ? 1u : size;
    size_t page_align = phase_slab_align_bytes();
    if (eff_size >= page_align && eff_align < page_align) {
        eff_align = page_align;
    }

    size_t align_slack = eff_align - PHASE_CACHELINE_ALIGN;
    if (eff_size > SIZE_MAX - align_slack) {
        return NULL;
    }
    size_t needed_cap = eff_size + align_slack;
    if (needed_cap > PHASE_MAX_SLAB_BYTES) {
        return NULL;
    }

    /* Fast path: bump allocate from current head slab */
    phase_slab_t *head = r->head;
    if (head != NULL) {
        uintptr_t base = (uintptr_t)head->data;
        uintptr_t cur = base + head->offset;
        uintptr_t mask = (uintptr_t)(eff_align - 1u);
        if (cur <= UINTPTR_MAX - mask) {
            uintptr_t aligned = (cur + mask) & ~mask;
            size_t padding = (size_t)(aligned - cur);
            size_t avail = head->cap - head->offset;
            if (padding <= avail && eff_size <= avail - padding) {
                head->offset += padding + eff_size;
                return (void *)aligned;
            }
        }
    }

    /* Warm overflow slab fast path: reuse retained slab without malloc/mutex/page-fault */
    phase_slab_t *reused = NULL;
    if (r->retained_overflow != NULL && r->retained_overflow->cap >= needed_cap) {
        reused = r->retained_overflow;
        r->retained_overflow = NULL;
        reused->next = NULL;
        reused->offset = 0u;
    }

    /* Slow path: reuse warm overflow slab or allocate a new chained slab */
    if (needed_cap <= r->next_slab_cap) {
        phase_slab_t *slab = reused != NULL ? reused : phase_slab_new(r->next_slab_cap);
        if (slab == NULL) {
            return NULL;
        }
        slab->next = r->head;
        r->head = slab;
        if (r->next_slab_cap <= PHASE_MAX_SLAB_BYTES / 2u) {
            r->next_slab_cap *= 2u;
        }
        uintptr_t base = (uintptr_t)slab->data;
        uintptr_t mask = (uintptr_t)(eff_align - 1u);
        if (base > UINTPTR_MAX - mask) {
            return NULL;
        }
        uintptr_t aligned = (base + mask) & ~mask;
        size_t padding = (size_t)(aligned - base);
        slab->offset = padding + eff_size;
        return (void *)aligned;
    } else {
        /* Oversized allocation: insert behind head to keep head's remaining space usable */
        phase_slab_t *slab = reused != NULL ? reused : phase_slab_new(needed_cap);
        if (slab == NULL) {
            return NULL;
        }
        if (r->head != NULL) {
            slab->next = r->head->next;
            r->head->next = slab;
        } else {
            slab->next = NULL;
            r->head = slab;
        }
        uintptr_t base = (uintptr_t)slab->data;
        uintptr_t mask = (uintptr_t)(eff_align - 1u);
        if (base > UINTPTR_MAX - mask) {
            return NULL;
        }
        uintptr_t aligned = (base + mask) & ~mask;
        size_t padding = (size_t)(aligned - base);
        slab->offset = padding + eff_size;
        return (void *)aligned;
    }
}

void phase_region_reset(phase_region_t *r) {
    if (r == NULL) {
        return;
    }
    phase_slab_t *keep = r->retained_overflow;
    if (keep != NULL && keep->cap > PHASE_REGION_RETAIN_MAX_CAP) {
        phase_slab_unregister(keep);
        free(keep);
        keep = NULL;
    }
    phase_slab_t *cur = r->head;
    while (cur != NULL) {
        phase_slab_t *next = cur->next;
        if (cur != r->initial) {
            if (cur->cap <= PHASE_REGION_RETAIN_MAX_CAP &&
                (keep == NULL || cur->cap > keep->cap)) {
                if (keep != NULL) {
                    phase_slab_unregister(keep);
                    free(keep);
                }
                cur->next = NULL;
                cur->offset = 0u;
                keep = cur;
            } else {
                phase_slab_unregister(cur);
                free(cur);
            }
        }
        cur = next;
    }
    r->retained_overflow = keep;
    if (r->initial != NULL) {
        r->initial->next = NULL;
        r->initial->offset = 0u;
    }
    r->head = r->initial;
    r->next_slab_cap = PHASE_SLAB_INITIAL_CAP * 2u;
}

void phase_region_exit(phase_region_t *r) {
    if (r == NULL) {
        return;
    }
    if (r->initial != NULL) {
        phase_region_tls_cache_t *cache = phase_region_get_tls_cache();
        if (cache != NULL && cache->count < PHASE_REGION_TLS_CACHE_CAP) {
            phase_region_reset(r);
            if (r->retained_overflow != NULL &&
                r->retained_overflow->cap > PHASE_REGION_TLS_RETAIN_MAX_CAP) {
                phase_slab_unregister(r->retained_overflow);
                free(r->retained_overflow);
                r->retained_overflow = NULL;
            }
            cache->slots[cache->count++] = r;
            return;
        }
    }
    phase_region_destroy_raw(r);
}

size_t phase_region_allocated_bytes(const phase_region_t *r) {
    if (r == NULL) {
        return 0u;
    }
    size_t total = sizeof(phase_region_t);
    const phase_slab_t *cur = r->head;
    while (cur != NULL) {
        size_t slab_bytes = sizeof(phase_slab_t) + cur->cap;
        if (total > SIZE_MAX - slab_bytes) {
            return SIZE_MAX;
        }
        total += slab_bytes;
        cur = cur->next;
    }
    if (r->retained_overflow != NULL) {
        size_t ov_bytes = sizeof(phase_slab_t) + r->retained_overflow->cap;
        if (total > SIZE_MAX - ov_bytes) {
            return SIZE_MAX;
        }
        total += ov_bytes;
    }
    return total;
}

PHASE_NORETURN void phase_trap(const char *msg, const char *file, uint32_t line) {
    /* abort() throws away what stdio still holds. What was printed before the stop has to come out.
       A thread that is stuck in the middle of printing keeps the lock, so don't wait for it. */
    if (ftrylockfile(stdout) == 0) {
        (void)fflush(stdout);
        funlockfile(stdout);
    }
    const char *safe_msg = msg != NULL ? msg : "(null trap message)";
    const char *safe_file = file != NULL ? file : "(unknown)";
    fprintf(stderr, "phase runtime trap at %s:%u: %s\n", safe_file, (unsigned)line, safe_msg);
    fflush(stderr);
    abort();
}

static _Thread_local uint64_t g_phase_tls_rng_state = 6364136223846793005ULL;

static inline uint64_t phase_splitmix64_mix(uint64_t z) {
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

uint64_t phase_splitmix64(uint64_t *state) {
    if (state == NULL) {
        phase_trap("phase_splitmix64: NULL state pointer", __FILE__, __LINE__);
    }
    uint64_t z = __atomic_add_fetch(state, 0x9e3779b97f4a7c15ULL, __ATOMIC_RELAXED);
    return phase_splitmix64_mix(z);
}

void phase_prng_tls_seed(uint64_t seed) {
    g_phase_tls_rng_state = seed;
}

uint64_t phase_prng_tls_u64(void) {
    uint64_t z = (g_phase_tls_rng_state += 0x9e3779b97f4a7c15ULL);
    return phase_splitmix64_mix(z);
}

double phase_prng_f64(uint64_t seed, uint64_t iter) {
    uint64_t s = seed ^ 0x9e3779b97f4a7c15ULL;
    s += 0x9e3779b97f4a7c15ULL;
    (void)phase_splitmix64_mix(s);
    s += iter * 0xbf58476d1ce4e5b9ULL;
    s += 0x9e3779b97f4a7c15ULL;
    uint64_t r = phase_splitmix64_mix(s);
    return (double)(r >> 11) * 0x1.0p-53;
}

void phase_print_i64(int64_t val) {
    printf("%" PRId64 "\n", val);
}

void phase_print_f64(double val) {
    printf("%.15g\n", val);
}

void phase_print_str(const char *ptr, size_t len) {
    if (ptr != NULL && len > 0u) {
        (void)fwrite(ptr, 1u, len, stdout);
    }
    putchar('\n');
}

void phase_stdout_write_byte(int64_t byte_val) {
    (void)fputc((int)(byte_val & 0xFF), stdout);
}

void phase_stdout_flush(void) {
    (void)fflush(stdout);
}

int64_t phase_stdin_read_byte(void) {
    int c = fgetc(stdin);
    return (c == EOF) ? -1 : (int64_t)(unsigned char)c;
}

int64_t phase_file_size_bytes(const char *path, size_t path_len) {
    if (path == NULL || path_len == 0u || path_len >= 4096u) {
        return -1;
    }
    char buf[4096];
    memcpy(buf, path, path_len);
    buf[path_len] = '\0';
    struct stat st;
    if (stat(buf, &st) != 0) {
        return -1;
    }
    return (int64_t)st.st_size;
}

int64_t phase_file_read_u8_at(const char *path, size_t path_len, int64_t offset) {
    if (path == NULL || path_len == 0u || path_len >= 4096u || offset < 0) {
        return -1;
    }
    char buf[4096];
    memcpy(buf, path, path_len);
    buf[path_len] = '\0';
    FILE *fp = fopen(buf, "rb");
    if (fp == NULL) {
        return -1;
    }
    if (fseeko(fp, (off_t)offset, SEEK_SET) != 0) {
        (void)fclose(fp);
        return -1;
    }
    int c = fgetc(fp);
    (void)fclose(fp);
    return (c == EOF) ? -1 : (int64_t)(unsigned char)c;
}

int32_t phase_write_ppm(
    const char *path,
    size_t path_len,
    size_t width,
    size_t height,
    const uint8_t *rgb,
    size_t rgb_len
) {
    if (path == NULL || path_len == 0u || path_len >= 4096u) {
        return -1;
    }
    if (width == 0u || height == 0u || rgb == NULL) {
        return -2;
    }
    if (width > SIZE_MAX / height) {
        return -3;
    }
    size_t pixels = width * height;
    if (pixels > SIZE_MAX / 3u) {
        return -3;
    }
    size_t need = pixels * 3u;
    if (rgb_len < need) {
        return -4;
    }
    for (size_t i = 0u; i < path_len; ++i) {
        if (path[i] == '\0') {
            return -5;
        }
    }
    char path_buf[4096];
    memcpy(path_buf, path, path_len);
    path_buf[path_len] = '\0';

    FILE *fp = fopen(path_buf, "wb");
    if (fp == NULL) {
        return -6;
    }
    int hdr = fprintf(fp, "P6\n%zu %zu\n255\n", width, height);
    if (hdr < 0) {
        fclose(fp);
        return -7;
    }
    size_t wrote = fwrite(rgb, 1u, need, fp);
    int rc = fclose(fp);
    if (wrote != need || rc != 0) {
        return -8;
    }
    return 0;
}

static int64_t phase_write_bytes_mode(
    const char *path,
    size_t path_len,
    const uint8_t *data,
    size_t data_len,
    size_t write_len,
    const char *mode
) {
    if (path == NULL || path_len == 0u || path_len >= 4096u) {
        return -1;
    }
    if (write_len > 0u && data == NULL) {
        return -2;
    }
    if (write_len > (size_t)INT64_MAX) {
        return -3;
    }
    if (write_len > data_len) {
        return -4;
    }
    for (size_t i = 0u; i < path_len; ++i) {
        if (path[i] == '\0') {
            return -5;
        }
    }
    char path_buf[4096];
    memcpy(path_buf, path, path_len);
    path_buf[path_len] = '\0';

    FILE *fp = fopen(path_buf, mode);
    if (fp == NULL) {
        return -6;
    }
    size_t total = 0u;
    while (total < write_len) {
        size_t w = fwrite(data + total, 1u, write_len - total, fp);
        if (w == 0u) {
            (void)fclose(fp);
            return -7;
        }
        total += w;
    }
    int rc = fclose(fp);
    if (rc != 0) {
        return -8;
    }
    return (int64_t)total;
}

int64_t phase_write_bytes(
    const char *path,
    size_t path_len,
    const uint8_t *data,
    size_t data_len
) {
    return phase_write_bytes_mode(path, path_len, data, data_len, data_len, "wb");
}

int64_t phase_append_bytes_len(
    const char *path,
    size_t path_len,
    const uint8_t *data,
    size_t data_len,
    size_t write_len
) {
    return phase_write_bytes_mode(path, path_len, data, data_len, write_len, "ab");
}

int64_t phase_read_bytes(
    const char *path,
    size_t path_len,
    uint8_t *buf,
    size_t buf_len
) {
    if (path == NULL || path_len == 0u || path_len >= 4096u) {
        return -1;
    }
    if (buf_len > 0u && buf == NULL) {
        return -2;
    }
    if (buf_len > (size_t)INT64_MAX) {
        return -3;
    }
    for (size_t i = 0u; i < path_len; ++i) {
        if (path[i] == '\0') {
            return -5;
        }
    }
    char path_buf[4096];
    memcpy(path_buf, path, path_len);
    path_buf[path_len] = '\0';

    FILE *fp = fopen(path_buf, "rb");
    if (fp == NULL) {
        return -6;
    }
    struct stat st;
    if (fstat(fileno(fp), &st) != 0 || S_ISDIR(st.st_mode)) {
        (void)fclose(fp);
        return -6;
    }
    size_t total = 0u;
    while (total < buf_len) {
        size_t r = fread(buf + total, 1u, buf_len - total, fp);
        if (r == 0u) {
            if (ferror(fp)) {
                (void)fclose(fp);
                return -7;
            }
            break;
        }
        total += r;
    }
    int rc = fclose(fp);
    if (rc != 0) {
        return -8;
    }
    return (int64_t)total;
}

int64_t phase_write_stdout_bytes(const uint8_t *data, size_t data_len) {
    if (data_len > 0u && data == NULL) {
        return -2;
    }
    if (data_len > (size_t)INT64_MAX) {
        return -3;
    }
    if (data_len == 0u) {
        return 0;
    }
    size_t total = 0u;
    while (total < data_len) {
        size_t w = fwrite(data + total, 1u, data_len - total, stdout);
        if (w == 0u) {
            return -7;
        }
        total += w;
    }
    return (int64_t)total;
}

static int32_t g_phase_cli_argc = 0;
static char **g_phase_cli_argv = NULL;

int64_t phase_read_stdin_bytes(uint8_t *out, size_t out_len) {
    if (out_len > 0u && out == NULL) {
        return -2;
    }
    if (out_len > (size_t)INT64_MAX) {
        return -3;
    }
    if (out_len == 0u) {
        return 0;
    }
    size_t total = 0u;
    while (total < out_len) {
        size_t r = fread(out + total, 1u, out_len - total, stdin);
        if (r == 0u) {
            if (ferror(stdin)) {
                return -7;
            }
            break;
        }
        total += r;
    }
    return (int64_t)total;
}

int64_t phase_read_stdin_line(uint8_t *out, size_t out_len) {
    if (out_len > 0u && out == NULL) {
        return -2;
    }
    if (out_len > (size_t)INT64_MAX) {
        return -3;
    }
    size_t stored = 0u;
    int saw_any = 0;
    for (;;) {
        int c = fgetc(stdin);
        if (c == EOF) {
            if (ferror(stdin)) {
                return -7;
            }
            if (!saw_any) {
                return -1;
            }
            break;
        }
        saw_any = 1;
        if (c == '\n') {
            break;
        }
        if (stored < out_len) {
            out[stored++] = (uint8_t)(unsigned char)c;
        }
    }
    if (stored > 0u && out[stored - 1u] == (uint8_t)'\r') {
        stored -= 1u;
    }
    return (int64_t)stored;
}

int64_t phase_write_stderr_bytes(const uint8_t *data, size_t data_len) {
    if (data_len > 0u && data == NULL) {
        return -2;
    }
    if (data_len > (size_t)INT64_MAX) {
        return -3;
    }
    if (data_len == 0u) {
        return 0;
    }
    size_t total = 0u;
    while (total < data_len) {
        size_t w = fwrite(data + total, 1u, data_len - total, stderr);
        if (w == 0u) {
            return -7;
        }
        total += w;
    }
    return (int64_t)total;
}

void phase_stderr_flush(void) {
    (void)fflush(stderr);
}

void phase_rt_init_args(int32_t argc, char **argv) {
    if (argc <= 0 || argv == NULL) {
        g_phase_cli_argc = 0;
        g_phase_cli_argv = NULL;
        return;
    }
    g_phase_cli_argc = argc;
    g_phase_cli_argv = argv;
}

int64_t phase_cli_arg_count(void) {
    return (g_phase_cli_argc > 0 && g_phase_cli_argv != NULL) ? (int64_t)g_phase_cli_argc : 0;
}

int64_t phase_cli_arg_bytes(size_t idx, uint8_t *out, size_t out_len) {
    if (g_phase_cli_argc <= 0 || g_phase_cli_argv == NULL || idx >= (size_t)g_phase_cli_argc) {
        return -1;
    }
    const char *arg = g_phase_cli_argv[idx];
    if (arg == NULL) {
        return -1;
    }
    if (out_len > 0u && out == NULL) {
        return -2;
    }
    size_t slen = strlen(arg);
    if (slen > (size_t)INT64_MAX) {
        return -3;
    }
    size_t ncopy = slen < out_len ? slen : out_len;
    if (ncopy > 0u) {
        memcpy(out, arg, ncopy);
    }
    return (int64_t)ncopy;
}

uint64_t phase_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}


/* =========================================================================
 * Stage 3: Hardware Topology, 128B-Aligned Buffers & GCD Parallel Workpool
 * ========================================================================= */

uint32_t phase_hw_num_cpus(void) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n < 1L) {
        return 1u;
    }
    if (n > 256L) {
        return 256u;
    }
    return (uint32_t)n;
}

void *phase_aligned_alloc(size_t align, size_t size) {
    if (align == 0u) {
        align = PHASE_CACHELINE_ALIGN;
    }
    if ((align & (align - 1u)) != 0u) {
        return NULL;
    }
    size_t eff_align = align < sizeof(void *) ? sizeof(void *) : align;
    size_t eff_size = size == 0u ? eff_align : size;
    if (eff_size > SIZE_MAX - (eff_align - 1u)) {
        return NULL;
    }
    size_t rounded = (eff_size + (eff_align - 1u)) & ~(eff_align - 1u);
    return aligned_alloc(eff_align, rounded);
}

void phase_aligned_free(void *ptr) {
    free(ptr);
}

#define PHASE_POOL_MAX_WORKERS 64u

static size_t phase_resolve_nthreads(void) {
    size_t ncpu = (size_t)phase_hw_num_cpus();
    const char *env = getenv("PHASE_THREADS");
    if (env != NULL && env[0] != '\0') {
        char *end = NULL;
        long parsed = strtol(env, &end, 10);
        if (end != env && parsed >= 1L) {
            ncpu = (size_t)parsed;
        }
    }
    if (ncpu < 1u) {
        ncpu = 1u;
    }
    if (ncpu > PHASE_POOL_MAX_WORKERS) {
        ncpu = PHASE_POOL_MAX_WORKERS;
    }
    return ncpu;
}

size_t phase_par_default_chunks(size_t total, size_t min_items_per_chunk) {
    if (total == 0u) {
        return 0u;
    }
    if (total < 256u) {
        return 1u;
    }
    size_t min_items = min_items_per_chunk == 0u ? 1u : min_items_per_chunk;
    size_t max_by_work = (total + min_items - 1u) / min_items;
    size_t nthreads = phase_resolve_nthreads();
    size_t target = nthreads * 4u;
    if (target > PHASE_POOL_MAX_WORKERS) {
        target = PHASE_POOL_MAX_WORKERS;
    }
    if (total < target) {
        target = total;
    }
    if (max_by_work < target) {
        size_t min_core_chunks = (total >= nthreads * 64u) ? nthreads : max_by_work;
        if (min_core_chunks < 1u) {
            min_core_chunks = 1u;
        }
        target = max_by_work > min_core_chunks ? max_by_work : min_core_chunks;
    }
    if (target < 1u) {
        target = 1u;
    }
    if (target > total) {
        target = total;
    }
    return target;
}

#ifdef __APPLE__
static int phase_use_gcd_env(void) {
    static _Atomic int g_use_gcd = -1;
    int v = atomic_load_explicit(&g_use_gcd, memory_order_relaxed);
    if (v < 0) {
        /* Evidence-driven default on Apple Silicon (Apple silicon 18c):
         * Apple GCD dispatch_apply_f = 0.65 us/barrier (156.5x vs pthread_create)
         * vs pthread spin pool = 47.58 us/barrier (2.12x). Keep GCD default on
         * macOS; opt into persistent pthread pool with PHASE_USE_POOL=1. */
        const char *env_pool = getenv("PHASE_USE_POOL");
        int use_pool = (env_pool != NULL && env_pool[0] == '1' && env_pool[1] == '\0') ? 1 : 0;
        v = use_pool ? 0 : 1;
        atomic_store_explicit(&g_use_gcd, v, memory_order_relaxed);
    }
    return v;
}
#endif

#define PHASE_POOL_SPIN_ITERS 4096u

typedef struct {
    pthread_once_t init_once;
    pthread_mutex_t caller_mu;
    pthread_mutex_t wake_mu;
    pthread_cond_t wake_cv;

    size_t nthreads;
    size_t num_workers;
    size_t worker_ids[PHASE_POOL_MAX_WORKERS - 1u];
    pthread_t workers[PHASE_POOL_MAX_WORKERS - 1u];

    _Alignas(128) _Atomic uint64_t work_gen;
    _Alignas(128) _Atomic size_t next_idx;
    _Alignas(128) _Atomic size_t active_done;
    _Alignas(128) _Atomic size_t sleeping_workers;

    size_t count;
    size_t batch_size;
    void *ctx;
    void (*fn)(void *, size_t);
    _Atomic int shutdown;
} phase_static_pool_t;

static phase_static_pool_t g_phase_pool = {
    .init_once = PTHREAD_ONCE_INIT,
    .caller_mu = PTHREAD_MUTEX_INITIALIZER,
    .wake_mu = PTHREAD_MUTEX_INITIALIZER,
    .wake_cv = PTHREAD_COND_INITIALIZER,
};

static _Thread_local int g_in_phase_worker = 0;

static inline void phase_cpu_relax(void) {
#if defined(__x86_64__) || defined(_M_X64)
    __asm__ volatile("pause" ::: "memory");
#elif defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#else
    atomic_signal_fence(memory_order_seq_cst);
#endif
}

static inline void phase_pool_execute(
    size_t tid,
    size_t count,
    size_t batch,
    void *ctx,
    void (*fn)(void *, size_t)
) {
    /* Zero-atomic fast path: batch == 0 means count <= active_nthreads */
    if (batch == 0u) {
        if (tid < count) {
            fn(ctx, tid);
        }
        return;
    }

    /* Batched work-stealing path: claim contiguous [start, end) ranges */
    for (;;) {
        size_t start = atomic_fetch_add_explicit(&g_phase_pool.next_idx, batch, memory_order_relaxed);
        if (start >= count) {
            break;
        }
        size_t rem = count - start;
        size_t end = start + (rem < batch ? rem : batch);
        for (size_t i = start; i < end; ++i) {
            fn(ctx, i);
        }
    }
}

static void *phase_pool_worker_main(void *arg) {
#ifdef __APPLE__
    (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
    const size_t tid = *(const size_t *)arg;
    g_in_phase_worker = 1;
    uint64_t seen_gen = 0u;

    for (;;) {
        uint64_t gen = atomic_load_explicit(&g_phase_pool.work_gen, memory_order_acquire);
        if (gen == seen_gen) {
            for (unsigned s = 0u; s < PHASE_POOL_SPIN_ITERS; ++s) {
                phase_cpu_relax();
                gen = atomic_load_explicit(&g_phase_pool.work_gen, memory_order_acquire);
                if (gen != seen_gen) {
                    break;
                }
            }
        }

        if (gen == seen_gen) {
            pthread_mutex_lock(&g_phase_pool.wake_mu);
            atomic_fetch_add_explicit(&g_phase_pool.sleeping_workers, 1u, memory_order_seq_cst);
            while ((gen = atomic_load_explicit(&g_phase_pool.work_gen, memory_order_seq_cst)) == seen_gen &&
                   !atomic_load_explicit(&g_phase_pool.shutdown, memory_order_acquire)) {
                pthread_cond_wait(&g_phase_pool.wake_cv, &g_phase_pool.wake_mu);
            }
            atomic_fetch_sub_explicit(&g_phase_pool.sleeping_workers, 1u, memory_order_relaxed);
            pthread_mutex_unlock(&g_phase_pool.wake_mu);
        }

        if (atomic_load_explicit(&g_phase_pool.shutdown, memory_order_acquire) && gen == seen_gen) {
            break;
        }

        seen_gen = gen;

        size_t count = g_phase_pool.count;
        size_t batch = g_phase_pool.batch_size;
        void *ctx = g_phase_pool.ctx;
        void (*fn)(void *, size_t) = g_phase_pool.fn;

        phase_pool_execute(tid, count, batch, ctx, fn);

        atomic_fetch_add_explicit(&g_phase_pool.active_done, 1u, memory_order_release);
    }

    g_in_phase_worker = 0;
    return NULL;
}

static void phase_pool_shutdown(void) {
    pthread_mutex_lock(&g_phase_pool.wake_mu);
    atomic_store_explicit(&g_phase_pool.shutdown, 1, memory_order_release);
    pthread_cond_broadcast(&g_phase_pool.wake_cv);
    pthread_mutex_unlock(&g_phase_pool.wake_mu);

    for (size_t t = 0u; t < g_phase_pool.num_workers; ++t) {
        pthread_join(g_phase_pool.workers[t], NULL);
    }
    g_phase_pool.num_workers = 0u;
}

static void phase_pool_init_once(void) {
    atomic_init(&g_phase_pool.work_gen, 0u);
    atomic_init(&g_phase_pool.next_idx, 0u);
    atomic_init(&g_phase_pool.active_done, 0u);
    atomic_init(&g_phase_pool.sleeping_workers, 0u);
    atomic_init(&g_phase_pool.shutdown, 0);

    size_t nthreads = phase_resolve_nthreads();
    g_phase_pool.nthreads = nthreads;

    size_t spawned = 0u;
    for (size_t t = 0u; t + 1u < nthreads; ++t) {
        g_phase_pool.worker_ids[spawned] = spawned;
        if (pthread_create(&g_phase_pool.workers[spawned], NULL, phase_pool_worker_main,
                           &g_phase_pool.worker_ids[spawned]) == 0) {
            spawned++;
        }
    }
    g_phase_pool.num_workers = spawned;
    if (spawned > 0u) {
        atexit(phase_pool_shutdown);
    }
}

static _Atomic int64_t g_phase_owner_pid = 0;

static void phase_dispatch_apply(size_t count, void *ctx, void (*fn)(void *, size_t)) {
    if (count == 0u) return;
    if (count == 1u) { fn(ctx, 0u); return; }
#ifndef _WIN32
    int64_t pid = (int64_t)getpid(), exp = 0;
    int64_t owner = atomic_load_explicit(&g_phase_owner_pid, memory_order_relaxed);
    if (owner == 0) { atomic_compare_exchange_strong_explicit(&g_phase_owner_pid, &exp, pid, memory_order_relaxed, memory_order_relaxed); owner = pid; }
    if (owner != pid) { g_in_phase_worker = 0; g_phase_pool.num_workers = 0u; goto run_inline; }
#endif
    if (phase_resolve_nthreads() <= 1u) goto run_inline;
#ifdef __APPLE__
    if (phase_use_gcd_env()) { dispatch_apply_f(count, dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0), ctx, fn); return; }
#endif
    if (g_in_phase_worker) goto run_inline;
    pthread_once(&g_phase_pool.init_once, phase_pool_init_once);
    size_t active_workers = g_phase_pool.num_workers;
    if (active_workers == 0u) goto run_inline;

    size_t active_nthreads = active_workers + 1u;
    size_t batch = 0u;
    if (count > active_nthreads) {
        batch = count / (active_nthreads * 4u);
        if (batch < 1u) {
            batch = 1u;
        }
        if (batch > 64u) {
            batch = 64u;
        }
    }

    pthread_mutex_lock(&g_phase_pool.caller_mu);

    g_phase_pool.count = count;
    g_phase_pool.batch_size = batch;
    g_phase_pool.ctx = ctx;
    g_phase_pool.fn = fn;
    atomic_store_explicit(&g_phase_pool.next_idx, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_phase_pool.active_done, 0u, memory_order_relaxed);

    uint64_t next_gen = atomic_load_explicit(&g_phase_pool.work_gen, memory_order_relaxed) + 1u;
    atomic_store_explicit(&g_phase_pool.work_gen, next_gen, memory_order_seq_cst);

    if (atomic_load_explicit(&g_phase_pool.sleeping_workers, memory_order_seq_cst) > 0u) {
        pthread_mutex_lock(&g_phase_pool.wake_mu);
        pthread_cond_broadcast(&g_phase_pool.wake_cv);
        pthread_mutex_unlock(&g_phase_pool.wake_mu);
    }

    int prev_in_worker = g_in_phase_worker;
    g_in_phase_worker = 1;
    phase_pool_execute(active_workers, count, batch, ctx, fn);
    g_in_phase_worker = prev_in_worker;

    while (atomic_load_explicit(&g_phase_pool.active_done, memory_order_acquire) < active_workers) {
        phase_cpu_relax();
    }

    pthread_mutex_unlock(&g_phase_pool.caller_mu);
    return;
run_inline:
    for (size_t i = 0u; i < count; ++i) fn(ctx, i);
}

void phase_par_for(size_t count, void *ctx, void (*fn)(void *ctx, size_t idx)) {
    if (count == 0u) {
        return;
    }
    if (fn == NULL) {
        phase_trap("phase_par_for: NULL callback", __FILE__, __LINE__);
    }
    if (count == 1u) {
        fn(ctx, 0u);
        return;
    }
    phase_dispatch_apply(count, ctx, fn);
}

typedef struct {
    size_t total;
    size_t chunks;
    size_t dyn_grain;
    void *user_ctx;
    void (*user_fn)(void *ctx, size_t chunk_id, size_t start, size_t end);
    _Alignas(PHASE_CACHELINE_ALIGN) _Atomic size_t next_idx;
} phase_par_ranges_ctx_t;

static void phase_par_ranges_trampoline(void *raw_ctx, size_t chunk_id) {
    phase_par_ranges_ctx_t *rc = (phase_par_ranges_ctx_t *)raw_ctx;
    size_t base = rc->total / rc->chunks;
    size_t rem = rc->total % rc->chunks;
    size_t start = chunk_id * base + (chunk_id < rem ? chunk_id : rem);
    size_t end = start + base + (chunk_id < rem ? 1u : 0u);
    rc->user_fn(rc->user_ctx, chunk_id, start, end);
}

static void phase_par_ranges_dyn_trampoline(void *raw_ctx, size_t worker_id) {
    phase_par_ranges_ctx_t *rc = (phase_par_ranges_ctx_t *)raw_ctx;
    const size_t total = rc->total;
    const size_t grain = rc->dyn_grain;
    for (;;) {
        size_t start = atomic_fetch_add_explicit(&rc->next_idx, grain, memory_order_relaxed);
        if (start >= total) {
            break;
        }
        size_t end = start + grain;
        if (end > total) {
            end = total;
        }
        rc->user_fn(rc->user_ctx, worker_id, start, end);
    }
}

static size_t phase_par_dyn_grain_env(void) {
    static _Atomic long g_dyn_grain = -1;
    long v = atomic_load_explicit(&g_dyn_grain, memory_order_relaxed);
    if (v < 0) {
        const char *env = getenv("PHASE_PAR_DYN");
        if (env != NULL && env[0] != '\0') {
            long parsed = strtol(env, NULL, 10);
            v = parsed > 0 ? parsed : 0;
        } else {
            /* Default to balanced static chunks; set PHASE_PAR_DYN=<grain>
             * for unbalanced workloads (e.g. raytracing/mandelbrot).
             * grain=16 caused 1M+ atomic steals per pass on large par for loops
             * (6.7x-16.0x slowdown vs static chunks on 4M f32 arrays). */
            v = 0;
        }
        atomic_store_explicit(&g_dyn_grain, v, memory_order_relaxed);
    }
    return (size_t)v;
}

void phase_par_for_ranges(
    size_t total,
    size_t num_chunks,
    void *ctx,
    void (*fn)(void *ctx, size_t chunk_id, size_t start, size_t end)
) {
    if (total == 0u) {
        return;
    }
    if (fn == NULL) {
        phase_trap("phase_par_for_ranges: NULL callback", __FILE__, __LINE__);
    }
    if ((num_chunks == 0u || num_chunks == 256u) && total >= 4096u) {
        size_t grain = phase_par_dyn_grain_env();
        if (grain > 0u) {
            size_t nthreads = phase_resolve_nthreads();
            if (nthreads > 1u) {
                size_t workers = nthreads;
                size_t max_tasks = (total + grain - 1u) / grain;
                if (workers > max_tasks) {
                    workers = max_tasks;
                }
                if (workers > 1u) {
                    phase_par_ranges_ctx_t rc;
                    rc.total = total;
                    rc.chunks = workers;
                    rc.dyn_grain = grain;
                    rc.user_ctx = ctx;
                    rc.user_fn = fn;
                    atomic_init(&rc.next_idx, 0u);
                    phase_dispatch_apply(workers, &rc, phase_par_ranges_dyn_trampoline);
                    return;
                }
            }
        }
    }
    size_t chunks = num_chunks == 0u ? phase_par_default_chunks(total, 1024u) : num_chunks;
    if (chunks > total) {
        chunks = total;
    }
    if (chunks <= 1u) {
        fn(ctx, 0u, 0u, total);
        return;
    }
    phase_par_ranges_ctx_t rc;
    rc.total = total;
    rc.chunks = chunks;
    rc.dyn_grain = 0u;
    rc.user_ctx = ctx;
    rc.user_fn = fn;
    atomic_init(&rc.next_idx, 0u);
    phase_dispatch_apply(chunks, &rc, phase_par_ranges_trampoline);
}

#define PHASE_PAR_STACK_CHUNKS 64u

typedef struct {
    _Alignas(PHASE_CACHELINE_ALIGN) double val;
    uint8_t pad[PHASE_CACHELINE_ALIGN - sizeof(double)];
} phase_par_slot_f64_t;
_Static_assert(sizeof(phase_par_slot_f64_t) == 128, "phase_par_slot_f64_t must be 128B");

typedef struct {
    _Alignas(PHASE_CACHELINE_ALIGN) float val;
    uint8_t pad[PHASE_CACHELINE_ALIGN - sizeof(float)];
} phase_par_slot_f32_t;
_Static_assert(sizeof(phase_par_slot_f32_t) == 128, "phase_par_slot_f32_t must be 128B");

typedef struct {
    _Alignas(PHASE_CACHELINE_ALIGN) int64_t val;
    uint8_t pad[PHASE_CACHELINE_ALIGN - sizeof(int64_t)];
} phase_par_slot_i64_t;
_Static_assert(sizeof(phase_par_slot_i64_t) == 128, "phase_par_slot_i64_t must be 128B");

typedef struct {
    size_t total;
    size_t chunks;
    void *user_ctx;
    double (*chunk_fn)(void *ctx, size_t start, size_t end);
    phase_par_slot_f64_t *slots;
} phase_par_reduce_f64_ctx_t;

static void phase_par_reduce_f64_worker(void *raw_ctx, size_t chunk_id) {
    phase_par_reduce_f64_ctx_t *rc = (phase_par_reduce_f64_ctx_t *)raw_ctx;
    size_t base = rc->total / rc->chunks;
    size_t rem = rc->total % rc->chunks;
    size_t start = chunk_id * base + (chunk_id < rem ? chunk_id : rem);
    size_t end = start + base + (chunk_id < rem ? 1u : 0u);
    rc->slots[chunk_id].val = rc->chunk_fn(rc->user_ctx, start, end);
}

double phase_par_reduce_f64(
    size_t total,
    size_t num_chunks,
    double identity,
    void *ctx,
    double (*chunk_fn)(void *ctx, size_t start, size_t end),
    double (*combine_fn)(double a, double b)
) {
    if (total == 0u) {
        return identity;
    }
    if (chunk_fn == NULL || combine_fn == NULL) {
        phase_trap("phase_par_reduce_f64: NULL callback", __FILE__, __LINE__);
    }
    size_t chunks = num_chunks == 0u ? phase_par_default_chunks(total, 1024u) : num_chunks;
    if (chunks > total) {
        chunks = total;
    }
    if (chunks <= 1u) {
        return combine_fn(identity, chunk_fn(ctx, 0u, total));
    }

    _Alignas(PHASE_CACHELINE_ALIGN) phase_par_slot_f64_t stack_slots[PHASE_PAR_STACK_CHUNKS];
    phase_par_slot_f64_t *slots = stack_slots;
    int heap_alloc = 0;
    if (chunks > PHASE_PAR_STACK_CHUNKS) {
        slots = (phase_par_slot_f64_t *)phase_aligned_alloc(
            PHASE_CACHELINE_ALIGN, chunks * sizeof(phase_par_slot_f64_t)
        );
        if (slots == NULL) {
            phase_trap("phase_par_reduce_f64: OOM allocating slots", __FILE__, __LINE__);
        }
        heap_alloc = 1;
    }

    phase_par_reduce_f64_ctx_t rc;
    rc.total = total;
    rc.chunks = chunks;
    rc.user_ctx = ctx;
    rc.chunk_fn = chunk_fn;
    rc.slots = slots;

    phase_dispatch_apply(chunks, &rc, phase_par_reduce_f64_worker);

    double acc = identity;
    for (size_t c = 0u; c < chunks; ++c) {
        acc = combine_fn(acc, slots[c].val);
    }
    if (heap_alloc) {
        phase_aligned_free(slots);
    }
    return acc;
}

typedef struct {
    size_t total;
    size_t chunks;
    void *user_ctx;
    float (*chunk_fn)(void *ctx, size_t start, size_t end);
    phase_par_slot_f32_t *slots;
} phase_par_reduce_f32_ctx_t;

static void phase_par_reduce_f32_worker(void *raw_ctx, size_t chunk_id) {
    phase_par_reduce_f32_ctx_t *rc = (phase_par_reduce_f32_ctx_t *)raw_ctx;
    size_t base = rc->total / rc->chunks;
    size_t rem = rc->total % rc->chunks;
    size_t start = chunk_id * base + (chunk_id < rem ? chunk_id : rem);
    size_t end = start + base + (chunk_id < rem ? 1u : 0u);
    rc->slots[chunk_id].val = rc->chunk_fn(rc->user_ctx, start, end);
}

float phase_par_reduce_f32(
    size_t total,
    size_t num_chunks,
    float identity,
    void *ctx,
    float (*chunk_fn)(void *ctx, size_t start, size_t end),
    float (*combine_fn)(float a, float b)
) {
    if (total == 0u) {
        return identity;
    }
    if (chunk_fn == NULL || combine_fn == NULL) {
        phase_trap("phase_par_reduce_f32: NULL callback", __FILE__, __LINE__);
    }
    size_t chunks = num_chunks == 0u ? phase_par_default_chunks(total, 1024u) : num_chunks;
    if (chunks > total) {
        chunks = total;
    }
    if (chunks <= 1u) {
        return combine_fn(identity, chunk_fn(ctx, 0u, total));
    }

    _Alignas(PHASE_CACHELINE_ALIGN) phase_par_slot_f32_t stack_slots[PHASE_PAR_STACK_CHUNKS];
    phase_par_slot_f32_t *slots = stack_slots;
    int heap_alloc = 0;
    if (chunks > PHASE_PAR_STACK_CHUNKS) {
        slots = (phase_par_slot_f32_t *)phase_aligned_alloc(
            PHASE_CACHELINE_ALIGN, chunks * sizeof(phase_par_slot_f32_t)
        );
        if (slots == NULL) {
            phase_trap("phase_par_reduce_f32: OOM allocating slots", __FILE__, __LINE__);
        }
        heap_alloc = 1;
    }

    phase_par_reduce_f32_ctx_t rc;
    rc.total = total;
    rc.chunks = chunks;
    rc.user_ctx = ctx;
    rc.chunk_fn = chunk_fn;
    rc.slots = slots;

    phase_dispatch_apply(chunks, &rc, phase_par_reduce_f32_worker);

    float acc = identity;
    for (size_t c = 0u; c < chunks; ++c) {
        acc = combine_fn(acc, slots[c].val);
    }
    if (heap_alloc) {
        phase_aligned_free(slots);
    }
    return acc;
}

typedef struct {
    size_t total;
    size_t chunks;
    void *user_ctx;
    int64_t (*chunk_fn)(void *ctx, size_t start, size_t end);
    phase_par_slot_i64_t *slots;
} phase_par_reduce_i64_ctx_t;

static void phase_par_reduce_i64_worker(void *raw_ctx, size_t chunk_id) {
    phase_par_reduce_i64_ctx_t *rc = (phase_par_reduce_i64_ctx_t *)raw_ctx;
    size_t base = rc->total / rc->chunks;
    size_t rem = rc->total % rc->chunks;
    size_t start = chunk_id * base + (chunk_id < rem ? chunk_id : rem);
    size_t end = start + base + (chunk_id < rem ? 1u : 0u);
    rc->slots[chunk_id].val = rc->chunk_fn(rc->user_ctx, start, end);
}

int64_t phase_par_reduce_i64(
    size_t total,
    size_t num_chunks,
    int64_t identity,
    void *ctx,
    int64_t (*chunk_fn)(void *ctx, size_t start, size_t end),
    int64_t (*combine_fn)(int64_t a, int64_t b)
) {
    if (total == 0u) {
        return identity;
    }
    if (chunk_fn == NULL || combine_fn == NULL) {
        phase_trap("phase_par_reduce_i64: NULL callback", __FILE__, __LINE__);
    }
    size_t chunks = num_chunks == 0u ? phase_par_default_chunks(total, 1024u) : num_chunks;
    if (chunks > total) {
        chunks = total;
    }
    if (chunks <= 1u) {
        return combine_fn(identity, chunk_fn(ctx, 0u, total));
    }

    _Alignas(PHASE_CACHELINE_ALIGN) phase_par_slot_i64_t stack_slots[PHASE_PAR_STACK_CHUNKS];
    phase_par_slot_i64_t *slots = stack_slots;
    int heap_alloc = 0;
    if (chunks > PHASE_PAR_STACK_CHUNKS) {
        slots = (phase_par_slot_i64_t *)phase_aligned_alloc(
            PHASE_CACHELINE_ALIGN, chunks * sizeof(phase_par_slot_i64_t)
        );
        if (slots == NULL) {
            phase_trap("phase_par_reduce_i64: OOM allocating slots", __FILE__, __LINE__);
        }
        heap_alloc = 1;
    }

    phase_par_reduce_i64_ctx_t rc;
    rc.total = total;
    rc.chunks = chunks;
    rc.user_ctx = ctx;
    rc.chunk_fn = chunk_fn;
    rc.slots = slots;

    phase_dispatch_apply(chunks, &rc, phase_par_reduce_i64_worker);

    int64_t acc = identity;
    for (size_t c = 0u; c < chunks; ++c) {
        acc = combine_fn(acc, slots[c].val);
    }
    if (heap_alloc) {
        phase_aligned_free(slots);
    }
    return acc;
}
