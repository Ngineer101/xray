#if defined(__linux__)
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#elif defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif

#include "xray_sys.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <sys/sysctl.h>
#endif

static int g_failures = 0;

#define CHECK(cond, fmt, ...)                                                      \
    do {                                                                           \
        if (!(cond)) {                                                             \
            fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__,         \
                    ##__VA_ARGS__);                                                \
            g_failures++;                                                          \
        }                                                                          \
    } while (0)

typedef int64_t (*ProbeFillFn)(uint8_t *buf, size_t cap);

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static char *read_dynamic(ProbeFillFn fn, size_t start_cap, int64_t *out_len) {
    size_t cap = start_cap;
    while (cap <= 16ULL * 1024ULL * 1024ULL) {
        uint8_t *buf = (uint8_t *)malloc(cap + 1);
        if (!buf) {
            *out_len = -1;
            return NULL;
        }
        int64_t n = fn(buf, cap);
        if (n == XRAY_SYS_OVERFLOW) {
            free(buf);
            cap *= 2;
            continue;
        }
        if (n < 0) {
            free(buf);
            *out_len = n;
            return NULL;
        }
        buf[n] = '\0';
        *out_len = n;
        return (char *)buf;
    }
    *out_len = XRAY_SYS_OVERFLOW;
    return NULL;
}

typedef struct {
    bool found;
    int pid;
    uint64_t mem_bytes;
    uint64_t cpu_ticks;
    char user[64];
    char name[128];
} ParsedProc;

static size_t parse_procs_and_find(const char *text, int target_pid, ParsedProc *out_target,
                                   size_t *out_bad_rows) {
    memset(out_target, 0, sizeof(*out_target));
    size_t rows = 0;
    size_t bad = 0;
    const char *p = text;
    while (p && *p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len > 0) {
            char line[1024];
            size_t copy = len < sizeof(line) - 1 ? len : sizeof(line) - 1;
            memcpy(line, p, copy);
            line[copy] = '\0';

            char *cols[10];
            int ncols = 0;
            char *cur = line;
            while (ncols < 10) {
                cols[ncols++] = cur;
                char *tab = strchr(cur, '\t');
                if (!tab) break;
                *tab = '\0';
                cur = tab + 1;
            }
            if (ncols < 9) {
                bad++;
            } else {
                int pid = atoi(cols[0]);
                uint64_t mem = strtoull(cols[3], NULL, 10);
                uint64_t cpu = strtoull(cols[4], NULL, 10);
                if (pid <= 0 || cols[6][0] == '\0' || cols[7][0] == '\0') {
                    bad++;
                } else {
                    rows++;
                    if (pid == target_pid) {
                        out_target->found = true;
                        out_target->pid = pid;
                        out_target->mem_bytes = mem;
                        out_target->cpu_ticks = cpu;
                        snprintf(out_target->user, sizeof(out_target->user), "%s", cols[6]);
                        snprintf(out_target->name, sizeof(out_target->name), "%s", cols[7]);
                    }
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    if (out_bad_rows) *out_bad_rows = bad;
    return rows;
}

static size_t count_ps_procs(void) {
    FILE *fp = popen("ps -A -o pid=", "r");
    if (!fp) return 0;
    size_t count = 0;
    char buf[128];
    while (fgets(buf, sizeof(buf), fp)) {
        char *s = buf;
        while (*s == ' ' || *s == '\t') s++;
        if (!isdigit((unsigned char)*s)) continue;
        long pid = strtol(s, NULL, 10);
        if (pid > 0) count++;
    }
    pclose(fp);
    return count;
}

static void test_overflow_signaling(void) {
    printf("[test] overflow signaling...\n");
    uint8_t tiny[32];
    int64_t n_procs = xray_sys_procs(tiny, sizeof(tiny));
    CHECK(n_procs == XRAY_SYS_OVERFLOW,
          "xray_sys_procs(32B) expected XRAY_SYS_OVERFLOW (-2), got %lld", (long long)n_procs);

    uint8_t tiny_small[4];
    int64_t n_cores = xray_sys_cores(tiny_small, sizeof(tiny_small));
    CHECK(n_cores == XRAY_SYS_OVERFLOW,
          "xray_sys_cores(4B) expected XRAY_SYS_OVERFLOW (-2), got %lld", (long long)n_cores);

    int64_t n_disks = xray_sys_disks(tiny_small, sizeof(tiny_small));
    CHECK(n_disks == XRAY_SYS_OVERFLOW,
          "xray_sys_disks(4B) expected XRAY_SYS_OVERFLOW (-2), got %lld", (long long)n_disks);
}

static void test_procs_against_ps(void) {
    printf("[test] process completeness vs ps...\n");
    XraySystemHeader hdr;
    uint8_t meta[512];
    int64_t meta_n = xray_sys_header(&hdr, meta, sizeof(meta));
    CHECK(meta_n > 0, "xray_sys_header returned %lld", (long long)meta_n);

    size_t ps_count = count_ps_procs();
    int64_t procs_len = 0;
    /* Start deliberately small (64B) to exercise dynamic retry on real data. */
    char *procs_text = read_dynamic(xray_sys_procs, 64, &procs_len);
    CHECK(procs_text != NULL && procs_len > 0, "read_dynamic(xray_sys_procs) failed (%lld)",
          (long long)procs_len);
    if (!procs_text) return;

    ParsedProc self;
    size_t bad_rows = 0;
    size_t enumerated = parse_procs_and_find(procs_text, (int)getpid(), &self, &bad_rows);
    free(procs_text);

    printf("       ps=%zu, hdr.proc_total_count=%u, xray_sys_procs=%zu, self_mem=%.1f MB\n",
           ps_count, hdr.proc_total_count, enumerated,
           (double)self.mem_bytes / (1024.0 * 1024.0));

    CHECK(bad_rows == 0, "found %zu malformed process rows", bad_rows);
    CHECK(self.found, "current PID %d missing from xray_sys_procs", (int)getpid());
    CHECK(self.mem_bytes > 0, "current PID reported 0 bytes of memory");

    if (ps_count > 0) {
        size_t min_expected = (ps_count * 7) / 10;
        size_t max_expected = (ps_count * 14) / 10 + 15;
        CHECK(hdr.proc_total_count >= min_expected && hdr.proc_total_count <= max_expected,
              "hdr.proc_total_count=%u out of range for ps=%zu (expected %zu..%zu)",
              hdr.proc_total_count, ps_count, min_expected, max_expected);
        CHECK(enumerated >= min_expected,
              "xray_sys_procs returned only %zu processes vs ps=%zu (expected >= %zu)",
              enumerated, ps_count, min_expected);
    }
}

static void test_cpu_calibration(void) {
    printf("[test] known-load CPU calibration (~350ms spin)...\n");
    XraySystemHeader hdr;
    uint8_t meta[512];
    xray_sys_header(&hdr, meta, sizeof(meta));
    CHECK(hdr.clk_tck > 0, "hdr.clk_tck must be > 0");

    int my_pid = (int)getpid();
    int64_t len0 = 0;
    char *txt0 = read_dynamic(xray_sys_procs, 262144, &len0);
    CHECK(txt0 != NULL, "initial proc read failed");
    if (!txt0) return;
    ParsedProc p0;
    parse_procs_and_find(txt0, my_pid, &p0, NULL);
    free(txt0);
    CHECK(p0.found, "self PID not found before CPU burn");

    uint64_t t0 = monotonic_ns();
    volatile uint64_t acc = 0x123456789abcdef0ULL;
    while (monotonic_ns() - t0 < 350000000ULL) {
        for (int i = 0; i < 10000; i++) {
            acc = (acc * 6364136223846793005ULL) + 1442695040888963407ULL;
        }
    }
    uint64_t t1 = monotonic_ns();
    (void)acc;

    int64_t len1 = 0;
    char *txt1 = read_dynamic(xray_sys_procs, 262144, &len1);
    CHECK(txt1 != NULL, "post-burn proc read failed");
    if (!txt1) return;
    ParsedProc p1;
    parse_procs_and_find(txt1, my_pid, &p1, NULL);
    free(txt1);
    CHECK(p1.found, "self PID not found after CPU burn");

    double dt_secs = (double)(t1 - t0) / 1e9;
    uint64_t dticks = (p1.cpu_ticks >= p0.cpu_ticks) ? (p1.cpu_ticks - p0.cpu_ticks) : 0;
    double cpu_secs = (double)dticks / (double)hdr.clk_tck;
    double cpu_pct = (dt_secs > 0.0) ? ((cpu_secs / dt_secs) * 100.0) : 0.0;

    printf("       dt=%.3fs, dticks=%llu, clk_tck=%llu -> measured CPU=%.1f%%\n",
           dt_secs, (unsigned long long)dticks, (unsigned long long)hdr.clk_tck, cpu_pct);

    /* A single-threaded busy loop should measure near 100%.
       The old Apple Silicon mach_timebase_info bug produced ~2.4%. */
    CHECK(cpu_pct >= 40.0 && cpu_pct <= 160.0,
          "single-thread CPU burn measured %.1f%% (expected 40%%..160%%; unit/timebase bug?)",
          cpu_pct);
}

static void test_memory_calibration(void) {
    printf("[test] known-allocation memory calibration (+64 MiB)...\n");
    int my_pid = (int)getpid();
    int64_t len0 = 0;
    char *txt0 = read_dynamic(xray_sys_procs, 262144, &len0);
    CHECK(txt0 != NULL, "initial proc read failed");
    if (!txt0) return;
    ParsedProc p0;
    parse_procs_and_find(txt0, my_pid, &p0, NULL);
    free(txt0);
    CHECK(p0.found, "self PID not found before malloc");

    const size_t alloc_sz = 64ULL * 1024ULL * 1024ULL;
    uint64_t *buf = (uint64_t *)malloc(alloc_sz);
    CHECK(buf != NULL, "malloc(64 MiB) failed");
    if (!buf) return;

    /* Fill with incompressible pseudorandom data so pages are genuinely resident/dirty. */
    uint64_t x = 0x9e3779b97f4a7c15ULL;
    size_t words = alloc_sz / sizeof(uint64_t);
    for (size_t i = 0; i < words; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        buf[i] = x;
    }

    int64_t len1 = 0;
    char *txt1 = read_dynamic(xray_sys_procs, 262144, &len1);
    CHECK(txt1 != NULL, "post-malloc proc read failed");

    /* Prevent dead-store elimination of buf before measurement completes. */
    volatile uint64_t sink = buf[0] ^ buf[words - 1];
    (void)sink;
    free(buf);

    if (!txt1) return;
    ParsedProc p1;
    parse_procs_and_find(txt1, my_pid, &p1, NULL);
    free(txt1);
    CHECK(p1.found, "self PID not found after malloc");

    uint64_t delta = (p1.mem_bytes > p0.mem_bytes) ? (p1.mem_bytes - p0.mem_bytes) : 0;
    printf("       before=%.1f MB, after=%.1f MB, delta=+%.1f MB\n",
           (double)p0.mem_bytes / (1024.0 * 1024.0),
           (double)p1.mem_bytes / (1024.0 * 1024.0),
           (double)delta / (1024.0 * 1024.0));

    CHECK(p1.mem_bytes >= alloc_sz,
          "measured memory %.1f MB < 64.0 MB after allocating 64 MiB",
          (double)p1.mem_bytes / (1024.0 * 1024.0));
    CHECK(delta >= 48ULL * 1024ULL * 1024ULL,
          "memory delta +%.1f MB < +48.0 MB after touching 64 MiB",
          (double)delta / (1024.0 * 1024.0));
}

static void test_header_and_cores_ground_truth(void) {
    printf("[test] header memory & CPU cores ground truth...\n");
    XraySystemHeader hdr;
    uint8_t meta[512];
    int64_t meta_n = xray_sys_header(&hdr, meta, sizeof(meta));
    CHECK(meta_n > 0, "xray_sys_header failed");

    CHECK(hdr.cpu_count >= 1, "cpu_count=%u", hdr.cpu_count);
    CHECK(hdr.mem_total_bytes > 0, "mem_total_bytes=0");
    CHECK(hdr.mem_used_bytes > 0 && hdr.mem_used_bytes <= hdr.mem_total_bytes,
          "mem_used_bytes=%llu outside (0, %llu]",
          (unsigned long long)hdr.mem_used_bytes,
          (unsigned long long)hdr.mem_total_bytes);
    CHECK(hdr.mem_available_bytes <= hdr.mem_total_bytes,
          "mem_available_bytes=%llu > mem_total_bytes=%llu",
          (unsigned long long)hdr.mem_available_bytes,
          (unsigned long long)hdr.mem_total_bytes);

#if defined(__linux__)
    FILE *f = fopen("/proc/meminfo", "r");
    CHECK(f != NULL, "failed to open /proc/meminfo");
    if (f) {
        unsigned long long kb = 0;
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            if (sscanf(line, "MemTotal: %llu kB", &kb) == 1) break;
        }
        fclose(f);
        CHECK(hdr.mem_total_bytes == (uint64_t)kb * 1024ULL,
              "hdr.mem_total_bytes=%llu != /proc/meminfo=%llu",
              (unsigned long long)hdr.mem_total_bytes, (unsigned long long)kb * 1024ULL);
    }
#elif defined(__APPLE__)
    uint64_t memsize = 0;
    size_t sz = sizeof(memsize);
    CHECK(sysctlbyname("hw.memsize", &memsize, &sz, NULL, 0) == 0, "sysctl hw.memsize failed");
    CHECK(hdr.mem_total_bytes == memsize,
          "hdr.mem_total_bytes=%llu != hw.memsize=%llu",
          (unsigned long long)hdr.mem_total_bytes, (unsigned long long)memsize);
#endif

    int64_t core_len = 0;
    char *cores_txt = read_dynamic(xray_sys_cores, 64, &core_len);
    CHECK(cores_txt != NULL && core_len > 0, "xray_sys_cores failed");
    if (cores_txt) {
        uint32_t lines = 0;
        for (const char *p = cores_txt; *p; p++) {
            if (*p == '\n') lines++;
        }
        CHECK(lines == hdr.cpu_count,
              "xray_sys_cores returned %u rows != cpu_count=%u", lines, hdr.cpu_count);
        free(cores_txt);
    }
}

static void test_disks_and_nets(void) {
    printf("[test] disks & 64-bit network interfaces...\n");
    int64_t disk_len = 0;
    char *disk_txt = read_dynamic(xray_sys_disks, 64, &disk_len);
    CHECK(disk_txt != NULL && disk_len > 0, "xray_sys_disks returned empty");
    if (disk_txt) {
        bool saw_root = false;
        bool saw_dup_data = false;
        uint64_t root_total = 0;
        const char *p = disk_txt;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            if (len > 0) {
                char line[512];
                size_t copy = len < sizeof(line) - 1 ? len : sizeof(line) - 1;
                memcpy(line, p, copy);
                line[copy] = '\0';
                char *cols[12];
                int nc = 0;
                char *cur = line;
                while (nc < 12) {
                    cols[nc++] = cur;
                    char *tab = strchr(cur, '\t');
                    if (!tab) break;
                    *tab = '\0';
                    cur = tab + 1;
                }
                CHECK(nc >= 9, "disk row has fewer than 9 columns (%d)", nc);
                if (nc >= 9) {
                    uint64_t tot = strtoull(cols[3], NULL, 10);
                    uint64_t used = strtoull(cols[4], NULL, 10);
                    uint64_t avail = strtoull(cols[5], NULL, 10);
                    int is_sys = atoi(cols[7]);
                    int is_ro = atoi(cols[8]);
                    CHECK(tot > 0 && used <= tot && avail <= tot,
                          "invalid disk sizes for %s: tot=%llu used=%llu avail=%llu",
                          cols[0], (unsigned long long)tot,
                          (unsigned long long)used, (unsigned long long)avail);
                    CHECK(cols[6][0] != '\0', "disk %s missing friendly label", cols[0]);
                    if (strcmp(cols[0], "/") == 0) {
                        saw_root = true;
                        root_total = tot;
                        CHECK(is_sys == 0 && is_ro == 0,
                              "root volume / must not be flagged system=%d readonly=%d", is_sys, is_ro);
                    }
                    if (strcmp(cols[0], "/System/Volumes/Data") == 0) {
                        saw_dup_data = true;
                    }
                }
            }
            if (!nl) break;
            p = nl + 1;
        }
        free(disk_txt);
        CHECK(!saw_dup_data, "duplicate APFS mount /System/Volumes/Data should be skipped");
        if (saw_root) {
            struct statvfs sv;
            if (statvfs("/", &sv) == 0 && sv.f_blocks > 0) {
                uint64_t fr = sv.f_frsize ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
                uint64_t os_tot = (uint64_t)sv.f_blocks * fr;
                uint64_t diff = (root_total > os_tot) ? (root_total - os_tot) : (os_tot - root_total);
                CHECK(diff <= os_tot / 100 + 4096,
                      "root total %llu differs from statvfs %llu",
                      (unsigned long long)root_total, (unsigned long long)os_tot);
            }
        }
    }

    int64_t net_len = 0;
    char *net_txt = read_dynamic(xray_sys_nets, 64, &net_len);
    CHECK(net_txt != NULL && net_len >= 0, "xray_sys_nets failed");
    if (net_txt) {
        size_t iface_cnt = 0;
        const char *p = net_txt;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            if (len > 0) {
                char line[256];
                size_t copy = len < sizeof(line) - 1 ? len : sizeof(line) - 1;
                memcpy(line, p, copy);
                line[copy] = '\0';
                char *cols[10];
                int nc = 0;
                char *cur = line;
                while (nc < 10) {
                    cols[nc++] = cur;
                    char *tab = strchr(cur, '\t');
                    if (!tab) break;
                    *tab = '\0';
                    cur = tab + 1;
                }
                CHECK(nc >= 7, "net row has fewer than 7 columns (%d)", nc);
                if (nc >= 7) {
                    CHECK(strcmp(cols[0], "lo") != 0 && strcmp(cols[0], "lo0") != 0,
                          "loopback interface %s should be excluded", cols[0]);
                    CHECK(cols[4][0] != '\0', "net %s missing friendly label", cols[0]);
                    CHECK(cols[5][0] != '\0', "net %s missing kind", cols[0]);
                    iface_cnt++;
                }
            }
            if (!nl) break;
            p = nl + 1;
        }
        printf("       network interfaces reported: %zu\n", iface_cnt);
#if defined(__APPLE__)
        CHECK(iface_cnt >= 1, "expected at least 1 non-loopback interface on macOS");
#endif
        free(net_txt);
    }
}

static void test_kill_guards(void) {
    printf("[test] kill & signal safety guards...\n");
    CHECK(xray_sys_kill(0) == EINVAL, "kill(0) must return EINVAL");
    CHECK(xray_sys_kill(1) == EINVAL, "kill(1) must return EINVAL");
    CHECK(xray_sys_kill(-1) == EINVAL, "kill(-1) must return EINVAL");
    CHECK(xray_sys_kill((int32_t)getpid()) == EPERM, "kill(self) must return EPERM");
    CHECK(xray_sys_signal(1, XRAY_SIG_TERM) == EINVAL, "signal(1, TERM) must return EINVAL");
    CHECK(xray_sys_signal(1, XRAY_SIG_STOP) == EINVAL, "signal(1, STOP) must return EINVAL");
    CHECK(xray_sys_signal((int32_t)getpid(), XRAY_SIG_TERM) == EPERM, "signal(self, TERM) must return EPERM");
    CHECK(xray_sys_signal((int32_t)getpid(), XRAY_SIG_STOP) == EPERM, "signal(self, STOP) must return EPERM");
    CHECK(xray_sys_signal(999999, 99) == EINVAL, "signal(..., invalid kind) must return EINVAL");
    CHECK(xray_sys_notify((const uint8_t *)"", 0, (const uint8_t *)"body", 4) == EINVAL,
          "notify with empty title must return EINVAL");
    CHECK(xray_sys_open_url((const uint8_t *)"https://example.com", 19) == EINVAL,
          "open_url must reject non-localhost URLs");
    CHECK(xray_sys_open_url((const uint8_t *)"file:///etc/passwd", 18) == EINVAL,
          "open_url must reject file:// URLs");
    CHECK(xray_sys_open_url((const uint8_t *)"http://localhost:3000;id", 24) == EINVAL,
          "open_url must reject shell metacharacters");
}

/* Copies the tab-separated row whose first column is `first` into `out`; false if absent. */
static bool find_row(const char *text, const char *first, char *out, size_t out_cap) {
    size_t flen = strlen(first);
    const char *line = text;
    while (line && *line) {
        const char *nl = strchr(line, '\n');
        size_t len = nl ? (size_t)(nl - line) : strlen(line);
        if (len > flen && strncmp(line, first, flen) == 0 && line[flen] == '\t') {
            if (len >= out_cap) len = out_cap - 1;
            memcpy(out, line, len);
            out[len] = '\0';
            return true;
        }
        line = nl ? nl + 1 : NULL;
    }
    return false;
}

/* Splits `row` in place on tabs, keeping empty columns; returns the column count. */
static size_t split_tabs(char *row, char **cols, size_t max_cols) {
    size_t n = 0;
    char *p = row;
    while (n < max_cols) {
        cols[n++] = p;
        char *tab = strchr(p, '\t');
        if (!tab) break;
        *tab = '\0';
        p = tab + 1;
    }
    return n;
}

/* True when every non-empty line of `text` has at least `min_cols` and at most `max_cols` columns. */
static bool rows_have_cols(const char *text, size_t min_cols, size_t max_cols) {
    const char *line = text;
    while (line && *line) {
        const char *nl = strchr(line, '\n');
        size_t len = nl ? (size_t)(nl - line) : strlen(line);
        if (len > 0) {
            size_t cols = 1;
            for (size_t i = 0; i < len; i++) {
                if (line[i] == '\t') cols++;
            }
            if (cols < min_cols || cols > max_cols) return false;
        }
        line = nl ? nl + 1 : NULL;
    }
    return true;
}

static volatile int g_threads_stop = 0;

static void *idle_thread(void *arg) {
    (void)arg;
    while (!g_threads_stop) usleep(2000);
    return NULL;
}

/* Thread count the probe reports for this process, or -1 when its row is missing or malformed. */
static long probe_own_threads(char *age_out, size_t age_cap, char *io_known_out, size_t io_cap) {
    int64_t len = 0;
    char *text = read_dynamic(xray_sys_procs, 64 * 1024, &len);
    if (!text) return -1;
    char pid_str[32];
    snprintf(pid_str, sizeof(pid_str), "%d", (int)getpid());
    char row[8192];
    long threads = -1;
    if (find_row(text, pid_str, row, sizeof(row))) {
        char *cols[24];
        size_t n = split_tabs(row, cols, 24);
        CHECK(n == 17, "process row should have 17 columns, got %zu", n);
        if (n == 17) {
            threads = strtol(cols[10], NULL, 10);
            snprintf(age_out, age_cap, "%s", cols[11]);
            snprintf(io_known_out, io_cap, "%s", cols[15]);
        }
    }
    free(text);
    return threads;
}

static void test_process_detail_columns(void) {
    printf("[test] per-process threads, age and disk I/O columns...\n");
    char age_str[32] = "";
    char io_known[8] = "";
    /* The OS may run helper threads of its own (macOS dispatch workers), so compare against a
     * baseline taken before starting ours rather than assuming the process began with one. */
    long before = probe_own_threads(age_str, sizeof(age_str), io_known, sizeof(io_known));
    CHECK(before >= 1, "own PID missing from xray_sys_procs or reports no threads (%ld)", before);

    enum { EXTRA_THREADS = 3 };
    pthread_t tids[EXTRA_THREADS];
    int started = 0;
    for (int i = 0; i < EXTRA_THREADS; i++) {
        if (pthread_create(&tids[i], NULL, idle_thread, NULL) == 0) started++;
    }

    long after = probe_own_threads(age_str, sizeof(age_str), io_known, sizeof(io_known));
    long age = strtol(age_str, NULL, 10);
    printf("       threads before=%ld, after starting %d=%ld, age=%lds, io_known=%s\n",
           before, started, after, age, io_known);
    if (before >= 1 && after >= 1) {
        CHECK(after >= before + started, "started %d threads but the count went %ld -> %ld", started, before, after);
        CHECK(after <= before + started + 8, "thread count jumped implausibly: %ld -> %ld", before, after);
#if defined(__linux__)
        CHECK(after == before + started, "expected exactly %ld threads, probe says %ld", before + started, after);
#endif
        CHECK(age >= 0 && age < 3600, "a test that just started cannot be %lds old", age);
        CHECK(strcmp(io_known, "1") == 0, "a process can always read its own I/O counters");
    }

    g_threads_stop = 1;
    for (int i = 0; i < started; i++) pthread_join(tids[i], NULL);
}

static void test_vitals_drives_sensors(void) {
    printf("[test] vitals, drives and sensors are well formed...\n");
    uint8_t tiny[4];
    CHECK(xray_sys_vitals(tiny, sizeof(tiny)) == XRAY_SYS_OVERFLOW, "xray_sys_vitals(4B) must signal overflow");

    int64_t len = 0;
    char *vitals = read_dynamic(xray_sys_vitals, 256, &len);
    CHECK(vitals != NULL, "xray_sys_vitals failed (%lld)", (long long)len);
    if (vitals) {
        CHECK(rows_have_cols(vitals, 2, 2), "every vitals line must be key<TAB>value");
        char row[512];
        CHECK(find_row(vitals, "sys_kernel", row, sizeof(row)), "vitals must name the kernel");
        CHECK(find_row(vitals, "sys_arch", row, sizeof(row)), "vitals must name the architecture");
        CHECK(find_row(vitals, "mem_apps", row, sizeof(row)), "vitals must break memory down");
        CHECK(find_row(vitals, "mem_free", row, sizeof(row)), "vitals must report free memory");
        if (find_row(vitals, "cpu_phys_cores", row, sizeof(row))) {
            long cores = strtol(row + strlen("cpu_phys_cores") + 1, NULL, 10);
            long logical = sysconf(_SC_NPROCESSORS_CONF);
            printf("       physical cores=%ld, logical=%ld\n", cores, logical);
            CHECK(cores >= 1 && cores <= logical, "physical cores %ld outside 1..%ld", cores, logical);
        }
        free(vitals);
    }

    char *drives = read_dynamic(xray_sys_drives, 256, &len);
    CHECK(drives != NULL, "xray_sys_drives failed (%lld)", (long long)len);
    if (drives) {
        CHECK(rows_have_cols(drives, 14, 14), "every drive row must have 14 columns");
        free(drives);
    }

    char *sensors = read_dynamic(xray_sys_sensors, 256, &len);
    CHECK(sensors != NULL, "xray_sys_sensors failed (%lld)", (long long)len);
    if (sensors) {
        CHECK(rows_have_cols(sensors, 3, 4), "every sensor row must have 3 or 4 columns");
        free(sensors);
    }
}

/* Opens a listening TCP socket on `addr`; returns the fd and its port, or -1 where not allowed. */
static int open_listener(uint32_t addr, int *out_port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(addr);
    socklen_t slen = sizeof(sa);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 1) != 0 ||
        getsockname(fd, (struct sockaddr *)&sa, &slen) != 0) {
        close(fd);
        return -1;
    }
    *out_port = (int)ntohs(sa.sin_port);
    return fd;
}

static void test_listening_ports(void) {
    printf("[test] listening ports are attributed to their owner...\n");
    int local_port = 0;
    int any_port = 0;
    int local_fd = open_listener(INADDR_LOOPBACK, &local_port);
    int any_fd = open_listener(INADDR_ANY, &any_port);
    if (local_fd < 0 || any_fd < 0) {
        printf("       skipped: this environment does not allow listening sockets\n");
        if (local_fd >= 0) close(local_fd);
        if (any_fd >= 0) close(any_fd);
        return;
    }

    int64_t len = 0;
    char *text = read_dynamic(xray_sys_ports, 256, &len);
    CHECK(text != NULL, "xray_sys_ports failed (%lld)", (long long)len);
    if (text) {
        CHECK(rows_have_cols(text, 3, 3), "every port row must be port, scope, pid");
        char want[64];
        char row[256];
        char *cols[4];

        snprintf(want, sizeof(want), "%d", local_port);
        bool found = find_row(text, want, row, sizeof(row));
        CHECK(found, "loopback listener on port %d not reported", local_port);
        if (found && split_tabs(row, cols, 4) == 3) {
            CHECK(strcmp(cols[1], "l") == 0, "127.0.0.1:%d should be scope 'l', got '%s'", local_port, cols[1]);
            CHECK(atoi(cols[2]) == (int)getpid(), "port %d owner should be %d, got %s", local_port, (int)getpid(), cols[2]);
        }

        snprintf(want, sizeof(want), "%d", any_port);
        found = find_row(text, want, row, sizeof(row));
        CHECK(found, "wildcard listener on port %d not reported", any_port);
        if (found && split_tabs(row, cols, 4) == 3) {
            CHECK(strcmp(cols[1], "*") == 0, "0.0.0.0:%d should be scope '*', got '%s'", any_port, cols[1]);
            CHECK(atoi(cols[2]) == (int)getpid(), "port %d owner should be %d, got %s", any_port, (int)getpid(), cols[2]);
        }
        printf("       loopback :%d and wildcard :%d both attributed to PID %d\n", local_port, any_port, (int)getpid());
        free(text);
    }
    close(local_fd);
    close(any_fd);
}

static void test_proc_detail(void) {
    printf("[test] on-demand process inspector detail...\n");
    int listen_port = 0;
    int listen_fd = open_listener(INADDR_LOOPBACK, &listen_port);

    size_t cap = 16384;
    uint8_t *buf = (uint8_t *)malloc(cap + 1);
    CHECK(buf != NULL, "malloc failed");
    if (buf) {
        int64_t n = xray_sys_proc_detail((int32_t)getpid(), buf, cap);
        CHECK(n > 0, "xray_sys_proc_detail(self) returned %lld", (long long)n);
        if (n > 0) {
            buf[n] = '\0';
            char row[1024];
            CHECK(find_row((const char *)buf, "exe", row, sizeof(row)), "proc_detail missing exe");
            CHECK(find_row((const char *)buf, "cwd", row, sizeof(row)), "proc_detail missing cwd");
            CHECK(find_row((const char *)buf, "open_fds", row, sizeof(row)), "proc_detail missing open_fds");
            if (listen_fd >= 0 && listen_port > 0) {
                char port_needle[32];
                snprintf(port_needle, sizeof(port_needle), ":%d\t", listen_port);
                CHECK(strstr((const char *)buf, port_needle) != NULL,
                      "proc_detail missing live listening socket :%d", listen_port);
            }
        }
        /* Tiny buffer must signal overflow on a valid process. */
        uint8_t tiny[4];
        CHECK(xray_sys_proc_detail((int32_t)getpid(), tiny, sizeof(tiny)) == XRAY_SYS_OVERFLOW,
              "xray_sys_proc_detail(4B) must return XRAY_SYS_OVERFLOW");
        CHECK(xray_sys_proc_detail(0, buf, cap) == 0, "xray_sys_proc_detail(0) must return 0");
        free(buf);
    }
    if (listen_fd >= 0) close(listen_fd);
}

static void write_dummy_file(const char *path, size_t bytes) {
    FILE *f = fopen(path, "wb");
    CHECK(f != NULL, "failed to create test file %s", path);
    if (!f) return;
    uint8_t chunk[4096];
    memset(chunk, 0xA5, sizeof(chunk));
    size_t left = bytes;
    while (left > 0) {
        size_t n = left < sizeof(chunk) ? left : sizeof(chunk);
        fwrite(chunk, 1, n, f);
        left -= n;
    }
    fclose(f);
}

static char *scan_list_dynamic(const char *dir, XrayScanStatus *st_out, int64_t *len_out) {
    size_t cap = 64; /* start small to exercise overflow retry */
    while (cap <= 4ULL * 1024ULL * 1024ULL) {
        uint8_t *buf = (uint8_t *)malloc(cap + 1);
        if (!buf) {
            *len_out = -1;
            return NULL;
        }
        int64_t n = xray_sys_scan_list((const uint8_t *)dir, strlen(dir), st_out, buf, cap);
        if (n == XRAY_SYS_OVERFLOW) {
            free(buf);
            cap *= 2;
            continue;
        }
        if (n < 0) {
            free(buf);
            *len_out = n;
            return NULL;
        }
        buf[n] = '\0';
        *len_out = n;
        return (char *)buf;
    }
    *len_out = XRAY_SYS_OVERFLOW;
    return NULL;
}

static void test_disk_scan_and_delete(void) {
    printf("[test] disk usage scanner, hidden files, trash & permanent delete...\n");

    const char *base_tmp = getenv("TMPDIR");
    if (!base_tmp || base_tmp[0] != '/') base_tmp = "/tmp";
    char clean_tmp[384];
    snprintf(clean_tmp, sizeof(clean_tmp), "%s", base_tmp);
    size_t ct_len = strlen(clean_tmp);
    while (ct_len > 1 && clean_tmp[ct_len - 1] == '/') clean_tmp[--ct_len] = '\0';

    char root_tpl[512];
    snprintf(root_tpl, sizeof(root_tpl), "%s/xray-disk-test-XXXXXX", clean_tmp);
    char *root = mkdtemp(root_tpl);
    CHECK(root != NULL, "mkdtemp failed in %s", base_tmp);
    if (!root) return;

    char p_big[768], p_hard[768], p_sym[768], p_sub[768], p_subfile[768];
    char p_hdir[768], p_hfile[768], p_dot[768], p_esc[768], p_rodir[768], p_rofile[768];
    char p_unrd[768], p_fakehome[768];
    snprintf(p_big, sizeof(p_big), "%s/big.bin", root);
    snprintf(p_hard, sizeof(p_hard), "%s/big_hardlink.bin", root);
    snprintf(p_sym, sizeof(p_sym), "%s/big_symlink.bin", root);
    snprintf(p_sub, sizeof(p_sub), "%s/sub", root);
    snprintf(p_subfile, sizeof(p_subfile), "%s/sub/med.bin", root);
    snprintf(p_hdir, sizeof(p_hdir), "%s/.hidden_cache", root);
    snprintf(p_hfile, sizeof(p_hfile), "%s/.hidden_cache/.blob", root);
    snprintf(p_dot, sizeof(p_dot), "%s/.dotfile", root);
    snprintf(p_esc, sizeof(p_esc), "%s/100%% ready.txt", root);
    snprintf(p_rodir, sizeof(p_rodir), "%s/readonly_mod", root);
    snprintf(p_rofile, sizeof(p_rofile), "%s/readonly_mod/item.dat", root);
    snprintf(p_unrd, sizeof(p_unrd), "%s/locked_dir", root);
    snprintf(p_fakehome, sizeof(p_fakehome), "%s/fake_home", root);

    CHECK(mkdir(p_sub, 0700) == 0, "mkdir sub failed");
    CHECK(mkdir(p_hdir, 0700) == 0, "mkdir .hidden_cache failed");
    CHECK(mkdir(p_rodir, 0700) == 0, "mkdir readonly_mod failed");
    CHECK(mkdir(p_unrd, 0700) == 0, "mkdir locked_dir failed");
    CHECK(mkdir(p_fakehome, 0700) == 0, "mkdir fake_home failed");

    write_dummy_file(p_big, 128 * 1024);
    CHECK(link(p_big, p_hard) == 0, "hardlink creation failed");
    CHECK(symlink(p_big, p_sym) == 0, "symlink creation failed");
    write_dummy_file(p_subfile, 64 * 1024);
    write_dummy_file(p_hfile, 32 * 1024);
    write_dummy_file(p_dot, 8 * 1024);
    write_dummy_file(p_esc, 4 * 1024);
    write_dummy_file(p_rofile, 16 * 1024);
    CHECK(chmod(p_rodir, 0555) == 0, "chmod 0555 failed");

    bool test_unreadable = (geteuid() != 0);
    if (test_unreadable) {
        CHECK(chmod(p_unrd, 0000) == 0, "chmod 0000 failed");
    }

    const char *old_cache = getenv("XDG_CACHE_HOME");
    char saved_cache[PATH_MAX] = "";
    if (old_cache) snprintf(saved_cache, sizeof(saved_cache), "%s", old_cache);
    char p_cache[768];
    snprintf(p_cache, sizeof(p_cache), "%s/cache_home", root);
    CHECK(mkdir(p_cache, 0700) == 0, "mkdir cache_home failed");
#if defined(__linux__)
    setenv("XDG_CACHE_HOME", p_cache, 1);
#endif

    uint64_t sid = xray_sys_scan_start((const uint8_t *)root, strlen(root), 0);
    CHECK(sid > 0, "xray_sys_scan_start failed");

    XrayScanStatus st;
    memset(&st, 0, sizeof(st));
    for (int tries = 0; tries < 200; tries++) {
        uint8_t tiny[8];
        (void)xray_sys_scan_list((const uint8_t *)root, strlen(root), &st, tiny, sizeof(tiny));
        if (st.state == XRAY_SCAN_DONE) break;
        usleep(5000);
    }
    CHECK(st.state == XRAY_SCAN_DONE, "scan did not finish in time (state=%u)", st.state);
    CHECK(st.scan_id == sid, "scan_id mismatch");

    /* Re-opening the same disk without force_rescan must reuse the in-memory cached scan instantly. */
    uint64_t sid_cached = xray_sys_scan_start((const uint8_t *)root, strlen(root), 0);
    CHECK(sid_cached == sid, "expected cached scan_id %llu, got %llu",
          (unsigned long long)sid, (unsigned long long)sid_cached);
    /* Wait briefly for background cache file write, then wipe RAM and reload from persistent disk cache. */
#if defined(__linux__)
    usleep(30000);
    xray_sys_scan_cancel();
    uint64_t sid_disk = xray_sys_scan_start((const uint8_t *)root, strlen(root), 0);
    CHECK(sid_disk > 0 && sid_disk != sid, "disk cache reload failed");
    memset(&st, 0, sizeof(st));
    {
        uint8_t tiny[8];
        (void)xray_sys_scan_list((const uint8_t *)root, strlen(root), &st, tiny, sizeof(tiny));
    }
    CHECK(st.state == XRAY_SCAN_DONE, "persistent cache reload should be immediately SCAN_DONE (got %u)", st.state);
    sid = sid_disk;
#endif
    /* Explicit force_rescan=1 must start a fresh scan with a new scan_id. */
    uint64_t sid_fresh = xray_sys_scan_start((const uint8_t *)root, strlen(root), 1);
    CHECK(sid_fresh > 0 && sid_fresh != sid, "force_rescan did not start a fresh scan");
    sid = sid_fresh;
    for (int tries = 0; tries < 200; tries++) {
        uint8_t tiny[8];
        (void)xray_sys_scan_list((const uint8_t *)root, strlen(root), &st, tiny, sizeof(tiny));
        if (st.state == XRAY_SCAN_DONE) break;
        usleep(5000);
    }
    CHECK(st.state == XRAY_SCAN_DONE, "forced rescan did not finish in time");
    if (test_unreadable) {
        CHECK(st.unreadable_dirs == 1, "expected 1 unreadable dir, got %llu",
              (unsigned long long)st.unreadable_dirs);
    }

    /* Tiny buffer must signal overflow on non-empty directory. */
    uint8_t tiny4[4];
    CHECK(xray_sys_scan_list((const uint8_t *)root, strlen(root), &st, tiny4, sizeof(tiny4)) == XRAY_SYS_OVERFLOW,
          "scan_list(4B) must return XRAY_SYS_OVERFLOW");

    int64_t list_len = 0;
    char *listing = scan_list_dynamic(root, &st, &list_len);
    CHECK(listing != NULL && list_len > 0, "scan_list_dynamic failed");
    if (listing) {
        CHECK(rows_have_cols(listing, 9, 9), "every scan_list row must have 9 columns");

        /* Hardlink deduplication: total scanned must be well below double-counting big.bin (+128KB).
         * Real files sum to 128 + 64 + 32 + 8 + 4 + 16 = 252 KB. Allow filesystem block rounding up to 340 KB. */
        CHECK(st.dir_bytes >= 240ULL * 1024ULL && st.dir_bytes <= 360ULL * 1024ULL,
              "unexpected scanned dir_bytes=%llu (hardlink or symlink double-counted?)",
              (unsigned long long)st.dir_bytes);

        char row[1024];
        char *cols[12];
        CHECK(find_row(listing, ".hidden_cache", row, sizeof(row)), "hidden folder missing");
        if (find_row(listing, ".hidden_cache", row, sizeof(row)) && split_tabs(row, cols, 12) == 9) {
            CHECK(strcmp(cols[4], "1") == 0, ".hidden_cache must be is_dir=1");
            CHECK(strcmp(cols[5], "1") == 0, ".hidden_cache must be is_hidden=1");
            CHECK(strtoull(cols[1], NULL, 10) >= 32ULL * 1024ULL, ".hidden_cache size too small");
        }
        CHECK(find_row(listing, ".dotfile", row, sizeof(row)), "hidden file missing");
        if (find_row(listing, ".dotfile", row, sizeof(row)) && split_tabs(row, cols, 12) == 9) {
            CHECK(strcmp(cols[4], "0") == 0 && strcmp(cols[5], "1") == 0, ".dotfile flags wrong");
        }
        CHECK(find_row(listing, "big_symlink.bin", row, sizeof(row)), "symlink entry missing");
        if (find_row(listing, "big_symlink.bin", row, sizeof(row)) && split_tabs(row, cols, 12) == 9) {
            CHECK(strcmp(cols[6], "1") == 0, "big_symlink.bin must have is_symlink=1");
        }
        /* Escaped percent sign in filename. */
        CHECK(find_row(listing, "100%25 ready.txt", row, sizeof(row)), "escaped filename missing");
        free(listing);
    }

    /* Drill down into hidden directory. */
    int64_t hlen = 0;
    char *hlist = scan_list_dynamic(p_hdir, &st, &hlen);
    CHECK(hlist != NULL && hlen > 0, "drill down into .hidden_cache failed");
    if (hlist) {
        char row[1024];
        CHECK(find_row(hlist, ".blob", row, sizeof(row)), "nested hidden file .blob missing");
        free(hlist);
    }

    /* Safety guards must refuse root, mount point, relative/traversal paths, and $HOME. */
    CHECK(xray_sys_fs_delete((const uint8_t *)"/", 1, (const uint8_t *)"/", 1, 1) == XRAY_FS_PROTECTED,
          "deleting / must be protected");
    CHECK(xray_sys_fs_delete((const uint8_t *)"/usr", 4, (const uint8_t *)"/", 1, 1) == XRAY_FS_PROTECTED,
          "deleting /usr must be protected");
    CHECK(xray_sys_fs_delete((const uint8_t *)root, strlen(root), (const uint8_t *)root, strlen(root), 1) == XRAY_FS_PROTECTED,
          "deleting mount root must be protected");
    CHECK(xray_sys_fs_delete((const uint8_t *)"../bad", 6, (const uint8_t *)"/", 1, 1) == EINVAL,
          "relative path must return EINVAL");
    CHECK(xray_sys_fs_delete((const uint8_t *)"/tmp/../etc", 11, (const uint8_t *)"/", 1, 1) == EINVAL,
          "dotdot traversal must return EINVAL");

    /* Permanent delete of symlink must NOT touch target file. */
    CHECK(xray_sys_fs_delete((const uint8_t *)p_sym, strlen(p_sym), (const uint8_t *)root, strlen(root), 1) == 0,
          "permanent delete of symlink failed");
    struct stat chk;
    CHECK(lstat(p_sym, &chk) != 0 && errno == ENOENT, "symlink still exists after delete");
    CHECK(lstat(p_big, &chk) == 0, "symlink target was wrongly removed!");

    /* Permanent delete of read-only directory (0555) must succeed and update tree sizes immediately. */
    XrayScanStatus st_before, st_after;
    int64_t lb_len = 0;
    char *lb = scan_list_dynamic(root, &st_before, &lb_len);
    free(lb);
    CHECK(xray_sys_fs_delete((const uint8_t *)p_rodir, strlen(p_rodir), (const uint8_t *)root, strlen(root), 1) == 0,
          "permanent delete of 0555 directory failed");
    CHECK(lstat(p_rodir, &chk) != 0 && errno == ENOENT, "readonly_mod still exists");
    int64_t la_len = 0;
    char *la = scan_list_dynamic(root, &st_after, &la_len);
    CHECK(la != NULL, "scan_list after delete failed");
    if (la) {
        char row[512];
        CHECK(!find_row(la, "readonly_mod", row, sizeof(row)), "deleted folder still appears in scan_list");
        CHECK(st_after.dir_bytes < st_before.dir_bytes, "parent dir_bytes did not shrink after delete");
        free(la);
    }

    /* Move to Trash inside isolated fake HOME / XDG_DATA_HOME on the same filesystem. */
    const char *old_home = getenv("HOME");
    char saved_home[PATH_MAX] = "";
    if (old_home) snprintf(saved_home, sizeof(saved_home), "%s", old_home);
#if defined(__linux__)
    const char *old_xdg = getenv("XDG_DATA_HOME");
    char saved_xdg[PATH_MAX] = "";
    if (old_xdg) snprintf(saved_xdg, sizeof(saved_xdg), "%s", old_xdg);
    setenv("XDG_DATA_HOME", p_fakehome, 1);
#endif
    setenv("HOME", p_fakehome, 1);

    /* Deleting fake HOME itself must now be blocked. */
    CHECK(xray_sys_fs_delete((const uint8_t *)p_fakehome, strlen(p_fakehome), (const uint8_t *)root, strlen(root), 1) == XRAY_FS_PROTECTED,
          "deleting $HOME must be protected");

    /* Move .dotfile to Trash. */
    int32_t trc = xray_sys_fs_delete((const uint8_t *)p_dot, strlen(p_dot), (const uint8_t *)root, strlen(root), 0);
    CHECK(trc == 0, "move to Trash failed with %d", trc);
    CHECK(lstat(p_dot, &chk) != 0 && errno == ENOENT, ".dotfile still at source after Trash");

#if defined(__linux__)
    char trashed_file[768], trashed_info[768];
    snprintf(trashed_file, sizeof(trashed_file), "%s/Trash/files/.dotfile", p_fakehome);
    snprintf(trashed_info, sizeof(trashed_info), "%s/Trash/info/.dotfile.trashinfo", p_fakehome);
    CHECK(lstat(trashed_file, &chk) == 0, "trashed file missing in XDG Trash/files");
    CHECK(lstat(trashed_info, &chk) == 0, "trashinfo missing in XDG Trash/info");
    /* Trashing something already inside Trash must report XRAY_FS_ALREADY_IN_TRASH. */
    CHECK(xray_sys_fs_delete((const uint8_t *)trashed_file, strlen(trashed_file), (const uint8_t *)root, strlen(root), 0) == XRAY_FS_ALREADY_IN_TRASH,
          "trashing an item inside Trash must return XRAY_FS_ALREADY_IN_TRASH");
    /* Collision handling: create another .dotfile and trash it too. */
    write_dummy_file(p_dot, 4096);
    CHECK(xray_sys_fs_delete((const uint8_t *)p_dot, strlen(p_dot), (const uint8_t *)root, strlen(root), 0) == 0,
          "second trash of same name failed");
    char trashed_file2[768];
    snprintf(trashed_file2, sizeof(trashed_file2), "%s/Trash/files/.dotfile.2", p_fakehome);
    CHECK(lstat(trashed_file2, &chk) == 0, "collision-renamed trashed file .dotfile.2 missing");
#elif defined(__APPLE__)
    char trashed_file[768];
    snprintf(trashed_file, sizeof(trashed_file), "%s/.Trash/.dotfile", p_fakehome);
    CHECK(lstat(trashed_file, &chk) == 0, "trashed file missing in ~/.Trash");
    CHECK(xray_sys_fs_delete((const uint8_t *)trashed_file, strlen(trashed_file), (const uint8_t *)root, strlen(root), 0) == XRAY_FS_ALREADY_IN_TRASH,
          "trashing an item inside ~/.Trash must return XRAY_FS_ALREADY_IN_TRASH");
    write_dummy_file(p_dot, 4096);
    CHECK(xray_sys_fs_delete((const uint8_t *)p_dot, strlen(p_dot), (const uint8_t *)root, strlen(root), 0) == 0,
          "second trash of same name failed");
    char trashed_file2[768];
    snprintf(trashed_file2, sizeof(trashed_file2), "%s/.Trash/.dotfile 2", p_fakehome);
    CHECK(lstat(trashed_file2, &chk) == 0, "collision-renamed trashed file '.dotfile 2' missing");
#endif

    /* Release idle completed scan trees and confirm reopening reloads cleanly from disk cache. */
    xray_sys_scan_release_idle();
    uint64_t sid_reload = xray_sys_scan_start((const uint8_t *)root, strlen(root), 0);
    CHECK(sid_reload > 0, "scan_start reload from disk cache after release_idle failed");
    {
        XrayScanStatus rst;
        int64_t rlen = 0;
        char *rlist = scan_list_dynamic(root, &rst, &rlen);
        CHECK(rlist != NULL && rst.state == XRAY_SCAN_DONE, "reloaded scan must be DONE from disk cache");
        free(rlist);
    }

    /* Restore env vars before cleanup. */
    if (saved_home[0]) setenv("HOME", saved_home, 1);
    else unsetenv("HOME");
    if (saved_cache[0]) setenv("XDG_CACHE_HOME", saved_cache, 1);
    else unsetenv("XDG_CACHE_HOME");
#if defined(__linux__)
    if (saved_xdg[0]) setenv("XDG_DATA_HOME", saved_xdg, 1);
    else unsetenv("XDG_DATA_HOME");
#endif

    xray_sys_scan_cancel();
    if (test_unreadable) (void)chmod(p_unrd, 0700);
    /* Clean up our entire scratch dir via permanent delete (passing "/" as mount so root isn't mount). */
    CHECK(xray_sys_fs_delete((const uint8_t *)root, strlen(root), (const uint8_t *)"/", 1, 1) == 0,
          "cleanup delete of test scratch dir failed");

#if defined(__linux__)
    /* On Btrfs/multi-subvolume roots where /home shares the same block device as /
     * under a distinct st_dev, scanning / must include home while still excluding /proc and /sys. */
    struct stat st_root, st_home;
    if (lstat("/", &st_root) == 0 && lstat("/home", &st_home) == 0 && st_root.st_dev != st_home.st_dev) {
        FILE *mf = fopen("/proc/mounts", "r");
        char dev_root[256] = "", dev_home[256] = "";
        if (mf) {
            char mline[1024];
            while (fgets(mline, sizeof(mline), mf)) {
                char d[256], m[512], fs[64];
                if (sscanf(mline, "%255s %511s %63s", d, m, fs) != 3) continue;
                if (strcmp(m, "/") == 0 && dev_root[0] == '\0') snprintf(dev_root, sizeof(dev_root), "%s", d);
                if (strcmp(m, "/home") == 0 && dev_home[0] == '\0') snprintf(dev_home, sizeof(dev_home), "%s", d);
            }
            fclose(mf);
        }
        if (dev_root[0] == '/' && strcmp(dev_root, dev_home) == 0) {
            uint64_t rsid = xray_sys_scan_start((const uint8_t *)"/", 1, 1);
            CHECK(rsid > 0, "scan_start(/) failed");
            char *rlist = NULL;
            XrayScanStatus rst;
            memset(&rst, 0, sizeof(rst));
            for (int tries = 0; tries < 200; tries++) {
                int64_t rlen = 0;
                rlist = scan_list_dynamic("/", &rst, &rlen);
                if (rlist && rlen > 0 && rst.scanned_items > 0) break;
                free(rlist);
                rlist = NULL;
                usleep(5000);
            }
            CHECK(rlist != NULL, "scan_list(/) returned no top-level entries");
            if (rlist) {
                char row[512];
                CHECK(find_row(rlist, "home", row, sizeof(row)),
                      "same-device Btrfs subvolume /home missing from scan_list(/)");
                CHECK(!find_row(rlist, "proc", row, sizeof(row)), "/proc should be excluded from /");
                CHECK(!find_row(rlist, "sys", row, sizeof(row)), "/sys should be excluded from /");
                free(rlist);
            }
            xray_sys_scan_cancel();
        }
    }
#endif
}

static void test_reclaimable_and_ghost_files(void) {
    printf("[test] safe-to-reclaim scanner & ghost deleted-but-open files...\n");
    const char *base_tmp = getenv("TMPDIR");
    if (!base_tmp || base_tmp[0] != '/') base_tmp = "/tmp";
    char clean_tmp[384];
    snprintf(clean_tmp, sizeof(clean_tmp), "%s", base_tmp);
    size_t ct_len = strlen(clean_tmp);
    while (ct_len > 1 && clean_tmp[ct_len - 1] == '/') clean_tmp[--ct_len] = '\0';

    /* 1. Ghost file: open a 2 MiB temp file, unlink it while open, verify detection. */
    char ghost_path[512];
    snprintf(ghost_path, sizeof(ghost_path), "%s/xray-ghost-%d.bin", clean_tmp, (int)getpid());
    FILE *gf = fopen(ghost_path, "wb+");
    CHECK(gf != NULL, "failed to create ghost test file");
    if (gf) {
        uint8_t chunk[4096];
        memset(chunk, 0x5A, sizeof(chunk));
        for (int i = 0; i < 512; i++) fwrite(chunk, 1, sizeof(chunk), gf);
        fflush(gf);
        CHECK(unlink(ghost_path) == 0, "failed to unlink ghost test file");

        int64_t glen = 0;
        char *gtxt = read_dynamic(xray_sys_ghost_files, 256, &glen);
        CHECK(gtxt != NULL && glen > 0, "xray_sys_ghost_files did not detect unlinked 2 MiB file");
        if (gtxt) {
            char self_pid[32];
            snprintf(self_pid, sizeof(self_pid), "%d", (int)getpid());
            char row[256];
            char *cols[6];
            CHECK(find_row(gtxt, self_pid, row, sizeof(row)), "own PID missing from ghost_files");
            if (find_row(gtxt, self_pid, row, sizeof(row)) && split_tabs(row, cols, 6) == 4) {
                uint64_t gb = strtoull(cols[2], NULL, 10);
                CHECK(gb >= 1536ULL * 1024ULL, "ghost bytes %llu < 1.5 MiB", (unsigned long long)gb);
            }
            free(gtxt);
        }
        fclose(gf);
    }

    /* 2. Safe-to-reclaim scanner: Rust project target/ + .cache/ inside scratch root. */
    char root_tpl[512];
    snprintf(root_tpl, sizeof(root_tpl), "%s/xray-reclaim-XXXXXX", clean_tmp);
    char *root = mkdtemp(root_tpl);
    CHECK(root != NULL, "mkdtemp for reclaim test failed");
    if (!root) return;

    char p_proj[768], p_cargo[768], p_target[768], p_tbin[768];
    char p_cache[768], p_cbin[768], p_nested[768], p_nbin[768];
    snprintf(p_proj, sizeof(p_proj), "%s/mycrate", root);
    snprintf(p_cargo, sizeof(p_cargo), "%s/mycrate/Cargo.toml", root);
    snprintf(p_target, sizeof(p_target), "%s/mycrate/target", root);
    snprintf(p_tbin, sizeof(p_tbin), "%s/mycrate/target/build.rlib", root);
    snprintf(p_cache, sizeof(p_cache), "%s/.cache", root);
    snprintf(p_cbin, sizeof(p_cbin), "%s/.cache/blob.dat", root);
    snprintf(p_nested, sizeof(p_nested), "%s/.cache/.cache", root);
    snprintf(p_nbin, sizeof(p_nbin), "%s/.cache/.cache/inner.dat", root);

    CHECK(mkdir(p_proj, 0700) == 0, "mkdir mycrate failed");
    CHECK(mkdir(p_target, 0700) == 0, "mkdir target failed");
    CHECK(mkdir(p_cache, 0700) == 0, "mkdir .cache failed");
    CHECK(mkdir(p_nested, 0700) == 0, "mkdir nested .cache failed");
    write_dummy_file(p_cargo, 128);
    write_dummy_file(p_tbin, 384 * 1024);
    write_dummy_file(p_cbin, 320 * 1024);
    write_dummy_file(p_nbin, 320 * 1024);

    uint64_t sid = xray_sys_scan_start((const uint8_t *)root, strlen(root), 1);
    CHECK(sid > 0, "reclaim scan_start failed");
    XrayScanStatus st;
    memset(&st, 0, sizeof(st));
    for (int tries = 0; tries < 200; tries++) {
        uint8_t tiny[8];
        (void)xray_sys_scan_list((const uint8_t *)root, strlen(root), &st, tiny, sizeof(tiny));
        if (st.state == XRAY_SCAN_DONE) break;
        usleep(5000);
    }
    CHECK(st.state == XRAY_SCAN_DONE, "reclaim scan did not finish");

    uint8_t rbuf[8192];
    int64_t rn = xray_sys_scan_reclaimable((const uint8_t *)root, strlen(root), rbuf, sizeof(rbuf) - 1);
    CHECK(rn > 0, "xray_sys_scan_reclaimable returned %lld", (long long)rn);
    if (rn > 0) {
        rbuf[rn] = '\0';
        CHECK(strstr((const char *)rbuf, "Rust build artifacts\t") != NULL, "missing Rust target/");
        CHECK(strstr((const char *)rbuf, "User app caches\t") != NULL, "missing .cache");
        CHECK(strstr((const char *)rbuf, "/.cache/.cache") == NULL, "nested duplicate .cache should not be listed");
    }
    xray_sys_scan_cancel();
    (void)xray_sys_fs_delete((const uint8_t *)root, strlen(root), (const uint8_t *)"/", 1, 1);
}

int main(void) {
    test_overflow_signaling();
    test_procs_against_ps();
    test_cpu_calibration();
    test_memory_calibration();
    test_header_and_cores_ground_truth();
    test_disks_and_nets();
    test_process_detail_columns();
    test_vitals_drives_sensors();
    test_listening_ports();
    test_kill_guards();
    test_proc_detail();
    test_disk_scan_and_delete();
    test_reclaimable_and_ghost_files();

    if (g_failures > 0) {
        fprintf(stderr, "\nFAILED: %d assertion(s) failed\n", g_failures);
        return 1;
    }
    printf("\nALL CALIBRATION TESTS PASSED\n");
    return 0;
}
