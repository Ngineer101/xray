#if defined(__linux__)
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#elif defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif

#include "xray_sys.h"

#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
    printf("[test] kill safety guards...\n");
    CHECK(xray_sys_kill(0) == EINVAL, "kill(0) must return EINVAL");
    CHECK(xray_sys_kill(1) == EINVAL, "kill(1) must return EINVAL");
    CHECK(xray_sys_kill(-1) == EINVAL, "kill(-1) must return EINVAL");
    CHECK(xray_sys_kill((int32_t)getpid()) == EPERM, "kill(self) must return EPERM");
}

int main(void) {
    test_overflow_signaling();
    test_procs_against_ps();
    test_cpu_calibration();
    test_memory_calibration();
    test_header_and_cores_ground_truth();
    test_disks_and_nets();
    test_kill_guards();

    if (g_failures > 0) {
        fprintf(stderr, "\nFAILED: %d assertion(s) failed\n", g_failures);
        return 1;
    }
    printf("\nALL CALIBRATION TESTS PASSED\n");
    return 0;
}
