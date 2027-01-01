#if defined(__linux__)
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#elif defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif

#include "xray_sys.h"

#include <ctype.h>
#include <errno.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(__linux__) || defined(__APPLE__)
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/wait.h>
#include <time.h>
#endif

#if defined(__linux__)
#include <dlfcn.h>
#include <linux/wireless.h>
#if defined(__GLIBC__)
#include <malloc.h>
#endif
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <sys/vfs.h>
#elif defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/ps/IOPSKeys.h>
#include <IOKit/ps/IOPowerSources.h>
#include <IOKit/storage/IOBlockStorageDriver.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <libproc.h>
#include <mach/mach.h>
#include <mach/mach_host.h>
#include <mach/mach_time.h>
#include <mach/processor_info.h>
#include <mach/vm_map.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <sys/proc_info.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/utsname.h>
#endif

/* Return freed C heap arenas to the OS after dropping large scan trees. */
static void xray_malloc_trim(void) {
#if defined(__linux__) && defined(__GLIBC__)
    (void)malloc_trim(0);
#endif
}

/* ---- Buffer writer helper ---- */

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
    bool overflow;
} OutBuf;

static void out_init(OutBuf *o, uint8_t *buf, size_t cap) {
    o->buf = buf;
    o->cap = cap;
    o->len = 0;
    o->overflow = false;
}

static bool out_append_mem(OutBuf *o, const char *s, size_t n) {
    if (o->overflow) return false;
    if (!o->buf || o->len + n > o->cap) {
        o->overflow = true;
        return false;
    }
    memcpy(o->buf + o->len, s, n);
    o->len += n;
    return true;
}

static bool out_append_clean(OutBuf *o, const char *s, size_t max_len) {
    if (!s) return true;
    size_t i = 0;
    while (s[i] != '\0' && i < max_len) {
        unsigned char c = (unsigned char)s[i];
        char ch = (c == '\t' || c == '\n' || c == '\r' || c < 0x20) ? ' ' : (char)c;
        if (!out_append_mem(o, &ch, 1)) return false;
        i++;
    }
    return true;
}

static bool out_printf(OutBuf *o, const char *fmt, ...) {
    if (o->overflow) return false;
    if (!o->buf || o->len >= o->cap) {
        o->overflow = true;
        return false;
    }
    size_t avail = o->cap - o->len;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf((char *)(o->buf + o->len), avail, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= avail) {
        o->overflow = true;
        return false;
    }
    o->len += (size_t)n;
    return true;
}

static int64_t out_finish(const OutBuf *o) {
    if (o->overflow) return XRAY_SYS_OVERFLOW;
    return (int64_t)o->len;
}

#if defined(__linux__) || defined(__APPLE__)
/* One "key\tvalue\n" line; the Blood side ignores keys it does not know. */
static bool kv_u64(OutBuf *o, const char *key, uint64_t val) {
    return out_printf(o, "%s\t%llu\n", key, (unsigned long long)val);
}

static bool kv_str(OutBuf *o, const char *key, const char *val) {
    if (!val || val[0] == '\0') return true;
    if (!out_printf(o, "%s\t", key)) return false;
    if (!out_append_clean(o, val, 120)) return false;
    return out_append_mem(o, "\n", 1);
}
#endif

#if defined(__linux__) || defined(__APPLE__)
typedef struct {
    char name[64];
    char ipv4[INET_ADDRSTRLEN];
} IfaceIpEntry;

static int collect_iface_ipv4s(IfaceIpEntry *entries, int max_entries) {
    int n = 0;
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || !ifap) return 0;
    for (struct ifaddrs *ifa = ifap; ifa && n < max_entries; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        bool dup = false;
        for (int i = 0; i < n; i++) {
            if (strcmp(entries[i].name, ifa->ifa_name) == 0) { dup = true; break; }
        }
        if (dup) continue;
        const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
        char ip[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip))) {
            snprintf(entries[n].name, sizeof(entries[n].name), "%s", ifa->ifa_name);
            snprintf(entries[n].ipv4, sizeof(entries[n].ipv4), "%s", ip);
            n++;
        }
    }
    freeifaddrs(ifap);
    return n;
}

static const char *find_iface_ipv4(const IfaceIpEntry *entries, int count, const char *name) {
    for (int i = 0; i < count; i++) {
        if (strcmp(entries[i].name, name) == 0) return entries[i].ipv4;
    }
    return "";
}
#endif

/* ---- Small UID -> username cache ---- */

typedef struct {
    uid_t uid;
    bool valid;
    char name[48];
} UidCacheEntry;

#define UID_CACHE_SIZE 64
static UidCacheEntry g_uid_cache[UID_CACHE_SIZE];

static const char *lookup_uid_name(uid_t uid, char fallback[32]) {
    size_t slot = (size_t)uid % UID_CACHE_SIZE;
    if (g_uid_cache[slot].valid && g_uid_cache[slot].uid == uid) {
        return g_uid_cache[slot].name;
    }
    struct passwd pwd;
    struct passwd *res = NULL;
    char pbuf[1024];
    if (getpwuid_r(uid, &pwd, pbuf, sizeof(pbuf), &res) == 0 && res && res->pw_name) {
        g_uid_cache[slot].uid = uid;
        g_uid_cache[slot].valid = true;
        snprintf(g_uid_cache[slot].name, sizeof(g_uid_cache[slot].name), "%s", res->pw_name);
        return g_uid_cache[slot].name;
    }
    snprintf(fallback, 32, "%u", (unsigned)uid);
    return fallback;
}

/* ---- Shared POSIX signal helper ---- */

int32_t xray_sys_signal(int32_t pid, int32_t sig_kind) {
    /* Never signal init/launchd (1), kernel (0), or negative process groups. */
    if (pid <= 1) return EINVAL;
    if (pid == (int32_t)getpid()) return EPERM;
    int sig = 0;
    switch (sig_kind) {
        case XRAY_SIG_KILL: sig = SIGKILL; break;
        case XRAY_SIG_TERM: sig = SIGTERM; break;
        case XRAY_SIG_STOP: sig = SIGSTOP; break;
        case XRAY_SIG_CONT: sig = SIGCONT; break;
        default: return EINVAL;
    }
    if (kill((pid_t)pid, sig) == 0) return 0;
    return errno ? errno : EPERM;
}

int32_t xray_sys_kill(int32_t pid) {
    return xray_sys_signal(pid, XRAY_SIG_KILL);
}

/* ============================================================================
 * LINUX IMPLEMENTATION
 * ============================================================================ */
#if defined(__linux__)

static bool read_small_file(const char *path, char *dst, size_t cap) {
    FILE *f = fopen(path, "r");
    if (!f) return false;
    size_t n = fread(dst, 1, cap - 1, f);
    fclose(f);
    dst[n] = '\0';
    return n > 0;
}

static bool read_u64_file(const char *path, uint64_t *out) {
    char buf[64];
    if (!read_small_file(path, buf, sizeof(buf))) return false;
    char *end = NULL;
    unsigned long long v = strtoull(buf, &end, 10);
    if (end == buf) return false;
    *out = (uint64_t)v;
    return true;
}

static bool read_i64_file(const char *path, int64_t *out) {
    char buf[64];
    if (!read_small_file(path, buf, sizeof(buf))) return false;
    char *end = NULL;
    long long v = strtoll(buf, &end, 10);
    if (end == buf) return false;
    *out = (int64_t)v;
    return true;
}

static void trim_trailing_ws(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) {
        s[--n] = '\0';
    }
}

static bool is_whole_block_device(const char *name) {
    /* Accept nvme0n1 (not nvme0n1p1), sda (not sda1), vda (not vda1), mmcblk0 (not mmcblk0p1), dm-0 */
    if (strncmp(name, "loop", 4) == 0 || strncmp(name, "ram", 3) == 0 || strncmp(name, "zram", 4) == 0) {
        return false;
    }
    if (strncmp(name, "nvme", 4) == 0 || strncmp(name, "mmcblk", 6) == 0) {
        return strchr(name, 'p') == NULL;
    }
    if (strncmp(name, "sd", 2) == 0 || strncmp(name, "vd", 2) == 0 || strncmp(name, "hd", 2) == 0 ||
        strncmp(name, "xvd", 3) == 0) {
        size_t len = strlen(name);
        return len > 0 && !isdigit((unsigned char)name[len - 1]);
    }
    if (strncmp(name, "dm-", 3) == 0) {
        return true;
    }
    return false;
}

/* A drive the kernel talks to directly. Device-mapper and md volumes sit on top of these and
   repeat the same I/O in /proc/diskstats, so counting both would double every figure. */
static bool linux_is_physical_disk(const char *name) {
    if (strncmp(name, "loop", 4) == 0 || strncmp(name, "ram", 3) == 0 || strncmp(name, "zram", 4) == 0 ||
        strncmp(name, "dm-", 3) == 0 || strncmp(name, "md", 2) == 0) {
        return false;
    }
    char path[320];
    struct stat st;
    snprintf(path, sizeof(path), "/sys/block/%s/device", name);
    return stat(path, &st) == 0;
}

static void linux_read_disk_io(uint64_t *read_bytes, uint64_t *write_bytes) {
    *read_bytes = 0;
    *write_bytes = 0;
    FILE *f = fopen("/proc/diskstats", "r");
    if (!f) return;
    uint64_t phys_rd = 0, phys_wr = 0, any_rd = 0, any_wr = 0;
    bool has_phys = false;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        unsigned int major = 0, minor = 0;
        char dev[64];
        unsigned long long rd_ios = 0, rd_merges = 0, rd_sectors = 0, rd_ticks = 0;
        unsigned long long wr_ios = 0, wr_merges = 0, wr_sectors = 0;
        int n = sscanf(line, "%u %u %63s %llu %llu %llu %llu %llu %llu %llu",
                       &major, &minor, dev, &rd_ios, &rd_merges, &rd_sectors, &rd_ticks,
                       &wr_ios, &wr_merges, &wr_sectors);
        if (n < 10) continue;
        if (linux_is_physical_disk(dev)) {
            has_phys = true;
            phys_rd += (uint64_t)rd_sectors * 512ULL;
            phys_wr += (uint64_t)wr_sectors * 512ULL;
        } else if (is_whole_block_device(dev) && strncmp(dev, "dm-", 3) != 0) {
            /* No sysfs to consult (some containers): fall back to the name heuristic. */
            any_rd += (uint64_t)rd_sectors * 512ULL;
            any_wr += (uint64_t)wr_sectors * 512ULL;
        }
    }
    fclose(f);
    *read_bytes = has_phys ? phys_rd : any_rd;
    *write_bytes = has_phys ? phys_wr : any_wr;
}

static bool linux_is_virtual_iface(const char *name) {
    return strcmp(name, "lo") == 0 ||
           strncmp(name, "veth", 4) == 0 ||
           strncmp(name, "docker", 6) == 0 ||
           strncmp(name, "br-", 3) == 0 ||
           strncmp(name, "virbr", 5) == 0 ||
           strncmp(name, "tun", 3) == 0 ||
           strncmp(name, "tap", 3) == 0 ||
           strncmp(name, "wg", 2) == 0 ||
           strncmp(name, "tailscale", 9) == 0 ||
           strncmp(name, "cni", 3) == 0 ||
           strncmp(name, "flannel", 7) == 0 ||
           strncmp(name, "cali", 4) == 0 ||
           strncmp(name, "podman", 6) == 0;
}

static void linux_read_net_totals(uint64_t *rx_bytes, uint64_t *tx_bytes) {
    *rx_bytes = 0;
    *tx_bytes = 0;
    FILE *f = fopen("/proc/net/dev", "r");
    if (!f) return;
    uint64_t phys_rx = 0, phys_tx = 0;
    uint64_t all_rx = 0, all_tx = 0;
    bool has_phys = false;
    char line[512];
    int row = 0;
    while (fgets(line, sizeof(line), f)) {
        row++;
        if (row <= 2) continue;
        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = '\0';
        char *name = line;
        while (*name == ' ' || *name == '\t') name++;
        if (strcmp(name, "lo") == 0) continue;
        unsigned long long rx = 0, rx_pkts = 0, rx_err = 0, rx_drop = 0, rx_fifo = 0, rx_frame = 0, rx_comp = 0, rx_mcast = 0;
        unsigned long long tx = 0;
        if (sscanf(colon + 1, "%llu %llu %llu %llu %llu %llu %llu %llu %llu",
                   &rx, &rx_pkts, &rx_err, &rx_drop, &rx_fifo, &rx_frame, &rx_comp, &rx_mcast, &tx) >= 9) {
            all_rx += (uint64_t)rx;
            all_tx += (uint64_t)tx;
            if (!linux_is_virtual_iface(name)) {
                has_phys = true;
                phys_rx += (uint64_t)rx;
                phys_tx += (uint64_t)tx;
            }
        }
    }
    fclose(f);
    if (has_phys) {
        *rx_bytes = phys_rx;
        *tx_bytes = phys_tx;
    } else {
        *rx_bytes = all_rx;
        *tx_bytes = all_tx;
    }
}

static void linux_read_battery(XraySystemHeader *hdr) {
    DIR *d = opendir("/sys/class/power_supply");
    if (!d) return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        char path[512];
        char type_buf[64];
        snprintf(path, sizeof(path), "/sys/class/power_supply/%s/type", ent->d_name);
        if (!read_small_file(path, type_buf, sizeof(type_buf))) continue;
        trim_trailing_ws(type_buf);
        if (strcmp(type_buf, "Battery") != 0) continue;

        uint64_t cap = 0;
        snprintf(path, sizeof(path), "/sys/class/power_supply/%s/capacity", ent->d_name);
        if (!read_u64_file(path, &cap)) continue;

        hdr->battery_present = 1;
        hdr->battery_pct_x10 = (uint32_t)(cap > 100 ? 1000 : cap * 10);

        char status_buf[64];
        snprintf(path, sizeof(path), "/sys/class/power_supply/%s/status", ent->d_name);
        if (read_small_file(path, status_buf, sizeof(status_buf))) {
            trim_trailing_ws(status_buf);
            if (strcmp(status_buf, "Charging") == 0) hdr->battery_state = 1;
            else if (strcmp(status_buf, "Discharging") == 0) hdr->battery_state = 2;
            else if (strcmp(status_buf, "Full") == 0) hdr->battery_state = 3;
            else hdr->battery_state = 4;
        }

        uint64_t power_uw = 0;
        snprintf(path, sizeof(path), "/sys/class/power_supply/%s/power_now", ent->d_name);
        if (!read_u64_file(path, &power_uw)) {
            uint64_t cur_ua = 0, volt_uv = 0;
            snprintf(path, sizeof(path), "/sys/class/power_supply/%s/current_now", ent->d_name);
            bool has_c = read_u64_file(path, &cur_ua);
            snprintf(path, sizeof(path), "/sys/class/power_supply/%s/voltage_now", ent->d_name);
            bool has_v = read_u64_file(path, &volt_uv);
            if (has_c && has_v) power_uw = (cur_ua / 1000ULL) * (volt_uv / 1000ULL);
        }
        hdr->battery_power_mw = (uint32_t)(power_uw / 1000ULL);

        uint64_t energy_now = 0;
        snprintf(path, sizeof(path), "/sys/class/power_supply/%s/energy_now", ent->d_name);
        if (read_u64_file(path, &energy_now) && power_uw > 0 && hdr->battery_state == 2) {
            hdr->battery_mins_left = (uint32_t)((energy_now * 60ULL) / power_uw);
        }
        break;
    }
    closedir(d);
}

static uint32_t linux_count_procs(void) {
    DIR *d = opendir("/proc");
    if (!d) return 0;
    uint32_t count = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (isdigit((unsigned char)ent->d_name[0])) count++;
    }
    closedir(d);
    return count;
}

static void linux_read_cpu_brand(char *out, size_t cap) {
    static bool cached = false;
    static char brand_cache[128] = "";
    if (!cached) {
        cached = true;
        FILE *f = fopen("/proc/cpuinfo", "r");
        if (f) {
            char line[256];
            while (fgets(line, sizeof(line), f)) {
                if (strncmp(line, "model name", 10) == 0 || strncmp(line, "Model", 5) == 0) {
                    char *colon = strchr(line, ':');
                    if (colon) {
                        colon++;
                        while (*colon == ' ' || *colon == '\t') colon++;
                        trim_trailing_ws(colon);
                        snprintf(brand_cache, sizeof(brand_cache), "%s", colon);
                        break;
                    }
                }
            }
            fclose(f);
        }
    }
    snprintf(out, cap, "%s", brand_cache);
}

int64_t xray_sys_header(XraySystemHeader *hdr, uint8_t *meta_buf, size_t meta_cap) {
    if (!hdr) return -1;
    memset(hdr, 0, sizeof(*hdr));
    hdr->os_kind = 1;
    long tck = sysconf(_SC_CLK_TCK);
    hdr->clk_tck = (tck > 0) ? (uint64_t)tck : 100ULL;
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    hdr->cpu_count = (ncpu > 0) ? (uint32_t)ncpu : 1u;

    /* Uptime */
    char buf[256];
    if (read_small_file("/proc/uptime", buf, sizeof(buf))) {
        double up = 0.0;
        if (sscanf(buf, "%lf", &up) == 1 && up > 0.0) {
            hdr->uptime_secs = (uint64_t)up;
        }
    }

    /* Load average */
    if (read_small_file("/proc/loadavg", buf, sizeof(buf))) {
        double l1 = 0.0, l5 = 0.0, l15 = 0.0;
        if (sscanf(buf, "%lf %lf %lf", &l1, &l5, &l15) == 3) {
            hdr->load_1m_x100 = (uint32_t)(l1 * 100.0 + 0.5);
            hdr->load_5m_x100 = (uint32_t)(l5 * 100.0 + 0.5);
            hdr->load_15m_x100 = (uint32_t)(l15 * 100.0 + 0.5);
        }
    }

    /* CPU total ticks */
    FILE *f = fopen("/proc/stat", "r");
    if (f) {
        char line[512];
        if (fgets(line, sizeof(line), f) && strncmp(line, "cpu ", 4) == 0) {
            unsigned long long u = 0, ni = 0, sy = 0, id = 0, io = 0, irq = 0, sirq = 0, st = 0;
            sscanf(line + 4, "%llu %llu %llu %llu %llu %llu %llu %llu",
                   &u, &ni, &sy, &id, &io, &irq, &sirq, &st);
            hdr->cpu_total_user = (uint64_t)u;
            hdr->cpu_total_nice = (uint64_t)ni;
            hdr->cpu_total_sys = (uint64_t)(sy + st);
            hdr->cpu_total_idle = (uint64_t)id;
            hdr->cpu_total_iowait = (uint64_t)io;
            hdr->cpu_total_irq = (uint64_t)(irq + sirq);
        }
        fclose(f);
    }

    /* Memory & Swap */
    f = fopen("/proc/meminfo", "r");
    if (f) {
        uint64_t total_kb = 0, free_kb = 0, avail_kb = 0, buffers_kb = 0, cached_kb = 0, sreclaim_kb = 0;
        uint64_t swap_total_kb = 0, swap_free_kb = 0;
        bool has_avail = false;
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            unsigned long long val = 0;
            if (sscanf(line, "MemTotal: %llu kB", &val) == 1) total_kb = val;
            else if (sscanf(line, "MemFree: %llu kB", &val) == 1) free_kb = val;
            else if (sscanf(line, "MemAvailable: %llu kB", &val) == 1) { avail_kb = val; has_avail = true; }
            else if (sscanf(line, "Buffers: %llu kB", &val) == 1) buffers_kb = val;
            else if (sscanf(line, "Cached: %llu kB", &val) == 1) cached_kb = val;
            else if (sscanf(line, "SReclaimable: %llu kB", &val) == 1) sreclaim_kb = val;
            else if (sscanf(line, "SwapTotal: %llu kB", &val) == 1) swap_total_kb = val;
            else if (sscanf(line, "SwapFree: %llu kB", &val) == 1) swap_free_kb = val;
        }
        fclose(f);
        if (!has_avail) avail_kb = free_kb + buffers_kb + cached_kb;
        uint64_t used_kb = (total_kb > avail_kb) ? (total_kb - avail_kb) : 0;
        hdr->mem_total_bytes = total_kb * 1024ULL;
        hdr->mem_available_bytes = avail_kb * 1024ULL;
        hdr->mem_used_bytes = used_kb * 1024ULL;
        hdr->mem_cached_bytes = (buffers_kb + cached_kb + sreclaim_kb) * 1024ULL;
        hdr->swap_total_bytes = swap_total_kb * 1024ULL;
        hdr->swap_used_bytes = (swap_total_kb > swap_free_kb) ? ((swap_total_kb - swap_free_kb) * 1024ULL) : 0;
    }

    linux_read_disk_io(&hdr->disk_read_bytes, &hdr->disk_write_bytes);
    linux_read_net_totals(&hdr->net_rx_bytes, &hdr->net_tx_bytes);
    linux_read_battery(hdr);
    hdr->proc_total_count = linux_count_procs();
    hdr->is_root = (geteuid() == 0) ? 1u : 0u;

    /* Meta: hostname\tcpu_brand\tos_label */
    OutBuf o;
    out_init(&o, meta_buf, meta_cap);
    char host[128] = "linux";
    gethostname(host, sizeof(host) - 1);
    host[sizeof(host) - 1] = '\0';
    char brand[128] = "CPU";
    linux_read_cpu_brand(brand, sizeof(brand));
    if (brand[0] == '\0') snprintf(brand, sizeof(brand), "Linux CPU");
    out_append_clean(&o, host, 120);
    out_append_mem(&o, "\t", 1);
    out_append_clean(&o, brand, 120);
    out_append_mem(&o, "\tLinux", 6);
    return (int64_t)o.len;
}

/* True when `id` is inside a kernel CPU list such as "0-7,16-19". */
static bool linux_cpu_in_list(const char *list, unsigned int id) {
    const char *p = list;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\n') p++;
        if (!isdigit((unsigned char)*p)) break;
        char *end = NULL;
        unsigned long lo = strtoul(p, &end, 10);
        unsigned long hi = lo;
        if (end && *end == '-') hi = strtoul(end + 1, &end, 10);
        if ((unsigned long)id >= lo && (unsigned long)id <= hi) return true;
        if (!end || end == p) break;
        p = end;
    }
    return false;
}

/* Rows: id, active ticks, total ticks, current kHz, max kHz, kind ("P"/"E" on hybrid CPUs). */
int64_t xray_sys_cores(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    FILE *f = fopen("/proc/stat", "r");
    if (!f) return 0;
    char perf_list[256] = "", eff_list[256] = "";
    bool hybrid = read_small_file("/sys/devices/cpu_core/cpus", perf_list, sizeof(perf_list)) &&
                  read_small_file("/sys/devices/cpu_atom/cpus", eff_list, sizeof(eff_list));
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "cpu", 3) != 0 || !isdigit((unsigned char)line[3])) continue;
        unsigned int cid = 0;
        unsigned long long u = 0, ni = 0, sy = 0, id = 0, io = 0, irq = 0, sirq = 0, st = 0;
        int n = sscanf(line, "cpu%u %llu %llu %llu %llu %llu %llu %llu %llu",
                       &cid, &u, &ni, &sy, &id, &io, &irq, &sirq, &st);
        if (n >= 5) {
            uint64_t active = (uint64_t)(u + ni + sy + irq + sirq + st);
            uint64_t total = active + (uint64_t)(id + io);
            char fpath[160];
            uint64_t cur_khz = 0, max_khz = 0;
            snprintf(fpath, sizeof(fpath), "/sys/devices/system/cpu/cpu%u/cpufreq/scaling_cur_freq", cid);
            if (!read_u64_file(fpath, &cur_khz)) cur_khz = 0;
            snprintf(fpath, sizeof(fpath), "/sys/devices/system/cpu/cpu%u/cpufreq/cpuinfo_max_freq", cid);
            if (!read_u64_file(fpath, &max_khz)) max_khz = 0;
            const char *kind = "";
            if (hybrid) {
                if (linux_cpu_in_list(perf_list, cid)) kind = "P";
                else if (linux_cpu_in_list(eff_list, cid)) kind = "E";
            }
            if (!out_printf(&o, "%u\t%llu\t%llu\t%llu\t%llu\t%s\n", cid,
                            (unsigned long long)active, (unsigned long long)total,
                            (unsigned long long)cur_khz, (unsigned long long)max_khz, kind)) {
                break;
            }
        }
    }
    fclose(f);
    return out_finish(&o);
}

static bool linux_is_virtual_fs(const char *fs) {
    static const char *const skip[] = {
        "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2", "pstore",
        "securityfs", "debugfs", "tracefs", "configfs", "fusectl", "hugetlbfs", "mqueue",
        "autofs", "efivarfs", "bpf", "squashfs", "overlay", "ramfs", "nsfs", "rpc_pipefs",
        "fuse.portal", "fuse.gvfsd-fuse", "binfmt_misc", "selinuxfs", NULL
    };
    for (int i = 0; skip[i]; i++) {
        if (strcmp(fs, skip[i]) == 0) return true;
    }
    return false;
}

int64_t xray_sys_disks(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    FILE *f = fopen("/proc/mounts", "r");
    if (!f) return 0;
    char seen_dev[32][128];
    int seen_n = 0;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        char dev[256], mnt[512], fs[64];
        if (sscanf(line, "%255s %511s %63s", dev, mnt, fs) != 3) continue;
        if (linux_is_virtual_fs(fs)) continue;
        if (dev[0] != '/') continue;
        /* Skip duplicate mounts of the same block device (e.g. btrfs subvolumes) unless root */
        bool dup = false;
        for (int i = 0; i < seen_n; i++) {
            if (strcmp(seen_dev[i], dev) == 0) { dup = true; break; }
        }
        if (dup) continue;
        struct statvfs sv;
        if (statvfs(mnt, &sv) != 0 || sv.f_blocks == 0) continue;
        uint64_t frsize = sv.f_frsize ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
        uint64_t total = (uint64_t)sv.f_blocks * frsize;
        uint64_t avail = (uint64_t)sv.f_bavail * frsize;
        uint64_t free_all = (uint64_t)sv.f_bfree * frsize;
        uint64_t used = (total > free_all) ? (total - free_all) : 0;
        if (total < 16ULL * 1024ULL * 1024ULL) continue; /* skip tiny <16MB pseudo mounts */
        if (seen_n < 32) {
            snprintf(seen_dev[seen_n], sizeof(seen_dev[seen_n]), "%s", dev);
            seen_n++;
        }
        bool is_root = (strcmp(mnt, "/") == 0);
        int is_ro = (!is_root && (sv.f_flag & ST_RDONLY) != 0) ? 1 : 0;
        int is_sys = 0;
        if (!is_root) {
            if (is_ro ||
                strcmp(mnt, "/boot") == 0 ||
                strncmp(mnt, "/boot/", 6) == 0 ||
                strcmp(mnt, "/efi") == 0 ||
                strncmp(mnt, "/snap/", 6) == 0 ||
                strncmp(mnt, "/var/snap/", 10) == 0 ||
                (strncmp(mnt, "/run/", 5) == 0 && strncmp(mnt, "/run/media/", 11) != 0)) {
                is_sys = 1;
            }
        }
        const char *lbl = "Root";
        if (!is_root) {
            const char *slash = strrchr(mnt, '/');
            lbl = (slash && slash[1] != '\0') ? (slash + 1) : mnt;
        }
        if (!out_append_clean(&o, mnt, 200)) break;
        if (!out_append_mem(&o, "\t", 1)) break;
        if (!out_append_clean(&o, dev, 120)) break;
        if (!out_append_mem(&o, "\t", 1)) break;
        if (!out_append_clean(&o, fs, 40)) break;
        if (!out_printf(&o, "\t%llu\t%llu\t%llu\t",
                        (unsigned long long)total,
                        (unsigned long long)used,
                        (unsigned long long)avail)) {
            break;
        }
        if (!out_append_clean(&o, lbl, 96)) break;
        /* Trailing inode counts: a volume can refuse new files with space to spare. */
        if (!out_printf(&o, "\t%d\t%d\t%llu\t%llu\n", is_sys, is_ro,
                        (unsigned long long)sv.f_files, (unsigned long long)sv.f_ffree)) {
            break;
        }
    }
    fclose(f);
    return out_finish(&o);
}

typedef struct {
    char name[32];
    int dbm;
} LinuxWifiSignal;

/* Signal level per wireless interface from /proc/net/wireless (absent on kernels without WEXT). */
static int linux_read_wifi_signals(LinuxWifiSignal *out, int max_out) {
    int n = 0;
    FILE *f = fopen("/proc/net/wireless", "r");
    if (!f) return 0;
    char line[256];
    int row = 0;
    while (fgets(line, sizeof(line), f) && n < max_out) {
        row++;
        if (row <= 2) continue;
        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = '\0';
        char *name = line;
        while (*name == ' ' || *name == '\t') name++;
        float link = 0.0f, level = 0.0f;
        if (sscanf(colon + 1, "%*x %f %f", &link, &level) < 2) continue;
        if (level >= 0.0f || level < -120.0f) continue; /* only genuine dBm readings */
        snprintf(out[n].name, sizeof(out[n].name), "%s", name);
        out[n].dbm = (int)level;
        n++;
    }
    fclose(f);
    return n;
}

/* Network name and negotiated bit rate through the wireless-extensions ioctls. Both are
   best-effort: newer drivers without WEXT simply leave them empty. */
static void linux_wifi_link(const char *ifname, char *ssid, size_t ssid_cap, uint64_t *rate_mbps) {
    ssid[0] = '\0';
    *rate_mbps = 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return;
    struct iwreq req;
    char essid[IW_ESSID_MAX_SIZE + 1];
    memset(&req, 0, sizeof(req));
    memset(essid, 0, sizeof(essid));
    strncpy(req.ifr_name, ifname, IFNAMSIZ - 1);
    req.u.essid.pointer = essid;
    req.u.essid.length = IW_ESSID_MAX_SIZE;
    if (ioctl(fd, SIOCGIWESSID, &req) == 0) {
        size_t len = req.u.essid.length;
        if (len > IW_ESSID_MAX_SIZE) len = IW_ESSID_MAX_SIZE;
        essid[len] = '\0';
        snprintf(ssid, ssid_cap, "%s", essid);
    }
    memset(&req, 0, sizeof(req));
    strncpy(req.ifr_name, ifname, IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIWRATE, &req) == 0 && req.u.bitrate.value > 0) {
        *rate_mbps = (uint64_t)req.u.bitrate.value / 1000000ULL;
    }
    close(fd);
}

/* Rows: iface, rx bytes, tx bytes, up, label, kind, ipv4, link Mb/s, signal dBm (0 = unknown),
   ssid, rx packets, tx packets, rx errors, tx errors. */
int64_t xray_sys_nets(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    IfaceIpEntry ips[64];
    int ip_cnt = collect_iface_ipv4s(ips, 64);
    LinuxWifiSignal sigs[8];
    int sig_cnt = linux_read_wifi_signals(sigs, 8);

    FILE *f = fopen("/proc/net/dev", "r");
    if (!f) return 0;
    char line[512];
    int row = 0;
    while (fgets(line, sizeof(line), f)) {
        row++;
        if (row <= 2) continue;
        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = '\0';
        char *name = line;
        while (*name == ' ' || *name == '\t') name++;
        if (strcmp(name, "lo") == 0) continue;
        unsigned long long rx = 0, rx_pkts = 0, rx_errs = 0, a3 = 0, a4 = 0, a5 = 0, a6 = 0, a7 = 0;
        unsigned long long tx = 0, tx_pkts = 0, tx_errs = 0;
        int got = sscanf(colon + 1, "%llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
                         &rx, &rx_pkts, &rx_errs, &a3, &a4, &a5, &a6, &a7, &tx, &tx_pkts, &tx_errs);
        if (got < 9) continue;
        int is_up = 0;
        char op_path[256], op_buf[32];
        snprintf(op_path, sizeof(op_path), "/sys/class/net/%s/operstate", name);
        if (read_small_file(op_path, op_buf, sizeof(op_buf))) {
            trim_trailing_ws(op_buf);
            if (strcmp(op_buf, "up") == 0 || strcmp(op_buf, "unknown") == 0) is_up = 1;
        }
        const char *label = name;
        const char *kind = "other";
        char wpath[256];
        struct stat wst;
        snprintf(wpath, sizeof(wpath), "/sys/class/net/%s/wireless", name);
        if (stat(wpath, &wst) == 0 || strncmp(name, "wl", 2) == 0) {
            label = "Wi-Fi";
            kind = "wifi";
        } else if (strncmp(name, "wg", 2) == 0 || strncmp(name, "tun", 3) == 0 ||
                   strncmp(name, "tailscale", 9) == 0) {
            label = "VPN / Tunnel";
            kind = "vpn";
        } else if (linux_is_virtual_iface(name)) {
            label = "Virtual / Bridge";
            kind = "virtual";
        } else if (strncmp(name, "en", 2) == 0 || strncmp(name, "eth", 3) == 0) {
            label = "Ethernet";
            kind = "eth";
        }
        const char *ipv4 = find_iface_ipv4(ips, ip_cnt, name);

        uint64_t speed_mbps = 0;
        int signal_dbm = 0;
        char ssid[IW_ESSID_MAX_SIZE + 1] = "";
        if (strcmp(kind, "wifi") == 0) {
            if (is_up) linux_wifi_link(name, ssid, sizeof(ssid), &speed_mbps);
            for (int i = 0; i < sig_cnt; i++) {
                if (strcmp(sigs[i].name, name) == 0) { signal_dbm = sigs[i].dbm; break; }
            }
        } else if (is_up && strcmp(kind, "eth") == 0) {
            /* Reads -1 or fails while the link is down. */
            char sp_path[256];
            int64_t sp = 0;
            snprintf(sp_path, sizeof(sp_path), "/sys/class/net/%s/speed", name);
            if (read_i64_file(sp_path, &sp) && sp > 0 && sp < 1000000) speed_mbps = (uint64_t)sp;
        }

        if (!out_append_clean(&o, name, 64)) break;
        if (!out_printf(&o, "\t%llu\t%llu\t%d\t", (unsigned long long)rx, (unsigned long long)tx, is_up)) {
            break;
        }
        if (!out_append_clean(&o, label, 64)) break;
        if (!out_append_mem(&o, "\t", 1)) break;
        if (!out_append_clean(&o, kind, 16)) break;
        if (!out_append_mem(&o, "\t", 1)) break;
        if (!out_append_clean(&o, ipv4, 32)) break;
        if (!out_printf(&o, "\t%llu\t%d\t", (unsigned long long)speed_mbps, signal_dbm)) break;
        if (!out_append_clean(&o, ssid, IW_ESSID_MAX_SIZE)) break;
        if (!out_printf(&o, "\t%llu\t%llu\t%llu\t%llu\n",
                        (unsigned long long)rx_pkts, (unsigned long long)tx_pkts,
                        (unsigned long long)rx_errs, (unsigned long long)tx_errs)) {
            break;
        }
    }
    fclose(f);
    return out_finish(&o);
}

static bool linux_probe_nvml(OutBuf *o) {
    /* Best-effort NVIDIA NVML via dlopen cached once so zero link dependency and no
     * repeated dlopen/nvmlInit/dlclose churn every 5 seconds. */
    typedef int (*fn_init)(void);
    typedef int (*fn_count)(unsigned int *);
    typedef int (*fn_get_handle)(unsigned int, void **);
    typedef int (*fn_get_name)(void *, char *, unsigned int);
    typedef struct { unsigned int gpu; unsigned int memory; } NvmlUtil;
    typedef struct { unsigned long long total; unsigned long long free; unsigned long long used; } NvmlMem;
    typedef int (*fn_get_util)(void *, NvmlUtil *);
    typedef int (*fn_get_mem)(void *, NvmlMem *);
    typedef int (*fn_get_temp)(void *, unsigned int, unsigned int *);

    static int nvml_state = 0; /* 0=unprobed, 1=ready, -1=unavailable */
    static void *nvml_lib = NULL;
    static fn_count count_fn = NULL;
    static fn_get_handle handle_fn = NULL;
    static fn_get_name name_fn = NULL;
    static fn_get_util util_fn = NULL;
    static fn_get_mem mem_fn = NULL;
    static fn_get_temp temp_fn = NULL;

    if (nvml_state < 0) return false;
    if (nvml_state == 0) {
        nvml_lib = dlopen("libnvidia-ml.so.1", RTLD_LAZY | RTLD_LOCAL);
        if (!nvml_lib) {
            nvml_state = -1;
            return false;
        }
        fn_init init_fn = (fn_init)dlsym(nvml_lib, "nvmlInit_v2");
        count_fn = (fn_count)dlsym(nvml_lib, "nvmlDeviceGetCount_v2");
        handle_fn = (fn_get_handle)dlsym(nvml_lib, "nvmlDeviceGetHandleByIndex_v2");
        name_fn = (fn_get_name)dlsym(nvml_lib, "nvmlDeviceGetName");
        util_fn = (fn_get_util)dlsym(nvml_lib, "nvmlDeviceGetUtilizationRates");
        mem_fn = (fn_get_mem)dlsym(nvml_lib, "nvmlDeviceGetMemoryInfo");
        temp_fn = (fn_get_temp)dlsym(nvml_lib, "nvmlDeviceGetTemperature");
        if (!init_fn || !count_fn || !handle_fn || init_fn() != 0) {
            dlclose(nvml_lib);
            nvml_lib = NULL;
            nvml_state = -1;
            return false;
        }
        nvml_state = 1;
    }

    bool added = false;
    unsigned int n = 0;
    if (count_fn(&n) == 0) {
        for (unsigned int i = 0; i < n && i < 8; i++) {
            void *dev = NULL;
            if (handle_fn(i, &dev) != 0 || !dev) continue;
            char name[96] = "NVIDIA GPU";
            if (name_fn) name_fn(dev, name, sizeof(name));
            NvmlUtil u = {0, 0};
            if (util_fn) util_fn(dev, &u);
            NvmlMem m = {0, 0, 0};
            if (mem_fn) mem_fn(dev, &m);
            unsigned int temp_c = 0;
            if (temp_fn) temp_fn(dev, 0, &temp_c);
            if (!out_append_clean(o, name, 80)) break;
            if (!out_printf(o, "\t%u\t%llu\t%llu\t%u\n",
                            u.gpu, (unsigned long long)m.used, (unsigned long long)m.total, temp_c * 10u)) {
                break;
            }
            added = true;
        }
    }
    return added;
}

int64_t xray_sys_gpus(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    DIR *d = opendir("/sys/class/drm");
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (strncmp(ent->d_name, "card", 4) != 0) continue;
            if (strchr(ent->d_name, '-') != NULL) continue; /* skip connector entries like card1-DP-1 */
            char path[512];
            uint64_t busy = 0;
            uint64_t vram_used = 0, vram_total = 0;
            snprintf(path, sizeof(path), "/sys/class/drm/%s/device/gpu_busy_percent", ent->d_name);
            bool has_busy = read_u64_file(path, &busy);
            snprintf(path, sizeof(path), "/sys/class/drm/%s/device/mem_info_vram_used", ent->d_name);
            bool has_vu = read_u64_file(path, &vram_used);
            snprintf(path, sizeof(path), "/sys/class/drm/%s/device/mem_info_vram_total", ent->d_name);
            bool has_vt = read_u64_file(path, &vram_total);
            if (!has_busy && !has_vt) continue;

            char name[128];
            snprintf(name, sizeof(name), "GPU (%s)", ent->d_name);
            char prod[128];
            snprintf(path, sizeof(path), "/sys/class/drm/%s/device/product_name", ent->d_name);
            if (read_small_file(path, prod, sizeof(prod))) {
                trim_trailing_ws(prod);
                if (prod[0] != '\0') snprintf(name, sizeof(name), "%s", prod);
            } else {
                char uev[512];
                snprintf(path, sizeof(path), "/sys/class/drm/%s/device/uevent", ent->d_name);
                if (read_small_file(path, uev, sizeof(uev))) {
                    char *drv = strstr(uev, "DRIVER=");
                    if (drv) {
                        drv += 7;
                        char *nl = strchr(drv, '\n');
                        if (nl) *nl = '\0';
                        if (strcmp(drv, "amdgpu") == 0) snprintf(name, sizeof(name), "AMD Radeon (%s)", ent->d_name);
                        else if (strcmp(drv, "i915") == 0 || strcmp(drv, "xe") == 0) snprintf(name, sizeof(name), "Intel GPU (%s)", ent->d_name);
                        else snprintf(name, sizeof(name), "%s (%s)", drv, ent->d_name);
                    }
                }
            }

            /* Try GPU hwmon temp1_input */
            uint32_t temp_x10 = 0;
            snprintf(path, sizeof(path), "/sys/class/drm/%s/device/hwmon", ent->d_name);
            DIR *hd = opendir(path);
            if (hd) {
                struct dirent *he;
                while ((he = readdir(hd)) != NULL) {
                    if (strncmp(he->d_name, "hwmon", 5) != 0) continue;
                    char tpath[640];
                    snprintf(tpath, sizeof(tpath), "%s/%s/temp1_input", path, he->d_name);
                    int64_t mc = 0;
                    if (read_i64_file(tpath, &mc) && mc > 0) {
                        temp_x10 = (uint32_t)(mc / 100);
                        break;
                    }
                }
                closedir(hd);
            }

            if (!has_vu) vram_used = 0;
            if (!out_append_clean(&o, name, 80)) break;
            if (!out_printf(&o, "\t%llu\t%llu\t%llu\t%u\n",
                            (unsigned long long)(busy > 100 ? 100 : busy),
                            (unsigned long long)vram_used,
                            (unsigned long long)vram_total,
                            temp_x10)) {
                break;
            }
        }
        closedir(d);
    }
    linux_probe_nvml(&o);
    return out_finish(&o);
}

int64_t xray_sys_thermals(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    int added = 0;

    /* Prefer /sys/class/hwmon for accurate labeled CPU/GPU/NVMe sensors */
    DIR *d = opendir("/sys/class/hwmon");
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL && added < 24) {
            if (ent->d_name[0] == '.') continue;
            char base[320], chip[64];
            snprintf(base, sizeof(base), "/sys/class/hwmon/%s", ent->d_name);
            char npath[384];
            snprintf(npath, sizeof(npath), "%s/name", base);
            if (!read_small_file(npath, chip, sizeof(chip))) snprintf(chip, sizeof(chip), "%s", ent->d_name);
            trim_trailing_ws(chip);

            for (int idx = 1; idx <= 8 && added < 24; idx++) {
                char tpath[384], lpath[384], lbl[64];
                snprintf(tpath, sizeof(tpath), "%s/temp%d_input", base, idx);
                int64_t mc = 0;
                if (!read_i64_file(tpath, &mc) || mc <= 0 || mc > 150000) continue;

                snprintf(lpath, sizeof(lpath), "%s/temp%d_label", base, idx);
                char full_lbl[128];
                if (read_small_file(lpath, lbl, sizeof(lbl))) {
                    trim_trailing_ws(lbl);
                    snprintf(full_lbl, sizeof(full_lbl), "%s · %s", chip, lbl);
                } else {
                    snprintf(full_lbl, sizeof(full_lbl), "%s #%d", chip, idx);
                }
                if (!out_append_clean(&o, full_lbl, 80)) break;
                if (!out_printf(&o, "\t%lld\n", (long long)(mc / 100))) break;
                added++;
            }
        }
        closedir(d);
    }

    /* Fallback to /sys/class/thermal if hwmon yielded nothing */
    if (added == 0) {
        DIR *td = opendir("/sys/class/thermal");
        if (td) {
            struct dirent *ent;
            while ((ent = readdir(td)) != NULL && added < 16) {
                if (strncmp(ent->d_name, "thermal_zone", 12) != 0) continue;
                char tpath[384], lpath[384], ztype[64];
                snprintf(tpath, sizeof(tpath), "/sys/class/thermal/%s/temp", ent->d_name);
                int64_t mc = 0;
                if (!read_i64_file(tpath, &mc) || mc <= 0 || mc > 150000) continue;
                snprintf(lpath, sizeof(lpath), "/sys/class/thermal/%s/type", ent->d_name);
                if (!read_small_file(lpath, ztype, sizeof(ztype))) snprintf(ztype, sizeof(ztype), "%s", ent->d_name);
                trim_trailing_ws(ztype);
                if (!out_append_clean(&o, ztype, 80)) break;
                if (!out_printf(&o, "\t%lld\n", (long long)(mc / 100))) break;
                added++;
            }
            closedir(td);
        }
    }
    return out_finish(&o);
}

/* Storage bytes a process has actually read and written. The kernel only shows this for the
   caller's own processes unless running as root. */
static bool linux_read_proc_io(int pid, uint64_t *rd, uint64_t *wr) {
    char path[64], buf[512];
    snprintf(path, sizeof(path), "/proc/%d/io", pid);
    if (!read_small_file(path, buf, sizeof(buf))) return false;
    const char *r = strstr(buf, "\nread_bytes:");
    const char *w = strstr(buf, "\nwrite_bytes:");
    if (!r || !w) return false;
    *rd = (uint64_t)strtoull(r + 12, NULL, 10);
    *wr = (uint64_t)strtoull(w + 13, NULL, 10);
    return true;
}

/* Swapped-out bytes of a process (0 for kernel threads, which have no VmSwap line). */
static uint64_t linux_read_proc_swap(int pid) {
    char path[64], buf[2048];
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    if (!read_small_file(path, buf, sizeof(buf))) return 0;
    const char *v = strstr(buf, "\nVmSwap:");
    if (!v) return 0;
    return (uint64_t)strtoull(v + 8, NULL, 10) * 1024ULL;
}

/* Rows: pid, ppid, uid, rss bytes, cpu ticks, state, user, name, cmdline, mem known,
   threads, age secs, nice, io read bytes, io write bytes, io known, swap bytes. */
int64_t xray_sys_procs(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    long page_sz = sysconf(_SC_PAGESIZE);
    uint64_t pg = (page_sz > 0) ? (uint64_t)page_sz : 4096ULL;
    long tck_l = sysconf(_SC_CLK_TCK);
    uint64_t tck = (tck_l > 0) ? (uint64_t)tck_l : 100ULL;
    double uptime = 0.0;
    char upbuf[64];
    if (read_small_file("/proc/uptime", upbuf, sizeof(upbuf))) sscanf(upbuf, "%lf", &uptime);

    DIR *d = opendir("/proc");
    if (!d) return 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        int pid = atoi(ent->d_name);
        if (pid <= 0) continue;

        char spath[256], sbuf[1024];
        snprintf(spath, sizeof(spath), "/proc/%d/stat", pid);
        if (!read_small_file(spath, sbuf, sizeof(sbuf))) continue;

        /* Find last ')' because comm can contain spaces or parens */
        char *lp = strchr(sbuf, '(');
        char *rp = strrchr(sbuf, ')');
        if (!lp || !rp || rp <= lp) continue;
        char comm[128];
        size_t clen = (size_t)(rp - lp - 1);
        if (clen >= sizeof(comm)) clen = sizeof(comm) - 1;
        memcpy(comm, lp + 1, clen);
        comm[clen] = '\0';

        char state = '?';
        int ppid = 0;
        unsigned long long utime = 0, stime = 0, starttime = 0;
        long nice_v = 0, threads = 0;
        long long rss_pages = 0;
        /* Fields after ") ": state(3) ppid(4) pgrp(5) session(6) tty(7) tpgid(8) flags(9)
           minflt(10) cminflt(11) majflt(12) cmajflt(13) utime(14) stime(15)
           cutime(16) cstime(17) prio(18) nice(19) threads(20) itreal(21) starttime(22) vsize(23) rss(24) */
        int parsed = sscanf(rp + 2,
            "%c %d %*d %*d %*d %*d %*u %*u %*u %*u %*u %llu %llu %*d %*d %*d %ld %ld %*d %llu %*u %lld",
            &state, &ppid, &utime, &stime, &nice_v, &threads, &starttime, &rss_pages);
        if (parsed < 8) continue;
        uint64_t rss_bytes = (rss_pages > 0) ? ((uint64_t)rss_pages * pg) : 0;
        double started = (double)starttime / (double)tck;
        uint64_t age_secs = (uptime > started) ? (uint64_t)(uptime - started) : 0;

        /* UID from stat(/proc/<pid>) */
        struct stat st;
        uid_t uid = 0;
        char pdir[64];
        snprintf(pdir, sizeof(pdir), "/proc/%d", pid);
        if (stat(pdir, &st) == 0) uid = st.st_uid;
        char uid_fb[32];
        const char *uname = lookup_uid_name(uid, uid_fb);

        /* Best-effort cmdline for nicer display */
        char cpath[256], cmd[160];
        cmd[0] = '\0';
        snprintf(cpath, sizeof(cpath), "/proc/%d/cmdline", pid);
        FILE *cf = fopen(cpath, "r");
        if (cf) {
            size_t cn = fread(cmd, 1, sizeof(cmd) - 1, cf);
            fclose(cf);
            for (size_t i = 0; i < cn; i++) {
                if (cmd[i] == '\0') cmd[i] = ' ';
            }
            cmd[cn] = '\0';
            trim_trailing_ws(cmd);
        }

        uint64_t io_rd = 0, io_wr = 0;
        bool io_known = linux_read_proc_io(pid, &io_rd, &io_wr);
        uint64_t swap_bytes = linux_read_proc_swap(pid);

        if (!out_printf(&o, "%d\t%d\t%u\t%llu\t%llu\t%c\t",
                        pid, ppid, (unsigned)uid,
                        (unsigned long long)rss_bytes,
                        (unsigned long long)(utime + stime),
                        state)) {
            break;
        }
        if (!out_append_clean(&o, uname, 32)) break;
        if (!out_append_mem(&o, "\t", 1)) break;
        if (!out_append_clean(&o, comm, 64)) break;
        if (!out_append_mem(&o, "\t", 1)) break;
        if (!out_append_clean(&o, cmd[0] ? cmd : comm, 128)) break;
        /* Column 10: 1 when the memory figure is a real reading. */
        if (!out_printf(&o, "\t1\t%ld\t%llu\t%ld\t%llu\t%llu\t%d\t%llu\n",
                        threads > 0 ? threads : 1L,
                        (unsigned long long)age_secs, nice_v,
                        (unsigned long long)io_rd, (unsigned long long)io_wr,
                        io_known ? 1 : 0, (unsigned long long)swap_bytes)) {
            break;
        }
    }
    closedir(d);
    return out_finish(&o);
}

static const char *linux_tcp_state_name(unsigned int st) {
    switch (st) {
        case 0x01: return "ESTABLISHED";
        case 0x02: return "SYN_SENT";
        case 0x03: return "SYN_RECV";
        case 0x04: return "FIN_WAIT1";
        case 0x05: return "FIN_WAIT2";
        case 0x06: return "TIME_WAIT";
        case 0x07: return "CLOSE";
        case 0x08: return "CLOSE_WAIT";
        case 0x09: return "LAST_ACK";
        case 0x0A: return "LISTEN";
        case 0x0B: return "CLOSING";
        default: return "OTHER";
    }
}

static bool linux_format_hex_addr(const char *hex, bool v6, unsigned int port, char *out, size_t cap) {
    if (!v6) {
        unsigned int addr = 0;
        if (sscanf(hex, "%x", &addr) != 1) return false;
        struct in_addr in;
        in.s_addr = (in_addr_t)addr;
        char ip[INET_ADDRSTRLEN];
        if (!inet_ntop(AF_INET, &in, ip, sizeof(ip))) return false;
        snprintf(out, cap, "%s:%u", ip, port);
        return true;
    }
    if (strlen(hex) < 32) return false;
    struct in6_addr in6;
    for (int i = 0; i < 4; i++) {
        unsigned int w = 0;
        if (sscanf(hex + i * 8, "%8x", &w) != 1) return false;
        memcpy(&in6.s6_addr[i * 4], &w, 4);
    }
    char ip6[INET6_ADDRSTRLEN];
    if (!inet_ntop(AF_INET6, &in6, ip6, sizeof(ip6))) return false;
    snprintf(out, cap, "[%s]:%u", ip6, port);
    return true;
}

static bool linux_is_interesting_open_file(const char *path) {
    if (!path || path[0] != '/') return false;
    if (strncmp(path, "/dev/", 5) == 0 || strncmp(path, "/proc/", 6) == 0 || strncmp(path, "/sys/", 5) == 0) {
        return false;
    }
    if (strstr(path, ".so") != NULL || strstr(path, "/fontconfig/") != NULL) return false;
    return true;
}

static bool linux_read_parent_step(int pid, int *ppid_out, char *name_out, size_t name_cap) {
    char spath[64];
    char sbuf[1024];
    snprintf(spath, sizeof(spath), "/proc/%d/stat", pid);
    if (!read_small_file(spath, sbuf, sizeof(sbuf))) return false;
    char *lp = strchr(sbuf, '(');
    char *rp = strrchr(sbuf, ')');
    if (!lp || !rp || rp <= lp) return false;
    size_t nlen = (size_t)(rp - lp - 1);
    if (nlen >= name_cap) nlen = name_cap - 1;
    memcpy(name_out, lp + 1, nlen);
    name_out[nlen] = '\0';
    char st_ch = 'S';
    int ppid = 0;
    if (sscanf(rp + 2, "%c %d", &st_ch, &ppid) < 2) return false;
    *ppid_out = ppid;
    return true;
}

int64_t xray_sys_proc_detail(int32_t pid, uint8_t *buf, size_t cap) {
    if (pid <= 0) return 0;
    OutBuf o;
    out_init(&o, buf, cap);

    char pbuf[128];
    char linkbuf[PATH_MAX];

    snprintf(pbuf, sizeof(pbuf), "/proc/%d/exe", (int)pid);
    ssize_t n = readlink(pbuf, linkbuf, sizeof(linkbuf) - 1);
    if (n > 0) {
        linkbuf[n] = '\0';
        if (!out_append_mem(&o, "exe\t", 4) || !out_append_clean(&o, linkbuf, 400) || !out_append_mem(&o, "\n", 1)) {
            return out_finish(&o);
        }
    }

    snprintf(pbuf, sizeof(pbuf), "/proc/%d/cwd", (int)pid);
    n = readlink(pbuf, linkbuf, sizeof(linkbuf) - 1);
    if (n > 0) {
        linkbuf[n] = '\0';
        if (!out_append_mem(&o, "cwd\t", 4) || !out_append_clean(&o, linkbuf, 400) || !out_append_mem(&o, "\n", 1)) {
            return out_finish(&o);
        }
    }

    snprintf(pbuf, sizeof(pbuf), "/proc/%d/cmdline", (int)pid);
    FILE *cf = fopen(pbuf, "r");
    if (cf) {
        char cmd[512];
        size_t rn = fread(cmd, 1, sizeof(cmd) - 1, cf);
        fclose(cf);
        if (rn > 0) {
            for (size_t i = 0; i < rn; i++) {
                if (cmd[i] == '\0') cmd[i] = ' ';
            }
            cmd[rn] = '\0';
            trim_trailing_ws(cmd);
            if (cmd[0] != '\0') {
                if (!out_append_mem(&o, "cmdline\t", 8) || !out_append_clean(&o, cmd, 500) || !out_append_mem(&o, "\n", 1)) {
                    return out_finish(&o);
                }
            }
        }
    }

    /* Parent chain (root -> ... -> parent -> self). */
    char chain_names[8][64];
    int chain_n = 0;
    int cur = (int)pid;
    for (int hop = 0; hop < 8 && cur > 0; hop++) {
        int ppid = 0;
        char nm[64] = "";
        if (!linux_read_parent_step(cur, &ppid, nm, sizeof(nm))) break;
        snprintf(chain_names[chain_n++], sizeof(chain_names[0]), "%s", nm);
        if (ppid <= 0 || ppid == cur) break;
        cur = ppid;
    }
    if (chain_n > 1) {
        if (!out_append_mem(&o, "ancestors\t", 10)) return out_finish(&o);
        for (int i = chain_n - 1; i >= 0; i--) {
            if (i < chain_n - 1 && !out_append_mem(&o, " -> ", 4)) return out_finish(&o);
            if (!out_append_clean(&o, chain_names[i], 48)) return out_finish(&o);
        }
        if (!out_append_mem(&o, "\n", 1)) return out_finish(&o);
    }

    /* Open FDs: count total, collect socket inodes and notable open files. */
    uint64_t sock_inos[64];
    int sock_n = 0;
    char open_files[10][384];
    uint64_t open_sizes[10];
    int file_n = 0;
    uint64_t fd_count = 0;

    snprintf(pbuf, sizeof(pbuf), "/proc/%d/fd", (int)pid);
    DIR *fd_dir = opendir(pbuf);
    if (fd_dir) {
        struct dirent *fe;
        while ((fe = readdir(fd_dir)) != NULL && fd_count < 4096) {
            if (fe->d_name[0] == '.') continue;
            fd_count++;
            char fpath[256];
            snprintf(fpath, sizeof(fpath), "/proc/%d/fd/%s", (int)pid, fe->d_name);
            ssize_t ln = readlink(fpath, linkbuf, sizeof(linkbuf) - 1);
            if (ln <= 0) continue;
            linkbuf[ln] = '\0';
            if (strncmp(linkbuf, "socket:[", 8) == 0) {
                if (sock_n < 64) {
                    sock_inos[sock_n++] = strtoull(linkbuf + 8, NULL, 10);
                }
            } else if (file_n < 10 && linux_is_interesting_open_file(linkbuf)) {
                bool dup = false;
                for (int k = 0; k < file_n; k++) {
                    if (strcmp(open_files[k], linkbuf) == 0) { dup = true; break; }
                }
                if (!dup) {
                    struct stat fst;
                    uint64_t sz = 0;
                    if (stat(fpath, &fst) == 0 && S_ISREG(fst.st_mode) && fst.st_size > 0) {
                        sz = (uint64_t)fst.st_size;
                    }
                    snprintf(open_files[file_n], sizeof(open_files[0]), "%s", linkbuf);
                    open_sizes[file_n] = sz;
                    file_n++;
                }
            }
        }
        closedir(fd_dir);
    }

    if (fd_count > 0) {
        if (!kv_u64(&o, "open_fds", fd_count)) return out_finish(&o);
    }

    /* Match socket inodes against /proc/net/tcp and /proc/net/tcp6. */
    if (sock_n > 0) {
        static const char *const k_net[2] = { "/proc/net/tcp", "/proc/net/tcp6" };
        int emitted = 0;
        for (int t = 0; t < 2 && emitted < 24; t++) {
            FILE *nf = fopen(k_net[t], "r");
            if (!nf) continue;
            char line[512];
            int row = 0;
            while (fgets(line, sizeof(line), nf) && emitted < 24) {
                row++;
                if (row == 1) continue;
                char lhex[64], rhex[64];
                unsigned int lport = 0, rport = 0, state = 0;
                unsigned long long ino = 0;
                int got = sscanf(line, " %*u: %63[^:]:%x %63[^:]:%x %x %*s %*s %*s %*u %*u %llu",
                                 lhex, &lport, rhex, &rport, &state, &ino);
                if (got < 6 || ino == 0) continue;
                bool hit = false;
                for (int s = 0; s < sock_n; s++) {
                    if (sock_inos[s] == (uint64_t)ino) { hit = true; break; }
                }
                if (!hit) continue;
                char lstr[96], rstr[96];
                if (!linux_format_hex_addr(lhex, t == 1, lport, lstr, sizeof(lstr))) continue;
                if (!linux_format_hex_addr(rhex, t == 1, rport, rstr, sizeof(rstr))) continue;
                if (!out_printf(&o, "conn\t%s\t%s\t%s\t%s\n",
                                t == 1 ? "tcp6" : "tcp", lstr, rstr, linux_tcp_state_name(state))) {
                    break;
                }
                emitted++;
            }
            fclose(nf);
        }
    }

    for (int i = 0; i < file_n; i++) {
        if (!out_printf(&o, "file\t%llu\t", (unsigned long long)open_sizes[i])) break;
        if (!out_append_clean(&o, open_files[i], 360)) break;
        if (!out_append_mem(&o, "\n", 1)) break;
    }

    return out_finish(&o);
}

typedef struct {
    int32_t pid;
    char name[64];
    uint64_t bytes;
    uint32_t count;
} GhostProcRow;

static int cmp_ghost_proc_row(const void *a, const void *b) {
    const GhostProcRow *ga = (const GhostProcRow *)a;
    const GhostProcRow *gb = (const GhostProcRow *)b;
    if (ga->bytes != gb->bytes) return (gb->bytes > ga->bytes) ? 1 : -1;
    return (ga->pid < gb->pid) ? -1 : (ga->pid > gb->pid ? 1 : 0);
}

static bool linux_is_pseudo_deleted_target(const char *path) {
    return strncmp(path, "/memfd:", 7) == 0 ||
           strncmp(path, "/dev/shm/", 9) == 0 ||
           strncmp(path, "/SYSV", 5) == 0 ||
           strncmp(path, "/drm", 4) == 0 ||
           strncmp(path, "anon_inode:", 11) == 0;
}

int64_t xray_sys_ghost_files(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    DIR *proc_dir = opendir("/proc");
    if (!proc_dir) return 0;

    GhostProcRow rows[32];
    int row_n = 0;
    struct dirent *pe;
    while ((pe = readdir(proc_dir)) != NULL) {
        if (pe->d_name[0] < '1' || pe->d_name[0] > '9') continue;
        char *endp = NULL;
        long pid_l = strtol(pe->d_name, &endp, 10);
        if (!endp || *endp != '\0' || pid_l <= 1) continue;

        char fd_dir_path[128];
        snprintf(fd_dir_path, sizeof(fd_dir_path), "/proc/%ld/fd", pid_l);
        DIR *fdd = opendir(fd_dir_path);
        if (!fdd) continue;

        uint64_t seen_dev[64];
        uint64_t seen_ino[64];
        int seen_n = 0;
        uint64_t total_bytes = 0;
        uint32_t file_cnt = 0;
        int checked = 0;

        struct dirent *fe;
        while ((fe = readdir(fdd)) != NULL && checked < 2048) {
            if (fe->d_name[0] == '.') continue;
            checked++;
            char fpath[256];
            snprintf(fpath, sizeof(fpath), "/proc/%ld/fd/%s", pid_l, fe->d_name);
            char linkbuf[PATH_MAX];
            ssize_t ln = readlink(fpath, linkbuf, sizeof(linkbuf) - 1);
            if (ln <= 10) continue;
            linkbuf[ln] = '\0';
            if (memcmp(linkbuf + ln - 10, " (deleted)", 10) != 0) continue;
            if (linux_is_pseudo_deleted_target(linkbuf)) continue;

            struct stat fst;
            if (stat(fpath, &fst) != 0) continue;
            if (!S_ISREG(fst.st_mode) || fst.st_nlink != 0 || fst.st_size <= 0) continue;

            bool dup = false;
            for (int k = 0; k < seen_n; k++) {
                if (seen_dev[k] == (uint64_t)fst.st_dev && seen_ino[k] == (uint64_t)fst.st_ino) {
                    dup = true;
                    break;
                }
            }
            if (dup) continue;
            if (seen_n < 64) {
                seen_dev[seen_n] = (uint64_t)fst.st_dev;
                seen_ino[seen_n] = (uint64_t)fst.st_ino;
                seen_n++;
            }
            uint64_t b = (fst.st_blocks > 0) ? ((uint64_t)fst.st_blocks * 512ULL) : (uint64_t)fst.st_size;
            total_bytes += b;
            file_cnt++;
        }
        closedir(fdd);

        if (total_bytes < (1ULL * 1024ULL * 1024ULL) || file_cnt == 0) continue;

        char nm[64] = "";
        char comm_path[128];
        snprintf(comm_path, sizeof(comm_path), "/proc/%ld/comm", pid_l);
        if (read_small_file(comm_path, nm, sizeof(nm)) > 0) {
            trim_trailing_ws(nm);
        }
        if (nm[0] == '\0') snprintf(nm, sizeof(nm), "pid-%ld", pid_l);

        if (row_n < 32) {
            rows[row_n].pid = (int32_t)pid_l;
            snprintf(rows[row_n].name, sizeof(rows[row_n].name), "%s", nm);
            rows[row_n].bytes = total_bytes;
            rows[row_n].count = file_cnt;
            row_n++;
        } else {
            int min_i = 0;
            for (int i = 1; i < row_n; i++) {
                if (rows[i].bytes < rows[min_i].bytes) min_i = i;
            }
            if (total_bytes > rows[min_i].bytes) {
                rows[min_i].pid = (int32_t)pid_l;
                snprintf(rows[min_i].name, sizeof(rows[min_i].name), "%s", nm);
                rows[min_i].bytes = total_bytes;
                rows[min_i].count = file_cnt;
            }
        }
    }
    closedir(proc_dir);

    if (row_n == 0) return 0;
    qsort(rows, (size_t)row_n, sizeof(GhostProcRow), cmp_ghost_proc_row);
    int limit = row_n < 8 ? row_n : 8;
    for (int i = 0; i < limit; i++) {
        if (!out_printf(&o, "%d\t", (int)rows[i].pid)) break;
        if (!out_append_clean(&o, rows[i].name, 60)) break;
        if (!out_printf(&o, "\t%llu\t%u\n", (unsigned long long)rows[i].bytes, rows[i].count)) break;
    }
    return out_finish(&o);
}

/* Rows: name, model, kind, size bytes, read bytes, write bytes, read ops, write ops,
   read ms, write ms, busy ms, temp C x10, wear pct (0=unknown), smart_warn (0/1). */
int64_t xray_sys_drives(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    FILE *f = fopen("/proc/diskstats", "r");
    if (!f) return 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        unsigned int major = 0, minor = 0;
        char dev[64];
        unsigned long long rd_ios = 0, rd_merges = 0, rd_sectors = 0, rd_ticks = 0;
        unsigned long long wr_ios = 0, wr_merges = 0, wr_sectors = 0, wr_ticks = 0;
        unsigned long long in_flight = 0, io_ticks = 0;
        int n = sscanf(line, "%u %u %63s %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
                       &major, &minor, dev, &rd_ios, &rd_merges, &rd_sectors, &rd_ticks,
                       &wr_ios, &wr_merges, &wr_sectors, &wr_ticks, &in_flight, &io_ticks);
        if (n < 13 || !linux_is_physical_disk(dev)) continue;

        char path[384];
        char model[96] = "";
        snprintf(path, sizeof(path), "/sys/block/%s/device/model", dev);
        if (read_small_file(path, model, sizeof(model))) trim_trailing_ws(model);

        uint64_t sectors = 0, rotational = 0, removable = 0;
        snprintf(path, sizeof(path), "/sys/block/%s/size", dev);
        if (!read_u64_file(path, &sectors)) sectors = 0;
        snprintf(path, sizeof(path), "/sys/block/%s/queue/rotational", dev);
        if (!read_u64_file(path, &rotational)) rotational = 0;
        snprintf(path, sizeof(path), "/sys/block/%s/removable", dev);
        if (!read_u64_file(path, &removable)) removable = 0;
        if (sectors == 0) continue; /* empty card reader slot */

        const char *kind = "SSD";
        if (strncmp(dev, "nvme", 4) == 0) kind = "NVMe";
        else if (strncmp(dev, "mmcblk", 6) == 0) kind = "SD / eMMC";
        else if (removable) kind = "Removable";
        else if (rotational) kind = "HDD";

        /* NVMe controllers publish their temperature through a hwmon child. */
        uint32_t temp_x10 = 0;
        snprintf(path, sizeof(path), "/sys/block/%s/device", dev);
        DIR *hd = opendir(path);
        if (hd) {
            struct dirent *he;
            while ((he = readdir(hd)) != NULL) {
                if (strncmp(he->d_name, "hwmon", 5) != 0) continue;
                char tpath[704];
                int64_t mc = 0;
                snprintf(tpath, sizeof(tpath), "%s/%s/temp1_input", path, he->d_name);
                if (read_i64_file(tpath, &mc) && mc > 0 && mc < 150000) temp_x10 = (uint32_t)(mc / 100);
                break;
            }
            closedir(hd);
        }

        /* Best-effort unprivileged SSD wear & health attributes from sysfs. */
        uint32_t wear_pct = 0;
        uint32_t smart_warn = 0;
        uint64_t pu = 0;
        snprintf(path, sizeof(path), "/sys/block/%s/device/percentage_used", dev);
        if (read_u64_file(path, &pu) && pu <= 255) {
            wear_pct = (uint32_t)pu;
        } else {
            snprintf(path, sizeof(path), "/sys/block/%s/device/device/percentage_used", dev);
            if (read_u64_file(path, &pu) && pu <= 255) wear_pct = (uint32_t)pu;
        }
        if (wear_pct == 0) {
            char lt[64] = "";
            snprintf(path, sizeof(path), "/sys/block/%s/device/life_time", dev);
            if (read_small_file(path, lt, sizeof(lt))) {
                unsigned int a = 0, b = 0;
                if (sscanf(lt, "%x %x", &a, &b) >= 1) {
                    unsigned int mx = a > b ? a : b;
                    if (mx >= 1 && mx <= 11) wear_pct = (mx - 1u) * 10u;
                }
            }
        }
        char eol[32] = "";
        snprintf(path, sizeof(path), "/sys/block/%s/device/pre_eol_info", dev);
        if (read_small_file(path, eol, sizeof(eol))) {
            unsigned int ev = 0;
            if (sscanf(eol, "%x", &ev) == 1 && ev >= 2) smart_warn = 1;
        }

        if (!out_append_clean(&o, dev, 32)) break;
        if (!out_append_mem(&o, "\t", 1)) break;
        if (!out_append_clean(&o, model[0] ? model : dev, 64)) break;
        if (!out_printf(&o, "\t%s\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t%u\t%u\t%u\n", kind,
                        (unsigned long long)(sectors * 512ULL),
                        (unsigned long long)(rd_sectors * 512ULL),
                        (unsigned long long)(wr_sectors * 512ULL),
                        rd_ios, wr_ios, rd_ticks, wr_ticks, io_ticks, temp_x10, wear_pct, smart_warn)) {
            break;
        }
    }
    fclose(f);
    return out_finish(&o);
}

/* Rows: "fan", label, rpm | "power", label, milliwatts | "energy", label, microjoules, wrap. */
int64_t xray_sys_sensors(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    int added = 0;
    DIR *d = opendir("/sys/class/hwmon");
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL && added < 32) {
            if (ent->d_name[0] == '.') continue;
            char base[320], chip[64], path[384], lbl[64], full[160];
            snprintf(base, sizeof(base), "/sys/class/hwmon/%s", ent->d_name);
            snprintf(path, sizeof(path), "%s/name", base);
            if (!read_small_file(path, chip, sizeof(chip))) snprintf(chip, sizeof(chip), "%s", ent->d_name);
            trim_trailing_ws(chip);
            /* A battery's draw is already the header's battery_power_mw. */
            if (strncmp(chip, "BAT", 3) == 0) continue;

            for (int idx = 1; idx <= 8 && added < 32; idx++) {
                uint64_t rpm = 0;
                snprintf(path, sizeof(path), "%s/fan%d_input", base, idx);
                if (!read_u64_file(path, &rpm) || rpm == 0 || rpm > 30000) continue;
                snprintf(path, sizeof(path), "%s/fan%d_label", base, idx);
                if (read_small_file(path, lbl, sizeof(lbl))) {
                    trim_trailing_ws(lbl);
                    snprintf(full, sizeof(full), "%s · %s", chip, lbl);
                } else {
                    snprintf(full, sizeof(full), "%s fan %d", chip, idx);
                }
                if (!out_append_mem(&o, "fan\t", 4)) break;
                if (!out_append_clean(&o, full, 80)) break;
                if (!out_printf(&o, "\t%llu\n", (unsigned long long)rpm)) break;
                added++;
            }
            for (int idx = 1; idx <= 4 && added < 32; idx++) {
                uint64_t uw = 0;
                snprintf(path, sizeof(path), "%s/power%d_input", base, idx);
                if (!read_u64_file(path, &uw)) {
                    snprintf(path, sizeof(path), "%s/power%d_average", base, idx);
                    if (!read_u64_file(path, &uw)) continue;
                }
                if (uw == 0 || uw > 2000000000ULL) continue;
                snprintf(path, sizeof(path), "%s/power%d_label", base, idx);
                if (read_small_file(path, lbl, sizeof(lbl))) {
                    trim_trailing_ws(lbl);
                    snprintf(full, sizeof(full), "%s · %s", chip, lbl);
                } else {
                    snprintf(full, sizeof(full), "%s power %d", chip, idx);
                }
                if (!out_append_mem(&o, "power\t", 6)) break;
                if (!out_append_clean(&o, full, 80)) break;
                if (!out_printf(&o, "\t%llu\n", (unsigned long long)(uw / 1000ULL))) break;
                added++;
            }
        }
        closedir(d);
    }

    /* RAPL energy counters (CPU package draw); most distributions restrict these to root. */
    DIR *pd = opendir("/sys/class/powercap");
    if (pd) {
        struct dirent *ent;
        while ((ent = readdir(pd)) != NULL && added < 40) {
            /* Top-level zones only: "intel-rapl:0", not the "intel-rapl:0:0" sub-domains. */
            if (strncmp(ent->d_name, "intel-rapl:", 11) != 0) continue;
            if (strchr(ent->d_name + 11, ':') != NULL) continue;
            char path[384], zone[64];
            uint64_t uj = 0, wrap = 0;
            snprintf(path, sizeof(path), "/sys/class/powercap/%s/energy_uj", ent->d_name);
            if (!read_u64_file(path, &uj)) continue;
            snprintf(path, sizeof(path), "/sys/class/powercap/%s/max_energy_range_uj", ent->d_name);
            if (!read_u64_file(path, &wrap)) wrap = 0;
            snprintf(path, sizeof(path), "/sys/class/powercap/%s/name", ent->d_name);
            if (!read_small_file(path, zone, sizeof(zone))) snprintf(zone, sizeof(zone), "%s", ent->d_name);
            trim_trailing_ws(zone);
            if (!out_append_mem(&o, "energy\t", 7)) break;
            if (!out_append_clean(&o, zone, 60)) break;
            if (!out_printf(&o, "\t%llu\t%llu\n", (unsigned long long)uj, (unsigned long long)wrap)) break;
            added++;
        }
        closedir(pd);
    }
    return out_finish(&o);
}

/* Emits "<prefix>_some10" / "_some60" / "_full10" (stall percent x100) from a PSI file. */
static void linux_emit_pressure(OutBuf *o, const char *path, const char *prefix) {
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[256], key[48];
    while (fgets(line, sizeof(line), f)) {
        double a10 = 0.0, a60 = 0.0;
        if (sscanf(line, "some avg10=%lf avg60=%lf", &a10, &a60) == 2) {
            snprintf(key, sizeof(key), "%s_some10", prefix);
            kv_u64(o, key, (uint64_t)(a10 * 100.0 + 0.5));
            snprintf(key, sizeof(key), "%s_some60", prefix);
            kv_u64(o, key, (uint64_t)(a60 * 100.0 + 0.5));
        } else if (sscanf(line, "full avg10=%lf avg60=%lf", &a10, &a60) == 2) {
            snprintf(key, sizeof(key), "%s_full10", prefix);
            kv_u64(o, key, (uint64_t)(a10 * 100.0 + 0.5));
        }
    }
    fclose(f);
}

static void linux_emit_dmi(OutBuf *o, const char *key, const char *file) {
    char path[128], val[128];
    snprintf(path, sizeof(path), "/sys/class/dmi/id/%s", file);
    if (!read_small_file(path, val, sizeof(val))) return;
    trim_trailing_ws(val);
    /* Boards that never had the field filled in ship these placeholders. */
    if (strcmp(val, "Default string") == 0 || strcmp(val, "To Be Filled By O.E.M.") == 0 ||
        strcmp(val, "System Product Name") == 0 || strcmp(val, "System manufacturer") == 0) {
        return;
    }
    kv_str(o, key, val);
}

static void linux_emit_battery_health(OutBuf *o) {
    DIR *d = opendir("/sys/class/power_supply");
    if (!d) return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        char path[512], type_buf[64];
        snprintf(path, sizeof(path), "/sys/class/power_supply/%s/type", ent->d_name);
        if (!read_small_file(path, type_buf, sizeof(type_buf))) continue;
        trim_trailing_ws(type_buf);
        if (strcmp(type_buf, "Battery") != 0) continue;
        uint64_t cap_pct = 0;
        snprintf(path, sizeof(path), "/sys/class/power_supply/%s/capacity", ent->d_name);
        if (!read_u64_file(path, &cap_pct)) continue; /* same battery linux_read_battery picked */

        uint64_t full = 0, design = 0, now = 0, volt_uv = 0, cycles = 0, limit = 0;
        bool in_wh = true;
        snprintf(path, sizeof(path), "/sys/class/power_supply/%s/energy_full", ent->d_name);
        if (!read_u64_file(path, &full)) {
            in_wh = false;
            snprintf(path, sizeof(path), "/sys/class/power_supply/%s/charge_full", ent->d_name);
            if (!read_u64_file(path, &full)) full = 0;
        }
        snprintf(path, sizeof(path), "/sys/class/power_supply/%s/%s", ent->d_name,
                 in_wh ? "energy_full_design" : "charge_full_design");
        if (!read_u64_file(path, &design)) design = 0;
        snprintf(path, sizeof(path), "/sys/class/power_supply/%s/%s", ent->d_name,
                 in_wh ? "energy_now" : "charge_now");
        if (!read_u64_file(path, &now)) now = 0;
        snprintf(path, sizeof(path), "/sys/class/power_supply/%s/voltage_now", ent->d_name);
        if (!read_u64_file(path, &volt_uv)) volt_uv = 0;
        snprintf(path, sizeof(path), "/sys/class/power_supply/%s/cycle_count", ent->d_name);
        if (read_u64_file(path, &cycles) && cycles > 0 && cycles < 100000) kv_u64(o, "bat_cycles", cycles);
        snprintf(path, sizeof(path), "/sys/class/power_supply/%s/charge_control_end_threshold", ent->d_name);
        if (read_u64_file(path, &limit) && limit > 0 && limit < 100) kv_u64(o, "bat_charge_limit", limit);

        if (full > 0 && design > 0) {
            uint64_t health = (full * 1000ULL) / design;
            kv_u64(o, "bat_health_x10", health > 1200 ? 1200 : health);
            /* Charge-based batteries report microamp-hours. Voltage sags as the battery drains,
             * so converting to watt-hours would make the capacity appear to move; keep mAh. */
            kv_u64(o, in_wh ? "bat_full_mwh" : "bat_full_mah", full / 1000ULL);
            kv_u64(o, in_wh ? "bat_design_mwh" : "bat_design_mah", design / 1000ULL);
        }

        /* Minutes until full while charging, from the present charge rate. */
        char status_buf[64];
        snprintf(path, sizeof(path), "/sys/class/power_supply/%s/status", ent->d_name);
        if (read_small_file(path, status_buf, sizeof(status_buf)) && strncmp(status_buf, "Charging", 8) == 0 &&
            full > now) {
            uint64_t rate = 0;
            snprintf(path, sizeof(path), "/sys/class/power_supply/%s/%s", ent->d_name,
                     in_wh ? "power_now" : "current_now");
            if (read_u64_file(path, &rate) && rate > 0) {
                uint64_t mins = ((full - now) * 60ULL) / rate;
                if (mins > 0 && mins < 24 * 60) kv_u64(o, "bat_mins_to_full", mins);
            }
        }
        break;
    }
    closedir(d);
}

/* Default route and resolvers: enough to tell which network the machine is really using. */
static void linux_emit_network_path(OutBuf *o) {
    FILE *f = fopen("/proc/net/route", "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            char iface[32];
            unsigned long dest = 1, gw = 0;
            unsigned int flags = 0;
            if (sscanf(line, "%31s %lx %lx %x", iface, &dest, &gw, &flags) != 4) continue;
            if (dest != 0 || (flags & 0x2u) == 0 || gw == 0) continue; /* RTF_GATEWAY on 0.0.0.0 */
            char ip[32];
            snprintf(ip, sizeof(ip), "%lu.%lu.%lu.%lu", gw & 0xFF, (gw >> 8) & 0xFF, (gw >> 16) & 0xFF,
                     (gw >> 24) & 0xFF);
            kv_str(o, "net_gateway", ip);
            kv_str(o, "net_gateway_iface", iface);
            break;
        }
        fclose(f);
    }
    /* systemd-resolved keeps the real upstream servers here; /etc/resolv.conf only names its stub. */
    f = fopen("/run/systemd/resolve/resolv.conf", "r");
    if (!f) f = fopen("/etc/resolv.conf", "r");
    if (f) {
        char line[256], dns[128] = "";
        int found = 0;
        while (fgets(line, sizeof(line), f) && found < 2) {
            char addr[64];
            if (sscanf(line, "nameserver %63s", addr) != 1) continue;
            size_t used = strlen(dns);
            snprintf(dns + used, sizeof(dns) - used, "%s%s", found ? ", " : "", addr);
            found++;
        }
        fclose(f);
        kv_str(o, "net_dns", dns);
    }
}

/* Everything that is one number or one string per machine, as "key\tvalue" lines. */
int64_t xray_sys_vitals(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    long page_sz = sysconf(_SC_PAGESIZE);
    uint64_t pg = (page_sz > 0) ? (uint64_t)page_sz : 4096ULL;

    /* Pressure stall information: share of time tasks were stalled waiting for a resource. */
    linux_emit_pressure(&o, "/proc/pressure/cpu", "psi_cpu");
    linux_emit_pressure(&o, "/proc/pressure/memory", "psi_mem");
    linux_emit_pressure(&o, "/proc/pressure/io", "psi_io");

    /* What memory is made of. */
    FILE *f = fopen("/proc/meminfo", "r");
    if (f) {
        uint64_t mfree = 0, buffers = 0, cached = 0, sreclaim = 0, sunreclaim = 0, anon = 0, shmem = 0;
        uint64_t kstack = 0, ptables = 0, dirty = 0, writeback = 0;
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            unsigned long long v = 0;
            if (sscanf(line, "MemFree: %llu kB", &v) == 1) mfree = v;
            else if (sscanf(line, "Buffers: %llu kB", &v) == 1) buffers = v;
            else if (sscanf(line, "Cached: %llu kB", &v) == 1) cached = v;
            else if (sscanf(line, "SReclaimable: %llu kB", &v) == 1) sreclaim = v;
            else if (sscanf(line, "SUnreclaim: %llu kB", &v) == 1) sunreclaim = v;
            else if (sscanf(line, "AnonPages: %llu kB", &v) == 1) anon = v;
            else if (sscanf(line, "Shmem: %llu kB", &v) == 1) shmem = v;
            else if (sscanf(line, "KernelStack: %llu kB", &v) == 1) kstack = v;
            else if (sscanf(line, "PageTables: %llu kB", &v) == 1) ptables = v;
            else if (sscanf(line, "Dirty: %llu kB", &v) == 1) dirty = v;
            else if (sscanf(line, "Writeback: %llu kB", &v) == 1) writeback = v;
        }
        fclose(f);
        /* Shmem is counted inside Cached but cannot be dropped like file cache can. */
        uint64_t cache_kb = buffers + sreclaim + (cached > shmem ? cached - shmem : 0);
        kv_u64(&o, "mem_apps", anon * 1024ULL);
        kv_u64(&o, "mem_shared", shmem * 1024ULL);
        kv_u64(&o, "mem_cache", cache_kb * 1024ULL);
        kv_u64(&o, "mem_kernel", (sunreclaim + kstack + ptables) * 1024ULL);
        kv_u64(&o, "mem_free", mfree * 1024ULL);
        kv_u64(&o, "mem_dirty", (dirty + writeback) * 1024ULL);
    }

    /* zram: swap that lives compressed in RAM. mm_stat = orig, compressed, memory used, ... */
    DIR *bd = opendir("/sys/block");
    if (bd) {
        uint64_t z_orig = 0, z_used = 0;
        struct dirent *ent;
        while ((ent = readdir(bd)) != NULL) {
            if (strncmp(ent->d_name, "zram", 4) != 0) continue;
            char path[320], mm[256];
            snprintf(path, sizeof(path), "/sys/block/%s/mm_stat", ent->d_name);
            if (!read_small_file(path, mm, sizeof(mm))) continue;
            unsigned long long orig = 0, compr = 0, used = 0;
            if (sscanf(mm, "%llu %llu %llu", &orig, &compr, &used) == 3) {
                z_orig += (uint64_t)orig;
                z_used += (uint64_t)used;
            }
        }
        closedir(bd);
        if (z_orig > 0) {
            kv_u64(&o, "compressed_orig", z_orig);
            kv_u64(&o, "mem_compressed", z_used);
        }
    }

    /* Cumulative paging counters; the Blood side turns them into rates. */
    f = fopen("/proc/vmstat", "r");
    if (f) {
        char line[128];
        while (fgets(line, sizeof(line), f)) {
            unsigned long long v = 0;
            if (sscanf(line, "pswpin %llu", &v) == 1) kv_u64(&o, "swap_in_bytes", (uint64_t)v * pg);
            else if (sscanf(line, "pswpout %llu", &v) == 1) kv_u64(&o, "swap_out_bytes", (uint64_t)v * pg);
            else if (sscanf(line, "pgmajfault %llu", &v) == 1) kv_u64(&o, "major_faults", (uint64_t)v);
            else if (sscanf(line, "oom_kill %llu", &v) == 1) kv_u64(&o, "oom_kills", (uint64_t)v);
        }
        fclose(f);
    }

    f = fopen("/proc/stat", "r");
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            unsigned long long v = 0;
            if (sscanf(line, "procs_running %llu", &v) == 1) kv_u64(&o, "procs_running", (uint64_t)v);
            else if (sscanf(line, "procs_blocked %llu", &v) == 1) kv_u64(&o, "procs_blocked", (uint64_t)v);
        }
        fclose(f);
    }

    /* CPU frequency policy and physical topology. */
    char sbuf[128];
    if (read_small_file("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor", sbuf, sizeof(sbuf))) {
        trim_trailing_ws(sbuf);
        kv_str(&o, "cpu_governor", sbuf);
    }
    if (read_small_file("/sys/devices/system/cpu/cpu0/cpufreq/scaling_driver", sbuf, sizeof(sbuf))) {
        trim_trailing_ws(sbuf);
        kv_str(&o, "cpu_driver", sbuf);
    }
    if (read_small_file("/sys/devices/system/cpu/cpu0/cpufreq/energy_performance_preference", sbuf, sizeof(sbuf))) {
        trim_trailing_ws(sbuf);
        kv_str(&o, "cpu_epp", sbuf);
    }
    {
        long ncpu = sysconf(_SC_NPROCESSORS_CONF);
        if (ncpu > 1024) ncpu = 1024;
        uint32_t seen[1024];
        int seen_n = 0;
        uint64_t throttles = 0;
        bool has_throttle = false;
        for (long c = 0; c < ncpu; c++) {
            char path[160];
            uint64_t core = 0, pkg = 0, thr = 0;
            snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%ld/topology/core_id", c);
            if (!read_u64_file(path, &core)) continue;
            snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%ld/topology/physical_package_id", c);
            if (!read_u64_file(path, &pkg)) pkg = 0;
            uint32_t tag = (uint32_t)((pkg << 16) | (core & 0xFFFF));
            bool dup = false;
            for (int i = 0; i < seen_n; i++) {
                if (seen[i] == tag) { dup = true; break; }
            }
            if (!dup) {
                seen[seen_n++] = tag;
                /* Intel only: times this core was slowed down to stay under its thermal limit. */
                snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%ld/thermal_throttle/core_throttle_count", c);
                if (read_u64_file(path, &thr)) {
                    throttles += thr;
                    has_throttle = true;
                }
            }
        }
        if (seen_n > 0) kv_u64(&o, "cpu_phys_cores", (uint64_t)seen_n);
        if (has_throttle) kv_u64(&o, "cpu_throttle_count", throttles);
    }

    linux_emit_battery_health(&o);
    linux_emit_network_path(&o);

    /* Machine identity (static, but cheap enough to read with everything else). */
    linux_emit_dmi(&o, "sys_vendor", "sys_vendor");
    linux_emit_dmi(&o, "sys_model", "product_name");
    linux_emit_dmi(&o, "sys_board", "board_name");
    linux_emit_dmi(&o, "sys_bios", "bios_version");
    linux_emit_dmi(&o, "sys_bios_date", "bios_date");
    struct utsname un;
    if (uname(&un) == 0) {
        kv_str(&o, "sys_kernel", un.release);
        kv_str(&o, "sys_arch", un.machine);
    }
    f = fopen("/etc/os-release", "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "PRETTY_NAME=", 12) != 0) continue;
            char *v = line + 12;
            trim_trailing_ws(v);
            size_t n = strlen(v);
            if (n >= 2 && v[0] == '"' && v[n - 1] == '"') {
                v[n - 1] = '\0';
                v++;
            }
            kv_str(&o, "sys_os", v);
            break;
        }
        fclose(f);
    }
    const char *desk = getenv("XDG_CURRENT_DESKTOP");
    const char *sess = getenv("XDG_SESSION_TYPE");
    if (desk && desk[0]) {
        char dbuf[96];
        if (sess && sess[0]) snprintf(dbuf, sizeof(dbuf), "%.60s (%.24s)", desk, sess);
        else snprintf(dbuf, sizeof(dbuf), "%.60s", desk);
        kv_str(&o, "sys_desktop", dbuf);
    }
    return out_finish(&o);
}

typedef struct {
    unsigned long inode;
    unsigned int port;
    char scope; /* '*' every interface, 'l' loopback only, 'i' one specific address */
    int pid;
} LinuxListener;

static int linux_collect_listeners(const char *path, bool v6, LinuxListener *out, int have, int max_out) {
    FILE *f = fopen(path, "r");
    if (!f) return have;
    char line[512];
    bool first = true;
    while (fgets(line, sizeof(line), f) && have < max_out) {
        if (first) { first = false; continue; }
        char local[80], remote[80];
        unsigned int st = 0, uid = 0;
        unsigned long inode = 0;
        /* sl local rem st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode */
        if (sscanf(line, " %*d: %79s %79s %x %*x:%*x %*x:%*x %*x %u %*d %lu",
                   local, remote, &st, &uid, &inode) != 5) {
            continue;
        }
        if (st != 0x0A || inode == 0) continue; /* TCP_LISTEN */
        char *colon = strrchr(local, ':');
        if (!colon) continue;
        unsigned int port = (unsigned int)strtoul(colon + 1, NULL, 16);
        *colon = '\0';
        char scope = 'i';
        if (v6) {
            if (strcmp(local, "00000000000000000000000000000000") == 0) scope = '*';
            else if (strcmp(local, "00000000000000000000000001000000") == 0) scope = 'l';
            else if (strncmp(local, "0000000000000000FFFF0000", 24) == 0) {
                /* v4-mapped: the last 8 hex digits are the IPv4 address in /proc/net/tcp form */
                if (strcmp(local + 24, "00000000") == 0) scope = '*';
                else if (strlen(local + 24) == 8 && strcmp(local + 30, "7F") == 0) scope = 'l';
            }
        } else {
            if (strcmp(local, "00000000") == 0) scope = '*';
            else if (strlen(local) == 8 && strcmp(local + 6, "7F") == 0) scope = 'l';
        }
        /* The same socket can appear once per address family; keep the widest scope. */
        bool dup = false;
        for (int i = 0; i < have; i++) {
            if (out[i].inode == inode) { dup = true; break; }
        }
        if (dup) continue;
        out[have].inode = inode;
        out[have].port = port;
        out[have].scope = scope;
        out[have].pid = 0;
        have++;
    }
    fclose(f);
    return have;
}

/* Rows: port, scope ("*", "l" or "i"), pid. Listening TCP sockets whose owner can be found,
   which without root means sockets of the caller's own processes. */
int64_t xray_sys_ports(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    static LinuxListener ls[256];
    int n = linux_collect_listeners("/proc/net/tcp", false, ls, 0, 256);
    n = linux_collect_listeners("/proc/net/tcp6", true, ls, n, 256);
    if (n == 0) return 0;

    /* /proc/net/tcp names a socket by inode only; its owner is whichever process holds an fd on it. */
    int unresolved = n;
    DIR *d = opendir("/proc");
    if (!d) return 0;
    struct dirent *ent;
    while (unresolved > 0 && (ent = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        int pid = atoi(ent->d_name);
        if (pid <= 0) continue;
        char fdpath[64];
        snprintf(fdpath, sizeof(fdpath), "/proc/%d/fd", pid);
        DIR *fd_dir = opendir(fdpath);
        if (!fd_dir) continue;
        struct dirent *fe;
        while (unresolved > 0 && (fe = readdir(fd_dir)) != NULL) {
            if (!isdigit((unsigned char)fe->d_name[0])) continue;
            char lpath[352], target[64];
            snprintf(lpath, sizeof(lpath), "%s/%s", fdpath, fe->d_name);
            ssize_t tn = readlink(lpath, target, sizeof(target) - 1);
            if (tn <= 9) continue;
            target[tn] = '\0';
            if (strncmp(target, "socket:[", 8) != 0) continue;
            unsigned long inode = strtoul(target + 8, NULL, 10);
            for (int i = 0; i < n; i++) {
                /* The first holder wins: a server's forked workers share the listening socket. */
                if (ls[i].inode == inode && ls[i].pid == 0) {
                    ls[i].pid = pid;
                    unresolved--;
                }
            }
        }
        closedir(fd_dir);
    }
    closedir(d);

    for (int i = 0; i < n; i++) {
        if (ls[i].pid == 0) continue;
        if (!out_printf(&o, "%u\t%c\t%d\n", ls[i].port, ls[i].scope, ls[i].pid)) break;
    }
    return out_finish(&o);
}

/* ============================================================================
 * MACOS IMPLEMENTATION
 * ============================================================================ */
#elif defined(__APPLE__)

static uint64_t mac_mach_ticks_to_ns(uint64_t ticks) {
    static mach_timebase_info_data_t tb = {0, 0};
    if (tb.denom == 0) {
        if (mach_timebase_info(&tb) != KERN_SUCCESS || tb.denom == 0) {
            tb.numer = 1;
            tb.denom = 1;
        }
    }
    if (tb.numer == tb.denom) return ticks;
    uint64_t q = ticks / (uint64_t)tb.denom;
    uint64_t r = ticks % (uint64_t)tb.denom;
    return q * (uint64_t)tb.numer + (r * (uint64_t)tb.numer) / (uint64_t)tb.denom;
}

static bool mac_is_virtual_iface(const char *name) {
    if (strncmp(name, "lo", 2) == 0 && (name[2] == '\0' || isdigit((unsigned char)name[2]))) return true;
    if (strncmp(name, "ap", 2) == 0 && isdigit((unsigned char)name[2])) return true;
    return strncmp(name, "utun", 4) == 0 ||
           strncmp(name, "awdl", 4) == 0 ||
           strncmp(name, "llw", 3) == 0 ||
           strncmp(name, "anpi", 4) == 0 ||
           strncmp(name, "bridge", 6) == 0 ||
           strncmp(name, "gif", 3) == 0 ||
           strncmp(name, "stf", 3) == 0 ||
           strncmp(name, "ipsec", 5) == 0 ||
           strncmp(name, "pktap", 5) == 0 ||
           strncmp(name, "feth", 4) == 0 ||
           strncmp(name, "vmenet", 6) == 0 ||
           strncmp(name, "XHC", 3) == 0;
}

static bool mac_extract_ifname(const struct if_msghdr2 *if2m, const char *lim, char out[IFNAMSIZ]) {
    out[0] = '\0';
    const char *sdl_ptr = (const char *)(if2m + 1);
    if (sdl_ptr + offsetof(struct sockaddr_dl, sdl_data) <= lim) {
        const struct sockaddr_dl *sdl = (const struct sockaddr_dl *)sdl_ptr;
        if (sdl->sdl_family == AF_LINK && sdl->sdl_nlen > 0) {
            size_t n = (size_t)sdl->sdl_nlen;
            if (n >= IFNAMSIZ) n = IFNAMSIZ - 1;
            if (sdl->sdl_data + n <= lim) {
                memcpy(out, sdl->sdl_data, n);
                out[n] = '\0';
                return true;
            }
        }
    }
    if (if_indextoname((unsigned int)if2m->ifm_index, out) != NULL && out[0] != '\0') {
        return true;
    }
    return false;
}

static bool mac_fetch_iflist2(char **out_buf, size_t *out_len) {
    *out_buf = NULL;
    *out_len = 0;
    int mib[6] = { CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0 };
    for (int attempt = 0; attempt < 4; attempt++) {
        size_t len = 0;
        if (sysctl(mib, 6, NULL, &len, NULL, 0) != 0 || len == 0) return false;
        size_t alloc_len = len + 4096;
        char *buf = (char *)malloc(alloc_len);
        if (!buf) return false;
        size_t got = alloc_len;
        if (sysctl(mib, 6, buf, &got, NULL, 0) == 0) {
            *out_buf = buf;
            *out_len = got;
            return true;
        }
        int err = errno;
        free(buf);
        if (err != ENOMEM) return false;
    }
    return false;
}

static bool mac_fetch_kinfo_procs(struct kinfo_proc **out_list, size_t *out_count) {
    *out_list = NULL;
    *out_count = 0;
    int mib[3] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL };
    for (int attempt = 0; attempt < 4; attempt++) {
        size_t len = 0;
        if (sysctl(mib, 3, NULL, &len, NULL, 0) != 0 || len == 0) return false;
        size_t alloc_len = len + (len / 4) + 64 * sizeof(struct kinfo_proc);
        struct kinfo_proc *list = (struct kinfo_proc *)malloc(alloc_len);
        if (!list) return false;
        size_t got = alloc_len;
        if (sysctl(mib, 3, list, &got, NULL, 0) == 0) {
            *out_list = list;
            *out_count = got / sizeof(struct kinfo_proc);
            return true;
        }
        int err = errno;
        free(list);
        if (err != ENOMEM) return false;
    }
    return false;
}

static void mac_read_disk_io(uint64_t *read_bytes, uint64_t *write_bytes) {
    *read_bytes = 0;
    *write_bytes = 0;
    io_iterator_t iter = 0;
    CFMutableDictionaryRef match = IOServiceMatching(kIOBlockStorageDriverClass);
    if (!match) return;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, match, &iter) != KERN_SUCCESS) return;
    io_registry_entry_t entry;
    while ((entry = IOIteratorNext(iter)) != 0) {
        CFDictionaryRef props = NULL;
        if (IORegistryEntryCreateCFProperties(entry, (CFMutableDictionaryRef *)&props, kCFAllocatorDefault, 0) == KERN_SUCCESS && props) {
            CFDictionaryRef stats = (CFDictionaryRef)CFDictionaryGetValue(props, CFSTR(kIOBlockStorageDriverStatisticsKey));
            if (stats && CFGetTypeID(stats) == CFDictionaryGetTypeID()) {
                CFNumberRef rnum = (CFNumberRef)CFDictionaryGetValue(stats, CFSTR(kIOBlockStorageDriverStatisticsBytesReadKey));
                CFNumberRef wnum = (CFNumberRef)CFDictionaryGetValue(stats, CFSTR(kIOBlockStorageDriverStatisticsBytesWrittenKey));
                int64_t v = 0;
                if (rnum && CFNumberGetValue(rnum, kCFNumberSInt64Type, &v) && v > 0) *read_bytes += (uint64_t)v;
                if (wnum && CFNumberGetValue(wnum, kCFNumberSInt64Type, &v) && v > 0) *write_bytes += (uint64_t)v;
            }
            CFRelease(props);
        }
        IOObjectRelease(entry);
    }
    IOObjectRelease(iter);
}

static void mac_read_net_totals(uint64_t *rx_bytes, uint64_t *tx_bytes) {
    *rx_bytes = 0;
    *tx_bytes = 0;
    char *buf = NULL;
    size_t len = 0;
    if (!mac_fetch_iflist2(&buf, &len)) return;

    uint64_t phys_rx = 0, phys_tx = 0;
    uint64_t all_rx = 0, all_tx = 0;
    bool has_phys = false;

    const char *next = buf;
    const char *lim = buf + len;
    while (next + sizeof(struct if_msghdr) <= lim) {
        const struct if_msghdr *ifm = (const struct if_msghdr *)next;
        if (ifm->ifm_msglen == 0) break;
        const char *msg_end = next + ifm->ifm_msglen;
        if (msg_end > lim) break;
        if (ifm->ifm_type == RTM_IFINFO2 &&
            next + sizeof(struct if_msghdr2) <= msg_end) {
            const struct if_msghdr2 *if2m = (const struct if_msghdr2 *)ifm;
            if ((if2m->ifm_flags & IFF_LOOPBACK) == 0) {
                char ifname[IFNAMSIZ];
                if (mac_extract_ifname(if2m, msg_end, ifname)) {
                    uint64_t rx = (uint64_t)if2m->ifm_data.ifi_ibytes;
                    uint64_t tx = (uint64_t)if2m->ifm_data.ifi_obytes;
                    all_rx += rx;
                    all_tx += tx;
                    if (!mac_is_virtual_iface(ifname)) {
                        has_phys = true;
                        phys_rx += rx;
                        phys_tx += tx;
                    }
                }
            }
        }
        next = msg_end;
    }
    free(buf);
    if (has_phys) {
        *rx_bytes = phys_rx;
        *tx_bytes = phys_tx;
    } else {
        *rx_bytes = all_rx;
        *tx_bytes = all_tx;
    }
}

static void mac_read_battery(XraySystemHeader *hdr) {
    CFTypeRef blob = IOPSCopyPowerSourcesInfo();
    if (!blob) return;
    CFArrayRef list = IOPSCopyPowerSourcesList(blob);
    if (list) {
        CFIndex count = CFArrayGetCount(list);
        for (CFIndex i = 0; i < count; i++) {
            CFTypeRef ps = CFArrayGetValueAtIndex(list, i);
            CFDictionaryRef desc = IOPSGetPowerSourceDescription(blob, ps);
            if (!desc) continue;
            CFNumberRef cur = (CFNumberRef)CFDictionaryGetValue(desc, CFSTR(kIOPSCurrentCapacityKey));
            CFNumberRef max = (CFNumberRef)CFDictionaryGetValue(desc, CFSTR(kIOPSMaxCapacityKey));
            int cur_v = 0, max_v = 0;
            if (!cur || !max || !CFNumberGetValue(cur, kCFNumberIntType, &cur_v) ||
                !CFNumberGetValue(max, kCFNumberIntType, &max_v) || max_v <= 0) {
                continue;
            }
            hdr->battery_present = 1;
            int pct10 = (cur_v * 1000) / max_v;
            if (pct10 > 1000) pct10 = 1000;
            if (pct10 < 0) pct10 = 0;
            hdr->battery_pct_x10 = (uint32_t)pct10;

            CFBooleanRef is_charging = (CFBooleanRef)CFDictionaryGetValue(desc, CFSTR(kIOPSIsChargingKey));
            CFBooleanRef is_charged = (CFBooleanRef)CFDictionaryGetValue(desc, CFSTR(kIOPSIsChargedKey));
            if (is_charged && CFBooleanGetValue(is_charged)) hdr->battery_state = 3;
            else if (is_charging && CFBooleanGetValue(is_charging)) hdr->battery_state = 1;
            else hdr->battery_state = 2;

            CFNumberRef tte = (CFNumberRef)CFDictionaryGetValue(desc, CFSTR(kIOPSTimeToEmptyKey));
            int mins = 0;
            if (tte && CFNumberGetValue(tte, kCFNumberIntType, &mins) && mins > 0 && mins < 10000) {
                hdr->battery_mins_left = (uint32_t)mins;
            }
            break;
        }
        CFRelease(list);
    }
    CFRelease(blob);
}

int64_t xray_sys_header(XraySystemHeader *hdr, uint8_t *meta_buf, size_t meta_cap) {
    if (!hdr) return -1;
    memset(hdr, 0, sizeof(*hdr));
    hdr->os_kind = 2;
    hdr->clk_tck = 1000000000ULL; /* macOS process CPU times are normalized to ns via mach_timebase_info */

    int ncpu = 1;
    size_t sz = sizeof(ncpu);
    if (sysctlbyname("hw.ncpu", &ncpu, &sz, NULL, 0) == 0 && ncpu > 0) {
        hdr->cpu_count = (uint32_t)ncpu;
    } else {
        hdr->cpu_count = 1;
    }

    /* Uptime */
    struct timeval boottime;
    sz = sizeof(boottime);
    if (sysctlbyname("kern.boottime", &boottime, &sz, NULL, 0) == 0) {
        struct timeval now;
        gettimeofday(&now, NULL);
        if (now.tv_sec > boottime.tv_sec) {
            hdr->uptime_secs = (uint64_t)(now.tv_sec - boottime.tv_sec);
        }
    }

    /* Load average */
    double loads[3] = {0.0, 0.0, 0.0};
    if (getloadavg(loads, 3) == 3) {
        hdr->load_1m_x100 = (uint32_t)(loads[0] * 100.0 + 0.5);
        hdr->load_5m_x100 = (uint32_t)(loads[1] * 100.0 + 0.5);
        hdr->load_15m_x100 = (uint32_t)(loads[2] * 100.0 + 0.5);
    }

    /* CPU total ticks via Mach */
    host_cpu_load_info_data_t cpuinfo;
    mach_msg_type_number_t count = HOST_CPU_LOAD_INFO_COUNT;
    if (host_statistics(mach_host_self(), HOST_CPU_LOAD_INFO, (host_info_t)&cpuinfo, &count) == KERN_SUCCESS) {
        hdr->cpu_total_user = cpuinfo.cpu_ticks[CPU_STATE_USER];
        hdr->cpu_total_nice = cpuinfo.cpu_ticks[CPU_STATE_NICE];
        hdr->cpu_total_sys = cpuinfo.cpu_ticks[CPU_STATE_SYSTEM];
        hdr->cpu_total_idle = cpuinfo.cpu_ticks[CPU_STATE_IDLE];
    }

    /* Memory & Swap */
    uint64_t memsize = 0;
    sz = sizeof(memsize);
    sysctlbyname("hw.memsize", &memsize, &sz, NULL, 0);
    hdr->mem_total_bytes = memsize;

    vm_size_t page_size = 4096;
    host_page_size(mach_host_self(), &page_size);
    vm_statistics64_data_t vm;
    mach_msg_type_number_t vm_count = HOST_VM_INFO64_COUNT;
    if (host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t)&vm, &vm_count) == KERN_SUCCESS) {
        uint64_t app_mem = (vm.internal_page_count > vm.purgeable_count)
            ? (uint64_t)(vm.internal_page_count - vm.purgeable_count) * page_size : 0;
        uint64_t wired = (uint64_t)vm.wire_count * page_size;
        uint64_t compressed = (uint64_t)vm.compressor_page_count * page_size;
        uint64_t cached = (uint64_t)(vm.external_page_count + vm.purgeable_count) * page_size;
        uint64_t used = app_mem + wired + compressed;
        if (used > memsize) used = memsize;
        hdr->mem_used_bytes = used;
        hdr->mem_cached_bytes = cached;
        hdr->mem_available_bytes = (memsize > used) ? (memsize - used) : 0;
    }

    struct xsw_usage xsw;
    sz = sizeof(xsw);
    if (sysctlbyname("vm.swapusage", &xsw, &sz, NULL, 0) == 0) {
        hdr->swap_total_bytes = (uint64_t)xsw.xsu_total;
        hdr->swap_used_bytes = (uint64_t)xsw.xsu_used;
    }

    mac_read_disk_io(&hdr->disk_read_bytes, &hdr->disk_write_bytes);
    mac_read_net_totals(&hdr->net_rx_bytes, &hdr->net_tx_bytes);
    mac_read_battery(hdr);

    /* proc_listallpids returns the number of PIDs (not a byte count). */
    int nprocs = proc_listallpids(NULL, 0);
    if (nprocs > 0) hdr->proc_total_count = (uint32_t)nprocs;
    hdr->is_root = (geteuid() == 0) ? 1u : 0u;

    OutBuf o;
    out_init(&o, meta_buf, meta_cap);
    char host[128] = "mac";
    gethostname(host, sizeof(host) - 1);
    host[sizeof(host) - 1] = '\0';
    char brand[128] = "Apple Silicon";
    sz = sizeof(brand) - 1;
    if (sysctlbyname("machdep.cpu.brand_string", brand, &sz, NULL, 0) != 0) {
        snprintf(brand, sizeof(brand), "Apple CPU");
    }
    out_append_clean(&o, host, 120);
    out_append_mem(&o, "\t", 1);
    out_append_clean(&o, brand, 120);
    out_append_mem(&o, "\tmacOS", 6);
    return (int64_t)o.len;
}

int64_t xray_sys_cores(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    natural_t ncpu = 0;
    processor_info_array_t info = NULL;
    mach_msg_type_number_t info_cnt = 0;
    if (host_processor_info(mach_host_self(), PROCESSOR_CPU_LOAD_INFO, &ncpu, &info, &info_cnt) != KERN_SUCCESS) {
        return 0;
    }
    /* Apple Silicon numbers its efficiency cores first; perflevel1 is the efficiency cluster.
       macOS publishes no per-core frequency, so those two columns stay 0. */
    int eff_cores = 0;
    size_t esz = sizeof(eff_cores);
    if (sysctlbyname("hw.perflevel1.logicalcpu", &eff_cores, &esz, NULL, 0) != 0 || eff_cores < 0) {
        eff_cores = 0;
    }
    for (natural_t i = 0; i < ncpu; i++) {
        uint64_t u = (uint64_t)info[i * CPU_STATE_MAX + CPU_STATE_USER];
        uint64_t sy = (uint64_t)info[i * CPU_STATE_MAX + CPU_STATE_SYSTEM];
        uint64_t ni = (uint64_t)info[i * CPU_STATE_MAX + CPU_STATE_NICE];
        uint64_t id = (uint64_t)info[i * CPU_STATE_MAX + CPU_STATE_IDLE];
        uint64_t active = u + sy + ni;
        uint64_t total = active + id;
        const char *kind = "";
        if (eff_cores > 0) kind = (i < (natural_t)eff_cores) ? "E" : "P";
        if (!out_printf(&o, "%u\t%llu\t%llu\t0\t0\t%s\n", (unsigned)i,
                        (unsigned long long)active, (unsigned long long)total, kind)) {
            break;
        }
    }
    vm_deallocate(mach_task_self(), (vm_address_t)info, (vm_size_t)(info_cnt * sizeof(integer_t)));
    return out_finish(&o);
}

static bool mac_extract_disk_base(const char *dev, char out[32]) {
    out[0] = '\0';
    if (strncmp(dev, "/dev/disk", 9) != 0) return false;
    size_t i = 9;
    while (isdigit((unsigned char)dev[i])) i++;
    if (i == 9) return false;
    size_t n = i - 5; /* "disk" + digits */
    if (n >= 32) n = 31;
    memcpy(out, dev + 5, n);
    out[n] = '\0';
    return true;
}

static void mac_volume_label(const char *mp, bool query_cf, char out[128]) {
    out[0] = '\0';
    if (query_cf) {
        CFURLRef url = CFURLCreateFromFileSystemRepresentation(
            kCFAllocatorDefault, (const UInt8 *)mp, (CFIndex)strlen(mp), true);
        if (url) {
            CFStringRef vname = NULL;
            if (CFURLCopyResourcePropertyForKey(url, kCFURLVolumeNameKey, &vname, NULL) && vname) {
                if (CFGetTypeID(vname) == CFStringGetTypeID()) {
                    CFStringGetCString(vname, out, 128, kCFStringEncodingUTF8);
                }
                CFRelease(vname);
            }
            CFRelease(url);
        }
    }
    if (out[0] == '\0') {
        if (strcmp(mp, "/") == 0) {
            snprintf(out, 128, "Macintosh HD");
        } else {
            const char *slash = strrchr(mp, '/');
            const char *base = (slash && slash[1] != '\0') ? (slash + 1) : mp;
            snprintf(out, 128, "%s", base);
        }
    }
}

typedef struct {
    char bsd[32];
    char label[96];
    char kind[16];
} MacScIface;

static int mac_collect_sc_ifaces(MacScIface *out, int max_out) {
    int count = 0;
    CFArrayRef arr = SCNetworkInterfaceCopyAll();
    if (!arr) return 0;
    CFIndex total = CFArrayGetCount(arr);
    for (CFIndex i = 0; i < total && count < max_out; i++) {
        SCNetworkInterfaceRef iface = (SCNetworkInterfaceRef)CFArrayGetValueAtIndex(arr, i);
        if (!iface) continue;
        CFStringRef bsd_ref = SCNetworkInterfaceGetBSDName(iface);
        if (!bsd_ref) continue;
        char bsd[32] = "";
        if (!CFStringGetCString(bsd_ref, bsd, sizeof(bsd), kCFStringEncodingUTF8) || bsd[0] == '\0') {
            continue;
        }
        char disp[96] = "";
        CFStringRef disp_ref = SCNetworkInterfaceGetLocalizedDisplayName(iface);
        if (disp_ref) {
            CFStringGetCString(disp_ref, disp, sizeof(disp), kCFStringEncodingUTF8);
        }
        const char *kind = "other";
        CFStringRef type_ref = SCNetworkInterfaceGetInterfaceType(iface);
        if (type_ref) {
            if (CFEqual(type_ref, kSCNetworkInterfaceTypeIEEE80211)) {
                kind = "wifi";
            } else if (CFEqual(type_ref, kSCNetworkInterfaceTypeEthernet)) {
                kind = "eth";
            }
        }
        snprintf(out[count].bsd, sizeof(out[count].bsd), "%s", bsd);
        snprintf(out[count].label, sizeof(out[count].label), "%s", disp[0] ? disp : bsd);
        snprintf(out[count].kind, sizeof(out[count].kind), "%s", kind);
        count++;
    }
    CFRelease(arr);
    return count;
}

int64_t xray_sys_disks(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    struct statfs *mnts = NULL;
    int n = getmntinfo(&mnts, MNT_NOWAIT);
    if (n <= 0 || !mnts) return 0;

    char root_disk_base[32] = "";
    for (int i = 0; i < n; i++) {
        if (strcmp(mnts[i].f_mntonname, "/") == 0) {
            mac_extract_disk_base(mnts[i].f_mntfromname, root_disk_base);
            break;
        }
    }

    for (int i = 0; i < n; i++) {
        const char *fs = mnts[i].f_fstypename;
        const char *mp = mnts[i].f_mntonname;
        if (strcmp(fs, "devfs") == 0 || strcmp(fs, "autofs") == 0 || strcmp(fs, "nullfs") == 0) continue;
        /* Skip /System/Volumes submounts (including Data, which shares the same APFS container as /). */
        if (strncmp(mp, "/System/Volumes/", 16) == 0) continue;
        uint64_t bsize = (uint64_t)mnts[i].f_bsize;
        uint64_t total = (uint64_t)mnts[i].f_blocks * bsize;
        uint64_t avail = (uint64_t)mnts[i].f_bavail * bsize;
        uint64_t free_all = (uint64_t)mnts[i].f_bfree * bsize;
        uint64_t used = (total > free_all) ? (total - free_all) : 0;
        if (total < 16ULL * 1024ULL * 1024ULL) continue;

        bool is_root = (strcmp(mp, "/") == 0);
        int is_ro = (!is_root && (mnts[i].f_flags & MNT_RDONLY) != 0) ? 1 : 0;
        int is_sys = 0;
        if (!is_root) {
            char base_dev[32];
            bool same_root_container = (root_disk_base[0] != '\0' &&
                mac_extract_disk_base(mnts[i].f_mntfromname, base_dev) &&
                strcmp(base_dev, root_disk_base) == 0);
            if (is_ro ||
                (mnts[i].f_flags & MNT_DONTBROWSE) != 0 ||
                same_root_container ||
                strcmp(fs, "devicefs") == 0 ||
                strcmp(fs, "lifs") == 0 ||
                strcmp(mp, "/Volumes/Recovery") == 0 ||
                strncmp(mp, "/Library/", 9) == 0 ||
                strncmp(mp, "/private/", 9) == 0 ||
                strncmp(mp, "/System/", 8) == 0 ||
                strstr(mp, "/Library/Developer/") != NULL) {
                is_sys = 1;
            }
        }
        char label[128];
        mac_volume_label(mp, is_sys == 0, label);

        if (!out_append_clean(&o, mp, 200)) break;
        if (!out_append_mem(&o, "\t", 1)) break;
        if (!out_append_clean(&o, mnts[i].f_mntfromname, 120)) break;
        if (!out_append_mem(&o, "\t", 1)) break;
        if (!out_append_clean(&o, fs, 40)) break;
        if (!out_printf(&o, "\t%llu\t%llu\t%llu\t",
                        (unsigned long long)total, (unsigned long long)used, (unsigned long long)avail)) {
            break;
        }
        if (!out_append_clean(&o, label, 96)) break;
        if (!out_printf(&o, "\t%d\t%d\t%llu\t%llu\n", is_sys, is_ro,
                        (unsigned long long)mnts[i].f_files, (unsigned long long)mnts[i].f_ffree)) {
            break;
        }
    }
    return out_finish(&o);
}

int64_t xray_sys_nets(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    char *ifbuf = NULL;
    size_t len = 0;
    if (!mac_fetch_iflist2(&ifbuf, &len)) return 0;

    MacScIface sc_ifaces[64];
    int sc_cnt = mac_collect_sc_ifaces(sc_ifaces, 64);
    IfaceIpEntry ips[64];
    int ip_cnt = collect_iface_ipv4s(ips, 64);

    const char *next = ifbuf;
    const char *lim = ifbuf + len;
    while (next + sizeof(struct if_msghdr) <= lim) {
        const struct if_msghdr *ifm = (const struct if_msghdr *)next;
        if (ifm->ifm_msglen == 0) break;
        const char *msg_end = next + ifm->ifm_msglen;
        if (msg_end > lim) break;
        if (ifm->ifm_type == RTM_IFINFO2 &&
            next + sizeof(struct if_msghdr2) <= msg_end) {
            const struct if_msghdr2 *if2m = (const struct if_msghdr2 *)ifm;
            if ((if2m->ifm_flags & IFF_LOOPBACK) == 0) {
                char ifname[IFNAMSIZ];
                if (mac_extract_ifname(if2m, msg_end, ifname)) {
                    uint64_t rx = (uint64_t)if2m->ifm_data.ifi_ibytes;
                    uint64_t tx = (uint64_t)if2m->ifm_data.ifi_obytes;
                    int is_up = ((if2m->ifm_flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING)) ? 1 : 0;
                    if (rx == 0 && tx == 0 && !is_up) {
                        next = msg_end;
                        continue;
                    }
                    const char *label = NULL;
                    const char *kind = NULL;
                    for (int s = 0; s < sc_cnt; s++) {
                        if (strcmp(sc_ifaces[s].bsd, ifname) == 0) {
                            label = sc_ifaces[s].label;
                            kind = sc_ifaces[s].kind;
                            break;
                        }
                    }
                    if (!label) {
                        if (strncmp(ifname, "utun", 4) == 0 || strncmp(ifname, "ipsec", 5) == 0) {
                            label = "VPN / Tunnel";
                            kind = "vpn";
                        } else if (strncmp(ifname, "anpi", 4) == 0) {
                            label = "Thunderbolt Link";
                            kind = "virtual";
                        } else if (strncmp(ifname, "awdl", 4) == 0) {
                            label = "AirDrop (AWDL)";
                            kind = "virtual";
                        } else if (strncmp(ifname, "llw", 3) == 0) {
                            label = "Low-Latency Wi-Fi";
                            kind = "virtual";
                        } else if (strncmp(ifname, "ap", 2) == 0 && isdigit((unsigned char)ifname[2])) {
                            label = "Wi-Fi Hotspot";
                            kind = "virtual";
                        } else if (strncmp(ifname, "bridge", 6) == 0) {
                            label = "Thunderbolt Bridge";
                            kind = "virtual";
                        } else if (strncmp(ifname, "pdp_ip", 6) == 0) {
                            label = "Cellular";
                            kind = "eth";
                        } else if (mac_is_virtual_iface(ifname)) {
                            label = "System Virtual";
                            kind = "virtual";
                        } else if (strncmp(ifname, "en", 2) == 0) {
                            label = "Ethernet";
                            kind = "eth";
                        } else {
                            label = ifname;
                            kind = "other";
                        }
                    } else if (mac_is_virtual_iface(ifname) && strcmp(kind, "vpn") != 0) {
                        kind = "virtual";
                    }
                    const char *ipv4 = find_iface_ipv4(ips, ip_cnt, ifname);
                    if (!out_append_clean(&o, ifname, 64)) break;
                    if (!out_printf(&o, "\t%llu\t%llu\t%d\t",
                                    (unsigned long long)rx,
                                    (unsigned long long)tx,
                                    is_up)) {
                        break;
                    }
                    if (!out_append_clean(&o, label, 64)) break;
                    if (!out_append_mem(&o, "\t", 1)) break;
                    if (!out_append_clean(&o, kind, 16)) break;
                    if (!out_append_mem(&o, "\t", 1)) break;
                    if (!out_append_clean(&o, ipv4, 32)) break;
                    /* Link rate only where it means something; no public C API for Wi-Fi
                       signal or network name, so those two columns stay empty. */
                    uint64_t speed_mbps = 0;
                    if (is_up && (strcmp(kind, "eth") == 0 || strcmp(kind, "wifi") == 0)) {
                        speed_mbps = (uint64_t)if2m->ifm_data.ifi_baudrate / 1000000ULL;
                        if (speed_mbps > 1000000ULL) speed_mbps = 0;
                    }
                    if (!out_printf(&o, "\t%llu\t0\t\t%llu\t%llu\t%llu\t%llu\n",
                                    (unsigned long long)speed_mbps,
                                    (unsigned long long)if2m->ifm_data.ifi_ipackets,
                                    (unsigned long long)if2m->ifm_data.ifi_opackets,
                                    (unsigned long long)if2m->ifm_data.ifi_ierrors,
                                    (unsigned long long)if2m->ifm_data.ifi_oerrors)) {
                        break;
                    }
                }
            }
        }
        next = msg_end;
    }
    free(ifbuf);
    return out_finish(&o);
}

int64_t xray_sys_gpus(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    uint64_t unified_mem = 0;
    size_t umsz = sizeof(unified_mem);
    sysctlbyname("hw.memsize", &unified_mem, &umsz, NULL, 0);

    io_iterator_t iter = 0;
    CFMutableDictionaryRef match = IOServiceMatching("IOAccelerator");
    if (!match) return 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, match, &iter) != KERN_SUCCESS) return 0;
    io_registry_entry_t entry;
    int idx = 0;
    while ((entry = IOIteratorNext(iter)) != 0 && idx < 8) {
        CFDictionaryRef props = NULL;
        if (IORegistryEntryCreateCFProperties(entry, (CFMutableDictionaryRef *)&props, kCFAllocatorDefault, 0) == KERN_SUCCESS && props) {
            char gname[96];
            snprintf(gname, sizeof(gname), "GPU %d", idx);
            CFStringRef model = (CFStringRef)CFDictionaryGetValue(props, CFSTR("model"));
            if (model && CFGetTypeID(model) == CFStringGetTypeID()) {
                CFStringGetCString(model, gname, sizeof(gname), kCFStringEncodingUTF8);
            }
            uint64_t util = 0, vram_used = 0, vram_total = 0;
            uint64_t in_use_sys = 0, alloc_sys = 0, discrete_free = 0;
            bool has_discrete_used = false, has_discrete_free = false;
            CFDictionaryRef perf = (CFDictionaryRef)CFDictionaryGetValue(props, CFSTR("PerformanceStatistics"));
            if (perf && CFGetTypeID(perf) == CFDictionaryGetTypeID()) {
                int64_t v = 0;
                CFNumberRef n = (CFNumberRef)CFDictionaryGetValue(perf, CFSTR("Device Utilization %"));
                if (n && CFNumberGetValue(n, kCFNumberSInt64Type, &v) && v >= 0) util = (uint64_t)v;
                n = (CFNumberRef)CFDictionaryGetValue(perf, CFSTR("In use system memory"));
                if (n && CFNumberGetValue(n, kCFNumberSInt64Type, &v) && v >= 0) in_use_sys = (uint64_t)v;
                n = (CFNumberRef)CFDictionaryGetValue(perf, CFSTR("Alloc system memory"));
                if (n && CFNumberGetValue(n, kCFNumberSInt64Type, &v) && v >= 0) alloc_sys = (uint64_t)v;
                n = (CFNumberRef)CFDictionaryGetValue(perf, CFSTR("vramUsedBytes"));
                if (n && CFNumberGetValue(n, kCFNumberSInt64Type, &v) && v >= 0) {
                    vram_used = (uint64_t)v;
                    has_discrete_used = true;
                }
                n = (CFNumberRef)CFDictionaryGetValue(perf, CFSTR("vramFreeBytes"));
                if (n && CFNumberGetValue(n, kCFNumberSInt64Type, &v) && v >= 0) {
                    discrete_free = (uint64_t)v;
                    has_discrete_free = true;
                }
            }
            if (has_discrete_used && has_discrete_free) {
                vram_total = vram_used + discrete_free;
            } else if (!has_discrete_used && (in_use_sys > 0 || alloc_sys > 0)) {
                /* Apple Silicon unified memory: report active GPU working set over unified RAM. */
                vram_used = (in_use_sys > 0) ? in_use_sys : alloc_sys;
                vram_total = (unified_mem > 0) ? unified_mem : alloc_sys;
            }
            if (!out_append_clean(&o, gname, 80)) { CFRelease(props); IOObjectRelease(entry); break; }
            if (!out_printf(&o, "\t%llu\t%llu\t%llu\t0\n",
                            (unsigned long long)(util > 100 ? 100 : util),
                            (unsigned long long)vram_used,
                            (unsigned long long)vram_total)) {
                CFRelease(props);
                IOObjectRelease(entry);
                break;
            }
            idx++;
            CFRelease(props);
        }
        IOObjectRelease(entry);
    }
    IOObjectRelease(iter);
    return out_finish(&o);
}

int64_t xray_sys_thermals(uint8_t *buf, size_t cap) {
    /* On macOS, reading SMC/HID thermals without private APIs varies by SoC;
       expose battery temperature from AppleSmartBattery when available. */
    OutBuf o;
    out_init(&o, buf, cap);
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleSmartBattery"));
    if (svc != 0) {
        CFNumberRef temp = (CFNumberRef)IORegistryEntryCreateCFProperty(svc, CFSTR("Temperature"), kCFAllocatorDefault, 0);
        if (temp && CFGetTypeID(temp) == CFNumberGetTypeID()) {
            int64_t val = 0; /* centi-Kelvin or centi-Celsius depending on macOS version */
            if (CFNumberGetValue(temp, kCFNumberSInt64Type, &val)) {
                int64_t c_x10 = (val > 20000) ? ((val - 27315) / 10) : (val / 10);
                if (c_x10 > 0 && c_x10 < 1200) {
                    out_printf(&o, "Battery\t%lld\n", (long long)c_x10);
                }
            }
        }
        if (temp) CFRelease(temp);
        IOObjectRelease(svc);
    }
    return out_finish(&o);
}

int64_t xray_sys_procs(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);

    struct kinfo_proc *kprocs = NULL;
    size_t count = 0;
    if (!mac_fetch_kinfo_procs(&kprocs, &count)) return 0;

    struct timeval now_tv;
    gettimeofday(&now_tv, NULL);

    for (size_t i = 0; i < count; i++) {
        const struct kinfo_proc *kp = &kprocs[i];
        pid_t pid = kp->kp_proc.p_pid;
        if (pid <= 0) continue;

        int ppid = (int)kp->kp_eproc.e_ppid;
        uid_t uid = kp->kp_eproc.e_ucred.cr_uid;

        /* Prefer proc_pid_rusage for Activity Monitor-accurate physical footprint
           (includes compressed pages + GPU/IOSurface) and Mach-tick CPU times. */
        struct rusage_info_v2 ri;
        bool has_ri = (proc_pid_rusage(pid, RUSAGE_INFO_V2, (rusage_info_t *)&ri) == 0);
        uint64_t mem_bytes = has_ri ? (uint64_t)ri.ri_phys_footprint : 0;
        /* Without root, both calls below fail (EPERM) for processes owned by other users,
           so the row carries a flag telling the UI its memory is unknown rather than zero. */
        bool mem_known = has_ri;
        uint64_t cpu_ticks = has_ri ? ((uint64_t)ri.ri_user_time + (uint64_t)ri.ri_system_time) : 0;

        /* Storage bytes read and written, from the same rusage record. */
        uint64_t io_rd = has_ri ? (uint64_t)ri.ri_diskio_bytesread : 0;
        uint64_t io_wr = has_ri ? (uint64_t)ri.ri_diskio_byteswritten : 0;

        int threads = 0;
        struct proc_taskinfo ti;
        if (proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &ti, sizeof(ti)) == (int)sizeof(ti)) {
            threads = (int)ti.pti_threadnum;
            if (mem_bytes == 0) mem_bytes = (uint64_t)ti.pti_resident_size;
            mem_known = true;
            if (!has_ri) cpu_ticks = (uint64_t)ti.pti_total_user + (uint64_t)ti.pti_total_system;
        }
        uint64_t cpu_ns = mac_mach_ticks_to_ns(cpu_ticks);

        struct proc_bsdinfo bi;
        bool has_bi = (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof(bi)) == (int)sizeof(bi));
        if (has_bi) {
            ppid = (int)bi.pbi_ppid;
            uid = bi.pbi_uid;
        }

        int nice_v = has_bi ? (int)bi.pbi_nice : (int)kp->kp_proc.p_nice;
        uint64_t age_secs = 0;
        if (has_bi && bi.pbi_start_tvsec > 0 && (uint64_t)now_tv.tv_sec > (uint64_t)bi.pbi_start_tvsec) {
            age_secs = (uint64_t)now_tv.tv_sec - (uint64_t)bi.pbi_start_tvsec;
        }

        char state = 'S';
        int pstat = has_bi ? (int)bi.pbi_status : (int)kp->kp_proc.p_stat;
        if (pstat == SRUN) state = 'R';
        else if (pstat == SZOMB) state = 'Z';
        else if (pstat == SSTOP) state = 'T';

        char pathbuf[PROC_PIDPATHINFO_MAXSIZE];
        pathbuf[0] = '\0';
        bool has_path = (proc_pidpath(pid, pathbuf, sizeof(pathbuf)) > 0 && pathbuf[0] != '\0');

        char name[128] = "";
        if (has_bi && bi.pbi_name[0] != '\0') {
            snprintf(name, sizeof(name), "%s", bi.pbi_name);
        } else if (has_bi && bi.pbi_comm[0] != '\0') {
            snprintf(name, sizeof(name), "%s", bi.pbi_comm);
        } else if (has_path) {
            const char *slash = strrchr(pathbuf, '/');
            const char *base = (slash && slash[1] != '\0') ? (slash + 1) : pathbuf;
            snprintf(name, sizeof(name), "%s", base);
        } else if (kp->kp_proc.p_comm[0] != '\0') {
            snprintf(name, sizeof(name), "%.*s", (int)sizeof(kp->kp_proc.p_comm), kp->kp_proc.p_comm);
        } else {
            proc_name(pid, name, sizeof(name));
        }
        if (name[0] == '\0') snprintf(name, sizeof(name), "pid-%d", (int)pid);
        if (!has_path) snprintf(pathbuf, sizeof(pathbuf), "%s", name);

        char uid_fb[32];
        const char *uname = lookup_uid_name(uid, uid_fb);
        if (!out_printf(&o, "%d\t%d\t%u\t%llu\t%llu\t%c\t",
                        (int)pid, ppid, (unsigned)uid,
                        (unsigned long long)mem_bytes,
                        (unsigned long long)cpu_ns,
                        state)) {
            break;
        }
        if (!out_append_clean(&o, uname, 32)) break;
        if (!out_append_mem(&o, "\t", 1)) break;
        if (!out_append_clean(&o, name, 64)) break;
        if (!out_append_mem(&o, "\t", 1)) break;
        if (!out_append_clean(&o, pathbuf, 128)) break;
        /* mem known, threads (0 = unreadable), age secs, nice, io read, io write, io known, swap */
        if (!out_printf(&o, "\t%d\t%d\t%llu\t%d\t%llu\t%llu\t%d\t0\n",
                        mem_known ? 1 : 0, threads, (unsigned long long)age_secs, nice_v,
                        (unsigned long long)io_rd, (unsigned long long)io_wr, has_ri ? 1 : 0)) {
            break;
        }
    }
    free(kprocs);
    return out_finish(&o);
}

static bool mac_dict_i64(CFDictionaryRef dict, CFStringRef key, int64_t *out) {
    CFTypeRef v = CFDictionaryGetValue(dict, key);
    if (!v || CFGetTypeID(v) != CFNumberGetTypeID()) return false;
    return CFNumberGetValue((CFNumberRef)v, kCFNumberSInt64Type, out) ? true : false;
}

static bool mac_reg_i64(io_registry_entry_t entry, CFStringRef key, int64_t *out) {
    CFTypeRef v = IORegistryEntryCreateCFProperty(entry, key, kCFAllocatorDefault, 0);
    if (!v) return false;
    bool ok = false;
    if (CFGetTypeID(v) == CFNumberGetTypeID()) {
        ok = CFNumberGetValue((CFNumberRef)v, kCFNumberSInt64Type, out) ? true : false;
    }
    CFRelease(v);
    return ok;
}

/* Rows: name, model, kind, size bytes, read bytes, write bytes, read ops, write ops,
   read ms, write ms, busy ms (0: not published on macOS), temp C x10 (0: unknown). */
int64_t xray_sys_drives(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    io_iterator_t iter = 0;
    CFMutableDictionaryRef match = IOServiceMatching(kIOBlockStorageDriverClass);
    if (!match) return 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, match, &iter) != KERN_SUCCESS) return 0;
    io_registry_entry_t entry;
    int idx = 0;
    while ((entry = IOIteratorNext(iter)) != 0) {
        int64_t rd_bytes = 0, wr_bytes = 0, rd_ops = 0, wr_ops = 0, rd_ns = 0, wr_ns = 0;
        bool has_stats = false;
        CFTypeRef stats = IORegistryEntryCreateCFProperty(entry, CFSTR(kIOBlockStorageDriverStatisticsKey),
                                                          kCFAllocatorDefault, 0);
        if (stats) {
            if (CFGetTypeID(stats) == CFDictionaryGetTypeID()) {
                CFDictionaryRef sd = (CFDictionaryRef)stats;
                has_stats = true;
                mac_dict_i64(sd, CFSTR(kIOBlockStorageDriverStatisticsBytesReadKey), &rd_bytes);
                mac_dict_i64(sd, CFSTR(kIOBlockStorageDriverStatisticsBytesWrittenKey), &wr_bytes);
                mac_dict_i64(sd, CFSTR(kIOBlockStorageDriverStatisticsReadsKey), &rd_ops);
                mac_dict_i64(sd, CFSTR(kIOBlockStorageDriverStatisticsWritesKey), &wr_ops);
                mac_dict_i64(sd, CFSTR(kIOBlockStorageDriverStatisticsTotalReadTimeKey), &rd_ns);
                mac_dict_i64(sd, CFSTR(kIOBlockStorageDriverStatisticsTotalWriteTimeKey), &wr_ns);
            }
            CFRelease(stats);
        }

        /* The whole-disk IOMedia below the driver carries the BSD name and size. */
        char name[32];
        snprintf(name, sizeof(name), "disk%d", idx);
        CFTypeRef bsd = IORegistryEntrySearchCFProperty(entry, kIOServicePlane, CFSTR("BSD Name"),
                                                        kCFAllocatorDefault, kIORegistryIterateRecursively);
        if (bsd) {
            if (CFGetTypeID(bsd) == CFStringGetTypeID()) {
                CFStringGetCString((CFStringRef)bsd, name, sizeof(name), kCFStringEncodingUTF8);
            }
            CFRelease(bsd);
        }
        int64_t size_bytes = 0;
        CFTypeRef size_ref = IORegistryEntrySearchCFProperty(entry, kIOServicePlane, CFSTR("Size"),
                                                             kCFAllocatorDefault, kIORegistryIterateRecursively);
        if (size_ref) {
            if (CFGetTypeID(size_ref) == CFNumberGetTypeID()) {
                CFNumberGetValue((CFNumberRef)size_ref, kCFNumberSInt64Type, &size_bytes);
            }
            CFRelease(size_ref);
        }

        /* The device above the driver describes the hardware. */
        char model[96] = "";
        const char *kind = "Disk";
        CFTypeRef dc = IORegistryEntrySearchCFProperty(entry, kIOServicePlane, CFSTR("Device Characteristics"),
                                                       kCFAllocatorDefault,
                                                       kIORegistryIterateRecursively | kIORegistryIterateParents);
        if (dc) {
            if (CFGetTypeID(dc) == CFDictionaryGetTypeID()) {
                CFTypeRef pn = CFDictionaryGetValue((CFDictionaryRef)dc, CFSTR("Product Name"));
                if (pn && CFGetTypeID(pn) == CFStringGetTypeID()) {
                    CFStringGetCString((CFStringRef)pn, model, sizeof(model), kCFStringEncodingUTF8);
                }
                CFTypeRef mt = CFDictionaryGetValue((CFDictionaryRef)dc, CFSTR("Medium Type"));
                if (mt && CFGetTypeID(mt) == CFStringGetTypeID()) {
                    if (CFEqual(mt, CFSTR("Solid State"))) kind = "SSD";
                    else if (CFEqual(mt, CFSTR("Rotational"))) kind = "HDD";
                }
            }
            CFRelease(dc);
        }

        uint32_t smart_warn = 0;
        CFTypeRef sm = IORegistryEntrySearchCFProperty(entry, kIOServicePlane, CFSTR("SMART Status"),
                                                       kCFAllocatorDefault,
                                                       kIORegistryIterateRecursively | kIORegistryIterateParents);
        if (sm) {
            if (CFGetTypeID(sm) == CFStringGetTypeID()) {
                char sbuf[64] = "";
                if (CFStringGetCString((CFStringRef)sm, sbuf, sizeof(sbuf), kCFStringEncodingUTF8)) {
                    if (strstr(sbuf, "Fail") != NULL || strstr(sbuf, "FAIL") != NULL) {
                        smart_warn = 1;
                    }
                }
            }
            CFRelease(sm);
        }
        IOObjectRelease(entry);

        /* Mounted disk images are files, not drives. */
        if (!has_stats || size_bytes <= 0 || strstr(model, "Disk Image") != NULL) continue;
        idx++;
        if (!out_append_clean(&o, name, 32)) break;
        if (!out_append_mem(&o, "\t", 1)) break;
        if (!out_append_clean(&o, model[0] ? model : name, 64)) break;
        if (!out_printf(&o, "\t%s\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t0\t0\t0\t%u\n", kind,
                        (unsigned long long)size_bytes,
                        (unsigned long long)(rd_bytes > 0 ? rd_bytes : 0),
                        (unsigned long long)(wr_bytes > 0 ? wr_bytes : 0),
                        (unsigned long long)(rd_ops > 0 ? rd_ops : 0),
                        (unsigned long long)(wr_ops > 0 ? wr_ops : 0),
                        (unsigned long long)(rd_ns > 0 ? rd_ns / 1000000 : 0),
                        (unsigned long long)(wr_ns > 0 ? wr_ns / 1000000 : 0),
                        smart_warn)) {
            break;
        }
    }
    IOObjectRelease(iter);
    return out_finish(&o);
}

/* Fan speeds and power rails sit behind the SMC, which has no public API. */
int64_t xray_sys_sensors(uint8_t *buf, size_t cap) {
    (void)buf;
    (void)cap;
    return 0;
}

static void mac_emit_battery_health(OutBuf *o) {
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleSmartBattery"));
    if (svc == 0) return;
    int64_t design = 0, full = 0, cycles = 0, volt_mv = 0, amps_ma = 0, to_full = 0;
    /* AppleRawMaxCapacity is mAh; plain MaxCapacity is mAh on Intel but a percentage on Apple Silicon. */
    if (!mac_reg_i64(svc, CFSTR("AppleRawMaxCapacity"), &full) || full <= 0) {
        if (!mac_reg_i64(svc, CFSTR("MaxCapacity"), &full) || full <= 200) full = 0;
    }
    if (!mac_reg_i64(svc, CFSTR("DesignCapacity"), &design)) design = 0;
    if (full > 0 && design > 0) {
        uint64_t health = ((uint64_t)full * 1000ULL) / (uint64_t)design;
        kv_u64(o, "bat_health_x10", health > 1200 ? 1200 : health);
        kv_u64(o, "bat_full_mah", (uint64_t)full);
        kv_u64(o, "bat_design_mah", (uint64_t)design);
    }
    if (mac_reg_i64(svc, CFSTR("CycleCount"), &cycles) && cycles > 0 && cycles < 100000) {
        kv_u64(o, "bat_cycles", (uint64_t)cycles);
    }
    if (mac_reg_i64(svc, CFSTR("Voltage"), &volt_mv) && mac_reg_i64(svc, CFSTR("Amperage"), &amps_ma) &&
        volt_mv > 0) {
        int64_t ma = amps_ma < 0 ? -amps_ma : amps_ma;
        if (ma > 0 && ma < 100000) kv_u64(o, "bat_power_mw", (uint64_t)(volt_mv * ma) / 1000ULL);
    }
    if (mac_reg_i64(svc, CFSTR("AvgTimeToFull"), &to_full) && to_full > 0 && to_full < 24 * 60) {
        kv_u64(o, "bat_mins_to_full", (uint64_t)to_full);
    }
    IOObjectRelease(svc);
}

static void mac_emit_dict_str(OutBuf *o, CFDictionaryRef dict, CFStringRef key, const char *out_key) {
    CFTypeRef v = CFDictionaryGetValue(dict, key);
    char text[96];
    if (v && CFGetTypeID(v) == CFStringGetTypeID() &&
        CFStringGetCString((CFStringRef)v, text, sizeof(text), kCFStringEncodingUTF8)) {
        kv_str(o, out_key, text);
    }
}

/* Default router and resolvers from the system configuration store. */
static void mac_emit_network_path(OutBuf *o) {
    SCDynamicStoreRef store = SCDynamicStoreCreate(kCFAllocatorDefault, CFSTR("xray"), NULL, NULL);
    if (!store) return;
    CFPropertyListRef v4 = SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/IPv4"));
    if (v4) {
        if (CFGetTypeID(v4) == CFDictionaryGetTypeID()) {
            mac_emit_dict_str(o, (CFDictionaryRef)v4, CFSTR("Router"), "net_gateway");
            mac_emit_dict_str(o, (CFDictionaryRef)v4, CFSTR("PrimaryInterface"), "net_gateway_iface");
        }
        CFRelease(v4);
    }
    CFPropertyListRef dns = SCDynamicStoreCopyValue(store, CFSTR("State:/Network/Global/DNS"));
    if (dns) {
        if (CFGetTypeID(dns) == CFDictionaryGetTypeID()) {
            CFTypeRef servers = CFDictionaryGetValue((CFDictionaryRef)dns, CFSTR("ServerAddresses"));
            if (servers && CFGetTypeID(servers) == CFArrayGetTypeID()) {
                char joined[128] = "";
                CFIndex total = CFArrayGetCount((CFArrayRef)servers);
                int found = 0;
                for (CFIndex i = 0; i < total && found < 2; i++) {
                    CFTypeRef one = CFArrayGetValueAtIndex((CFArrayRef)servers, i);
                    char addr[64];
                    if (!one || CFGetTypeID(one) != CFStringGetTypeID() ||
                        !CFStringGetCString((CFStringRef)one, addr, sizeof(addr), kCFStringEncodingUTF8)) {
                        continue;
                    }
                    size_t used = strlen(joined);
                    snprintf(joined + used, sizeof(joined) - used, "%s%s", found ? ", " : "", addr);
                    found++;
                }
                kv_str(o, "net_dns", joined);
            }
        }
        CFRelease(dns);
    }
    CFRelease(store);
}

/* Everything that is one number or one string per machine, as "key\tvalue" lines. */
int64_t xray_sys_vitals(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    size_t sz = 0;

    /* The kernel's own verdict on memory: 1 normal, 2 warning, 4 critical. */
    int level = 0;
    sz = sizeof(level);
    if (sysctlbyname("kern.memorystatus_vm_pressure_level", &level, &sz, NULL, 0) == 0 && level > 0) {
        kv_u64(&o, "mem_pressure_level", (uint64_t)level);
    }

    vm_size_t page_size = 4096;
    host_page_size(mach_host_self(), &page_size);
    uint64_t pg = (uint64_t)page_size;
    vm_statistics64_data_t vm;
    mach_msg_type_number_t vm_count = HOST_VM_INFO64_COUNT;
    if (host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t)&vm, &vm_count) == KERN_SUCCESS) {
        uint64_t app_pages = (vm.internal_page_count > vm.purgeable_count)
            ? (uint64_t)(vm.internal_page_count - vm.purgeable_count) : 0;
        kv_u64(&o, "mem_apps", app_pages * pg);
        kv_u64(&o, "mem_wired", (uint64_t)vm.wire_count * pg);
        kv_u64(&o, "mem_compressed", (uint64_t)vm.compressor_page_count * pg);
        kv_u64(&o, "mem_cache", ((uint64_t)vm.external_page_count + (uint64_t)vm.purgeable_count) * pg);
        kv_u64(&o, "mem_free", (uint64_t)vm.free_count * pg);
        kv_u64(&o, "compressed_orig", (uint64_t)vm.total_uncompressed_pages_in_compressor * pg);
        kv_u64(&o, "swap_in_bytes", (uint64_t)vm.swapins * pg);
        kv_u64(&o, "swap_out_bytes", (uint64_t)vm.swapouts * pg);
        kv_u64(&o, "major_faults", (uint64_t)vm.pageins);
    }

    int n = 0;
    sz = sizeof(n);
    if (sysctlbyname("hw.physicalcpu", &n, &sz, NULL, 0) == 0 && n > 0) kv_u64(&o, "cpu_phys_cores", (uint64_t)n);
    sz = sizeof(n);
    if (sysctlbyname("hw.perflevel0.physicalcpu", &n, &sz, NULL, 0) == 0 && n > 0) {
        int e = 0;
        size_t esz = sizeof(e);
        if (sysctlbyname("hw.perflevel1.physicalcpu", &e, &esz, NULL, 0) == 0 && e > 0) {
            kv_u64(&o, "cpu_perf_cores", (uint64_t)n);
            kv_u64(&o, "cpu_eff_cores", (uint64_t)e);
        }
    }

    mac_emit_battery_health(&o);
    mac_emit_network_path(&o);

    char text[128];
    sz = sizeof(text) - 1;
    memset(text, 0, sizeof(text));
    if (sysctlbyname("hw.model", text, &sz, NULL, 0) == 0) {
        kv_str(&o, "sys_vendor", "Apple");
        kv_str(&o, "sys_model", text);
    }
    sz = sizeof(text) - 1;
    memset(text, 0, sizeof(text));
    if (sysctlbyname("kern.osproductversion", text, &sz, NULL, 0) == 0 && text[0] != '\0') {
        char os[160];
        snprintf(os, sizeof(os), "macOS %s", text);
        kv_str(&o, "sys_os", os);
    }
    struct utsname un;
    if (uname(&un) == 0) {
        char kern[160];
        snprintf(kern, sizeof(kern), "%.60s %.60s", un.sysname, un.release);
        kv_str(&o, "sys_kernel", kern);
        kv_str(&o, "sys_arch", un.machine);
    }
    return out_finish(&o);
}

/* Rows: port, scope ("*" every interface, "l" loopback only, "i" one address), pid.
   Only processes the caller may inspect are covered, which without root means its own. */
int64_t xray_sys_ports(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    int n = proc_listallpids(NULL, 0);
    if (n <= 0) return 0;
    size_t pid_cap = (size_t)n + 64;
    pid_t *pids = (pid_t *)malloc(pid_cap * sizeof(pid_t));
    if (!pids) return 0;
    n = proc_listallpids(pids, (int)(pid_cap * sizeof(pid_t)));
    if (n <= 0) {
        free(pids);
        return 0;
    }
    if ((size_t)n > pid_cap) n = (int)pid_cap;

    enum { MAX_FDS = 4096, MAX_SEEN = 16 };
    struct proc_fdinfo *fds = (struct proc_fdinfo *)malloc(MAX_FDS * sizeof(struct proc_fdinfo));
    if (!fds) {
        free(pids);
        return 0;
    }
    bool full = false;
    for (int i = 0; i < n && !full; i++) {
        pid_t pid = pids[i];
        if (pid <= 0) continue;
        int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, (int)(MAX_FDS * sizeof(struct proc_fdinfo)));
        if (bytes <= 0) continue;
        int nfd = bytes / (int)sizeof(struct proc_fdinfo);
        /* A dual-stack server listens on the same port twice; report it once per process. */
        unsigned int seen[MAX_SEEN];
        int seen_n = 0;
        for (int f = 0; f < nfd && !full; f++) {
            if (fds[f].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            struct socket_fdinfo si;
            if (proc_pidfdinfo(pid, fds[f].proc_fd, PROC_PIDFDSOCKETINFO, &si, (int)sizeof(si)) != (int)sizeof(si)) {
                continue;
            }
            if (si.psi.soi_kind != SOCKINFO_TCP) continue;
            if (si.psi.soi_proto.pri_tcp.tcpsi_state != TSI_S_LISTEN) continue;
            int family = si.psi.soi_family;
            if (family != AF_INET && family != AF_INET6) continue;
            unsigned int port = (unsigned int)ntohs((uint16_t)si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport);
            if (port == 0) continue;
            char scope = 'i';
            if (family == AF_INET) {
                in_addr_t a = si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_laddr.ina_46.i46a_addr4.s_addr;
                if (a == htonl(INADDR_ANY)) scope = '*';
                else if (a == htonl(INADDR_LOOPBACK)) scope = 'l';
            } else {
                const struct in6_addr *a6 = &si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_laddr.ina_6;
                if (IN6_IS_ADDR_UNSPECIFIED(a6)) scope = '*';
                else if (IN6_IS_ADDR_LOOPBACK(a6)) scope = 'l';
            }
            bool dup = false;
            for (int k = 0; k < seen_n; k++) {
                if (seen[k] == port) { dup = true; break; }
            }
            if (dup) continue;
            if (seen_n < MAX_SEEN) seen[seen_n++] = port;
            if (!out_printf(&o, "%u\t%c\t%d\n", port, scope, (int)pid)) full = true;
        }
    }
    free(fds);
    free(pids);
    return out_finish(&o);
}

static const char *mac_tcp_state_name(int st) {
    switch (st) {
        case TSI_S_ESTABLISHED: return "ESTABLISHED";
        case TSI_S_SYN_SENT: return "SYN_SENT";
        case TSI_S_SYN_RECEIVED: return "SYN_RECV";
        case TSI_S_FIN_WAIT_1: return "FIN_WAIT1";
        case TSI_S_FIN_WAIT_2: return "FIN_WAIT2";
        case TSI_S_TIME_WAIT: return "TIME_WAIT";
        case TSI_S_CLOSED: return "CLOSE";
#ifdef TSI_S__CLOSE_WAIT
        case TSI_S__CLOSE_WAIT: return "CLOSE_WAIT";
#elif defined(TSI_S_CLOSE_WAIT)
        case TSI_S_CLOSE_WAIT: return "CLOSE_WAIT";
#endif
        case TSI_S_LAST_ACK: return "LAST_ACK";
        case TSI_S_LISTEN: return "LISTEN";
        case TSI_S_CLOSING: return "CLOSING";
        default: return "OTHER";
    }
}

static bool mac_read_proc_cmdline(pid_t pid, char *out, size_t cap) {
    out[0] = '\0';
    int argmax = 0;
    size_t sz = sizeof(argmax);
    int mib_max[2] = { CTL_KERN, KERN_ARGMAX };
    if (sysctl(mib_max, 2, &argmax, &sz, NULL, 0) != 0 || argmax <= 0) argmax = 8192;
    if (argmax > 32768) argmax = 32768;
    char *raw = (char *)malloc((size_t)argmax);
    if (!raw) return false;
    int mib[3] = { CTL_KERN, KERN_PROCARGS2, (int)pid };
    size_t rsz = (size_t)argmax;
    if (sysctl(mib, 3, raw, &rsz, NULL, 0) != 0 || rsz < sizeof(int)) {
        free(raw);
        return false;
    }
    int argc = 0;
    memcpy(&argc, raw, sizeof(argc));
    size_t pos = sizeof(int);
    /* Skip exec_path and trailing NUL padding before argv[0]. */
    while (pos < rsz && raw[pos] != '\0') pos++;
    while (pos < rsz && raw[pos] == '\0') pos++;
    size_t w = 0;
    int seen = 0;
    while (pos < rsz && seen < argc && w + 2 < cap) {
        size_t start = pos;
        while (pos < rsz && raw[pos] != '\0') pos++;
        size_t len = pos - start;
        if (len > 0) {
            if (seen > 0 && w + 1 < cap) out[w++] = ' ';
            size_t take = (w + len < cap - 1) ? len : (cap - 1 - w);
            memcpy(out + w, raw + start, take);
            w += take;
        }
        seen++;
        pos++;
    }
    out[w] = '\0';
    free(raw);
    return w > 0;
}

int64_t xray_sys_proc_detail(int32_t pid, uint8_t *buf, size_t cap) {
    if (pid <= 0) return 0;
    OutBuf o;
    out_init(&o, buf, cap);

    char exe[PROC_PIDPATHINFO_MAXSIZE];
    if (proc_pidpath((int)pid, exe, sizeof(exe)) > 0 && exe[0] != '\0') {
        if (!out_append_mem(&o, "exe\t", 4) || !out_append_clean(&o, exe, 400) || !out_append_mem(&o, "\n", 1)) {
            return out_finish(&o);
        }
    }

    struct proc_vnodepathinfo vpi;
    memset(&vpi, 0, sizeof(vpi));
    if (proc_pidinfo((int)pid, PROC_PIDVNODEPATHINFO, 0, &vpi, (int)sizeof(vpi)) == (int)sizeof(vpi)) {
        if (vpi.pvi_cdir.vip_path[0] != '\0') {
            if (!out_append_mem(&o, "cwd\t", 4) || !out_append_clean(&o, vpi.pvi_cdir.vip_path, 400) || !out_append_mem(&o, "\n", 1)) {
                return out_finish(&o);
            }
        }
    }

    char cmd[512];
    if (mac_read_proc_cmdline((pid_t)pid, cmd, sizeof(cmd))) {
        if (!out_append_mem(&o, "cmdline\t", 8) || !out_append_clean(&o, cmd, 500) || !out_append_mem(&o, "\n", 1)) {
            return out_finish(&o);
        }
    }

    /* Parent chain (root -> ... -> self). */
    char chain_names[8][64];
    int chain_n = 0;
    int cur = (int)pid;
    for (int hop = 0; hop < 8 && cur > 0; hop++) {
        struct proc_bsdinfo bi;
        memset(&bi, 0, sizeof(bi));
        if (proc_pidinfo(cur, PROC_PIDTBSDINFO, 0, &bi, (int)sizeof(bi)) != (int)sizeof(bi)) break;
        const char *nm = bi.pbi_name[0] ? bi.pbi_name : bi.pbi_comm;
        snprintf(chain_names[chain_n++], sizeof(chain_names[0]), "%s", nm);
        if ((int)bi.pbi_ppid <= 0 || (int)bi.pbi_ppid == cur) break;
        cur = (int)bi.pbi_ppid;
    }
    if (chain_n > 1) {
        if (!out_append_mem(&o, "ancestors\t", 10)) return out_finish(&o);
        for (int i = chain_n - 1; i >= 0; i--) {
            if (i < chain_n - 1 && !out_append_mem(&o, " -> ", 4)) return out_finish(&o);
            if (!out_append_clean(&o, chain_names[i], 48)) return out_finish(&o);
        }
        if (!out_append_mem(&o, "\n", 1)) return out_finish(&o);
    }

    enum { MAX_FDS = 2048 };
    struct proc_fdinfo *fds = (struct proc_fdinfo *)malloc(MAX_FDS * sizeof(struct proc_fdinfo));
    if (!fds) return out_finish(&o);
    int bytes = proc_pidinfo((int)pid, PROC_PIDLISTFDS, 0, fds, (int)(MAX_FDS * sizeof(struct proc_fdinfo)));
    if (bytes > 0) {
        int nfd = bytes / (int)sizeof(struct proc_fdinfo);
        if (!kv_u64(&o, "open_fds", (uint64_t)nfd)) {
            free(fds);
            return out_finish(&o);
        }
        int conns = 0;
        char open_files[10][384];
        uint64_t open_sizes[10];
        int file_n = 0;

        for (int f = 0; f < nfd; f++) {
            if (fds[f].proc_fdtype == PROX_FDTYPE_SOCKET && conns < 24) {
                struct socket_fdinfo si;
                if (proc_pidfdinfo((int)pid, fds[f].proc_fd, PROC_PIDFDSOCKETINFO, &si, (int)sizeof(si)) != (int)sizeof(si)) {
                    continue;
                }
                if (si.psi.soi_kind != SOCKINFO_TCP) continue;
                int fam = si.psi.soi_family;
                if (fam != AF_INET && fam != AF_INET6) continue;
                unsigned int lp = (unsigned int)ntohs((uint16_t)si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport);
                unsigned int rp = (unsigned int)ntohs((uint16_t)si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport);
                char lip[INET6_ADDRSTRLEN] = "", rip[INET6_ADDRSTRLEN] = "";
                char lstr[96], rstr[96];
                if (fam == AF_INET) {
                    if (!inet_ntop(AF_INET, &si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_laddr.ina_46.i46a_addr4, lip, sizeof(lip))) continue;
                    if (!inet_ntop(AF_INET, &si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_faddr.ina_46.i46a_addr4, rip, sizeof(rip))) continue;
                    snprintf(lstr, sizeof(lstr), "%s:%u", lip, lp);
                    snprintf(rstr, sizeof(rstr), "%s:%u", rip, rp);
                } else {
                    if (!inet_ntop(AF_INET6, &si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_laddr.ina_6, lip, sizeof(lip))) continue;
                    if (!inet_ntop(AF_INET6, &si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_faddr.ina_6, rip, sizeof(rip))) continue;
                    snprintf(lstr, sizeof(lstr), "[%s]:%u", lip, lp);
                    snprintf(rstr, sizeof(rstr), "[%s]:%u", rip, rp);
                }
                if (!out_printf(&o, "conn\t%s\t%s\t%s\t%s\n",
                                fam == AF_INET6 ? "tcp6" : "tcp",
                                lstr, rstr,
                                mac_tcp_state_name(si.psi.soi_proto.pri_tcp.tcpsi_state))) {
                    break;
                }
                conns++;
            } else if (fds[f].proc_fdtype == PROX_FDTYPE_VNODE && file_n < 10) {
                struct vnode_fdinfowithpath fvi;
                if (proc_pidfdinfo((int)pid, fds[f].proc_fd, PROC_PIDFDVNODEPATHINFO, &fvi, (int)sizeof(fvi)) != (int)sizeof(fvi)) {
                    continue;
                }
                const char *vp = fvi.pvip.vip_path;
                if (vp[0] != '/' || strncmp(vp, "/dev/", 5) == 0 || strstr(vp, ".dylib") != NULL) continue;
                if (!S_ISREG(fvi.pvip.vip_vi.vi_stat.vst_mode)) continue;
                bool dup = false;
                for (int k = 0; k < file_n; k++) {
                    if (strcmp(open_files[k], vp) == 0) { dup = true; break; }
                }
                if (!dup) {
                    snprintf(open_files[file_n], sizeof(open_files[0]), "%s", vp);
                    open_sizes[file_n] = (fvi.pvip.vip_vi.vi_stat.vst_size > 0) ? (uint64_t)fvi.pvip.vip_vi.vi_stat.vst_size : 0ULL;
                    file_n++;
                }
            }
        }
        for (int i = 0; i < file_n; i++) {
            if (!out_printf(&o, "file\t%llu\t", (unsigned long long)open_sizes[i])) break;
            if (!out_append_clean(&o, open_files[i], 360)) break;
            if (!out_append_mem(&o, "\n", 1)) break;
        }
    }
    free(fds);
    return out_finish(&o);
}

typedef struct {
    int32_t pid;
    char name[64];
    uint64_t bytes;
    uint32_t count;
} MacGhostRow;

static int cmp_mac_ghost_row(const void *a, const void *b) {
    const MacGhostRow *ga = (const MacGhostRow *)a;
    const MacGhostRow *gb = (const MacGhostRow *)b;
    if (ga->bytes != gb->bytes) return (gb->bytes > ga->bytes) ? 1 : -1;
    return (ga->pid < gb->pid) ? -1 : (ga->pid > gb->pid ? 1 : 0);
}

int64_t xray_sys_ghost_files(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);

    int n = proc_listallpids(NULL, 0);
    if (n <= 0) return 0;
    size_t pid_cap = (size_t)n + 64;
    pid_t *pids = (pid_t *)malloc(pid_cap * sizeof(pid_t));
    if (!pids) return 0;
    n = proc_listallpids(pids, (int)(pid_cap * sizeof(pid_t)));
    if (n <= 0) {
        free(pids);
        return 0;
    }
    if ((size_t)n > pid_cap) n = (int)pid_cap;
    int npids = n;

    size_t fd_cap = 1024;
    struct proc_fdinfo *fds = (struct proc_fdinfo *)malloc(fd_cap * sizeof(struct proc_fdinfo));
    if (!fds) {
        free(pids);
        return 0;
    }

    MacGhostRow rows[32];
    int row_n = 0;

    for (int pi = 0; pi < npids; pi++) {
        pid_t pid = pids[pi];
        if (pid <= 1) continue;
        int fd_bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, (int)(fd_cap * sizeof(struct proc_fdinfo)));
        if (fd_bytes <= 0) continue;
        int nfds = fd_bytes / (int)sizeof(struct proc_fdinfo);
        if (nfds > 1024) nfds = 1024;

        uint64_t seen_dev[64];
        uint64_t seen_ino[64];
        int seen_n = 0;
        uint64_t total_bytes = 0;
        uint32_t file_cnt = 0;

        for (int i = 0; i < nfds; i++) {
            if (fds[i].proc_fdtype != PROX_FDTYPE_VNODE) continue;
            struct vnode_fdinfowithpath fvi;
            int r = proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDVNODEPATHINFO, &fvi, (int)sizeof(fvi));
            if (r != (int)sizeof(fvi)) continue;
            if (!S_ISREG(fvi.pvip.vip_vi.vi_stat.vst_mode)) continue;
            if (fvi.pvip.vip_vi.vi_stat.vst_nlink != 0) continue;
            if (fvi.pvip.vip_vi.vi_stat.vst_size <= 0) continue;

            uint64_t dev = (uint64_t)fvi.pvip.vip_vi.vi_stat.vst_dev;
            uint64_t ino = (uint64_t)fvi.pvip.vip_vi.vi_stat.vst_ino;
            bool dup = false;
            for (int k = 0; k < seen_n; k++) {
                if (seen_dev[k] == dev && seen_ino[k] == ino) { dup = true; break; }
            }
            if (dup) continue;
            if (seen_n < 64) {
                seen_dev[seen_n] = dev;
                seen_ino[seen_n] = ino;
                seen_n++;
            }
            uint64_t b = (fvi.pvip.vip_vi.vi_stat.vst_blocks > 0)
                             ? ((uint64_t)fvi.pvip.vip_vi.vi_stat.vst_blocks * 512ULL)
                             : (uint64_t)fvi.pvip.vip_vi.vi_stat.vst_size;
            total_bytes += b;
            file_cnt++;
        }

        if (total_bytes < (1ULL * 1024ULL * 1024ULL) || file_cnt == 0) continue;

        char nm[64] = "";
        (void)proc_name((int)pid, nm, (uint32_t)sizeof(nm));
        if (nm[0] == '\0') snprintf(nm, sizeof(nm), "pid-%d", (int)pid);

        if (row_n < 32) {
            rows[row_n].pid = (int32_t)pid;
            snprintf(rows[row_n].name, sizeof(rows[row_n].name), "%s", nm);
            rows[row_n].bytes = total_bytes;
            rows[row_n].count = file_cnt;
            row_n++;
        } else {
            int min_i = 0;
            for (int i = 1; i < row_n; i++) {
                if (rows[i].bytes < rows[min_i].bytes) min_i = i;
            }
            if (total_bytes > rows[min_i].bytes) {
                rows[min_i].pid = (int32_t)pid;
                snprintf(rows[min_i].name, sizeof(rows[min_i].name), "%s", nm);
                rows[min_i].bytes = total_bytes;
                rows[min_i].count = file_cnt;
            }
        }
    }

    free(fds);
    free(pids);
    if (row_n == 0) return 0;

    qsort(rows, (size_t)row_n, sizeof(MacGhostRow), cmp_mac_ghost_row);
    int limit = row_n < 8 ? row_n : 8;
    for (int i = 0; i < limit; i++) {
        if (!out_printf(&o, "%d\t", (int)rows[i].pid)) break;
        if (!out_append_clean(&o, rows[i].name, 60)) break;
        if (!out_printf(&o, "\t%llu\t%u\n", (unsigned long long)rows[i].bytes, rows[i].count)) break;
    }
    return out_finish(&o);
}

#else
/* Unsupported OS stub */
int64_t xray_sys_header(XraySystemHeader *hdr, uint8_t *meta_buf, size_t meta_cap) {
    (void)meta_buf; (void)meta_cap;
    if (hdr) memset(hdr, 0, sizeof(*hdr));
    return 0;
}
int64_t xray_sys_cores(uint8_t *buf, size_t cap) { (void)buf; (void)cap; return 0; }
int64_t xray_sys_disks(uint8_t *buf, size_t cap) { (void)buf; (void)cap; return 0; }
int64_t xray_sys_nets(uint8_t *buf, size_t cap) { (void)buf; (void)cap; return 0; }
int64_t xray_sys_gpus(uint8_t *buf, size_t cap) { (void)buf; (void)cap; return 0; }
int64_t xray_sys_thermals(uint8_t *buf, size_t cap) { (void)buf; (void)cap; return 0; }
int64_t xray_sys_procs(uint8_t *buf, size_t cap) { (void)buf; (void)cap; return 0; }
int64_t xray_sys_drives(uint8_t *buf, size_t cap) { (void)buf; (void)cap; return 0; }
int64_t xray_sys_sensors(uint8_t *buf, size_t cap) { (void)buf; (void)cap; return 0; }
int64_t xray_sys_vitals(uint8_t *buf, size_t cap) { (void)buf; (void)cap; return 0; }
int64_t xray_sys_ports(uint8_t *buf, size_t cap) { (void)buf; (void)cap; return 0; }
int64_t xray_sys_proc_detail(int32_t pid, uint8_t *buf, size_t cap) { (void)pid; (void)buf; (void)cap; return 0; }
int64_t xray_sys_ghost_files(uint8_t *buf, size_t cap) { (void)buf; (void)cap; return 0; }
#endif

/* ============================================================================
 * DISK USAGE SCANNER & SAFE FILE CLEANUP (SHARED POSIX: LINUX + MACOS)
 * ============================================================================ */
#if defined(__linux__) || defined(__APPLE__)

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define XRAY_NODE_DIR        (1u << 0)
#define XRAY_NODE_HIDDEN     (1u << 1)
#define XRAY_NODE_SYMLINK    (1u << 2)
#define XRAY_NODE_UNREADABLE (1u << 3)
#define XRAY_NODE_LISTED     (1u << 4)
#define XRAY_NODE_DELETED    (1u << 5)

#define XRAY_SCAN_MAX_NODES    2000000u
#define XRAY_SCAN_CACHE_SLOTS  2
#define XRAY_SCAN_MAX_WORKERS  6
#define XRAY_CACHE_MAGIC       0x5852415953434E31ULL /* "XRAYSCN1" */
#define XRAY_CACHE_VERSION     2u

/* Compact directory-only tree node (40 bytes, zero padding). Direct files are read live per folder. */
typedef struct {
    uint64_t size_bytes;
    int32_t parent;
    int32_t first_child;
    int32_t next_sibling;
    uint32_t name_off;
    uint32_t item_count;
    uint32_t unreadable_count;
    uint32_t mtime_secs;
    uint16_t name_len;
    uint16_t flags;
} ScanNode;
_Static_assert(sizeof(ScanNode) == 40, "ScanNode should stay 40 bytes");

typedef struct {
    uint64_t magic;
    uint32_t version;
    uint32_t root_len;
    uint64_t completed_at;
    uint64_t scanned_bytes;
    uint64_t scanned_items;
    uint64_t unreadable_dirs;
    uint64_t node_len;
    uint64_t name_len;
} ScanCacheHeader;

typedef struct {
    uint64_t dev;
    uint64_t ino;
} DevIno;

typedef struct {
    DevIno *slots;
    size_t cap;
    size_t len;
} DevInoSet;

static uint64_t devino_hash(uint64_t dev, uint64_t ino) {
    uint64_t h = dev * 0x9e3779b97f4a7c15ULL ^ (ino * 0xbf58476d1ce4e5b9ULL);
    h ^= h >> 30;
    h *= 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 27;
    h *= 0x94d049bb133111ebULL;
    h ^= h >> 31;
    return h;
}

static void devino_set_free(DevInoSet *s) {
    free(s->slots);
    s->slots = NULL;
    s->cap = 0;
    s->len = 0;
}

static bool devino_set_grow(DevInoSet *s, size_t new_cap) {
    DevIno *ns = (DevIno *)calloc(new_cap, sizeof(DevIno));
    if (!ns) return false;
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < s->cap; i++) {
        if (s->slots[i].ino == 0 && s->slots[i].dev == 0) continue;
        size_t idx = (size_t)devino_hash(s->slots[i].dev, s->slots[i].ino) & mask;
        while (ns[idx].ino != 0 || ns[idx].dev != 0) idx = (idx + 1) & mask;
        ns[idx] = s->slots[i];
    }
    free(s->slots);
    s->slots = ns;
    s->cap = new_cap;
    return true;
}

/* Returns true if newly inserted, false if already present (or OOM). */
static bool devino_set_insert(DevInoSet *s, uint64_t dev, uint64_t ino) {
    if (dev == 0 && ino == 0) ino = 1; /* avoid empty-sentinel collision */
    if (s->cap == 0) {
        if (!devino_set_grow(s, 4096)) return true;
    } else if ((s->len + 1) * 10 >= s->cap * 7) {
        if (!devino_set_grow(s, s->cap * 2)) return true;
    }
    size_t mask = s->cap - 1;
    size_t idx = (size_t)devino_hash(dev, ino) & mask;
    while (s->slots[idx].ino != 0 || s->slots[idx].dev != 0) {
        if (s->slots[idx].dev == dev && s->slots[idx].ino == ino) return false;
        idx = (idx + 1) & mask;
    }
    s->slots[idx].dev = dev;
    s->slots[idx].ino = ino;
    s->len++;
    return true;
}

typedef struct {
    int32_t *items;
    size_t len;
    size_t cap;
} IdStack;

static void id_stack_free(IdStack *st) {
    free(st->items);
    st->items = NULL;
    st->len = 0;
    st->cap = 0;
}

static bool id_stack_push(IdStack *st, int32_t id) {
    if (st->len == st->cap) {
        size_t ncap = st->cap ? st->cap * 2 : 1024;
        int32_t *ni = (int32_t *)realloc(st->items, ncap * sizeof(int32_t));
        if (!ni) return false;
        st->items = ni;
        st->cap = ncap;
    }
    st->items[st->len++] = id;
    return true;
}

#define XRAY_MAX_ALLOWED_DEVS 128

#if defined(__linux__)
#define XRAY_BTRFS_SUPER_MAGIC         0x9123683eUL
#define XRAY_BTRFS_IOC_FS_INFO         _IOR(0x94, 31, char[1024])
#define XRAY_BTRFS_IOC_SUBVOL_GETFLAGS _IOR(0x94, 25, uint64_t)
#define XRAY_BTRFS_SUBVOL_RDONLY       (1ULL << 1)
#endif

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t work_cv;
    pthread_mutex_t dev_mu;

    char root_path[PATH_MAX];
    size_t root_len;
    bool root_is_slash;
    dev_t allowed_devs[XRAY_MAX_ALLOWED_DEVS];
    size_t allowed_dev_len;
#if defined(__linux__)
    dev_t rejected_devs[XRAY_MAX_ALLOWED_DEVS];
    size_t rejected_dev_len;
    bool has_btrfs_fsid;
    uint8_t btrfs_fsid[16];
#endif

    uint64_t scan_id;
    uint64_t last_used;
    uint64_t completed_at;
    uint32_t state;
    int cancel; /* accessed via __atomic_load_n / __atomic_store_n */

    int worker_count;
    int active_workers;
    pthread_t workers[XRAY_SCAN_MAX_WORKERS];

    ScanNode *nodes;
    size_t node_len;
    size_t node_cap;

    char *names;
    size_t name_len;
    size_t name_cap;

    uint64_t scanned_bytes;
    uint64_t scanned_items;
    uint64_t unreadable_dirs;

    IdStack work;
    int32_t priority_id;

    DevInoSet seen_dirs;  /* guarded by mu */
    DevInoSet seen_files; /* guarded by dev_mu */
} ScanCtx;

static pthread_mutex_t g_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_next_scan_id = 1;
static uint64_t g_use_clock = 1;
static ScanCtx *g_slots[XRAY_SCAN_CACHE_SLOTS];
static ScanCtx *g_active_slot = NULL;

/* Copy a UTF-8 path slice into a clean absolute NUL-terminated buffer.
 * Rejects empty paths, relative paths, embedded NULs, and '.' or '..' segments. */
static bool copy_clean_path(const uint8_t *src, size_t len, char *dst, size_t cap) {
    if (!src || len == 0 || len >= cap || src[0] != '/') return false;
    for (size_t i = 0; i < len; i++) {
        if (src[i] == '\0') return false;
    }
    size_t out = 0;
    size_t i = 0;
    while (i < len) {
        if (src[i] == '/') {
            if (out == 0 || dst[out - 1] != '/') {
                if (out + 1 >= cap) return false;
                dst[out++] = '/';
            }
            i++;
            continue;
        }
        size_t start = i;
        while (i < len && src[i] != '/') i++;
        size_t seg_len = i - start;
        if ((seg_len == 1 && src[start] == '.') ||
            (seg_len == 2 && src[start] == '.' && src[start + 1] == '.')) {
            return false;
        }
        if (out + seg_len >= cap) return false;
        memcpy(dst + out, src + start, seg_len);
        out += seg_len;
    }
    while (out > 1 && dst[out - 1] == '/') out--;
    dst[out] = '\0';
    return out > 0;
}

static bool out_append_esc(OutBuf *o, const char *s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '%') {
            if (!out_append_mem(o, "%25", 3)) return false;
        } else if (c == '\t') {
            if (!out_append_mem(o, "%09", 3)) return false;
        } else if (c == '\n') {
            if (!out_append_mem(o, "%0A", 3)) return false;
        } else if (c == '\r') {
            if (!out_append_mem(o, "%0D", 3)) return false;
        } else {
            char ch = (char)c;
            if (!out_append_mem(o, &ch, 1)) return false;
        }
    }
    return true;
}

static uint64_t file_disk_bytes(const struct stat *st) {
    if (S_ISDIR(st->st_mode) || S_ISLNK(st->st_mode)) return 0;
#if defined(__APPLE__) && defined(SF_DATALESS)
    if ((st->st_flags & SF_DATALESS) != 0) return 0;
#endif
    uint64_t blk = (st->st_blocks > 0) ? ((uint64_t)st->st_blocks * 512ULL) : 0ULL;
    if (blk > 0) return blk;
    if (S_ISREG(st->st_mode) && st->st_size > 0 && st->st_size <= 4096) {
        return (uint64_t)st->st_size;
    }
    return 0;
}

static bool path_is_within(const char *path, const char *dir);
static bool mkdir_p_mode(const char *dir, mode_t mode);

static void scan_add_allowed_dev_locked(ScanCtx *ctx, dev_t dev) {
    for (size_t i = 0; i < ctx->allowed_dev_len; i++) {
        if (ctx->allowed_devs[i] == dev) return;
    }
    if (ctx->allowed_dev_len < XRAY_MAX_ALLOWED_DEVS) {
        ctx->allowed_devs[ctx->allowed_dev_len++] = dev;
    }
}

static bool scan_dev_allowed(ScanCtx *ctx, dev_t dev) {
    pthread_mutex_lock(&ctx->dev_mu);
    bool ok = false;
    for (size_t i = 0; i < ctx->allowed_dev_len; i++) {
        if (ctx->allowed_devs[i] == dev) { ok = true; break; }
    }
    pthread_mutex_unlock(&ctx->dev_mu);
    return ok;
}

#if defined(__linux__)
static bool scan_dev_rejected_locked(const ScanCtx *ctx, dev_t dev) {
    for (size_t i = 0; i < ctx->rejected_dev_len; i++) {
        if (ctx->rejected_devs[i] == dev) return true;
    }
    return false;
}

static void scan_add_rejected_dev_locked(ScanCtx *ctx, dev_t dev) {
    for (size_t i = 0; i < ctx->rejected_dev_len; i++) {
        if (ctx->rejected_devs[i] == dev) return;
    }
    if (ctx->rejected_dev_len < XRAY_MAX_ALLOWED_DEVS) {
        ctx->rejected_devs[ctx->rejected_dev_len++] = dev;
    }
}

static bool linux_is_snapshot_mount(const char *mnt, const char *opts) {
    if (strstr(mnt, "/.snapshots") != NULL || strstr(mnt, "timeshift-btrfs") != NULL) {
        return true;
    }
    if (opts && (strstr(opts, "subvol=/.snapshots") != NULL ||
                 strstr(opts, "subvol=/@.snapshots") != NULL ||
                 strstr(opts, "timeshift-btrfs") != NULL)) {
        return true;
    }
    return false;
}

static void linux_unescape_mount_path(const char *src, char *dst, size_t cap) {
    size_t out = 0;
    for (size_t i = 0; src[i] != '\0' && out + 1 < cap; i++) {
        if (src[i] == '\\' && src[i + 1] >= '0' && src[i + 1] <= '3' &&
            src[i + 2] >= '0' && src[i + 2] <= '7' &&
            src[i + 3] >= '0' && src[i + 3] <= '7') {
            int val = (src[i + 1] - '0') * 64 + (src[i + 2] - '0') * 8 + (src[i + 3] - '0');
            dst[out++] = (char)val;
            i += 3;
        } else {
            dst[out++] = src[i];
        }
    }
    dst[out] = '\0';
}

/* On Linux (especially Btrfs), multiple subvolumes like /@, /@home, /@log, /@pkg share
 * one block device but get distinct anonymous st_dev values. Include every non-snapshot
 * mount sharing the root's block device, plus capture Btrfs fsid for nested subvolumes. */
static void linux_collect_same_fs_devs(ScanCtx *ctx) {
    struct statfs rsf;
    if (statfs(ctx->root_path, &rsf) == 0 &&
        (unsigned long)rsf.f_type == XRAY_BTRFS_SUPER_MAGIC) {
        int rfd = open(ctx->root_path, O_RDONLY | O_DIRECTORY);
        if (rfd >= 0) {
            char info[1024];
            memset(info, 0, sizeof(info));
            if (ioctl(rfd, XRAY_BTRFS_IOC_FS_INFO, info) == 0) {
                memcpy(ctx->btrfs_fsid, info + 16, 16);
                ctx->has_btrfs_fsid = true;
            }
            close(rfd);
        }
    }

    FILE *f = fopen("/proc/mounts", "r");
    if (!f) return;
    char root_src[256] = "";
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        char dev[256], mnt_raw[512], fs[64], opts[512];
        if (sscanf(line, "%255s %511s %63s %511s", dev, mnt_raw, fs, opts) != 4) continue;
        if (dev[0] != '/') continue;
        char mnt[512];
        linux_unescape_mount_path(mnt_raw, mnt, sizeof(mnt));
        if (strcmp(mnt, ctx->root_path) == 0) {
            snprintf(root_src, sizeof(root_src), "%s", dev);
            break;
        }
    }
    if (root_src[0] == '\0') {
        fclose(f);
        return;
    }

    rewind(f);
    while (fgets(line, sizeof(line), f)) {
        char dev[256], mnt_raw[512], fs[64], opts[512];
        if (sscanf(line, "%255s %511s %63s %511s", dev, mnt_raw, fs, opts) != 4) continue;
        if (strcmp(dev, root_src) != 0) continue;
        char mnt[512];
        linux_unescape_mount_path(mnt_raw, mnt, sizeof(mnt));
        if (!path_is_within(mnt, ctx->root_path)) continue;
        if (linux_is_snapshot_mount(mnt, opts)) continue;
        struct stat mst;
        if (lstat(mnt, &mst) == 0 && S_ISDIR(mst.st_mode)) {
            scan_add_allowed_dev_locked(ctx, mst.st_dev);
        }
    }
    fclose(f);
}

/* Dynamically allow nested writable Btrfs subvolumes belonging to the same filesystem UUID. */
static bool linux_probe_nested_btrfs_subvol(ScanCtx *ctx, int dfd, const char *nm, dev_t dev) {
    if (!ctx->has_btrfs_fsid) return false;
    pthread_mutex_lock(&ctx->dev_mu);
    bool rej = scan_dev_rejected_locked(ctx, dev);
    pthread_mutex_unlock(&ctx->dev_mu);
    if (rej) return false;
    if (strcmp(nm, ".snapshots") == 0 || strcmp(nm, "timeshift-btrfs") == 0) {
        pthread_mutex_lock(&ctx->dev_mu);
        scan_add_rejected_dev_locked(ctx, dev);
        pthread_mutex_unlock(&ctx->dev_mu);
        return false;
    }
    int cfd = openat(dfd, nm, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (cfd < 0) return false;

    bool ok = false;
    struct statfs csf;
    if (fstatfs(cfd, &csf) == 0 && (unsigned long)csf.f_type == XRAY_BTRFS_SUPER_MAGIC) {
        char info[1024];
        memset(info, 0, sizeof(info));
        if (ioctl(cfd, XRAY_BTRFS_IOC_FS_INFO, info) == 0 &&
            memcmp(info + 16, ctx->btrfs_fsid, 16) == 0) {
            uint64_t sv_flags = 0;
            bool is_ro_snap = (ioctl(cfd, XRAY_BTRFS_IOC_SUBVOL_GETFLAGS, &sv_flags) == 0 &&
                               (sv_flags & XRAY_BTRFS_SUBVOL_RDONLY) != 0);
            if (!is_ro_snap) ok = true;
        }
    }
    close(cfd);

    pthread_mutex_lock(&ctx->dev_mu);
    if (ok) {
        scan_add_allowed_dev_locked(ctx, dev);
    } else {
        scan_add_rejected_dev_locked(ctx, dev);
    }
    pthread_mutex_unlock(&ctx->dev_mu);
    return ok;
}
#endif

static bool scan_should_skip_path(const ScanCtx *ctx, const char *full_path) {
    if (!ctx->root_is_slash) return false;
#if defined(__APPLE__)
    if (strcmp(full_path, "/System/Volumes") == 0 ||
        strcmp(full_path, "/Volumes") == 0 ||
        strcmp(full_path, "/dev") == 0 ||
        strcmp(full_path, "/net") == 0) {
        return true;
    }
#elif defined(__linux__)
    if (strcmp(full_path, "/proc") == 0 ||
        strcmp(full_path, "/sys") == 0 ||
        strcmp(full_path, "/dev") == 0 ||
        strcmp(full_path, "/.snapshots") == 0) {
        return true;
    }
#else
    (void)full_path;
#endif
    return false;
}

static int32_t scan_alloc_node_locked(ScanCtx *ctx, int32_t parent, const char *name, size_t nlen,
                                      uint16_t flags, uint64_t size_bytes, uint64_t mtime_secs) {
    if (ctx->node_len >= XRAY_SCAN_MAX_NODES) return -1;
    if (nlen > 65535u) nlen = 65535u;
    if (ctx->node_len == ctx->node_cap) {
        size_t ncap = ctx->node_cap ? ctx->node_cap * 2 : 4096;
        if (ncap > XRAY_SCAN_MAX_NODES) ncap = XRAY_SCAN_MAX_NODES;
        ScanNode *nn = (ScanNode *)realloc(ctx->nodes, ncap * sizeof(ScanNode));
        if (!nn) return -1;
        ctx->nodes = nn;
        ctx->node_cap = ncap;
    }
    if (ctx->name_len + nlen + 1 > ctx->name_cap) {
        size_t ncap = ctx->name_cap ? ctx->name_cap * 2 : 65536;
        while (ncap < ctx->name_len + nlen + 1) ncap *= 2;
        if (ncap > 0xFFFFFFFFULL) return -1;
        char *nb = (char *)realloc(ctx->names, ncap);
        if (!nb) return -1;
        ctx->names = nb;
        ctx->name_cap = ncap;
    }
    uint32_t off = (uint32_t)ctx->name_len;
    if (nlen > 0) memcpy(ctx->names + off, name, nlen);
    ctx->names[off + nlen] = '\0';
    ctx->name_len += nlen + 1;

    int32_t id = (int32_t)ctx->node_len++;
    ScanNode *nd = &ctx->nodes[id];
    nd->parent = parent;
    nd->first_child = -1;
    nd->next_sibling = -1;
    nd->name_off = off;
    nd->name_len = (uint16_t)nlen;
    nd->flags = flags;
    nd->size_bytes = size_bytes;
    nd->item_count = 0;
    nd->unreadable_count = 0;
    nd->mtime_secs = (mtime_secs > UINT32_MAX) ? UINT32_MAX : (uint32_t)mtime_secs;

    if (parent >= 0) {
        nd->next_sibling = ctx->nodes[parent].first_child;
        ctx->nodes[parent].first_child = id;
    }
    return id;
}

static bool scan_node_is_deleted_locked(const ScanCtx *ctx, int32_t id) {
    while (id >= 0 && (size_t)id < ctx->node_len) {
        if ((ctx->nodes[id].flags & XRAY_NODE_DELETED) != 0) return true;
        id = ctx->nodes[id].parent;
    }
    return false;
}

/* Reconstruct full path of `id` into `out[cap]` while `g_scan_mu` is held. */
static bool scan_build_path_locked(const ScanCtx *ctx, int32_t id, char *out, size_t cap) {
    if (id < 0 || (size_t)id >= ctx->node_len) return false;
    int32_t chain[512];
    int depth = 0;
    int32_t cur = id;
    while (cur > 0 && depth < 512) {
        chain[depth++] = cur;
        cur = ctx->nodes[cur].parent;
    }
    if (cur != 0) return false;
    size_t pos = 0;
    if (ctx->root_len >= cap) return false;
    memcpy(out, ctx->root_path, ctx->root_len);
    pos = ctx->root_len;
    for (int i = depth - 1; i >= 0; i--) {
        const ScanNode *nd = &ctx->nodes[chain[i]];
        bool need_slash = !(pos == 1 && out[0] == '/');
        if (pos + (need_slash ? 1u : 0u) + nd->name_len >= cap) return false;
        if (need_slash) out[pos++] = '/';
        memcpy(out + pos, ctx->names + nd->name_off, nd->name_len);
        pos += nd->name_len;
    }
    out[pos] = '\0';
    return true;
}

static int32_t scan_find_node_locked(const ScanCtx *ctx, const char *path) {
    if (ctx->node_len == 0) return -1;
    if (strcmp(path, ctx->root_path) == 0) return 0;
    const char *rel = NULL;
    if (ctx->root_is_slash) {
        if (path[0] != '/') return -1;
        rel = path + 1;
    } else {
        if (strncmp(path, ctx->root_path, ctx->root_len) != 0) return -1;
        if (path[ctx->root_len] != '/') return -1;
        rel = path + ctx->root_len + 1;
    }
    int32_t cur = 0;
    while (*rel) {
        const char *slash = strchr(rel, '/');
        size_t slen = slash ? (size_t)(slash - rel) : strlen(rel);
        int32_t child = ctx->nodes[cur].first_child;
        int32_t found = -1;
        while (child >= 0) {
            const ScanNode *cn = &ctx->nodes[child];
            if ((cn->flags & XRAY_NODE_DELETED) == 0 &&
                cn->name_len == slen &&
                memcmp(ctx->names + cn->name_off, rel, slen) == 0) {
                found = child;
                break;
            }
            child = cn->next_sibling;
        }
        if (found < 0) return -1;
        cur = found;
        if (!slash) break;
        rel = slash + 1;
    }
    return cur;
}

static uint64_t fnv1a_64(const char *s, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)(unsigned char)s[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static bool scan_cache_file_path(const char *root_path, char *dir_out, size_t dir_cap,
                                 char *file_out, size_t file_cap) {
    char base[PATH_MAX] = "";
#if defined(__APPLE__)
    const char *home = getenv("HOME");
    if (!home || home[0] != '/') return false;
    char hc[PATH_MAX];
    if (!copy_clean_path((const uint8_t *)home, strlen(home), hc, sizeof(hc))) return false;
    int bn = snprintf(base, sizeof(base), "%s/Library/Caches/xray/scans", hc);
    if (bn <= 0 || (size_t)bn >= sizeof(base)) return false;
#else
    const char *xdg = getenv("XDG_CACHE_HOME");
    const char *home = getenv("HOME");
    if (xdg && xdg[0] == '/') {
        char xc[PATH_MAX];
        if (!copy_clean_path((const uint8_t *)xdg, strlen(xdg), xc, sizeof(xc))) return false;
        int bn = snprintf(base, sizeof(base), "%s/xray/scans", xc);
        if (bn <= 0 || (size_t)bn >= sizeof(base)) return false;
    } else if (home && home[0] == '/') {
        char hc[PATH_MAX];
        if (!copy_clean_path((const uint8_t *)home, strlen(home), hc, sizeof(hc))) return false;
        int bn = snprintf(base, sizeof(base), "%s/.cache/xray/scans", hc);
        if (bn <= 0 || (size_t)bn >= sizeof(base)) return false;
    } else {
        return false;
    }
#endif
    if (snprintf(dir_out, dir_cap, "%s", base) >= (int)dir_cap) return false;
    uint64_t h = fnv1a_64(root_path, strlen(root_path));
    int fn = snprintf(file_out, file_cap, "%s/%016llx.bin", base, (unsigned long long)h);
    return fn > 0 && (size_t)fn < file_cap;
}

static bool write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t w = write(fd, p, len);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        p += (size_t)w;
        len -= (size_t)w;
    }
    return true;
}

static bool read_all_fd(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    while (len > 0) {
        ssize_t r = read(fd, p, len);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        p += (size_t)r;
        len -= (size_t)r;
    }
    return true;
}

/* Persist a completed directory tree atomically to the user's private cache folder
 * without allocating a second in-memory copy of the node/name arrays. */
static void slot_save_cache(ScanCtx *ctx) {
    char cdir[PATH_MAX], cfile[PATH_MAX];
    if (!scan_cache_file_path(ctx->root_path, cdir, sizeof(cdir), cfile, sizeof(cfile))) return;
    if (!mkdir_p_mode(cdir, 0700)) return;

    char tmp[PATH_MAX];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%d", cfile, (int)getpid());
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) return;

    int fd = open(tmp, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (fd < 0) return;

    bool ok = false;
    pthread_mutex_lock(&ctx->mu);
    if (ctx->state == XRAY_SCAN_DONE && ctx->node_len > 0 && ctx->name_len > 0) {
        ScanCacheHeader hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.magic = XRAY_CACHE_MAGIC;
        hdr.version = XRAY_CACHE_VERSION;
        hdr.root_len = (uint32_t)ctx->root_len;
        hdr.completed_at = ctx->completed_at;
        hdr.scanned_bytes = ctx->scanned_bytes;
        hdr.scanned_items = ctx->scanned_items;
        hdr.unreadable_dirs = ctx->unreadable_dirs;
        hdr.node_len = ctx->node_len;
        hdr.name_len = ctx->name_len;

        size_t nodes_sz = ctx->node_len * sizeof(ScanNode);
        ok = write_all_fd(fd, &hdr, sizeof(hdr)) &&
             write_all_fd(fd, ctx->root_path, hdr.root_len) &&
             write_all_fd(fd, ctx->nodes, nodes_sz) &&
             write_all_fd(fd, ctx->names, hdr.name_len);
    }
    pthread_mutex_unlock(&ctx->mu);

    close(fd);
    if (ok) {
        if (rename(tmp, cfile) != 0) unlink(tmp);
    } else {
        unlink(tmp);
    }
}

/* Load a previously saved directory tree if intact and matching `ctx->root_path`. */
static bool slot_try_load_cache(ScanCtx *ctx) {
    char cdir[PATH_MAX], cfile[PATH_MAX];
    if (!scan_cache_file_path(ctx->root_path, cdir, sizeof(cdir), cfile, sizeof(cfile))) return false;

    int fd = open(cfile, O_RDONLY);
    if (fd < 0) return false;

    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_size < (off_t)sizeof(ScanCacheHeader)) {
        close(fd);
        return false;
    }

    ScanCacheHeader hdr;
    if (!read_all_fd(fd, &hdr, sizeof(hdr)) ||
        hdr.magic != XRAY_CACHE_MAGIC ||
        hdr.version != XRAY_CACHE_VERSION ||
        hdr.root_len != ctx->root_len ||
        hdr.node_len == 0 || hdr.node_len > XRAY_SCAN_MAX_NODES ||
        hdr.name_len == 0 || hdr.name_len > 256ULL * 1024ULL * 1024ULL) {
        close(fd);
        return false;
    }

    uint64_t expected_sz = (uint64_t)sizeof(hdr) + (uint64_t)hdr.root_len +
                           hdr.node_len * (uint64_t)sizeof(ScanNode) + hdr.name_len;
    if ((uint64_t)fst.st_size != expected_sz) {
        close(fd);
        return false;
    }

    char saved_root[PATH_MAX];
    if (hdr.root_len >= sizeof(saved_root) ||
        !read_all_fd(fd, saved_root, hdr.root_len) ||
        memcmp(saved_root, ctx->root_path, hdr.root_len) != 0) {
        close(fd);
        return false;
    }

    size_t nodes_sz = (size_t)hdr.node_len * sizeof(ScanNode);
    ScanNode *nodes = (ScanNode *)malloc(nodes_sz);
    char *names = (char *)malloc((size_t)hdr.name_len);
    if (!nodes || !names ||
        !read_all_fd(fd, nodes, nodes_sz) ||
        !read_all_fd(fd, names, (size_t)hdr.name_len)) {
        free(nodes);
        free(names);
        close(fd);
        return false;
    }
    close(fd);

    /* Validate node pointers and string offsets so a corrupt cache can never crash xray. */
    bool valid = (names[hdr.name_len - 1] == '\0' && nodes[0].parent == -1);
    for (uint64_t i = 0; valid && i < hdr.node_len; i++) {
        const ScanNode *nd = &nodes[i];
        if (nd->parent < -1 || (nd->parent >= 0 && (uint64_t)nd->parent >= hdr.node_len)) valid = false;
        if (nd->first_child < -1 || (nd->first_child >= 0 && (uint64_t)nd->first_child >= hdr.node_len)) valid = false;
        if (nd->next_sibling < -1 || (nd->next_sibling >= 0 && (uint64_t)nd->next_sibling >= hdr.node_len)) valid = false;
        if ((uint64_t)nd->name_off + (uint64_t)nd->name_len >= hdr.name_len) valid = false;
    }
    if (!valid) {
        free(nodes);
        free(names);
        return false;
    }

    ctx->nodes = nodes;
    ctx->node_len = (size_t)hdr.node_len;
    ctx->node_cap = (size_t)hdr.node_len;
    ctx->names = names;
    ctx->name_len = (size_t)hdr.name_len;
    ctx->name_cap = (size_t)hdr.name_len;
    ctx->scanned_bytes = hdr.scanned_bytes;
    ctx->scanned_items = hdr.scanned_items;
    ctx->unreadable_dirs = hdr.unreadable_dirs;
    ctx->completed_at = hdr.completed_at;
    ctx->state = XRAY_SCAN_DONE;
    return true;
}

typedef struct {
    char name[256];
    size_t name_len;
    uint16_t flags;
    uint64_t mtime_secs;
    uint64_t dev;
    uint64_t ino;
} LocalDir;

static void *scan_worker_main(void *arg) {
    ScanCtx *ctx = (ScanCtx *)arg;
    LocalDir *dir_batch = NULL;
    size_t dir_batch_cap = 0;
    bool should_save_cache = false;

    for (;;) {
        int32_t dir_id = -1;
        char dir_path[PATH_MAX];
        bool ok_path = false;

        pthread_mutex_lock(&ctx->mu);
        for (;;) {
            if (__atomic_load_n(&ctx->cancel, __ATOMIC_ACQUIRE)) {
                pthread_mutex_unlock(&ctx->mu);
                free(dir_batch);
                return NULL;
            }
            if (ctx->priority_id >= 0) {
                int32_t pid = ctx->priority_id;
                ctx->priority_id = -1;
                if ((size_t)pid < ctx->node_len &&
                    (ctx->nodes[pid].flags & (XRAY_NODE_LISTED | XRAY_NODE_DELETED)) == 0 &&
                    !scan_node_is_deleted_locked(ctx, pid)) {
                    dir_id = pid;
                    break;
                }
            }
            while (ctx->work.len > 0) {
                int32_t cand = ctx->work.items[--ctx->work.len];
                if (cand >= 0 && (size_t)cand < ctx->node_len &&
                    (ctx->nodes[cand].flags & (XRAY_NODE_LISTED | XRAY_NODE_DELETED)) == 0 &&
                    !scan_node_is_deleted_locked(ctx, cand)) {
                    dir_id = cand;
                    break;
                }
            }
            if (dir_id >= 0) break;

            if (ctx->active_workers == 0) {
                if (ctx->state == XRAY_SCAN_RUNNING) {
                    ctx->state = XRAY_SCAN_DONE;
                    time_t now = time(NULL);
                    ctx->completed_at = (now > 0) ? (uint64_t)now : 0ULL;
                    should_save_cache = !__atomic_load_n(&ctx->cancel, __ATOMIC_ACQUIRE);

                    /* Release temporary scan scratch tables immediately once walking ends. */
                    id_stack_free(&ctx->work);
                    devino_set_free(&ctx->seen_dirs);
                    pthread_mutex_lock(&ctx->dev_mu);
                    devino_set_free(&ctx->seen_files);
                    pthread_mutex_unlock(&ctx->dev_mu);

                    /* Shrink nodes and names buffers to exact length to drop 2x doubling slack. */
                    if (ctx->node_len > 0 && ctx->node_cap > ctx->node_len) {
                        ScanNode *shrunk = (ScanNode *)realloc(ctx->nodes, ctx->node_len * sizeof(ScanNode));
                        if (shrunk) {
                            ctx->nodes = shrunk;
                            ctx->node_cap = ctx->node_len;
                        }
                    }
                    if (ctx->name_len > 0 && ctx->name_cap > ctx->name_len) {
                        char *shrunk = (char *)realloc(ctx->names, ctx->name_len);
                        if (shrunk) {
                            ctx->names = shrunk;
                            ctx->name_cap = ctx->name_len;
                        }
                    }

                    pthread_cond_broadcast(&ctx->work_cv);
                }
                pthread_mutex_unlock(&ctx->mu);
                free(dir_batch);
                if (should_save_cache) {
                    slot_save_cache(ctx);
                    xray_malloc_trim();
                }
                return NULL;
            }
            pthread_cond_wait(&ctx->work_cv, &ctx->mu);
        }

        ctx->nodes[dir_id].flags |= XRAY_NODE_LISTED;
        ctx->active_workers++;
        ok_path = scan_build_path_locked(ctx, dir_id, dir_path, sizeof(dir_path));
        pthread_mutex_unlock(&ctx->mu);

        if (!ok_path) {
            pthread_mutex_lock(&ctx->mu);
            ctx->active_workers--;
            pthread_cond_broadcast(&ctx->work_cv);
            pthread_mutex_unlock(&ctx->mu);
            continue;
        }

        DIR *d = opendir(dir_path);
        if (!d) {
            int err = errno;
            pthread_mutex_lock(&ctx->mu);
            if ((err == EACCES || err == EPERM) &&
                !__atomic_load_n(&ctx->cancel, __ATOMIC_RELAXED) &&
                !scan_node_is_deleted_locked(ctx, dir_id)) {
                ctx->nodes[dir_id].flags |= XRAY_NODE_UNREADABLE;
                ctx->unreadable_dirs++;
                int32_t p = ctx->nodes[dir_id].parent;
                while (p >= 0) {
                    ctx->nodes[p].unreadable_count++;
                    p = ctx->nodes[p].parent;
                }
            }
            ctx->active_workers--;
            pthread_cond_broadcast(&ctx->work_cv);
            pthread_mutex_unlock(&ctx->mu);
            continue;
        }

        int dfd = dirfd(d);
        size_t dir_batch_len = 0;
        size_t dir_len = strlen(dir_path);
        uint64_t own_file_bytes = 0;
        uint32_t own_file_items = 0;
        bool cancelled = false;
        size_t iter = 0;
        struct dirent *ent = NULL;

        while ((ent = readdir(d)) != NULL) {
            if ((++iter & 63u) == 0 && __atomic_load_n(&ctx->cancel, __ATOMIC_RELAXED)) {
                cancelled = true;
                break;
            }
            const char *nm = ent->d_name;
            if (nm[0] == '.' && (nm[1] == '\0' || (nm[1] == '.' && nm[2] == '\0'))) continue;
            size_t nlen = strlen(nm);
            if (nlen == 0 || nlen >= sizeof(dir_batch[0].name)) continue;

            struct stat st;
            if (fstatat(dfd, nm, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;

            bool is_dir = S_ISDIR(st.st_mode);

            /* Stay inside this volume's filesystem boundary (including macOS APFS Data firmlinks
             * and Linux Btrfs subvolumes on the same filesystem). */
            if (!scan_dev_allowed(ctx, st.st_dev)) {
#if defined(__linux__)
                if (!is_dir || !linux_probe_nested_btrfs_subvol(ctx, dfd, nm, st.st_dev)) {
                    continue;
                }
#else
                continue;
#endif
            }

#if defined(__linux__)
            if (is_dir && ctx->has_btrfs_fsid &&
                (strcmp(nm, ".snapshots") == 0 || strcmp(nm, "timeshift-btrfs") == 0)) {
                continue;
            }
#endif

            if (is_dir && ctx->root_is_slash) {
                char child_path[PATH_MAX];
                int cn;
                if (dir_len == 1 && dir_path[0] == '/') {
                    cn = snprintf(child_path, sizeof(child_path), "/%s", nm);
                } else {
                    cn = snprintf(child_path, sizeof(child_path), "%s/%s", dir_path, nm);
                }
                if (cn > 0 && (size_t)cn < sizeof(child_path) &&
                    scan_should_skip_path(ctx, child_path)) {
                    continue;
                }
            }

            if (is_dir) {
                uint16_t flags = XRAY_NODE_DIR;
                if (nm[0] == '.') flags |= XRAY_NODE_HIDDEN;
#if defined(__APPLE__) && defined(UF_HIDDEN)
                if ((st.st_flags & UF_HIDDEN) != 0) flags |= XRAY_NODE_HIDDEN;
#endif
                if (dir_batch_len == dir_batch_cap) {
                    size_t ncap = dir_batch_cap ? dir_batch_cap * 2 : 64;
                    LocalDir *nb = (LocalDir *)realloc(dir_batch, ncap * sizeof(LocalDir));
                    if (!nb) break;
                    dir_batch = nb;
                    dir_batch_cap = ncap;
                }
                LocalDir *ld = &dir_batch[dir_batch_len++];
                memcpy(ld->name, nm, nlen + 1);
                ld->name_len = nlen;
                ld->flags = flags;
                ld->mtime_secs = (st.st_mtime > 0) ? (uint64_t)st.st_mtime : 0ULL;
                ld->dev = (uint64_t)st.st_dev;
                ld->ino = (uint64_t)st.st_ino;
            } else {
                uint64_t bytes = file_disk_bytes(&st);
                if (S_ISREG(st.st_mode) && st.st_nlink > 1 && bytes > 0) {
                    pthread_mutex_lock(&ctx->dev_mu);
                    bool first_link = devino_set_insert(&ctx->seen_files, (uint64_t)st.st_dev, (uint64_t)st.st_ino);
                    pthread_mutex_unlock(&ctx->dev_mu);
                    if (!first_link) bytes = 0;
                }
                own_file_bytes += bytes;
                own_file_items++;
            }
        }
        closedir(d);

        pthread_mutex_lock(&ctx->mu);
        if (!cancelled && !__atomic_load_n(&ctx->cancel, __ATOMIC_RELAXED) &&
            !scan_node_is_deleted_locked(ctx, dir_id)) {
            uint32_t added_dirs = 0;
            for (size_t i = 0; i < dir_batch_len; i++) {
                const LocalDir *ld = &dir_batch[i];
                /* Deduplicate directory (dev, ino) to avoid bind-mount loops or double-counting. */
                if (!devino_set_insert(&ctx->seen_dirs, ld->dev, ld->ino)) continue;
                int32_t cid = scan_alloc_node_locked(ctx, dir_id, ld->name, ld->name_len,
                                                     ld->flags, 0, ld->mtime_secs);
                if (cid < 0) break;
                (void)id_stack_push(&ctx->work, cid);
                added_dirs++;
            }
            uint32_t add_items = own_file_items + added_dirs;
            ctx->scanned_bytes += own_file_bytes;
            ctx->scanned_items += add_items;
            int32_t p = dir_id;
            while (p >= 0) {
                ctx->nodes[p].size_bytes += own_file_bytes;
                ctx->nodes[p].item_count += add_items;
                p = ctx->nodes[p].parent;
            }
        }
        ctx->active_workers--;
        pthread_cond_broadcast(&ctx->work_cv);
        pthread_mutex_unlock(&ctx->mu);
    }
}

static void slot_destroy(ScanCtx *ctx) {
    if (!ctx) return;
    __atomic_store_n(&ctx->cancel, 1, __ATOMIC_RELEASE);
    pthread_mutex_lock(&ctx->mu);
    pthread_cond_broadcast(&ctx->work_cv);
    pthread_mutex_unlock(&ctx->mu);

    for (int i = 0; i < ctx->worker_count; i++) {
        pthread_join(ctx->workers[i], NULL);
    }

    free(ctx->nodes);
    free(ctx->names);
    id_stack_free(&ctx->work);
    devino_set_free(&ctx->seen_dirs);
    devino_set_free(&ctx->seen_files);
    pthread_mutex_destroy(&ctx->dev_mu);
    pthread_cond_destroy(&ctx->work_cv);
    pthread_mutex_destroy(&ctx->mu);
    free(ctx);
}

void xray_sys_scan_cancel(void) {
    ScanCtx *to_free[XRAY_SCAN_CACHE_SLOTS];
    int n = 0;

    pthread_mutex_lock(&g_cache_mu);
    for (int i = 0; i < XRAY_SCAN_CACHE_SLOTS; i++) {
        if (g_slots[i]) {
            to_free[n++] = g_slots[i];
            g_slots[i] = NULL;
        }
    }
    g_active_slot = NULL;
    pthread_mutex_unlock(&g_cache_mu);

    for (int i = 0; i < n; i++) {
        slot_destroy(to_free[i]);
    }
    if (n > 0) xray_malloc_trim();
}

void xray_sys_scan_release_idle(void) {
    ScanCtx *to_free[XRAY_SCAN_CACHE_SLOTS];
    int n = 0;

    pthread_mutex_lock(&g_cache_mu);
    g_active_slot = NULL;
    for (int i = 0; i < XRAY_SCAN_CACHE_SLOTS; i++) {
        ScanCtx *ctx = g_slots[i];
        if (!ctx) continue;
        pthread_mutex_lock(&ctx->mu);
        bool done = (ctx->state != XRAY_SCAN_RUNNING);
        pthread_mutex_unlock(&ctx->mu);
        if (done) {
            to_free[n++] = ctx;
            g_slots[i] = NULL;
        }
    }
    pthread_mutex_unlock(&g_cache_mu);

    for (int i = 0; i < n; i++) {
        slot_destroy(to_free[i]);
    }
    if (n > 0) xray_malloc_trim();
}

static int pick_worker_count(void) {
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 2) return 2;
    if (ncpu > XRAY_SCAN_MAX_WORKERS) return XRAY_SCAN_MAX_WORKERS;
    return (int)ncpu;
}

uint64_t xray_sys_scan_start(const uint8_t *root_path, size_t root_len, uint32_t force_rescan) {
    char clean[PATH_MAX];
    if (!copy_clean_path(root_path, root_len, clean, sizeof(clean))) return 0;

    struct stat root_st;
    if (lstat(clean, &root_st) != 0 || !S_ISDIR(root_st.st_mode)) return 0;

    ScanCtx *evicted = NULL;

    pthread_mutex_lock(&g_cache_mu);
    for (int i = 0; i < XRAY_SCAN_CACHE_SLOTS; i++) {
        if (g_slots[i] && strcmp(g_slots[i]->root_path, clean) == 0) {
            if (!force_rescan) {
                g_slots[i]->last_used = ++g_use_clock;
                g_active_slot = g_slots[i];
                uint64_t existing_id = g_slots[i]->scan_id;
                pthread_mutex_unlock(&g_cache_mu);
                return existing_id;
            }
            evicted = g_slots[i];
            g_slots[i] = NULL;
            if (g_active_slot == evicted) g_active_slot = NULL;
            break;
        }
    }
    if (!evicted) {
        int free_idx = -1;
        for (int i = 0; i < XRAY_SCAN_CACHE_SLOTS; i++) {
            if (!g_slots[i]) { free_idx = i; break; }
        }
        if (free_idx < 0) {
            int lru = 0;
            for (int i = 1; i < XRAY_SCAN_CACHE_SLOTS; i++) {
                if (g_slots[i]->last_used < g_slots[lru]->last_used) lru = i;
            }
            evicted = g_slots[lru];
            g_slots[lru] = NULL;
            if (g_active_slot == evicted) g_active_slot = NULL;
        }
    }
    uint64_t id = g_next_scan_id++;
    uint64_t use_stamp = ++g_use_clock;
    pthread_mutex_unlock(&g_cache_mu);

    if (evicted) slot_destroy(evicted);

    ScanCtx *ctx = (ScanCtx *)calloc(1, sizeof(ScanCtx));
    if (!ctx) return 0;
    pthread_mutex_init(&ctx->mu, NULL);
    pthread_cond_init(&ctx->work_cv, NULL);
    pthread_mutex_init(&ctx->dev_mu, NULL);
    snprintf(ctx->root_path, sizeof(ctx->root_path), "%s", clean);
    ctx->root_len = strlen(ctx->root_path);
    ctx->root_is_slash = (strcmp(ctx->root_path, "/") == 0);
    ctx->scan_id = id;
    ctx->last_used = use_stamp;
    ctx->priority_id = -1;

    scan_add_allowed_dev_locked(ctx, root_st.st_dev);
#if defined(__APPLE__)
    if (ctx->root_is_slash) {
        struct stat data_st;
        if (lstat("/System/Volumes/Data", &data_st) == 0) {
            scan_add_allowed_dev_locked(ctx, data_st.st_dev);
        }
    }
#elif defined(__linux__)
    linux_collect_same_fs_devs(ctx);
#endif

    /* Fast path: reuse a validated persistent cache from disk unless the user clicked Rescan. */
    if (!force_rescan && slot_try_load_cache(ctx)) {
        pthread_mutex_lock(&g_cache_mu);
        for (int i = 0; i < XRAY_SCAN_CACHE_SLOTS; i++) {
            if (!g_slots[i]) { g_slots[i] = ctx; break; }
        }
        g_active_slot = ctx;
        pthread_mutex_unlock(&g_cache_mu);
        return id;
    }

    ctx->state = XRAY_SCAN_RUNNING;
    (void)devino_set_insert(&ctx->seen_dirs, (uint64_t)root_st.st_dev, (uint64_t)root_st.st_ino);
    int32_t root_id = scan_alloc_node_locked(ctx, -1, "", 0, XRAY_NODE_DIR, 0,
                                             root_st.st_mtime > 0 ? (uint64_t)root_st.st_mtime : 0ULL);
    if (root_id < 0 || !id_stack_push(&ctx->work, root_id)) {
        slot_destroy(ctx);
        return 0;
    }

    int want = pick_worker_count();
    for (int i = 0; i < want; i++) {
        if (pthread_create(&ctx->workers[ctx->worker_count], NULL, scan_worker_main, ctx) == 0) {
            ctx->worker_count++;
        }
    }
    if (ctx->worker_count == 0) {
        slot_destroy(ctx);
        return 0;
    }

    pthread_mutex_lock(&g_cache_mu);
    for (int i = 0; i < XRAY_SCAN_CACHE_SLOTS; i++) {
        if (!g_slots[i]) { g_slots[i] = ctx; break; }
    }
    g_active_slot = ctx;
    pthread_mutex_unlock(&g_cache_mu);
    return id;
}

typedef struct {
    char name[256];
    size_t name_len;
    uint64_t size_bytes;
    uint32_t item_count;
    uint32_t unreadable_count;
    uint16_t flags;
    uint64_t mtime_secs;
    bool live_verified;
} ChildSnap;

static int cmp_child_snap(const void *a, const void *b) {
    const ChildSnap *ca = (const ChildSnap *)a;
    const ChildSnap *cb = (const ChildSnap *)b;
    if (ca->size_bytes != cb->size_bytes) {
        return (cb->size_bytes > ca->size_bytes) ? 1 : -1;
    }
    size_t m = ca->name_len < cb->name_len ? ca->name_len : cb->name_len;
    int r = memcmp(ca->name, cb->name, m);
    if (r != 0) return r;
    if (ca->name_len != cb->name_len) return (ca->name_len < cb->name_len) ? -1 : 1;
    return 0;
}

int64_t xray_sys_scan_list(const uint8_t *dir_path, size_t dir_len,
                           XrayScanStatus *status_out, uint8_t *buf, size_t cap) {
    if (status_out) memset(status_out, 0, sizeof(*status_out));
    char clean[PATH_MAX];
    if (!copy_clean_path(dir_path, dir_len, clean, sizeof(clean))) return 0;

    pthread_mutex_lock(&g_cache_mu);
    ScanCtx *ctx = NULL;
    if (g_active_slot && path_is_within(clean, g_active_slot->root_path)) {
        ctx = g_active_slot;
    } else {
        for (int i = 0; i < XRAY_SCAN_CACHE_SLOTS; i++) {
            if (g_slots[i] && path_is_within(clean, g_slots[i]->root_path)) {
                ctx = g_slots[i];
                break;
            }
        }
    }
    pthread_mutex_unlock(&g_cache_mu);

    if (!ctx) return 0;

    OutBuf o;
    out_init(&o, buf, cap);

    pthread_mutex_lock(&ctx->mu);
    if (status_out) {
        status_out->scan_id = ctx->scan_id;
        status_out->state = ctx->state;
        status_out->scanned_bytes = ctx->scanned_bytes;
        status_out->scanned_items = ctx->scanned_items;
        status_out->unreadable_dirs = ctx->unreadable_dirs;
        if (ctx->state == XRAY_SCAN_DONE && ctx->completed_at > 0) {
            time_t now = time(NULL);
            if (now > 0 && (uint64_t)now > ctx->completed_at) {
                status_out->scan_age_secs = (uint64_t)now - ctx->completed_at;
            }
        }
    }

    int32_t nid = scan_find_node_locked(ctx, clean);
    if (nid < 0) {
        pthread_mutex_unlock(&ctx->mu);
        return 0;
    }

    const ScanNode *dir_nd = &ctx->nodes[nid];
    if (status_out) {
        status_out->dir_bytes = dir_nd->size_bytes;
        status_out->dir_items = dir_nd->item_count;
        status_out->dir_unreadable = dir_nd->unreadable_count +
                                     ((dir_nd->flags & XRAY_NODE_UNREADABLE) ? 1u : 0u);
    }

    /* If user opened an unlisted subfolder mid-scan, tell workers to list it next. */
    if ((dir_nd->flags & XRAY_NODE_LISTED) == 0 && ctx->state == XRAY_SCAN_RUNNING) {
        ctx->priority_id = nid;
        pthread_cond_broadcast(&ctx->work_cv);
    }

    size_t dir_cnt = 0;
    for (int32_t c = dir_nd->first_child; c >= 0; c = ctx->nodes[c].next_sibling) {
        if ((ctx->nodes[c].flags & XRAY_NODE_DELETED) == 0) dir_cnt++;
    }

    size_t snap_cap = dir_cnt + 64;
    ChildSnap *snaps = (ChildSnap *)malloc(snap_cap * sizeof(ChildSnap));
    if (!snaps) {
        pthread_mutex_unlock(&ctx->mu);
        return -1;
    }
    size_t snap_len = 0;
    for (int32_t c = dir_nd->first_child; c >= 0; c = ctx->nodes[c].next_sibling) {
        const ScanNode *cn = &ctx->nodes[c];
        if ((cn->flags & XRAY_NODE_DELETED) != 0) continue;
        size_t nlen = cn->name_len;
        if (nlen == 0 || nlen >= sizeof(snaps[0].name)) continue;
        ChildSnap *s = &snaps[snap_len++];
        memcpy(s->name, ctx->names + cn->name_off, nlen);
        s->name[nlen] = '\0';
        s->name_len = nlen;
        s->size_bytes = cn->size_bytes;
        s->item_count = cn->item_count;
        s->unreadable_count = cn->unreadable_count + ((cn->flags & XRAY_NODE_UNREADABLE) ? 1u : 0u);
        s->flags = cn->flags;
        s->mtime_secs = cn->mtime_secs;
        s->live_verified = false;
    }
    pthread_mutex_unlock(&ctx->mu);

    /* Read direct files of `clean` live (takes <1 ms) and filter out stale cached dirs. */
    size_t cached_dirs = snap_len;
    DIR *d = opendir(clean);
    if (d) {
        int dfd = dirfd(d);
        struct dirent *ent = NULL;
        while ((ent = readdir(d)) != NULL) {
            const char *nm = ent->d_name;
            if (nm[0] == '.' && (nm[1] == '\0' || (nm[1] == '.' && nm[2] == '\0'))) continue;
            size_t nlen = strlen(nm);
            if (nlen == 0 || nlen >= sizeof(snaps[0].name)) continue;

            struct stat st;
            if (fstatat(dfd, nm, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;

            if (S_ISDIR(st.st_mode)) {
                for (size_t i = 0; i < cached_dirs; i++) {
                    if (snaps[i].name_len == nlen && memcmp(snaps[i].name, nm, nlen) == 0) {
                        snaps[i].live_verified = true;
                        break;
                    }
                }
                continue;
            }

            if (snap_len == snap_cap) {
                size_t ncap = snap_cap * 2;
                ChildSnap *ns = (ChildSnap *)realloc(snaps, ncap * sizeof(ChildSnap));
                if (!ns) break;
                snaps = ns;
                snap_cap = ncap;
            }
            uint16_t flags = 0;
            if (S_ISLNK(st.st_mode)) flags |= XRAY_NODE_SYMLINK;
            if (nm[0] == '.') flags |= XRAY_NODE_HIDDEN;
#if defined(__APPLE__) && defined(UF_HIDDEN)
            if ((st.st_flags & UF_HIDDEN) != 0) flags |= XRAY_NODE_HIDDEN;
#endif
            ChildSnap *s = &snaps[snap_len++];
            memcpy(s->name, nm, nlen + 1);
            s->name_len = nlen;
            s->size_bytes = file_disk_bytes(&st);
            s->item_count = 0;
            s->unreadable_count = 0;
            s->flags = flags;
            s->mtime_secs = (st.st_mtime > 0) ? (uint64_t)st.st_mtime : 0ULL;
            s->live_verified = true;
        }
        closedir(d);

        /* Drop cached subdirectories that no longer exist on disk. */
        size_t kept = 0;
        for (size_t i = 0; i < snap_len; i++) {
            if (i < cached_dirs && !snaps[i].live_verified) continue;
            if (kept != i) snaps[kept] = snaps[i];
            kept++;
        }
        snap_len = kept;
    }

    if (snap_len == 0) {
        free(snaps);
        return 0;
    }

    qsort(snaps, snap_len, sizeof(ChildSnap), cmp_child_snap);

    size_t clean_len = strlen(clean);
    bool clean_is_slash = (clean_len == 1 && clean[0] == '/');

    for (size_t i = 0; i < snap_len; i++) {
        const ChildSnap *s = &snaps[i];
        int is_dir = (s->flags & XRAY_NODE_DIR) ? 1 : 0;
        int is_hidden = (s->flags & XRAY_NODE_HIDDEN) ? 1 : 0;
        int is_symlink = (s->flags & XRAY_NODE_SYMLINK) ? 1 : 0;
        if (!out_append_esc(&o, s->name, s->name_len)) break;
        if (!out_printf(&o, "\t%llu\t%u\t%u\t%d\t%d\t%d\t%llu\t",
                        (unsigned long long)s->size_bytes,
                        s->item_count,
                        s->unreadable_count,
                        is_dir,
                        is_hidden,
                        is_symlink,
                        (unsigned long long)s->mtime_secs)) {
            break;
        }
        if (!clean_is_slash) {
            if (!out_append_esc(&o, clean, clean_len)) break;
        }
        if (!out_append_mem(&o, "/", 1)) break;
        if (!out_append_esc(&o, s->name, s->name_len)) break;
        if (!out_append_mem(&o, "\n", 1)) break;
    }

    free(snaps);
    return out_finish(&o);
}

typedef struct {
    const char *label;
    const char *category;
    uint64_t size_bytes;
    uint32_t item_count;
    bool needs_cargo_toml;
    char full_path[PATH_MAX];
} ReclaimCand;

static int cmp_reclaim_cand(const void *a, const void *b) {
    const ReclaimCand *ra = (const ReclaimCand *)a;
    const ReclaimCand *rb = (const ReclaimCand *)b;
    if (ra->size_bytes != rb->size_bytes) return (rb->size_bytes > ra->size_bytes) ? 1 : -1;
    return strcmp(ra->full_path, rb->full_path);
}

static bool node_name_eq(const ScanCtx *ctx, int32_t nid, const char *lit) {
    if (nid <= 0 || (size_t)nid >= ctx->node_len) return false;
    const ScanNode *nd = &ctx->nodes[nid];
    size_t lit_len = strlen(lit);
    if (nd->name_len != lit_len) return false;
    return memcmp(ctx->names + nd->name_off, lit, lit_len) == 0;
}

static bool scan_build_node_path_locked(const ScanCtx *ctx, int32_t nid, char *out, size_t cap) {
    int32_t chain[128];
    int depth = 0;
    int32_t cur = nid;
    while (cur > 0 && depth < 128) {
        chain[depth++] = cur;
        cur = ctx->nodes[cur].parent;
    }
    if (cur != 0) return false;
    size_t pos = 0;
    if (ctx->root_is_slash) {
        if (cap < 2) return false;
        out[0] = '\0';
    } else {
        if (ctx->root_len >= cap) return false;
        memcpy(out, ctx->root_path, ctx->root_len);
        pos = ctx->root_len;
        out[pos] = '\0';
    }
    for (int i = depth - 1; i >= 0; i--) {
        const ScanNode *nd = &ctx->nodes[chain[i]];
        if (pos + 1 + nd->name_len >= cap) return false;
        out[pos++] = '/';
        memcpy(out + pos, ctx->names + nd->name_off, nd->name_len);
        pos += nd->name_len;
        out[pos] = '\0';
    }
    if (pos == 0) {
        out[0] = '/';
        out[1] = '\0';
    }
    return true;
}

static bool classify_reclaim_node(const ScanCtx *ctx, int32_t nid, uint64_t now_secs,
                                  const char **label_out, const char **cat_out, bool *needs_cargo) {
    const ScanNode *nd = &ctx->nodes[nid];
    int32_t par = nd->parent;
    int32_t gpar = (par > 0) ? ctx->nodes[par].parent : -1;
    *needs_cargo = false;

    if (node_name_eq(ctx, nid, "node_modules")) {
        if (nd->mtime_secs > 0 && now_secs > (uint64_t)nd->mtime_secs + (30ULL * 86400ULL)) {
            *label_out = "Stale node_modules";
            *cat_out = "Dependencies";
            return true;
        }
        return false;
    }
    if (node_name_eq(ctx, nid, "target")) {
        *label_out = "Rust build artifacts";
        *cat_out = "Build cache";
        *needs_cargo = true;
        return true;
    }
    if (node_name_eq(ctx, nid, "DerivedData") && node_name_eq(ctx, par, "Xcode")) {
        *label_out = "Xcode DerivedData";
        *cat_out = "Build cache";
        return true;
    }
    if (node_name_eq(ctx, nid, "Devices") && node_name_eq(ctx, par, "CoreSimulator")) {
        *label_out = "iOS Simulators";
        *cat_out = "Simulators";
        return true;
    }
    if (node_name_eq(ctx, nid, "Homebrew") && node_name_eq(ctx, par, "Caches")) {
        *label_out = "Homebrew cache";
        *cat_out = "Package cache";
        return true;
    }
    if (node_name_eq(ctx, nid, "Caches") && node_name_eq(ctx, par, "Library")) {
        *label_out = "Library Caches";
        *cat_out = "App caches";
        return true;
    }
    if (node_name_eq(ctx, nid, ".cache")) {
        *label_out = "User app caches";
        *cat_out = "App caches";
        return true;
    }
    if (node_name_eq(ctx, nid, "_cacache") && node_name_eq(ctx, par, ".npm")) {
        *label_out = "npm cache";
        *cat_out = "Package cache";
        return true;
    }
    if (node_name_eq(ctx, nid, ".pnpm-store")) {
        *label_out = "pnpm store";
        *cat_out = "Package cache";
        return true;
    }
    if (node_name_eq(ctx, nid, "cache") && node_name_eq(ctx, par, "registry") && node_name_eq(ctx, gpar, ".cargo")) {
        *label_out = "Cargo registry cache";
        *cat_out = "Package cache";
        return true;
    }
    if (node_name_eq(ctx, nid, "caches") && node_name_eq(ctx, par, ".gradle")) {
        *label_out = "Gradle caches";
        *cat_out = "Build cache";
        return true;
    }
    if (node_name_eq(ctx, nid, ".Trash") ||
        (node_name_eq(ctx, nid, "Trash") && node_name_eq(ctx, par, "share") && node_name_eq(ctx, gpar, ".local"))) {
        *label_out = "Trash";
        *cat_out = "Trash";
        return true;
    }
    if (node_name_eq(ctx, nid, "pkg") && node_name_eq(ctx, par, "pacman") && node_name_eq(ctx, gpar, "cache")) {
        *label_out = "Pacman package cache";
        *cat_out = "System cache";
        return true;
    }
    if (node_name_eq(ctx, nid, "archives") && node_name_eq(ctx, par, "apt") && node_name_eq(ctx, gpar, "cache")) {
        *label_out = "APT package cache";
        *cat_out = "System cache";
        return true;
    }
    return false;
}

int64_t xray_sys_scan_reclaimable(const uint8_t *root_path, size_t root_len,
                                  uint8_t *buf, size_t cap) {
    char clean[PATH_MAX];
    if (!copy_clean_path(root_path, root_len, clean, sizeof(clean))) return 0;

    pthread_mutex_lock(&g_cache_mu);
    ScanCtx *ctx = NULL;
    if (g_active_slot && path_is_within(clean, g_active_slot->root_path)) {
        ctx = g_active_slot;
    } else {
        for (int i = 0; i < XRAY_SCAN_CACHE_SLOTS; i++) {
            if (g_slots[i] && path_is_within(clean, g_slots[i]->root_path)) {
                ctx = g_slots[i];
                break;
            }
        }
    }
    pthread_mutex_unlock(&g_cache_mu);
    if (!ctx) return 0;

    const uint64_t min_bytes = 256ULL * 1024ULL;
    time_t now_t = time(NULL);
    uint64_t now_secs = (now_t > 0) ? (uint64_t)now_t : 0ULL;

    ReclaimCand *cands = (ReclaimCand *)malloc(48 * sizeof(ReclaimCand));
    if (!cands) return -1;
    size_t cand_n = 0;

    IdStack stack = {0};
    pthread_mutex_lock(&ctx->mu);
    int32_t start_id = scan_find_node_locked(ctx, clean);
    if (start_id >= 0 && ctx->node_len > 0) {
        (void)id_stack_push(&stack, start_id);
    }

    while (stack.len > 0) {
        int32_t nid = stack.items[--stack.len];
        const ScanNode *nd = &ctx->nodes[nid];
        if ((nd->flags & XRAY_NODE_DELETED) != 0) continue;
        if (nid != start_id && nd->size_bytes < min_bytes) continue;

        if (nid > 0 && nid != start_id) {
            const char *lbl = NULL;
            const char *cat = NULL;
            bool needs_cargo = false;
            if (classify_reclaim_node(ctx, nid, now_secs, &lbl, &cat, &needs_cargo)) {
                char fp[PATH_MAX];
                if (scan_build_node_path_locked(ctx, nid, fp, sizeof(fp))) {
                    size_t dst_i = cand_n;
                    if (cand_n < 48) {
                        cand_n++;
                    } else {
                        size_t min_i = 0;
                        for (size_t k = 1; k < cand_n; k++) {
                            if (cands[k].size_bytes < cands[min_i].size_bytes) min_i = k;
                        }
                        if (nd->size_bytes > cands[min_i].size_bytes) dst_i = min_i;
                        else dst_i = 48;
                    }
                    if (dst_i < 48) {
                        cands[dst_i].label = lbl;
                        cands[dst_i].category = cat;
                        cands[dst_i].size_bytes = nd->size_bytes;
                        cands[dst_i].item_count = nd->item_count;
                        cands[dst_i].needs_cargo_toml = needs_cargo;
                        snprintf(cands[dst_i].full_path, sizeof(cands[dst_i].full_path), "%s", fp);
                    }
                }
                /* Do not descend into matched reclaimable directories to avoid double-counting. */
                continue;
            }
        }

        for (int32_t c = nd->first_child; c >= 0; c = ctx->nodes[c].next_sibling) {
            if ((ctx->nodes[c].flags & XRAY_NODE_DELETED) == 0 && ctx->nodes[c].size_bytes >= min_bytes) {
                if (!id_stack_push(&stack, c)) break;
            }
        }
    }
    pthread_mutex_unlock(&ctx->mu);
    id_stack_free(&stack);

    /* Filter candidates outside the lock: confirm path exists & verify Cargo.toml for target/. */
    size_t kept = 0;
    for (size_t i = 0; i < cand_n; i++) {
        struct stat st;
        if (lstat(cands[i].full_path, &st) != 0 || !S_ISDIR(st.st_mode)) continue;
        if (cands[i].needs_cargo_toml) {
            char cargo_path[PATH_MAX];
            size_t plen = strlen(cands[i].full_path);
            /* Strip trailing "/target" and check for "<parent>/Cargo.toml". */
            if (plen <= 7 || strcmp(cands[i].full_path + plen - 7, "/target") != 0) continue;
            size_t par_len = plen - 7;
            if (par_len + 12 >= sizeof(cargo_path)) continue;
            memcpy(cargo_path, cands[i].full_path, par_len);
            memcpy(cargo_path + par_len, "/Cargo.toml", 12);
            struct stat cst;
            if (lstat(cargo_path, &cst) != 0 || !S_ISREG(cst.st_mode)) continue;
        }
        if (kept != i) cands[kept] = cands[i];
        kept++;
    }
    cand_n = kept;

    if (cand_n == 0) {
        free(cands);
        return 0;
    }

    qsort(cands, cand_n, sizeof(ReclaimCand), cmp_reclaim_cand);
    OutBuf o;
    out_init(&o, buf, cap);
    size_t limit = cand_n < 12 ? cand_n : 12;
    for (size_t i = 0; i < limit; i++) {
        if (!out_append_clean(&o, cands[i].label, 64)) break;
        if (!out_append_mem(&o, "\t", 1)) break;
        if (!out_append_clean(&o, cands[i].category, 32)) break;
        if (!out_printf(&o, "\t%llu\t%u\t",
                        (unsigned long long)cands[i].size_bytes,
                        cands[i].item_count)) {
            break;
        }
        if (!out_append_esc(&o, cands[i].full_path, strlen(cands[i].full_path))) break;
        if (!out_append_mem(&o, "\n", 1)) break;
    }
    free(cands);
    return out_finish(&o);
}

/* Remove a deleted directory or subtract a deleted file from a cached scan tree. */
static void scan_apply_delete_to_slot(ScanCtx *ctx, const char *path, bool was_dir, uint64_t file_bytes) {
    bool modified = false;
    bool save_after = false;

    pthread_mutex_lock(&ctx->mu);
    if (was_dir) {
        int32_t nid = scan_find_node_locked(ctx, path);
        if (nid > 0 && (ctx->nodes[nid].flags & XRAY_NODE_DELETED) == 0) {
            ScanNode *nd = &ctx->nodes[nid];
            nd->flags |= XRAY_NODE_DELETED;
            int32_t parent = nd->parent;
            if (parent >= 0) {
                int32_t *link = &ctx->nodes[parent].first_child;
                while (*link >= 0) {
                    if (*link == nid) {
                        *link = nd->next_sibling;
                        break;
                    }
                    link = &ctx->nodes[*link].next_sibling;
                }
            }
            uint64_t sub_bytes = nd->size_bytes;
            uint32_t sub_items = nd->item_count + 1u;
            uint32_t sub_unrd = nd->unreadable_count + ((nd->flags & XRAY_NODE_UNREADABLE) ? 1u : 0u);
            ctx->scanned_bytes = (ctx->scanned_bytes > sub_bytes) ? (ctx->scanned_bytes - sub_bytes) : 0;
            ctx->scanned_items = (ctx->scanned_items > sub_items) ? (ctx->scanned_items - sub_items) : 0;
            ctx->unreadable_dirs = (ctx->unreadable_dirs > sub_unrd) ? (ctx->unreadable_dirs - sub_unrd) : 0;
            int32_t p = parent;
            while (p >= 0) {
                ScanNode *pn = &ctx->nodes[p];
                pn->size_bytes = (pn->size_bytes > sub_bytes) ? (pn->size_bytes - sub_bytes) : 0;
                pn->item_count = (pn->item_count > sub_items) ? (pn->item_count - sub_items) : 0;
                pn->unreadable_count = (pn->unreadable_count > sub_unrd) ? (pn->unreadable_count - sub_unrd) : 0;
                p = pn->parent;
            }
            modified = true;
        }
    } else {
        char parent_path[PATH_MAX];
        snprintf(parent_path, sizeof(parent_path), "%s", path);
        char *slash = strrchr(parent_path, '/');
        if (slash) {
            if (slash == parent_path) parent_path[1] = '\0';
            else *slash = '\0';
            int32_t pid = scan_find_node_locked(ctx, parent_path);
            if (pid >= 0) {
                ctx->scanned_bytes = (ctx->scanned_bytes > file_bytes) ? (ctx->scanned_bytes - file_bytes) : 0;
                if (ctx->scanned_items > 0) ctx->scanned_items--;
                int32_t p = pid;
                while (p >= 0) {
                    ScanNode *pn = &ctx->nodes[p];
                    pn->size_bytes = (pn->size_bytes > file_bytes) ? (pn->size_bytes - file_bytes) : 0;
                    if (pn->item_count > 0) pn->item_count--;
                    p = pn->parent;
                }
                modified = true;
            }
        }
    }
    save_after = modified && (ctx->state == XRAY_SCAN_DONE);
    pthread_mutex_unlock(&ctx->mu);

    if (save_after) slot_save_cache(ctx);
}

static bool path_is_within(const char *path, const char *dir) {
    size_t dlen = strlen(dir);
    if (dlen == 0) return false;
    if (strcmp(dir, "/") == 0) return path[0] == '/';
    if (strncmp(path, dir, dlen) != 0) return false;
    return path[dlen] == '\0' || path[dlen] == '/';
}

static bool is_protected_fs_path(const char *path, const char *mount_path) {
    if (!path || path[0] != '/') return true;
    if (strcmp(path, "/") == 0) return true;
    if (mount_path && mount_path[0] == '/' && strcmp(path, mount_path) == 0) return true;

    static const char *const k_protected[] = {
        "/bin", "/sbin", "/usr", "/etc", "/var", "/dev", "/tmp", "/opt",
#if defined(__APPLE__)
        "/System", "/System/Volumes", "/Volumes", "/Users", "/Applications",
        "/Library", "/private", "/cores",
#elif defined(__linux__)
        "/boot", "/efi", "/home", "/lib", "/lib64", "/proc", "/root",
        "/run", "/sys", "/srv", "/mnt", "/media",
#endif
        NULL
    };
    for (int i = 0; k_protected[i]; i++) {
        if (strcmp(path, k_protected[i]) == 0) return true;
    }

    const char *home_env = getenv("HOME");
    if (home_env && home_env[0] == '/') {
        char home_clean[PATH_MAX];
        if (copy_clean_path((const uint8_t *)home_env, strlen(home_env), home_clean, sizeof(home_clean))) {
            /* Refuse deleting $HOME itself or any ancestor directory containing $HOME. */
            if (path_is_within(home_clean, path)) return true;
        }
    }
    return false;
}

static bool mkdir_p_mode(const char *dir, mode_t mode) {
    char tmp[PATH_MAX];
    size_t len = strlen(dir);
    if (len == 0 || len >= sizeof(tmp)) return false;
    memcpy(tmp, dir, len + 1);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
                struct stat st;
                if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) return false;
            }
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
        struct stat st;
        if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) return false;
    }
    return true;
}

#if defined(__linux__)
static bool trash_url_encode(const char *src, char *dst, size_t cap) {
    static const char hex[] = "0123456789ABCDEF";
    size_t out = 0;
    for (size_t i = 0; src[i] != '\0'; i++) {
        unsigned char c = (unsigned char)src[i];
        bool safe = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                    c == '.' || c == '~' || c == '/';
        if (safe) {
            if (out + 1 >= cap) return false;
            dst[out++] = (char)c;
        } else {
            if (out + 3 >= cap) return false;
            dst[out++] = '%';
            dst[out++] = hex[c >> 4];
            dst[out++] = hex[c & 0x0F];
        }
    }
    dst[out] = '\0';
    return true;
}
#endif

static int32_t move_to_trash(const char *path, const char *mount_path) {
    struct stat src_st;
    if (lstat(path, &src_st) != 0) return errno ? errno : ENOENT;

    const char *slash = strrchr(path, '/');
    const char *base = (slash && slash[1] != '\0') ? (slash + 1) : path;

#if defined(__APPLE__)
    const char *home = getenv("HOME");
    char home_trash[PATH_MAX] = "";
    if (home && home[0] == '/') {
        char home_clean[PATH_MAX];
        if (copy_clean_path((const uint8_t *)home, strlen(home), home_clean, sizeof(home_clean))) {
            int n = snprintf(home_trash, sizeof(home_trash), "%s/.Trash", home_clean);
            if (n <= 0 || (size_t)n >= sizeof(home_trash)) home_trash[0] = '\0';
        }
    }
    char vol_trash[PATH_MAX] = "";
    char vol_trashes[PATH_MAX] = "";
    if (mount_path && mount_path[0] == '/' && strcmp(mount_path, "/") != 0) {
        int n1 = snprintf(vol_trashes, sizeof(vol_trashes), "%s/.Trashes", mount_path);
        int n2 = snprintf(vol_trash, sizeof(vol_trash), "%s/.Trashes/%u", mount_path, (unsigned)geteuid());
        if (n1 <= 0 || (size_t)n1 >= sizeof(vol_trashes)) vol_trashes[0] = '\0';
        if (n2 <= 0 || (size_t)n2 >= sizeof(vol_trash)) vol_trash[0] = '\0';
    }
    if ((home_trash[0] && path_is_within(path, home_trash)) ||
        (vol_trashes[0] && path_is_within(path, vol_trashes))) {
        return XRAY_FS_ALREADY_IN_TRASH;
    }

    const char *chosen = NULL;
    struct stat tst;
    if (home_trash[0] && mkdir_p_mode(home_trash, 0700) &&
        stat(home_trash, &tst) == 0 && tst.st_dev == src_st.st_dev) {
        chosen = home_trash;
    } else if (vol_trash[0] && mkdir_p_mode(vol_trash, 0700) &&
               stat(vol_trash, &tst) == 0 && tst.st_dev == src_st.st_dev) {
        chosen = vol_trash;
    }
    if (!chosen) return XRAY_FS_TRASH_UNAVAILABLE;

    for (unsigned attempt = 0; attempt < 9999; attempt++) {
        char dst[PATH_MAX];
        int dn;
        if (attempt == 0) {
            dn = snprintf(dst, sizeof(dst), "%s/%s", chosen, base);
        } else {
            dn = snprintf(dst, sizeof(dst), "%s/%s %u", chosen, base, attempt + 1);
        }
        if (dn <= 0 || (size_t)dn >= sizeof(dst)) return ENAMETOOLONG;
#if defined(RENAME_EXCL)
        if (renamex_np(path, dst, RENAME_EXCL) == 0) return 0;
        if (errno == EEXIST) continue;
        if (errno == ENOTSUP || errno == EINVAL) {
            struct stat ex;
            if (lstat(dst, &ex) == 0) continue;
            if (rename(path, dst) == 0) return 0;
        }
#else
        struct stat ex;
        if (lstat(dst, &ex) == 0) continue;
        if (rename(path, dst) == 0) return 0;
#endif
        if (errno == EXDEV) return XRAY_FS_TRASH_UNAVAILABLE;
        return errno ? errno : EPERM;
    }
    return EEXIST;

#elif defined(__linux__)
    char home_trash[PATH_MAX] = "";
    const char *xdg_data = getenv("XDG_DATA_HOME");
    const char *home = getenv("HOME");
    if (xdg_data && xdg_data[0] == '/') {
        char xdg_clean[PATH_MAX];
        if (copy_clean_path((const uint8_t *)xdg_data, strlen(xdg_data), xdg_clean, sizeof(xdg_clean))) {
            int n = snprintf(home_trash, sizeof(home_trash), "%s/Trash", xdg_clean);
            if (n <= 0 || (size_t)n >= sizeof(home_trash)) home_trash[0] = '\0';
        }
    } else if (home && home[0] == '/') {
        char home_clean[PATH_MAX];
        if (copy_clean_path((const uint8_t *)home, strlen(home), home_clean, sizeof(home_clean))) {
            int n = snprintf(home_trash, sizeof(home_trash), "%s/.local/share/Trash", home_clean);
            if (n <= 0 || (size_t)n >= sizeof(home_trash)) home_trash[0] = '\0';
        }
    }

    char vol_trash[PATH_MAX] = "";
    if (mount_path && mount_path[0] == '/' && strcmp(mount_path, "/") != 0) {
        int n = snprintf(vol_trash, sizeof(vol_trash), "%s/.Trash-%u", mount_path, (unsigned)geteuid());
        if (n <= 0 || (size_t)n >= sizeof(vol_trash)) vol_trash[0] = '\0';
    }

    if ((home_trash[0] && path_is_within(path, home_trash)) ||
        (vol_trash[0] && path_is_within(path, vol_trash))) {
        return XRAY_FS_ALREADY_IN_TRASH;
    }

    char trash_files[PATH_MAX] = "";
    char trash_info[PATH_MAX] = "";
    bool use_relative_path = false;
    struct stat tst;

    if (home_trash[0]) {
        char hf[PATH_MAX], hi[PATH_MAX];
        int nf = snprintf(hf, sizeof(hf), "%s/files", home_trash);
        int ni = snprintf(hi, sizeof(hi), "%s/info", home_trash);
        if (nf > 0 && (size_t)nf < sizeof(hf) && ni > 0 && (size_t)ni < sizeof(hi) &&
            mkdir_p_mode(hf, 0700) && mkdir_p_mode(hi, 0700) &&
            stat(hf, &tst) == 0 && tst.st_dev == src_st.st_dev) {
            snprintf(trash_files, sizeof(trash_files), "%s", hf);
            snprintf(trash_info, sizeof(trash_info), "%s", hi);
        }
    }
    if (!trash_files[0] && vol_trash[0]) {
        char vf[PATH_MAX], vi[PATH_MAX];
        int nf = snprintf(vf, sizeof(vf), "%s/files", vol_trash);
        int ni = snprintf(vi, sizeof(vi), "%s/info", vol_trash);
        if (nf > 0 && (size_t)nf < sizeof(vf) && ni > 0 && (size_t)ni < sizeof(vi) &&
            mkdir_p_mode(vf, 0700) && mkdir_p_mode(vi, 0700) &&
            stat(vf, &tst) == 0 && tst.st_dev == src_st.st_dev) {
            snprintf(trash_files, sizeof(trash_files), "%s", vf);
            snprintf(trash_info, sizeof(trash_info), "%s", vi);
            use_relative_path = true;
        }
    }
    if (!trash_files[0]) return XRAY_FS_TRASH_UNAVAILABLE;

    const char *record_path = path;
    if (use_relative_path && mount_path && mount_path[0] == '/') {
        size_t mlen = strlen(mount_path);
        if (strncmp(path, mount_path, mlen) == 0 && path[mlen] == '/') {
            record_path = path + mlen + 1;
        }
    }
    char encoded_path[PATH_MAX * 3];
    if (!trash_url_encode(record_path, encoded_path, sizeof(encoded_path))) return ENAMETOOLONG;

    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    char date_buf[32];
    strftime(date_buf, sizeof(date_buf), "%Y-%m-%dT%H:%M:%S", &tm_now);

    for (unsigned attempt = 0; attempt < 9999; attempt++) {
        char cand[512];
        int cn;
        if (attempt == 0) {
            cn = snprintf(cand, sizeof(cand), "%s", base);
        } else {
            cn = snprintf(cand, sizeof(cand), "%s.%u", base, attempt + 1);
        }
        if (cn <= 0 || (size_t)cn >= sizeof(cand)) return ENAMETOOLONG;

        char info_dst[PATH_MAX];
        char file_dst[PATH_MAX];
        int in = snprintf(info_dst, sizeof(info_dst), "%s/%s.trashinfo", trash_info, cand);
        int fn = snprintf(file_dst, sizeof(file_dst), "%s/%s", trash_files, cand);
        if (in <= 0 || (size_t)in >= sizeof(info_dst) || fn <= 0 || (size_t)fn >= sizeof(file_dst)) {
            return ENAMETOOLONG;
        }

        int ifd = open(info_dst, O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (ifd < 0) {
            if (errno == EEXIST) continue;
            return errno ? errno : EPERM;
        }
        struct stat ex;
        if (lstat(file_dst, &ex) == 0) {
            close(ifd);
            unlink(info_dst);
            continue;
        }

        char info_body[PATH_MAX * 3 + 128];
        int blen = snprintf(info_body, sizeof(info_body),
                            "[Trash Info]\nPath=%s\nDeletionDate=%s\n",
                            encoded_path, date_buf);
        bool wrote_ok = false;
        if (blen > 0 && (size_t)blen < sizeof(info_body)) {
            ssize_t w = write(ifd, info_body, (size_t)blen);
            wrote_ok = (w == (ssize_t)blen);
        }
        close(ifd);
        if (!wrote_ok) {
            unlink(info_dst);
            return EIO;
        }

        int rc = -1;
#if defined(RENAME_NOREPLACE)
        rc = renameat2(AT_FDCWD, path, AT_FDCWD, file_dst, RENAME_NOREPLACE);
        if (rc != 0 && (errno == ENOSYS || errno == EINVAL)) {
            rc = rename(path, file_dst);
        }
#else
        rc = rename(path, file_dst);
#endif
        if (rc == 0) return 0;
        int err = errno ? errno : EPERM;
        unlink(info_dst);
        if (err == EEXIST) continue;
        if (err == EXDEV) return XRAY_FS_TRASH_UNAVAILABLE;
        return err;
    }
    return EEXIST;
#endif
}

typedef struct {
    char *path;
    bool visited;
} RmFrame;

/* Iterative recursive deletion: at most 1 open DIR* at a time, never follows symlinks,
 * never crosses filesystem boundaries. */
static int32_t remove_permanent(const char *path) {
    struct stat root_st;
    if (lstat(path, &root_st) != 0) return errno ? errno : ENOENT;
    if (!S_ISDIR(root_st.st_mode)) {
        if (unlink(path) == 0) return 0;
        return errno ? errno : EPERM;
    }

    dev_t start_dev = root_st.st_dev;
    uid_t my_uid = geteuid();
    RmFrame *stack = NULL;
    size_t slen = 0;
    size_t scap = 0;

    char *first = strdup(path);
    if (!first) return ENOMEM;
    stack = (RmFrame *)malloc(64 * sizeof(RmFrame));
    if (!stack) { free(first); return ENOMEM; }
    scap = 64;
    stack[slen++] = (RmFrame){ .path = first, .visited = false };

    int first_err = 0;
    uint64_t removed_any = 0;

    while (slen > 0) {
        RmFrame cur = stack[--slen];
        if (cur.visited) {
            if (rmdir(cur.path) == 0) {
                removed_any++;
            } else if (errno != ENOENT && first_err == 0) {
                first_err = errno;
            }
            free(cur.path);
            continue;
        }

        /* Push back as visited so it will be rmdir'd after all children are gone. */
        if (slen == scap) {
            size_t ncap = scap * 2;
            RmFrame *ns = (RmFrame *)realloc(stack, ncap * sizeof(RmFrame));
            if (!ns) {
                if (first_err == 0) first_err = ENOMEM;
                free(cur.path);
                continue;
            }
            stack = ns;
            scap = ncap;
        }
        char *cur_path = cur.path;
        stack[slen++] = (RmFrame){ .path = cur_path, .visited = true };

        DIR *d = opendir(cur_path);
        if (!d && errno == EACCES) {
            struct stat dst;
            if (lstat(cur_path, &dst) == 0 && dst.st_uid == my_uid) {
                (void)chmod(cur_path, (dst.st_mode & 07777) | 0700);
                d = opendir(cur_path);
            }
        }
        if (!d) {
            if (errno != ENOENT && first_err == 0) first_err = errno;
            continue;
        }

        int dfd = dirfd(d);
        {
            struct stat dst;
            if (fstat(dfd, &dst) == 0 && dst.st_uid == my_uid && (dst.st_mode & 0700) != 0700) {
                (void)fchmod(dfd, (dst.st_mode & 07777) | 0700);
            }
        }
        struct dirent *ent = NULL;
        while ((ent = readdir(d)) != NULL) {
            const char *nm = ent->d_name;
            if (nm[0] == '.' && (nm[1] == '\0' || (nm[1] == '.' && nm[2] == '\0'))) continue;
            struct stat st;
            if (fstatat(dfd, nm, &st, AT_SYMLINK_NOFOLLOW) != 0) {
                if (errno != ENOENT && first_err == 0) first_err = errno;
                continue;
            }
            if (S_ISDIR(st.st_mode)) {
                if (st.st_dev != start_dev) {
                    if (first_err == 0) first_err = EPERM;
                    continue;
                }
                size_t clen = strlen(cur_path) + 1 + strlen(nm) + 1;
                char *cp = (char *)malloc(clen);
                if (!cp) {
                    if (first_err == 0) first_err = ENOMEM;
                    continue;
                }
                snprintf(cp, clen, "%s/%s", cur_path, nm);
                if (slen == scap) {
                    size_t ncap = scap * 2;
                    RmFrame *ns = (RmFrame *)realloc(stack, ncap * sizeof(RmFrame));
                    if (!ns) {
                        free(cp);
                        if (first_err == 0) first_err = ENOMEM;
                        continue;
                    }
                    stack = ns;
                    scap = ncap;
                }
                stack[slen++] = (RmFrame){ .path = cp, .visited = false };
            } else {
                if (unlinkat(dfd, nm, 0) == 0) {
                    removed_any++;
                } else {
                    int err = errno;
                    if (err == EACCES) {
                        struct stat dst;
                        if (lstat(cur_path, &dst) == 0 && dst.st_uid == my_uid) {
                            (void)chmod(cur_path, (dst.st_mode & 07777) | 0700);
                            if (unlinkat(dfd, nm, 0) == 0) {
                                removed_any++;
                                continue;
                            }
                            err = errno;
                        }
                    }
                    if (err != ENOENT && first_err == 0) first_err = err;
                }
            }
        }
        closedir(d);
    }

    free(stack);

    struct stat chk;
    if (lstat(path, &chk) != 0 && errno == ENOENT) return 0;
    if (removed_any > 0) return XRAY_FS_PARTIAL;
    return first_err ? first_err : EPERM;
}

int32_t xray_sys_fs_delete(const uint8_t *path, size_t path_len,
                           const uint8_t *mount_path, size_t mount_len,
                           uint32_t permanent) {
    char clean[PATH_MAX];
    if (!copy_clean_path(path, path_len, clean, sizeof(clean))) return EINVAL;

    char clean_mount[PATH_MAX] = "";
    if (mount_path && mount_len > 0) {
        if (!copy_clean_path(mount_path, mount_len, clean_mount, sizeof(clean_mount))) {
            clean_mount[0] = '\0';
        }
    }

    if (is_protected_fs_path(clean, clean_mount)) return XRAY_FS_PROTECTED;

    struct stat pre_st;
    bool has_pre = (lstat(clean, &pre_st) == 0);
    bool was_dir = has_pre && S_ISDIR(pre_st.st_mode);
    uint64_t file_bytes = (has_pre && !was_dir) ? file_disk_bytes(&pre_st) : 0ULL;

    int32_t rc = permanent ? remove_permanent(clean) : move_to_trash(clean, clean_mount);
    if (rc == 0) {
        ScanCtx *matched[XRAY_SCAN_CACHE_SLOTS];
        int mn = 0;
        pthread_mutex_lock(&g_cache_mu);
        for (int i = 0; i < XRAY_SCAN_CACHE_SLOTS; i++) {
            if (g_slots[i] && path_is_within(clean, g_slots[i]->root_path)) {
                matched[mn++] = g_slots[i];
            }
        }
        pthread_mutex_unlock(&g_cache_mu);
        for (int i = 0; i < mn; i++) {
            scan_apply_delete_to_slot(matched[i], clean, was_dir, file_bytes);
        }
    }
    return rc;
}

int32_t xray_sys_fs_reveal(const uint8_t *path, size_t path_len) {
    char clean[PATH_MAX];
    if (!copy_clean_path(path, path_len, clean, sizeof(clean))) return EINVAL;

    struct stat st;
    if (lstat(clean, &st) != 0) return errno ? errno : ENOENT;

    char target[PATH_MAX];
    snprintf(target, sizeof(target), "%s", clean);
#if defined(__linux__)
    /* xdg-open opens a directory in the file manager; for files, open their parent folder. */
    if (!S_ISDIR(st.st_mode)) {
        char *slash = strrchr(target, '/');
        if (slash) {
            if (slash == target) target[1] = '\0';
            else *slash = '\0';
        }
    }
#endif

    /* Double-fork so the launched file manager never leaves a zombie process in xray. */
    pid_t pid = fork();
    if (pid < 0) return errno ? errno : EPERM;
    if (pid == 0) {
        pid_t grand = fork();
        if (grand == 0) {
            int null_fd = open("/dev/null", O_RDWR);
            if (null_fd >= 0) {
                (void)dup2(null_fd, STDIN_FILENO);
                (void)dup2(null_fd, STDOUT_FILENO);
                (void)dup2(null_fd, STDERR_FILENO);
                if (null_fd > STDERR_FILENO) close(null_fd);
            }
#if defined(__APPLE__)
            char *argv[] = { (char *)"open", (char *)"-R", target, NULL };
            execvp("open", argv);
#else
            char *argv[] = { (char *)"xdg-open", target, NULL };
            execvp("xdg-open", argv);
#endif
            _exit(127);
        }
        _exit(0);
    }
    int wstatus = 0;
    (void)waitpid(pid, &wstatus, 0);
    return 0;
}

static size_t copy_clean_text(const uint8_t *src, size_t len, char *dst, size_t cap) {
    if (!src || !dst || cap == 0) return 0;
    size_t out = 0;
    for (size_t i = 0; i < len && out + 1 < cap; i++) {
        uint8_t c = src[i];
        if (c == '\0') break;
        if (c < 0x20 || c == 0x7f) {
            dst[out++] = ' ';
        } else {
            dst[out++] = (char)c;
        }
    }
    dst[out] = '\0';
    return out;
}

int32_t xray_sys_notify(const uint8_t *title, size_t title_len,
                        const uint8_t *body, size_t body_len) {
    char tbuf[200];
    char bbuf[400];
    if (copy_clean_text(title, title_len, tbuf, sizeof(tbuf)) == 0) return EINVAL;
    (void)copy_clean_text(body, body_len, bbuf, sizeof(bbuf));

    pid_t pid = fork();
    if (pid < 0) return errno ? errno : EAGAIN;
    if (pid == 0) {
        pid_t grand = fork();
        if (grand == 0) {
            int devnull = open("/dev/null", O_RDWR);
            if (devnull >= 0) {
                (void)dup2(devnull, STDIN_FILENO);
                (void)dup2(devnull, STDOUT_FILENO);
                (void)dup2(devnull, STDERR_FILENO);
                if (devnull > 2) close(devnull);
            }
#if defined(__APPLE__)
            char *script = (char *)"on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run";
            char *argv[] = { (char *)"osascript", (char *)"-e", script, (char *)"--", tbuf, bbuf, NULL };
            execvp("osascript", argv);
#else
            char *argv[] = { (char *)"notify-send", (char *)"--app-name=xray", (char *)"--urgency=critical", (char *)"--", tbuf, bbuf, NULL };
            execvp("notify-send", argv);
#endif
            _exit(127);
        }
        _exit(0);
    }
    int wstatus = 0;
    (void)waitpid(pid, &wstatus, 0);
    return 0;
}

int32_t xray_sys_open_url(const uint8_t *url, size_t url_len) {
    if (!url || url_len < 17 || url_len >= 128) return EINVAL;
    char ubuf[128];
    for (size_t i = 0; i < url_len; i++) {
        uint8_t c = url[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  c == ':' || c == '/' || c == '.' || c == '-' || c == '_';
        if (!ok) return EINVAL;
        ubuf[i] = (char)c;
    }
    ubuf[url_len] = '\0';

    bool allowed = (strncmp(ubuf, "http://localhost:", 17) == 0) ||
                   (strncmp(ubuf, "http://127.0.0.1:", 17) == 0) ||
                   (strncmp(ubuf, "https://localhost:", 18) == 0) ||
                   (strncmp(ubuf, "https://127.0.0.1:", 18) == 0);
    if (!allowed) return EINVAL;

    pid_t pid = fork();
    if (pid < 0) return errno ? errno : EAGAIN;
    if (pid == 0) {
        pid_t grand = fork();
        if (grand == 0) {
            int devnull = open("/dev/null", O_RDWR);
            if (devnull >= 0) {
                (void)dup2(devnull, STDIN_FILENO);
                (void)dup2(devnull, STDOUT_FILENO);
                (void)dup2(devnull, STDERR_FILENO);
                if (devnull > 2) close(devnull);
            }
#if defined(__APPLE__)
            char *argv[] = { (char *)"open", ubuf, NULL };
            execvp("open", argv);
#else
            char *argv[] = { (char *)"xdg-open", ubuf, NULL };
            execvp("xdg-open", argv);
#endif
            _exit(127);
        }
        _exit(0);
    }
    int wstatus = 0;
    (void)waitpid(pid, &wstatus, 0);
    return 0;
}

#else
uint64_t xray_sys_scan_start(const uint8_t *root_path, size_t root_len, uint32_t force_rescan) {
    (void)root_path; (void)root_len; (void)force_rescan; return 0;
}
void xray_sys_scan_cancel(void) {}
void xray_sys_scan_release_idle(void) {}
int64_t xray_sys_scan_list(const uint8_t *dir_path, size_t dir_len,
                           XrayScanStatus *status_out, uint8_t *buf, size_t cap) {
    (void)dir_path; (void)dir_len; (void)buf; (void)cap;
    if (status_out) memset(status_out, 0, sizeof(*status_out));
    return 0;
}
int64_t xray_sys_scan_reclaimable(const uint8_t *root_path, size_t root_len,
                                  uint8_t *buf, size_t cap) {
    (void)root_path; (void)root_len; (void)buf; (void)cap;
    return 0;
}
int32_t xray_sys_fs_delete(const uint8_t *path, size_t path_len,
                           const uint8_t *mount_path, size_t mount_len,
                           uint32_t permanent) {
    (void)path; (void)path_len; (void)mount_path; (void)mount_len; (void)permanent;
    return EPERM;
}
int32_t xray_sys_fs_reveal(const uint8_t *path, size_t path_len) {
    (void)path; (void)path_len; return EPERM;
}
int32_t xray_sys_notify(const uint8_t *title, size_t title_len,
                        const uint8_t *body, size_t body_len) {
    (void)title; (void)title_len; (void)body; (void)body_len; return EPERM;
}
int32_t xray_sys_open_url(const uint8_t *url, size_t url_len) {
    (void)url; (void)url_len; return EPERM;
}
#endif
