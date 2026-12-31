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
#include <ifaddrs.h>
#include <netinet/in.h>
#endif

#if defined(__linux__)
#include <dirent.h>
#include <dlfcn.h>
#include <sys/sysinfo.h>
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
#endif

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

int32_t xray_sys_kill(int32_t pid) {
    /* Never signal init/launchd (1), kernel (0), or negative process groups. */
    if (pid <= 1) return EINVAL;
    if (pid == (int32_t)getpid()) return EPERM;
    if (kill((pid_t)pid, SIGKILL) == 0) return 0;
    return errno ? errno : EPERM;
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

static void linux_read_disk_io(uint64_t *read_bytes, uint64_t *write_bytes) {
    *read_bytes = 0;
    *write_bytes = 0;
    FILE *f = fopen("/proc/diskstats", "r");
    if (!f) return;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        unsigned int major = 0, minor = 0;
        char dev[64];
        unsigned long long rd_ios = 0, rd_merges = 0, rd_sectors = 0, rd_ticks = 0;
        unsigned long long wr_ios = 0, wr_merges = 0, wr_sectors = 0;
        int n = sscanf(line, "%u %u %63s %llu %llu %llu %llu %llu %llu %llu",
                       &major, &minor, dev, &rd_ios, &rd_merges, &rd_sectors, &rd_ticks,
                       &wr_ios, &wr_merges, &wr_sectors);
        if (n >= 10 && is_whole_block_device(dev)) {
            *read_bytes += (uint64_t)rd_sectors * 512ULL;
            *write_bytes += (uint64_t)wr_sectors * 512ULL;
        }
    }
    fclose(f);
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
    out[0] = '\0';
    FILE *f = fopen("/proc/cpuinfo", "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "model name", 10) == 0 || strncmp(line, "Model", 5) == 0) {
            char *colon = strchr(line, ':');
            if (colon) {
                colon++;
                while (*colon == ' ' || *colon == '\t') colon++;
                trim_trailing_ws(colon);
                snprintf(out, cap, "%s", colon);
                break;
            }
        }
    }
    fclose(f);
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

int64_t xray_sys_cores(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    FILE *f = fopen("/proc/stat", "r");
    if (!f) return 0;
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
            if (!out_printf(&o, "%u\t%llu\t%llu\n", cid, (unsigned long long)active, (unsigned long long)total)) {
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
        if (!out_printf(&o, "\t%d\t%d\n", is_sys, is_ro)) break;
    }
    fclose(f);
    return out_finish(&o);
}

int64_t xray_sys_nets(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    IfaceIpEntry ips[64];
    int ip_cnt = collect_iface_ipv4s(ips, 64);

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
        unsigned long long rx = 0, a1 = 0, a2 = 0, a3 = 0, a4 = 0, a5 = 0, a6 = 0, a7 = 0, tx = 0;
        if (sscanf(colon + 1, "%llu %llu %llu %llu %llu %llu %llu %llu %llu",
                   &rx, &a1, &a2, &a3, &a4, &a5, &a6, &a7, &tx) < 9) {
            continue;
        }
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
        if (!out_append_clean(&o, name, 64)) break;
        if (!out_printf(&o, "\t%llu\t%llu\t%d\t", (unsigned long long)rx, (unsigned long long)tx, is_up)) {
            break;
        }
        if (!out_append_clean(&o, label, 64)) break;
        if (!out_append_mem(&o, "\t", 1)) break;
        if (!out_append_clean(&o, kind, 16)) break;
        if (!out_append_mem(&o, "\t", 1)) break;
        if (!out_append_clean(&o, ipv4, 32)) break;
        if (!out_append_mem(&o, "\n", 1)) break;
    }
    fclose(f);
    return out_finish(&o);
}

static bool linux_probe_nvml(OutBuf *o) {
    /* Best-effort NVIDIA NVML via dlopen so zero link dependency on CUDA/NVML. */
    void *lib = dlopen("libnvidia-ml.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) return false;
    typedef int (*fn_init)(void);
    typedef int (*fn_shutdown)(void);
    typedef int (*fn_count)(unsigned int *);
    typedef int (*fn_get_handle)(unsigned int, void **);
    typedef int (*fn_get_name)(void *, char *, unsigned int);
    typedef struct { unsigned int gpu; unsigned int memory; } NvmlUtil;
    typedef struct { unsigned long long total; unsigned long long free; unsigned long long used; } NvmlMem;
    typedef int (*fn_get_util)(void *, NvmlUtil *);
    typedef int (*fn_get_mem)(void *, NvmlMem *);
    typedef int (*fn_get_temp)(void *, unsigned int, unsigned int *);

    fn_init init_fn = (fn_init)dlsym(lib, "nvmlInit_v2");
    fn_shutdown shut_fn = (fn_shutdown)dlsym(lib, "nvmlShutdown");
    fn_count count_fn = (fn_count)dlsym(lib, "nvmlDeviceGetCount_v2");
    fn_get_handle handle_fn = (fn_get_handle)dlsym(lib, "nvmlDeviceGetHandleByIndex_v2");
    fn_get_name name_fn = (fn_get_name)dlsym(lib, "nvmlDeviceGetName");
    fn_get_util util_fn = (fn_get_util)dlsym(lib, "nvmlDeviceGetUtilizationRates");
    fn_get_mem mem_fn = (fn_get_mem)dlsym(lib, "nvmlDeviceGetMemoryInfo");
    fn_get_temp temp_fn = (fn_get_temp)dlsym(lib, "nvmlDeviceGetTemperature");

    bool added = false;
    if (init_fn && shut_fn && count_fn && handle_fn && init_fn() == 0) {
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
        shut_fn();
    }
    dlclose(lib);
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

int64_t xray_sys_procs(uint8_t *buf, size_t cap) {
    OutBuf o;
    out_init(&o, buf, cap);
    long page_sz = sysconf(_SC_PAGESIZE);
    uint64_t pg = (page_sz > 0) ? (uint64_t)page_sz : 4096ULL;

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
        unsigned long long utime = 0, stime = 0;
        long long rss_pages = 0;
        /* Fields after ") ": state(3) ppid(4) pgrp(5) session(6) tty(7) tpgid(8) flags(9)
           minflt(10) cminflt(11) majflt(12) cmajflt(13) utime(14) stime(15)
           cutime(16) cstime(17) prio(18) nice(19) threads(20) itreal(21) starttime(22) vsize(23) rss(24) */
        int parsed = sscanf(rp + 2,
            "%c %d %*d %*d %*d %*d %*u %*u %*u %*u %*u %llu %llu %*d %*d %*d %*d %*d %*d %*u %*u %lld",
            &state, &ppid, &utime, &stime, &rss_pages);
        if (parsed < 5) continue;
        uint64_t rss_bytes = (rss_pages > 0) ? ((uint64_t)rss_pages * pg) : 0;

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
        /* Trailing column: 1 when the memory figure is a real reading. */
        if (!out_append_mem(&o, "\t1\n", 3)) break;
    }
    closedir(d);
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
    for (natural_t i = 0; i < ncpu; i++) {
        uint64_t u = (uint64_t)info[i * CPU_STATE_MAX + CPU_STATE_USER];
        uint64_t sy = (uint64_t)info[i * CPU_STATE_MAX + CPU_STATE_SYSTEM];
        uint64_t ni = (uint64_t)info[i * CPU_STATE_MAX + CPU_STATE_NICE];
        uint64_t id = (uint64_t)info[i * CPU_STATE_MAX + CPU_STATE_IDLE];
        uint64_t active = u + sy + ni;
        uint64_t total = active + id;
        if (!out_printf(&o, "%u\t%llu\t%llu\n", (unsigned)i, (unsigned long long)active, (unsigned long long)total)) {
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
        if (!out_printf(&o, "\t%d\t%d\n", is_sys, is_ro)) break;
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
                    if (!out_append_mem(&o, "\n", 1)) break;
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

        if (!has_ri || mem_bytes == 0) {
            struct proc_taskinfo ti;
            if (proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &ti, sizeof(ti)) == (int)sizeof(ti)) {
                if (mem_bytes == 0) mem_bytes = (uint64_t)ti.pti_resident_size;
                mem_known = true;
                if (!has_ri) cpu_ticks = (uint64_t)ti.pti_total_user + (uint64_t)ti.pti_total_system;
            }
        }
        uint64_t cpu_ns = mac_mach_ticks_to_ns(cpu_ticks);

        struct proc_bsdinfo bi;
        bool has_bi = (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof(bi)) == (int)sizeof(bi));
        if (has_bi) {
            ppid = (int)bi.pbi_ppid;
            uid = bi.pbi_uid;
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
        if (!out_append_mem(&o, mem_known ? "\t1\n" : "\t0\n", 3)) break;
    }
    free(kprocs);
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
#endif
