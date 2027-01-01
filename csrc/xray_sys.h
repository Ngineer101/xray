#ifndef XRAY_SYS_H
#define XRAY_SYS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct XraySystemHeader {
    uint64_t uptime_secs;
    uint32_t load_1m_x100;
    uint32_t load_5m_x100;
    uint32_t load_15m_x100;
    uint32_t cpu_count;

    uint64_t cpu_total_user;
    uint64_t cpu_total_nice;
    uint64_t cpu_total_sys;
    uint64_t cpu_total_idle;
    uint64_t cpu_total_iowait;
    uint64_t cpu_total_irq;

    uint64_t mem_total_bytes;
    uint64_t mem_used_bytes;
    uint64_t mem_cached_bytes;
    uint64_t mem_available_bytes;
    uint64_t swap_total_bytes;
    uint64_t swap_used_bytes;

    uint64_t disk_read_bytes;
    uint64_t disk_write_bytes;
    uint64_t net_rx_bytes;
    uint64_t net_tx_bytes;

    uint32_t battery_present;
    uint32_t battery_pct_x10;
    uint32_t battery_state; /* 0=unknown, 1=charging, 2=discharging, 3=full, 4=ac */
    uint32_t battery_power_mw;
    uint32_t battery_mins_left;
    uint32_t os_kind;       /* 1=linux, 2=macos */

    uint64_t clk_tck;
    uint32_t proc_total_count;
    uint32_t is_root;       /* 1 when running with effective uid 0 */
} XraySystemHeader;

/* Returned by buffer-filling functions when the caller's buffer is too small. */
#define XRAY_SYS_OVERFLOW (-2)

int64_t xray_sys_header(XraySystemHeader *hdr, uint8_t *meta_buf, size_t meta_cap);
int64_t xray_sys_cores(uint8_t *buf, size_t cap);
int64_t xray_sys_disks(uint8_t *buf, size_t cap);
int64_t xray_sys_nets(uint8_t *buf, size_t cap);
int64_t xray_sys_gpus(uint8_t *buf, size_t cap);
int64_t xray_sys_thermals(uint8_t *buf, size_t cap);
int64_t xray_sys_procs(uint8_t *buf, size_t cap);
/* Physical drives with cumulative I/O counters. */
int64_t xray_sys_drives(uint8_t *buf, size_t cap);
/* Fans, power draw and energy counters. */
int64_t xray_sys_sensors(uint8_t *buf, size_t cap);
/* Machine-wide "key\tvalue" lines: pressure, memory makeup, CPU policy, battery health, identity. */
int64_t xray_sys_vitals(uint8_t *buf, size_t cap);
/* Listening TCP ports and the process that owns each. */
int64_t xray_sys_ports(uint8_t *buf, size_t cap);
/* On-demand inspector detail for one PID (exe, cwd, cmdline, parent chain, live sockets, open files). */
int64_t xray_sys_proc_detail(int32_t pid, uint8_t *buf, size_t cap);
/* Processes holding deleted-but-still-open regular files (>= 1 MiB): pid\tname\tbytes\tcount\n */
int64_t xray_sys_ghost_files(uint8_t *buf, size_t cap);

#define XRAY_SIG_KILL 0
#define XRAY_SIG_TERM 1
#define XRAY_SIG_STOP 2
#define XRAY_SIG_CONT 3
int32_t xray_sys_signal(int32_t pid, int32_t sig_kind);
int32_t xray_sys_kill(int32_t pid);

/* Disk cleanup status / error codes (negative values; 0 = ok, positive = errno). */
#define XRAY_FS_PROTECTED (-10)
#define XRAY_FS_TRASH_UNAVAILABLE (-11)
#define XRAY_FS_ALREADY_IN_TRASH (-12)
#define XRAY_FS_PARTIAL (-13)

#define XRAY_SCAN_IDLE 0u
#define XRAY_SCAN_RUNNING 1u
#define XRAY_SCAN_DONE 2u
#define XRAY_SCAN_ERROR 3u

typedef struct XrayScanStatus {
    uint64_t scan_id;          /* Monotonic id of the active scan (0 = none) */
    uint32_t state;            /* XRAY_SCAN_* */
    uint32_t _pad;
    uint64_t scanned_bytes;    /* Total allocated bytes scanned so far in root */
    uint64_t scanned_items;    /* Total files + dirs visited so far */
    uint64_t unreadable_dirs;  /* Directories skipped due to EACCES/EPERM */
    uint64_t dir_bytes;        /* Total bytes of the currently queried directory */
    uint64_t dir_items;        /* Total items under the currently queried directory */
    uint64_t dir_unreadable;   /* Unreadable dirs under the currently queried directory */
    uint64_t scan_age_secs;    /* Seconds since completion (0 while running or idle) */
} XrayScanStatus;

/* Open or start an asynchronous disk usage scan rooted at `root_path`.
 * When force_rescan=0: reuses an existing in-memory scan (running or completed) or loads
 * a valid on-disk cache if available. When force_rescan=1: starts a fresh scan.
 * Returns the scan_id (>0), or 0 on invalid/unreadable root. */
uint64_t xray_sys_scan_start(const uint8_t *root_path, size_t root_len, uint32_t force_rescan);

/* Cancel all active scans and release all cached in-memory trees (used on exit/tests). */
void xray_sys_scan_cancel(void);

/* Release completed in-memory scan trees (their binary disk cache remains on disk for fast reload)
 * and return freed heap pages to the OS where supported. Running scans continue until done. */
void xray_sys_scan_release_idle(void);

/* Query scan status and direct children of `dir_path`, sorted largest-first.
 * Each line: name\tsize_bytes\titem_count\tunreadable_count\tis_dir\tis_hidden\tis_symlink\tmtime_secs\tfull_path\n
 * Returns bytes written, or XRAY_SYS_OVERFLOW (-2) when `buf` is too small. */
int64_t xray_sys_scan_list(const uint8_t *dir_path, size_t dir_len,
                           XrayScanStatus *status_out, uint8_t *buf, size_t cap);

/* Summarize safe-to-reclaim regenerable caches & trash found in the active/cached scan for `root_path`.
 * Each line: label\tcategory\tsize_bytes\titem_count\tfull_path\n (escaped, largest-first, top 12). */
int64_t xray_sys_scan_reclaimable(const uint8_t *root_path, size_t root_len,
                                  uint8_t *buf, size_t cap);

/* Remove a file or directory (permanent=0 moves to OS Trash; permanent=1 deletes permanently).
 * Also updates the active scan tree immediately on success.
 * Returns 0 on success, negative XRAY_FS_* code, or positive errno. */
int32_t xray_sys_fs_delete(const uint8_t *path, size_t path_len,
                           const uint8_t *mount_path, size_t mount_len,
                           uint32_t permanent);

/* Reveal a file or directory in Finder (macOS) or the desktop file manager (Linux). */
int32_t xray_sys_fs_reveal(const uint8_t *path, size_t path_len);

/* Deliver a non-blocking desktop alert (notify-send on Linux, osascript on macOS). */
int32_t xray_sys_notify(const uint8_t *title, size_t title_len,
                        const uint8_t *body, size_t body_len);

/* Open a validated localhost http(s) URL in the user's default browser. */
int32_t xray_sys_open_url(const uint8_t *url, size_t url_len);

#ifdef __cplusplus
}
#endif

#endif
