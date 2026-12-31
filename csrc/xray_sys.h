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
int32_t xray_sys_kill(int32_t pid);

#ifdef __cplusplus
}
#endif

#endif
