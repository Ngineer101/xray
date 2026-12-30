# xray

Minimalist dark native resource viewer and task manager for macOS and Linux, built in [Blood](https://github.com/anomalyco/blood).

## Features

- **Live Resource Overview:** CPU (overall, user/sys split, load average, sparkline), Memory & Swap (used, cached, available, stacked meter, sparkline), Disk (volume usage + live Read/Write throughput), and Network (live ↓ Rx / ↑ Tx throughput & totals).
- **Hardware & Sensors:** Per-core CPU utilization grid, all mounted storage volumes, all network interfaces, GPUs (Linux DRM/AMD/Intel + optional NVML; macOS IOKit `IOAccelerator`), Battery status/power draw, and Thermal sensors (`hwmon`/thermal zones on Linux; `AppleSmartBattery` on macOS).
- **Process & Task Manager:**
  - **Grouped & Flat Views:** Groups multi-process apps (e.g. browsers, IDEs) with summed RAM & CPU and inline expand/collapse to inspect individual PIDs.
  - **Search, Sort & High-RAM Filter:** Filter by name, PID, or user; sort by RAM (default), CPU, Name, or PID; one-click **High RAM** filter.
  - **Direct Task Killing:** Select any process or app group to kill it immediately (`SIGKILL`) with a confirmation modal, PID-1/self protection, and clear status/permission feedback.
- **Minimalist Dark UI:** Obsidian/charcoal surfaces, tabular digits, antialiased canvas sparklines, and calm 5-second automatic refresh.

## Build & Run

### Prerequisites
- **Blood `0.0.28`** (`curl -fsSL https://blood-lang.org/install.sh | sh`)
- **macOS 15+ (Apple Silicon):** Xcode Command Line Tools (uses native AppKit, Metal, CoreText, IOKit — no extra libraries needed).
- **Linux (`x86_64` / `arm64`):** Clang 16+, Wayland/XCB, FreeType, HarfBuzz, Fontconfig, and `wgpu-native` (`webgpu.h` / `libwgpu_native.so`) for GPU-accelerated desktop windows.

### Commands

```sh
# Fetch & lock official Blood UI packages (first time)
blood pkg lock

# Check, test, and lint
blood check src/
blood test src/
blood lint src/

# Build release binary
blood build xray.main -o ./xray
./xray
```
