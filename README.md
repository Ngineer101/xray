<p align="center">
  <img src="assets/xray.svg" width="88" height="88" alt="xray logo" />
</p>

<h1 align="center">xray</h1>

<p align="center">
  Minimalist monochrome dark native resource viewer and task manager for macOS and Linux, built in <a href="https://github.com/anomalyco/blood">Blood</a>.
</p>

## Install

### macOS (Apple Silicon) & Linux (`x86_64` / `arm64`)

```sh
curl -fsSL https://raw.githubusercontent.com/Ngineer101/xray/main/install.sh | sh
```

- Installs `xray` into `~/.local/bin/xray` (with SHA-256 verification).
- **Linux:** bundles `libwgpu_native.so` under `~/.local/share/xray/lib` and adds a desktop launcher at `~/.local/share/applications/xray.desktop`.
- **macOS:** creates a Spotlight/Finder-launchable `~/Applications/xray.app` bundle.
- **Uninstall:** `curl -fsSL https://raw.githubusercontent.com/Ngineer101/xray/main/install.sh | sh -s -- --uninstall`

## Features

- **Live Resource Overview:** CPU (overall, user/sys split, 1m load, sparkline), Memory & Swap (used, cached, available, stacked meter, sparkline), Disk (volume usage + live Read/Write throughput), and Network (live ↓ Rx / ↑ Tx throughput & totals).
- **Hardware & Sensors:** Per-core CPU utilization grid, all mounted storage volumes, all network interfaces, GPUs (Linux DRM/AMD/Intel + optional NVML; macOS IOKit `IOAccelerator`), Battery status/power draw, and Thermal sensors (`hwmon`/thermal zones on Linux; `AppleSmartBattery` on macOS).
- **Process & Task Manager:**
  - **Grouped & Flat Views:** Groups multi-process apps (e.g. browsers, IDEs) with summed RAM & CPU and inline expand/collapse to inspect individual PIDs.
  - **Search, Sort & High-RAM Filter:** Filter by name, PID, or user; sort by RAM (default), CPU, Name, or PID; one-click **High RAM** filter.
  - **Direct Task Killing:** Select any process or app group to kill it immediately (`SIGKILL`) with a confirmation modal, PID-1/self protection, and clear status/permission feedback.
- **Minimalist Dark UI:** Monochrome obsidian surfaces with a muted ice-blue accent, thin-stroke native vector outline icons, tabular digits, antialiased canvas sparklines, and calm 5-second automatic refresh.

## Build from Source

### Prerequisites
- **Blood `0.0.28`** (`curl -fsSL https://blood-lang.org/install.sh | sh`)
- **macOS 15+ (Apple Silicon):** Xcode Command Line Tools (uses native AppKit, Metal, CoreText, IOKit — no extra libraries needed).
- **Linux (`x86_64` / `arm64`):** Clang 19+, Wayland/XCB, FreeType, HarfBuzz, Fontconfig, and `wgpu-native` v29 (`webgpu.h` / `libwgpu_native.so`).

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

## Cutting a Release

Pushing a version tag automatically builds macOS (`arm64`) and Linux (`x86_64`, `arm64`) release archives, generates `SHA256SUMS.txt`, and publishes a GitHub Release:

```sh
git tag v0.1.0 && git push --tags
```
