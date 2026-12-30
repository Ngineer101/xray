<p align="center">
  <img src="assets/xray.svg" width="88" height="88" alt="xray logo" />
</p>

<h1 align="center">xray</h1>

<p align="center">
  <strong>See every resource. Kill what's eating RAM.</strong><br />
  A calm, minimalist dark native system monitor for macOS and Linux, written in <a href="https://github.com/anomalyco/blood">Blood</a>.
</p>

<p align="center">
  <a href="https://xray.minimalizt.dev">Website</a> ·
  <a href="#install">Install</a> ·
  <a href="#how-to-use">How-To</a> ·
  <a href="https://github.com/Ngineer101/xray/releases">Releases</a>
</p>

<p align="center">
  <img src="assets/screenshots/overview.png" alt="xray Overview dashboard" width="100%" />
</p>

---

## Why xray

Most system monitors either drown you in noisy neon charts or ship an entire Chromium runtime just to show how much memory Chrome is using.

**xray** is a single native binary — Metal & AppKit on macOS, Wayland/X11 & Vulkan on Linux — designed to stay quiet in the background until something spikes, then give you immediate clarity and control.

- **Every accessible resource:** Total & per-core CPU, memory & swap, mounted disk capacity & live R/W throughput, network Rx/Tx rates, GPUs & VRAM (Linux DRM/NVML; macOS IOKit), battery charge/wattage, and thermal sensors.
- **Grouped app explorer:** Multi-process apps (Chrome, VS Code, language servers) aggregate into one expandable row with combined RAM & CPU so you see the true cost of an app at a glance.
- **Direct `SIGKILL`, zero friction:** Click **High RAM** to isolate memory hogs, select a process or entire app group, review the PIDs & RAM to reclaim, and kill it cleanly behind a confirmation modal (with PID `<= 1` and self-PID protection).
- **Direct OS probes:** Reads `/proc`, `/sys`, Mach, `libproc`, and IOKit directly in C with zero subprocess spawns (~1–3 ms per sample) on a calm 5-second cadence with flat memory usage.

<details>
<summary><strong>More screenshots (Hardware sensors &amp; Kill confirmation)</strong></summary>
<br />
<p>
  <img src="assets/screenshots/hardware.png" alt="xray Hardware and sensors view" width="100%" />
</p>
<p>
  <img src="assets/screenshots/kill.png" alt="xray SIGKILL confirmation modal" width="100%" />
</p>
</details>

---

## Install

Works on **macOS (Apple Silicon)** and **Linux (`x86_64` & `arm64`)**:

```sh
curl -fsSL https://xray.minimalizt.dev/install.sh | sh
```

*(Or directly from GitHub: `curl -fsSL https://raw.githubusercontent.com/Ngineer101/xray/main/install.sh | sh`)*

What the installer does:
- Downloads the latest release for your OS & CPU and verifies its **SHA-256** checksum.
- Installs `xray` into `~/.local/bin/xray`.
- **macOS:** Creates a Spotlight & Finder-ready `~/Applications/xray.app` bundle with the Pulse Line `.icns` icon.
- **Linux:** Bundles `libwgpu_native.so` under `~/.local/share/xray/lib` and installs `~/.local/share/applications/xray.desktop` + `hicolor` SVG/PNG icons so `xray` appears in your desktop launcher.

---

## How to Use

1. **Launch:** Run `xray` from your terminal, Spotlight (`xray.app` on macOS), or your Linux app launcher.
2. **Monitor:** Stay on **Overview** for live CPU, Memory, Disk, Network, and top hardware sensors — or switch to **Hardware** for per-core CPU bars, all mounted volumes, all network interfaces, GPU/VRAM, battery, and every thermal sensor.
3. **Find & kill RAM hogs:**
   - Use **Grouped** (default) to see combined RAM per app, or **Flat** for individual PIDs. Click the chevron (`▸`) on a grouped app to inspect its child processes.
   - Click **High RAM** to filter down to heavy memory consumers, or type in the search box to filter by name, PID, or user.
   - Click any row and press **Kill** (`SIGKILL`) to confirm and reclaim memory (`Esc` clears selection or cancels).
4. **Upgrade or uninstall:**
   - Re-run the install command anytime to upgrade to the latest release.
   - Uninstall cleanly:
     ```sh
     curl -fsSL https://xray.minimalizt.dev/install.sh | sh -s -- --uninstall
     ```

---

## Build from Source

### Prerequisites
- **Blood `0.0.28`** (`curl -fsSL https://blood-lang.org/install.sh | sh`)
- **macOS 15+ (Apple Silicon):** Xcode Command Line Tools (AppKit, Metal, CoreText, IOKit — no extra libraries).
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

### Website (`web/`)

The landing page at **[xray.minimalizt.dev](https://xray.minimalizt.dev)** lives under [`web/`](web/) as a Cloudflare Worker with static assets:

```sh
cd web && npx wrangler deploy
```

### Cutting a Release

Pushing a version tag builds `macos-arm64`, `linux-x86_64`, and `linux-arm64` archives with icons and `SHA256SUMS.txt`, and publishes a GitHub Release automatically:

```sh
git tag v0.1.2 && git push --tags
```
