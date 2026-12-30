<p align="center">
  <img src="assets/xray.svg" width="88" height="88" alt="xray logo" />
</p>

<h1 align="center">xray</h1>

<p align="center">
  <strong>See every resource. Kill what's eating RAM.</strong><br />
  A calm, minimalist desktop resource monitor for macOS and Linux, written in <a href="https://github.com/anomalyco/blood">Blood</a>.
</p>

<p align="center">
  <a href="https://xray.minimalizt.dev">Website &amp; Live Preview</a> ·
  <a href="#install">Install</a> ·
  <a href="#how-to-use">How-To</a> ·
  <a href="https://github.com/Ngineer101/xray/releases">Releases</a>
</p>

<p align="center">
  <img src="assets/screenshots/overview.png" alt="xray Overview dashboard" width="100%" />
</p>

---

## Why xray

Most system monitors either drown you in noisy charts or wrap an entire web browser just to show how much memory your browser is using.

**xray** is a tiny native desktop app for macOS and Linux designed to stay quiet in the background until something spikes — then give you immediate clarity and control.

- **Every resource in one place:** Track CPU (total & per-core), memory & swap, mounted drives & live read/write throughput, network activity, GPU & VRAM, battery health, and thermal sensors.
- **See what an app actually uses:** Multi-process apps (Chrome, VS Code, language servers) group into one expandable row with combined RAM & CPU so you see the true total — and can inspect individual helpers or stop the whole app at once.
- **Stop runaway apps safely:** Filter down to **High RAM** consumers, select a task or entire app group, review the memory to reclaim, and force-quit (`SIGKILL`) behind a confirmation modal — with built-in protection for critical OS processes and `xray` itself.
- **Stays out of your way:** Native binary (~1.1 MB release archive) that refreshes calmly every 5 seconds with flat memory usage and zero background bloat.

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
