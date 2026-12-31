<p align="center">
  <img src="assets/xray.svg" width="88" height="88" alt="xray logo" />
</p>

<h1 align="center">xray</h1>

<p align="center">
  <strong>See every resource. Know what's wrong. Kill what's eating RAM.</strong><br />
  A calm desktop resource monitor for macOS and Linux that tells you what it noticed, written in <a href="https://github.com/anomalyco/blood">Blood</a>.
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

- **It tells you what's wrong, in words:** A findings bar reads the numbers for you — *"Memory is under pressure: chrome holds 9.2 GB"*, *"/home will be full in about 40m"*, *"node keeps growing"*, *"3 ports accept connections from other machines"* — and takes you to the app responsible. When nothing is wrong it says **All clear** and stays out of sight.
- **Every resource in one place:** CPU (total, per-core, clock speed, P/E cores), memory & swap, mounted volumes & physical drives, network links, GPU & VRAM, battery, fans, power draw, and thermal sensors.
- **Answers the usual questions:** *Who is hammering the disk?* (per-app disk I/O column) · *What is on port 3000?* (type `:3000`) · *Is it leaking?* (steady-growth detection) · *Why did my app vanish?* (out-of-memory kill counter) · *Is my battery worn?* (health, cycles, real capacity) · *Is the machine actually struggling?* (time spent waiting for CPU, memory and disk — not just usage).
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
2. **Monitor:** Stay on **Overview** for live CPU, Memory, Disk, Network, and top hardware sensors. The chip in the header reads **All clear** or counts the findings; each finding has a **Show in list** or **Details** button and can be dismissed with `×` (click the chip to bring dismissed ones back).
3. **Dig in on Hardware:**
   - **Processor:** per-core load and clock speed, core layout, power mode, load averages, and how much of the last 10 seconds work spent *waiting* for CPU, memory, or disk (Linux).
   - **Memory:** what used memory is made of (apps, shared, kernel, compressed, cache), swap activity, compression ratio, and out-of-memory kills.
   - **Storage:** every volume with a fill forecast when it is filling fast, plus each physical drive's model, temperature, busy time, and response time.
   - **Network:** link speed, Wi-Fi network & signal quality, packet errors, router and DNS.
   - **Power, fans & temperatures:** battery health, cycle count and real capacity, power draw, fan speeds, and each sensor's peak since launch.
   - **This Machine:** model, board, firmware, OS, kernel, desktop, process and thread counts.

   Cards only show what your hardware and OS actually report, so the tab looks a little different on macOS and Linux.
4. **Find & kill RAM hogs:**
   - Use **Grouped** (default) to see combined RAM per app, or **Flat** for individual PIDs. Click the chevron (`▸`) on a grouped app to inspect its child processes.
   - Click **High RAM** to filter down to heavy memory consumers, **Listening** for apps with an open TCP port, or type in the search box to filter by name, PID, user, or `:port`.
   - Click a column title (**CPU**, **Disk I/O**, **Memory**, …) to sort by it; click again to flip the direction.
   - Rows are tagged with their listening ports (amber when reachable from other machines) and `↗` when memory keeps climbing. Selecting a row also shows threads, running time, swapped-out memory, and lifetime disk reads/writes.
   - Click any row and press **Kill** (`SIGKILL`) to confirm and reclaim memory (`Esc` clears selection or cancels).
5. **Upgrade or uninstall:**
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
