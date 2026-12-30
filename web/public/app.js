(() => {
  const INSTALL_CMD = "curl -fsSL https://xray.minimalizt.dev/install.sh | sh";

  // 1. Copy install CTA
  const copyBtn = document.getElementById("copy-btn");
  const copyLabel = document.getElementById("copy-label");
  copyBtn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(INSTALL_CMD);
      copyLabel.textContent = "Copied";
      setTimeout(() => (copyLabel.textContent = "Copy"), 1800);
    } catch (_) {
      const range = document.createRange();
      range.selectNodeContents(document.getElementById("install-cmd"));
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
    }
  });

  // 2. OS platform switcher + inline install.sh inspector
  const osNote = document.getElementById("os-note");
  const osNotes = {
    macos: 'Apple Silicon · installs <code>~/.local/bin/xray</code> + <code>~/Applications/xray.app</code>',
    linux: 'x86_64 &amp; arm64 · installs <code>~/.local/bin/xray</code> + <code>xray.desktop</code> + bundled <code>wgpu-native</code>',
  };
  document.querySelectorAll(".os-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".os-btn").forEach((b) => b.setAttribute("aria-pressed", "false"));
      btn.setAttribute("aria-pressed", "true");
      osNote.innerHTML = osNotes[btn.dataset.os];
    });
  });

  const inspectBtn = document.getElementById("inspect-btn");
  const drawer = document.getElementById("script-drawer");
  const scriptCode = document.getElementById("script-code");
  let scriptLoaded = false;
  inspectBtn.addEventListener("click", async () => {
    const opening = !drawer.classList.contains("open");
    drawer.classList.toggle("open", opening);
    drawer.setAttribute("aria-hidden", String(!opening));
    inspectBtn.textContent = opening ? "Hide install.sh" : "Inspect install.sh";
    if (opening && !scriptLoaded) {
      try {
        const r = await fetch("/install.sh");
        scriptCode.textContent = await r.text();
        scriptLoaded = true;
      } catch (_) {
        scriptCode.textContent = "# Could not load /install.sh preview; open Raw link above.";
      }
    }
  });

  // 3. Bento card subtle cursor light
  document.querySelectorAll(".bento-card").forEach((card) => {
    card.addEventListener("mousemove", (e) => {
      const rect = card.getBoundingClientRect();
      card.style.setProperty("--mx", `${e.clientX - rect.left}px`);
      card.style.setProperty("--my", `${e.clientY - rect.top}px`);
    });
  });

  // 4. Scroll reveal
  const io = new IntersectionObserver(
    (entries) => {
      entries.forEach((en) => {
        if (en.isIntersecting) {
          en.target.classList.add("in");
          io.unobserve(en.target);
        }
      });
    },
    { threshold: 0.12 }
  );
  document.querySelectorAll(".reveal").forEach((el) => io.observe(el));

  // =========================================================================
  // 5. LIVE INTERACTIVE XRAY PREVIEW
  // =========================================================================
  const TOTAL_MEM_MB = 32768;
  const BASE_SYSTEM_MB = 7200;

  const INITIAL_PROCS = () => [
    { pid: 4701, name: "chrome", user: "dev", cpu: 3.7, rssMb: 1480, cmd: "/usr/lib/chromium/chrome --browser" },
    { pid: 4821, name: "chrome", user: "dev", cpu: 7.4, rssMb: 1440, cmd: "/usr/lib/chromium/chrome --type=renderer" },
    { pid: 4712, name: "chrome", user: "dev", cpu: 3.1, rssMb: 920, cmd: "/usr/lib/chromium/chrome --type=gpu-process" },
    { pid: 6120, name: "rust-analyzer", user: "dev", cpu: 18.2, rssMb: 1420, cmd: "rust-analyzer --stdio" },
    { pid: 6124, name: "rust-analyzer", user: "dev", cpu: 4.2, rssMb: 510, cmd: "rust-analyzer-proc-macro-srv" },
    { pid: 3910, name: "code", user: "dev", cpu: 2.9, rssMb: 780, cmd: "/usr/share/code/code --ozone-platform=wayland" },
    { pid: 3942, name: "code", user: "dev", cpu: 1.2, rssMb: 440, cmd: "/usr/share/code/code --type=extensionHost" },
    { pid: 982, name: "dockerd", user: "root", cpu: 1.8, rssMb: 210, cmd: "/usr/bin/dockerd -H fd://" },
    { pid: 1284, name: "postgres", user: "postgres", cpu: 0.6, rssMb: 186, cmd: "/usr/bin/postgres -D /var/lib/postgres/data" },
    { pid: 3102, name: "zsh", user: "dev", cpu: 0.1, rssMb: 18, cmd: "-zsh" },
  ];

  const state = {
    procs: INITIAL_PROCS(),
    tab: "overview",
    grouped: true,
    highRamOnly: false,
    sortKey: "mem",
    sortDesc: true,
    query: "",
    expanded: new Set(["chrome"]),
    selectedKey: "g:chrome",
    pendingKill: null,
    killedAny: false,
    cpuHist: [18, 21, 20, 27, 24, 31, 29, 36, 26, 23, 29, 25, 24.8],
    memHist: [41, 42, 42.2, 43.1, 44, 44.3, 44.9, 45.1, 45.8, 45.2, 45.6, 45.5, 45.6],
    diskHist: [4, 6, 9, 6, 22, 34, 16, 7, 12, 23, 18, 10, 18.4],
    netRxHist: [1.1, 1.5, 3.2, 5.1, 4.7, 2.9, 3.6, 5.8, 4.5, 2.4, 3.8, 4.9, 4.2],
    netTxHist: [0.3, 0.4, 0.7, 1.1, 0.9, 0.5, 0.8, 1.2, 0.7, 0.5, 0.9, 0.8, 0.62],
    cores: [42.1, 18.4, 78.6, 12.0, 31.5, 9.2, 24.0, 14.8],
  };

  const fmtMb = (mb) => (mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${mb.toFixed(0)} MB`);
  const isHighRam = (mb) => mb >= 256 || (mb / TOTAL_MEM_MB) * 100 >= 5.0;

  function renderSparkline(svgEl, values, maxVal, id, secondary) {
    const w = 240, h = 36, pad = 3, usable = h - pad * 2;
    const pts = (arr) =>
      arr.map((v, i) => {
        const x = (i / Math.max(1, arr.length - 1)) * w;
        const t = Math.max(0, Math.min(1, v / Math.max(0.001, maxVal)));
        const y = pad + usable * (1 - t);
        return [x.toFixed(1), y.toFixed(1)];
      });
    const p1 = pts(values);
    const poly1 = p1.map((p) => p.join(",")).join(" ");
    const area1 = `M0,${h - 1} L${p1.map((p) => p.join(",")).join(" L")} L${w},${h - 1} Z`;
    let secHtml = "";
    if (secondary) {
      const p2 = pts(secondary);
      secHtml = `<polyline points="${p2.map((p) => p.join(",")).join(" ")}" fill="none" stroke="#626A7A" stroke-width="1.25" stroke-linejoin="round"/>`;
    }
    svgEl.innerHTML = `
      <defs><linearGradient id="sg-${id}" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#D8DEE9" stop-opacity="0.18"/>
        <stop offset="100%" stop-color="#D8DEE9" stop-opacity="0.01"/>
      </linearGradient></defs>
      <line x1="0" y1="${h / 2}" x2="${w}" y2="${h / 2}" stroke="#22252E" stroke-width="1" stroke-opacity="0.7"/>
      <line x1="0" y1="${h - 0.5}" x2="${w}" y2="${h - 0.5}" stroke="#22252E" stroke-width="1" stroke-opacity="0.7"/>
      <path d="${area1}" fill="url(#sg-${id})"/>
      ${secHtml}
      <polyline points="${poly1}" fill="none" stroke="#D8DEE9" stroke-width="1.6" stroke-linejoin="round"/>
    `;
  }

  function buildRows() {
    const q = state.query.trim().toLowerCase();
    const filtered = state.procs.filter(
      (p) => !q || p.name.toLowerCase().includes(q) || p.user.toLowerCase().includes(q) || p.cmd.toLowerCase().includes(q) || String(p.pid).includes(q)
    );
    const sortRows = (rows) =>
      rows.sort((a, b) => {
        let d = 0;
        if (state.sortKey === "mem") d = a.rssMb - b.rssMb;
        else if (state.sortKey === "cpu") d = a.cpu - b.cpu;
        else d = a.name.localeCompare(b.name);
        return state.sortDesc ? -d : d;
      });

    if (!state.grouped) {
      let rows = filtered
        .map((p) => ({
          key: `p:${p.pid}`,
          group: p.name,
          name: p.name,
          sub: p.cmd,
          pidLabel: String(p.pid),
          user: p.user,
          cpu: p.cpu,
          rssMb: p.rssMb,
          hi: isHighRam(p.rssMb),
          isGroup: false,
          isChild: false,
          expanded: false,
          pids: [p.pid],
        }))
        .filter((r) => !state.highRamOnly || r.hi);
      return sortRows(rows);
    }

    const map = new Map();
    for (const p of filtered) {
      if (!map.has(p.name)) map.set(p.name, []);
      map.get(p.name).push(p);
    }
    const top = [];
    for (const [name, list] of map.entries()) {
      const rssMb = list.reduce((a, b) => a + b.rssMb, 0);
      const cpu = list.reduce((a, b) => a + b.cpu, 0);
      const hi = isHighRam(rssMb);
      if (state.highRamOnly && !hi) continue;
      const isMulti = list.length > 1;
      top.push({
        key: isMulti ? `g:${name}` : `p:${list[0].pid}`,
        group: name,
        name,
        sub: isMulti ? `${list.length} instances · lead PID ${list[0].pid}` : list[0].cmd,
        pidLabel: isMulti ? `${list.length} procs` : String(list[0].pid),
        user: list[0].user,
        cpu,
        rssMb,
        hi,
        isGroup: isMulti,
        isChild: false,
        expanded: isMulti && state.expanded.has(name),
        pids: list.map((x) => x.pid),
        children: list,
      });
    }
    sortRows(top);
    const out = [];
    for (const row of top) {
      out.push(row);
      if (row.expanded) {
        const kids = [...row.children].sort((a, b) => b.rssMb - a.rssMb);
        for (const c of kids) {
          out.push({
            key: `p:${c.pid}`,
            group: row.group,
            name: c.name,
            sub: c.cmd,
            pidLabel: String(c.pid),
            user: c.user,
            cpu: c.cpu,
            rssMb: c.rssMb,
            hi: isHighRam(c.rssMb),
            isGroup: false,
            isChild: true,
            expanded: false,
            pids: [c.pid],
          });
        }
      }
    }
    return out;
  }

  function renderDemo() {
    const usedMb = BASE_SYSTEM_MB + state.procs.reduce((a, b) => a + b.rssMb, 0);
    const memPct = Math.min(99, (usedMb / TOTAL_MEM_MB) * 100);
    const cpuNow = state.cpuHist[state.cpuHist.length - 1];
    const diskNow = state.diskHist[state.diskHist.length - 1];
    const rxNow = state.netRxHist[state.netRxHist.length - 1];
    const txNow = state.netTxHist[state.netTxHist.length - 1];
    const load1 = (0.7 + cpuNow / 34).toFixed(2);

    document.getElementById("demo-host-meta").textContent = `workstation · Linux · up 4d 12h · load ${load1}`;
    document.getElementById("m-cpu-val").textContent = `${cpuNow.toFixed(1)}%`;
    document.getElementById("m-cpu-split").textContent = `usr ${Math.round(cpuNow * 0.72)}% · sys ${Math.round(cpuNow * 0.24)}%`;
    document.getElementById("bar-cpu").style.width = `${cpuNow.toFixed(1)}%`;
    document.getElementById("m-cpu-load").textContent = `Load ${load1}`;
    document.getElementById("hw-load").textContent = `Load ${load1}`;

    document.getElementById("m-mem-val").textContent = fmtMb(usedMb);
    document.getElementById("m-mem-pct").textContent = `${memPct.toFixed(1)}%`;
    document.getElementById("bar-mem").style.width = `${memPct.toFixed(1)}%`;

    document.getElementById("m-disk-val").textContent = `${diskNow.toFixed(1)} MB/s`;
    document.getElementById("m-disk-rw").textContent = `R ${Math.round(diskNow * 0.76)}M · W ${Math.round(diskNow * 0.24)}M`;

    document.getElementById("m-net-val").textContent = `↓ ${rxNow.toFixed(1)} MB/s`;
    document.getElementById("m-net-tx").textContent = `↑ ${Math.round(txNow * 1000)}K/s`;

    renderSparkline(document.getElementById("spark-cpu"), state.cpuHist, 100, "cpu");
    renderSparkline(document.getElementById("spark-mem"), state.memHist, 100, "mem");
    renderSparkline(document.getElementById("spark-disk"), state.diskHist, Math.max(40, ...state.diskHist), "disk");
    renderSparkline(document.getElementById("spark-net"), state.netRxHist, Math.max(6, ...state.netRxHist), "net", state.netTxHist);

    // Hardware cores
    const coresEl = document.getElementById("hw-cores");
    coresEl.innerHTML = state.cores
      .map((c, i) => {
        const busy = c >= 70;
        return `<div class="hw-cell tnum">
          <div style="display:flex;justify-content:space-between;font-size:11.5px;"><span style="color:var(--ink-muted);">Core ${i}</span><span style="font-weight:${busy ? 600 : 500};color:${busy ? "var(--accent-ice)" : "var(--ink-primary)"};">${c.toFixed(1)}%</span></div>
          <div class="m-track"><div class="m-fill ${busy ? "ice" : ""}" style="width:${c.toFixed(0)}%"></div></div>
        </div>`;
      })
      .join("");

    // High RAM count
    const hiCount = new Set(state.procs.filter((p) => isHighRam(p.rssMb)).map((p) => p.name)).size;
    const hiBtn = document.getElementById("btn-hiram");
    hiBtn.textContent = hiCount > 0 ? `High RAM (${hiCount})` : "High RAM";
    hiBtn.classList.toggle("active", state.highRamOnly);
    document.getElementById("btn-grouped").textContent = state.grouped ? "Grouped" : "Flat";
    document.getElementById("btn-grouped").classList.toggle("active", state.grouped);

    const rows = buildRows();
    if (state.selectedKey && !rows.some((r) => r.key === state.selectedKey)) {
      state.selectedKey = null;
    }
    document.getElementById("proc-count").textContent = `${rows.length} shown · ${276 + state.procs.length} total`;
    document.getElementById("reset-demo-btn").classList.toggle("visible", state.killedAny);

    const rowsEl = document.getElementById("demo-rows");
    if (rows.length === 0) {
      rowsEl.innerHTML = `<div style="padding:36px;text-align:center;color:var(--ink-muted);font-size:12px;">No matching processes</div>`;
    } else {
      rowsEl.innerHTML = rows
        .map((r) => {
          const sel = state.selectedKey === r.key;
          const memPctRow = (r.rssMb / TOTAL_MEM_MB) * 100;
          const barW = Math.min(100, memPctRow * 3.8);
          const chev = r.isGroup
            ? `<button class="p-exp" type="button" data-exp="${r.group}" aria-label="Toggle group"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">${r.expanded ? '<polyline points="6 9 12 15 18 9"/>' : '<polyline points="9 18 15 12 9 6"/>'}</svg></button>`
            : r.isChild ? "" : `<span style="width:18px;flex-shrink:0"></span>`;
          const alertIco = r.hi
            ? `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#E56B7A" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`
            : `<span style="width:13px;flex-shrink:0"></span>`;
          return `<div class="p-row ${r.isChild ? "child" : ""} ${sel ? "selected" : ""}" data-row="${r.key}">
            <div class="p-name-col">${chev}${alertIco}<div class="p-name-stack"><span class="p-name">${r.name}</span><span class="p-sub">${r.sub}</span></div></div>
            <span class="p-cell r tnum hide-sm">${r.pidLabel}</span>
            <span class="p-cell dim hide-sm">${r.user}</span>
            <span class="p-cell r tnum ${r.cpu >= 18 ? "cpu-hi" : ""}">${r.cpu.toFixed(1)}%</span>
            <div class="p-ram-col tnum"><span class="p-ram-val ${r.hi ? "hi" : ""}">${fmtMb(r.rssMb)} · ${memPctRow.toFixed(1)}%</span><div class="p-ram-bar"><div class="${r.hi ? "hi" : ""}" style="width:${barW.toFixed(1)}%"></div></div></div>
          </div>`;
        })
        .join("");
    }

    // Bind row & expand clicks
    rowsEl.querySelectorAll(".p-exp").forEach((b) => {
      b.addEventListener("click", (e) => {
        e.stopPropagation();
        const g = b.dataset.exp;
        if (state.expanded.has(g)) state.expanded.delete(g);
        else state.expanded.add(g);
        renderDemo();
      });
    });
    rowsEl.querySelectorAll(".p-row").forEach((el) => {
      el.addEventListener("click", () => {
        const k = el.dataset.row;
        state.selectedKey = state.selectedKey === k ? null : k;
        renderDemo();
      });
    });

    // Dock
    const dockEl = document.getElementById("demo-dock");
    const selRow = rows.find((r) => r.key === state.selectedKey);
    if (selRow) {
      const info = selRow.pids.length > 1
        ? `${selRow.name} · ${selRow.pids.length} processes · ${fmtMb(selRow.rssMb)} RAM`
        : `${selRow.name} (PID ${selRow.pids[0]}) · ${fmtMb(selRow.rssMb)} RAM · user ${selRow.user}`;
      dockEl.innerHTML = `<span class="tnum" style="font-weight:500;color:var(--ink-primary);">${info}</span>
        <div style="display:flex;align-items:center;gap:8px;">
          <button class="dock-kill-btn" id="dock-kill" type="button">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>
            <span>Kill</span>
          </button>
          <button class="app-pill" id="dock-clear" type="button">Clear</button>
        </div>`;
      document.getElementById("dock-clear").addEventListener("click", () => {
        state.selectedKey = null;
        renderDemo();
      });
      document.getElementById("dock-kill").addEventListener("click", () => {
        state.pendingKill = selRow;
        openModal(selRow);
      });
    } else {
      dockEl.innerHTML = `<span style="color:var(--ink-muted);">Select a process or app group to kill · Esc clears selection</span>
        <span style="color:var(--ink-muted);">Refresh: 5s</span>`;
    }
  }

  function openModal(row) {
    document.getElementById("modal-title").textContent = `Kill ${row.name}?`;
    document.getElementById("modal-target").textContent =
      row.pids.length > 1
        ? `Target: ${row.pids.length} processes · Combined Memory: ~${fmtMb(row.rssMb)}`
        : `Target: PID ${row.pids[0]} · Memory: ~${fmtMb(row.rssMb)}`;
    document.getElementById("modal-pids").textContent = `PIDs: ${row.pids.join(", ")} · User: ${row.user}`;
    const scrim = document.getElementById("demo-scrim");
    scrim.classList.add("open");
    scrim.setAttribute("aria-hidden", "false");
  }

  function closeModal() {
    state.pendingKill = null;
    const scrim = document.getElementById("demo-scrim");
    scrim.classList.remove("open");
    scrim.setAttribute("aria-hidden", "true");
  }

  function showToast(msg) {
    document.getElementById("demo-toast-msg").textContent = msg;
    document.getElementById("demo-toast").classList.add("show");
  }

  document.getElementById("modal-cancel").addEventListener("click", closeModal);
  document.getElementById("demo-scrim").addEventListener("click", (e) => {
    if (e.target.id === "demo-scrim") closeModal();
  });
  document.getElementById("demo-toast-close").addEventListener("click", () => {
    document.getElementById("demo-toast").classList.remove("show");
  });

  document.getElementById("modal-confirm").addEventListener("click", () => {
    const pk = state.pendingKill;
    if (!pk) return;
    const killSet = new Set(pk.pids);
    state.procs = state.procs.filter((p) => !killSet.has(p.pid));
    state.killedAny = true;
    state.selectedKey = null;
    const usedMb = BASE_SYSTEM_MB + state.procs.reduce((a, b) => a + b.rssMb, 0);
    state.memHist = [...state.memHist.slice(1), (usedMb / TOTAL_MEM_MB) * 100];
    const noun = pk.pids.length === 1 ? "process" : "processes";
    closeModal();
    showToast(`Killed ${pk.name} (${pk.pids.length} ${noun}, ~${fmtMb(pk.rssMb)} freed)`);
    renderDemo();
  });

  document.getElementById("reset-demo-btn").addEventListener("click", () => {
    state.procs = INITIAL_PROCS();
    state.killedAny = false;
    state.expanded = new Set(["chrome"]);
    state.selectedKey = "g:chrome";
    const usedMb = BASE_SYSTEM_MB + state.procs.reduce((a, b) => a + b.rssMb, 0);
    state.memHist = [...state.memHist.slice(1), (usedMb / TOTAL_MEM_MB) * 100];
    document.getElementById("demo-toast").classList.remove("show");
    renderDemo();
  });

  // Tabs & toolbar bindings
  const setTab = (tab) => {
    state.tab = tab;
    document.getElementById("tab-overview").classList.toggle("active", tab === "overview");
    document.getElementById("tab-hardware").classList.toggle("active", tab === "hardware");
    document.getElementById("view-overview").classList.toggle("hidden", tab !== "overview");
    document.getElementById("view-hardware").classList.toggle("active", tab === "hardware");
  };
  document.getElementById("tab-overview").addEventListener("click", () => setTab("overview"));
  document.getElementById("tab-hardware").addEventListener("click", () => setTab("hardware"));
  document.getElementById("btn-all-sensors").addEventListener("click", () => setTab("hardware"));

  document.getElementById("btn-grouped").addEventListener("click", () => {
    state.grouped = !state.grouped;
    renderDemo();
  });
  document.getElementById("btn-hiram").addEventListener("click", () => {
    state.highRamOnly = !state.highRamOnly;
    renderDemo();
  });
  document.getElementById("demo-search").addEventListener("input", (e) => {
    state.query = e.target.value;
    renderDemo();
  });
  document.querySelectorAll("[data-sort]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const k = btn.dataset.sort;
      if (state.sortKey === k) state.sortDesc = !state.sortDesc;
      else {
        state.sortKey = k;
        state.sortDesc = k !== "name";
      }
      document.querySelectorAll("[data-sort]").forEach((b) => {
        const bk = b.dataset.sort;
        const base = bk === "mem" ? "RAM" : bk === "cpu" ? "CPU" : "Name";
        const active = bk === state.sortKey;
        b.classList.toggle("active", active);
        b.textContent = active ? `${base} ${state.sortDesc ? "↓" : "↑"}` : base;
      });
      renderDemo();
    });
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (state.pendingKill) closeModal();
      else if (state.selectedKey) {
        state.selectedKey = null;
        renderDemo();
      }
    }
  });

  // Gentle live telemetry tick every 2.2s
  const jitter = (v, spread, lo, hi) => Math.max(lo, Math.min(hi, v + (Math.random() - 0.5) * spread));
  let gpuVal = 34;
  let thermVal = 61.5;
  setInterval(() => {
    const procCpu = state.procs.reduce((a, b) => a + b.cpu, 0) * 0.45;
    const nextCpu = jitter(Math.max(6, procCpu), 5.5, 4, 92);
    const usedMb = BASE_SYSTEM_MB + state.procs.reduce((a, b) => a + b.rssMb, 0);
    const nextMem = (usedMb / TOTAL_MEM_MB) * 100;
    state.cpuHist = [...state.cpuHist.slice(1), nextCpu];
    state.memHist = [...state.memHist.slice(1), nextMem];
    state.diskHist = [...state.diskHist.slice(1), jitter(state.diskHist[state.diskHist.length - 1], 10, 1.2, 46)];
    state.netRxHist = [...state.netRxHist.slice(1), jitter(state.netRxHist[state.netRxHist.length - 1], 1.8, 0.3, 8.5)];
    state.netTxHist = [...state.netTxHist.slice(1), jitter(state.netTxHist[state.netTxHist.length - 1], 0.4, 0.08, 1.8)];
    state.cores = state.cores.map((c) => jitter(c, 8, 4, 94));
    gpuVal = jitter(gpuVal, 5, 14, 68);
    thermVal = jitter(thermVal, 1.4, 52, 74);
    document.getElementById("s-gpu").textContent = `${Math.round(gpuVal)}%`;
    document.getElementById("s-therm").textContent = `${thermVal.toFixed(1)}°C`;
    if (!state.pendingKill) renderDemo();
  }, 2200);

  renderDemo();
})();
