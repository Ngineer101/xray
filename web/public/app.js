(() => {
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const $ = (id) => document.getElementById(id);
  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  const jitter = (v, spread, lo, hi) => clamp(v + (Math.random() - 0.5) * spread, lo, hi);

  // =========================================================================
  // 1. Shared animation frame: number tweens + sparkline scroll
  // =========================================================================
  const tweens = new Set();
  let rafId = 0;
  let demoVisible = false;
  let drawSparks = null;

  function frame(now) {
    rafId = 0;
    for (const el of tweens) {
      const t = clamp((now - el._t0) / el._dur, 0, 1);
      const k = el._linear ? t : 1 - Math.pow(1 - t, 3);
      el._v = el._from + (el._to - el._from) * k;
      el.textContent = el._fmt(el._v);
      if (t >= 1) tweens.delete(el);
    }
    if (demoVisible && drawSparks) drawSparks(now);
    if (tweens.size || (demoVisible && !reduceMotion && !document.hidden)) kick();
  }

  function kick() {
    if (!rafId) rafId = requestAnimationFrame(frame);
  }

  // Animate an element's numeric text towards `to`. First call sets it instantly.
  function setNum(el, to, fmt, dur = 500, linear = false) {
    el._fmt = fmt;
    if (reduceMotion || el._v === undefined || dur <= 0) {
      tweens.delete(el);
      el._v = el._to = to;
      el.textContent = fmt(to);
      return;
    }
    if (el._to === to) return;
    el._from = el._v;
    el._to = to;
    el._t0 = performance.now();
    el._dur = dur;
    el._linear = linear;
    tweens.add(el);
    kick();
  }

  // =========================================================================
  // 2. Copy buttons (hero + how-to sheet + bottom CTA)
  // =========================================================================
  document.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const text = btn.dataset.copy;
      const labelEl = btn.querySelector("span") || btn;
      const orig = labelEl.textContent;
      try {
        await navigator.clipboard.writeText(text);
        labelEl.textContent = "Copied";
        setTimeout(() => (labelEl.textContent = orig), 1600);
      } catch (_) {
        const code = btn.parentElement && btn.parentElement.querySelector("code");
        if (code) {
          const range = document.createRange();
          range.selectNodeContents(code);
          const sel = window.getSelection();
          sel.removeAllRanges();
          sel.addRange(range);
        }
      }
    });
  });

  // =========================================================================
  // 3. Bento card cursor light, scroll reveal, count-ups
  // =========================================================================
  document.querySelectorAll(".bento-card").forEach((card) => {
    card.addEventListener("mousemove", (e) => {
      const rect = card.getBoundingClientRect();
      card.style.setProperty("--mx", `${e.clientX - rect.left}px`);
      card.style.setProperty("--my", `${e.clientY - rect.top}px`);
    });
  });

  const countFmt = (el) => {
    const dec = Number(el.dataset.dec || 0);
    return (v) => v.toFixed(dec);
  };
  const vigAfter = $("vig-after-n");
  if (!reduceMotion) {
    document.querySelectorAll("[data-count]").forEach((el) => setNum(el, 0, countFmt(el)));
    setNum(vigAfter, 20.3, (v) => v.toFixed(1));
  }

  const io = new IntersectionObserver(
    (entries) => {
      entries.forEach((en) => {
        if (!en.isIntersecting) return;
        const target = en.target;
        target.classList.add("in");
        io.unobserve(target);
        if (reduceMotion) return;
        const delay = parseFloat(getComputedStyle(target).transitionDelay) * 1000 || 0;
        target.querySelectorAll("[data-count]").forEach((el, i) => {
          setTimeout(() => setNum(el, Number(el.dataset.count), countFmt(el), 1100), delay + 200 + i * 90);
        });
        if (target.contains(vigAfter)) {
          setTimeout(() => setNum(vigAfter, 10.5, (v) => v.toFixed(1), 700), 1300);
        }
      });
    },
    { threshold: 0.12 }
  );
  document.querySelectorAll(".reveal").forEach((el) => io.observe(el));

  // Sensor card: values drift like live readings
  const bCpu = $("b-cpu"), bGpu = $("b-gpu"), bGpuT = $("b-gput");
  const sensorCard = bGpu.closest(".bento-card");
  const round = (v) => String(Math.round(v));
  setNum(bCpu, 25, round);
  setNum(bGpu, 34, round);
  setNum(bGpuT, 54, round);
  if (!reduceMotion) {
    setInterval(() => {
      if (document.hidden || !sensorCard.classList.contains("in")) return;
      setNum(bCpu, jitter(bCpu._to, 14, 8, 62), round, 900);
      setNum(bGpu, jitter(bGpu._to, 10, 14, 68), round, 900);
      setNum(bGpuT, jitter(bGpuT._to, 3, 49, 63), round, 900);
    }, 1800);
  }

  // =========================================================================
  // 4. LIVE INTERACTIVE XRAY PREVIEW
  // =========================================================================
  const TOTAL_MEM_MB = 32768;
  const BASE_SYSTEM_MB = 7200;
  const CACHE_MB = 6350;
  const TICK_MS = 1000;
  const VIS = 22; // sparkline points visible at once (one extra scrolls in)
  const HOT_PCT = 55; // memory pressure threshold that turns the card red
  const LEAK_PID = 4821;
  const LEAK_STEPS_MB = [512, 896, 1152, 1280, 1280, 1024]; // +6 GB total

  const INITIAL_PROCS = () =>
    [
      { pid: 4701, name: "chrome", user: "dev", cpu: 3.7, rssMb: 1480, disk: 2.4, age: "2d 4h" },
      { pid: 4821, name: "chrome", user: "dev", cpu: 7.4, rssMb: 1440, disk: 0, age: "38m" },
      { pid: 4712, name: "chrome", user: "dev", cpu: 3.1, rssMb: 920, disk: 0, age: "2d 4h" },
      { pid: 6120, name: "rust-analyzer", user: "dev", cpu: 18.2, rssMb: 1420, disk: 9.5, age: "3h 12m" },
      { pid: 6124, name: "rust-analyzer", user: "dev", cpu: 4.2, rssMb: 510, disk: 0, age: "3h 12m" },
      { pid: 3910, name: "code", user: "dev", cpu: 2.9, rssMb: 780, disk: 0.9, age: "1d 2h" },
      { pid: 3942, name: "code", user: "dev", cpu: 1.2, rssMb: 440, disk: 0, age: "1d 2h" },
      { pid: 982, name: "dockerd", user: "root", cpu: 1.8, rssMb: 210, disk: 3.8, age: "4d 12h" },
      { pid: 1284, name: "postgres", user: "postgres", cpu: 0.6, rssMb: 186, disk: 1.6, age: "4d 12h", ports: [5432] },
      { pid: 5230, name: "node", user: "dev", cpu: 1.4, rssMb: 164, disk: 0, age: "52m", ports: [3000], exposed: true },
      { pid: 3102, name: "zsh", user: "dev", cpu: 0, rssMb: 18, disk: 0, age: "6h 40m" },
    ].map((p) => ({ ports: [], exposed: false, ...p, cpu0: p.cpu, disk0: p.disk, grewMb: 0, grewSecs: 0 }));

  // Random walk that ends on `end`, so the newest point matches the shown value.
  const walk = (end, spread, lo, hi) => {
    const out = [end];
    while (out.length < VIS + 1) out.unshift(jitter(out[0], spread, lo, hi));
    return out;
  };

  const state = {
    procs: INITIAL_PROCS(),
    tab: "overview",
    grouped: true,
    highRamOnly: false,
    sortKey: "mem",
    sortDesc: true,
    query: "",
    expanded: new Set(["chrome"]),
    findDismissed: false,
    allReadings: false,
    selectedKey: null,
    pendingKill: null,
    killing: false,
    dirty: false,
    leak: null,
    cpuHist: walk(24.8, 7, 12, 40),
    memHist: [],
    diskHist: walk(18.2, 6, 4, 34),
    netRxHist: walk(4.2, 2, 0.3, 8.5),
    netTxHist: walk(0.62, 0.4, 0.08, 1.8),
    cores: [42, 18, 79, 12, 32, 9, 24, 15, 36, 21, 11, 55, 8, 27, 14, 19],
    gpu: 34,
    therm: 61.5,
  };

  const usedMb = () => BASE_SYSTEM_MB + state.procs.reduce((a, b) => a + b.rssMb, 0);
  const memPctNow = () => Math.min(99, (usedMb() / TOTAL_MEM_MB) * 100);
  const last = (arr) => arr[arr.length - 1];
  state.memHist = new Array(VIS + 1).fill(memPctNow());

  const fmtMb = (mb) => (mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${mb.toFixed(0)} MB`);
  const fmtPct = (v) => `${v.toFixed(1)}%`;
  const fmtPctInt = (v) => `${Math.round(v)}%`;
  // Idle rows stay blank, as in the app: a column of zeros is noise.
  const fmtCpu = (v) => (v < 0.05 ? "" : fmtPct(v));
  const fmtRate = (mbps) => (mbps >= 1 ? `${mbps.toFixed(1)} MB/s` : `${Math.round(mbps * 1000)} KB/s`);
  const fmtDisk = (v) => (v < 0.05 ? "" : fmtRate(v));
  const fmtPorts = (ports) => ports.map((p) => `:${p}`).join(" ");
  const isHighRam = (mb) => mb >= 256 || (mb / TOTAL_MEM_MB) * 100 >= 5.0;

  const stage = $("demo-stage");
  const win = $("demo-window");
  const rowsEl = $("demo-rows");
  const dockEl = $("demo-dock");
  const cardMem = $("card-mem");
  const scrim = $("demo-scrim");
  const toast = $("demo-toast");

  // ---- Sparklines: built once, then scrolled by updating attributes ----------
  const SW = 240, SH = 36, SPAD = 3;
  function makeSpark(id, min, max, primary, secondary) {
    const svg = $(`spark-${id}`);
    svg.innerHTML = `
      <defs><linearGradient id="sg-${id}" x1="0" y1="0" x2="0" y2="1">
        <stop class="sp-stop-a" offset="0%"/><stop class="sp-stop-b" offset="100%"/>
      </linearGradient></defs>
      <line class="sp-grid" x1="0" y1="${SH / 2}" x2="${SW}" y2="${SH / 2}"/>
      <line class="sp-grid" x1="0" y1="${SH - 0.5}" x2="${SW}" y2="${SH - 0.5}"/>
      <path class="sp-area" fill="url(#sg-${id})"/>
      ${secondary ? '<polyline class="sp-sec"/>' : ""}
      <polyline class="sp-line"/>`;
    return {
      min,
      max,
      primary,
      secondary,
      area: svg.querySelector(".sp-area"),
      line: svg.querySelector(".sp-line"),
      sec: svg.querySelector(".sp-sec"),
    };
  }

  const sparks = [
    makeSpark("cpu", 0, 100, () => state.cpuHist),
    makeSpark("mem", 28, 72, () => state.memHist), // zoomed axis so pressure changes read clearly
    makeSpark("disk", 0, 40, () => state.diskHist),
    makeSpark("net", 0, 9, () => state.netRxHist, () => state.netTxHist),
  ];

  function sparkPoints(arr, min, max, phase) {
    const pts = [];
    for (let i = 0; i < arr.length; i++) {
      const x = ((i - phase) / (VIS - 1)) * SW;
      const y = SPAD + (SH - SPAD * 2) * (1 - clamp((arr[i] - min) / (max - min), 0, 1));
      pts.push(`${x.toFixed(1)},${y.toFixed(1)}`);
    }
    return pts;
  }

  let tickStart = performance.now();
  drawSparks = (now) => {
    // phase 0→1 slides the series one step left; the next tick appends a point.
    const phase = reduceMotion ? 1 : clamp((now - tickStart) / TICK_MS, 0, 1);
    for (const s of sparks) {
      const pts = sparkPoints(s.primary(), s.min, s.max, phase);
      s.line.setAttribute("points", pts.join(" "));
      const x0 = pts[0].split(",")[0];
      const x1 = pts[pts.length - 1].split(",")[0];
      s.area.setAttribute("d", `M${x0},${SH} L${pts.join(" L")} L${x1},${SH} Z`);
      if (s.sec) s.sec.setAttribute("points", sparkPoints(s.secondary(), s.min, s.max, phase).join(" "));
    }
  };

  // ---- Row model -------------------------------------------------------------
  function buildRows() {
    const q = state.query.trim().toLowerCase();
    // ":3000" asks who owns a port; anything else matches a name or PID.
    const match = (p) =>
      !q ? true
      : q.startsWith(":") ? p.ports.some((n) => String(n).startsWith(q.slice(1)))
      : p.name.toLowerCase().includes(q) || String(p.pid).includes(q);
    const filtered = state.procs.filter(match);
    const sortRows = (rows) =>
      rows.sort((a, b) => {
        let d = 0;
        if (state.sortKey === "mem") d = a.rssMb - b.rssMb;
        else if (state.sortKey === "cpu") d = a.cpu - b.cpu;
        else if (state.sortKey === "disk") d = a.disk - b.disk;
        else if (state.sortKey === "pid") d = a.pids[0] - b.pids[0];
        else d = a.name.localeCompare(b.name);
        return state.sortDesc ? -d : d;
      });
    const leaf = (p, isChild) => ({
      key: `p:${p.pid}`,
      group: p.name,
      name: p.name,
      pidLabel: String(p.pid),
      user: p.user,
      age: p.age,
      cpu: p.cpu,
      disk: p.disk,
      rssMb: p.rssMb,
      ports: p.ports,
      exposed: p.exposed,
      grewMb: p.grewMb,
      grewSecs: p.grewSecs,
      hi: isHighRam(p.rssMb),
      isGroup: false,
      isChild,
      expanded: false,
      pids: [p.pid],
    });

    if (!state.grouped) {
      return sortRows(filtered.map((p) => leaf(p, false)).filter((r) => !state.highRamOnly || r.hi));
    }

    const map = new Map();
    for (const p of filtered) {
      if (!map.has(p.name)) map.set(p.name, []);
      map.get(p.name).push(p);
    }
    const top = [];
    for (const [name, list] of map.entries()) {
      const rssMb = list.reduce((a, b) => a + b.rssMb, 0);
      const hi = isHighRam(rssMb);
      if (state.highRamOnly && !hi) continue;
      if (list.length === 1) {
        top.push(leaf(list[0], false));
        continue;
      }
      const grower = list.find((x) => x.grewMb > 0);
      top.push({
        key: `g:${name}`,
        group: name,
        name,
        pidLabel: `${list.length} procs`,
        user: list[0].user,
        age: list[0].age,
        cpu: list.reduce((a, b) => a + b.cpu, 0),
        disk: list.reduce((a, b) => a + b.disk, 0),
        rssMb,
        ports: list.flatMap((x) => x.ports),
        exposed: list.some((x) => x.exposed),
        grewMb: grower ? grower.grewMb : 0,
        grewSecs: grower ? grower.grewSecs : 0,
        hi,
        isGroup: true,
        isChild: false,
        expanded: state.expanded.has(name),
        pids: list.map((x) => x.pid),
        children: list,
      });
    }
    sortRows(top);
    const out = [];
    for (const row of top) {
      out.push(row);
      if (row.expanded) {
        [...row.children].sort((a, b) => b.rssMb - a.rssMb).forEach((c) => out.push(leaf(c, true)));
      }
    }
    return out;
  }

  // ---- Keyed row DOM (rows persist, so values tween and reorders animate) ----
  const CHEVRON = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><polyline points="9 18 15 12 9 6"/></svg>';
  const rowEls = new Map();
  let currentRows = [];
  let firstRender = true;

  const emptyEl = document.createElement("div");
  emptyEl.className = "proc-empty";
  emptyEl.textContent = "No matching processes";

  function makeRow(key) {
    const el = document.createElement("div");
    el.className = "p-row";
    el.dataset.row = key;
    el.innerHTML = `<div class="p-name-col"><span class="p-lead"></span><span class="p-name"></span><span class="p-note tnum"></span><span class="p-grow">growing</span></div>
      <span class="p-cell r tnum dim hide-sm"></span>
      <span class="p-cell r tnum"></span>
      <span class="p-cell r tnum hide-sm"></span>
      <span class="p-cell r tnum p-ram-val"></span>`;
    const cells = el.querySelectorAll(".p-cell");
    el._p = {
      lead: el.querySelector(".p-lead"),
      name: el.querySelector(".p-name"),
      note: el.querySelector(".p-note"),
      grow: el.querySelector(".p-grow"),
      pid: cells[0],
      cpu: cells[1],
      disk: cells[2],
      ram: cells[3],
    };
    return el;
  }

  function updateRow(el, r, dur, linear) {
    const p = el._p;
    el._pids = r.pids;
    el.classList.toggle("child", r.isChild);
    el.classList.toggle("selected", state.selectedKey === r.key);
    const kind = r.isGroup ? "g" : r.isChild ? "c" : "s";
    if (el._kind !== kind) {
      el._kind = kind;
      p.lead.innerHTML =
        kind === "g" ? `<button class="p-exp" type="button" data-exp="${r.group}" aria-label="Toggle group">${CHEVRON}</button>`
        : kind === "s" ? '<span class="p-lead-sp"></span>'
        : "";
      p.lead.style.display = kind === "c" ? "none" : "contents";
    }
    if (kind === "g") p.lead.firstChild.classList.toggle("open", r.expanded);
    p.name.textContent = r.name;
    p.note.textContent = fmtPorts(r.ports);
    p.note.classList.toggle("warn", r.exposed);
    p.grow.classList.toggle("on", r.grewMb > 0);
    p.pid.textContent = r.pidLabel;
    setNum(p.cpu, r.cpu, fmtCpu, dur, linear);
    p.cpu.classList.toggle("cpu-hi", r.cpu >= 20);
    setNum(p.disk, r.disk, fmtDisk, dur, linear);
    p.disk.classList.toggle("cpu-hi", r.disk >= 8);
    setNum(p.ram, r.rssMb, fmtMb, dur, linear);
    p.ram.classList.toggle("hi", r.hi);
  }

  function renderRows(rows, dur, linear) {
    const before = new Map();
    for (const el of rowsEl.children) before.set(el, el.offsetTop);

    const keep = new Set();
    let prev = null;
    for (const r of rows) {
      let el = rowEls.get(r.key);
      const isNew = !el;
      if (isNew) {
        el = makeRow(r.key);
        rowEls.set(r.key, el);
      }
      keep.add(r.key);
      updateRow(el, r, dur, linear);
      const want = prev ? prev.nextSibling : rowsEl.firstChild;
      if (el !== want) rowsEl.insertBefore(el, want);
      prev = el;
      if (isNew && !firstRender && !reduceMotion) {
        el.animate([{ opacity: 0, transform: "translateY(-6px)" }, { opacity: 1, transform: "none" }], { duration: 260, easing: "ease-out" });
      }
    }
    for (const [key, el] of rowEls) {
      if (!keep.has(key)) {
        rowEls.delete(key);
        el.remove();
      }
    }
    if (rows.length === 0) rowsEl.appendChild(emptyEl);
    else emptyEl.remove();

    // FLIP: rows that moved slide from their old position.
    if (!firstRender && !reduceMotion) {
      for (const el of rowsEl.children) {
        const was = before.get(el);
        if (was === undefined) continue;
        const d = was - el.offsetTop;
        if (d) el.animate([{ transform: `translateY(${d}px)` }, { transform: "none" }], { duration: 340, easing: "cubic-bezier(0.2, 0.8, 0.2, 1)" });
      }
    }
    firstRender = false;
  }

  // ---- Dock (static markup; only text/visibility changes) --------------------
  dockEl.innerHTML = `<span class="dock-info tnum" id="dock-info"><strong id="dock-name"></strong><span id="dock-detail"></span></span>
    <button class="dock-kill-btn" id="dock-kill" type="button">
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>
      <span>Kill</span>
    </button>`;

  // The same line the app shows for a selection: only the parts that say something.
  function selectionDetail(r) {
    const parts = [r.pids.length > 1 ? `${r.pids.length} processes` : `PID ${r.pids[0]}`, r.user, `running ${r.age}`];
    if (r.ports.length) parts.push(`listening on ${fmtPorts(r.ports)}, ${r.exposed ? "open to the network" : "this machine only"}`);
    if (r.grewMb > 0) parts.push(`grew ${fmtMb(r.grewMb)} in ${r.grewSecs}s`);
    return parts.join(" · ");
  }

  function renderDock(selRow) {
    dockEl.classList.toggle("has-sel", !!selRow);
    $("dock-name").textContent = selRow ? selRow.name : "";
    $("dock-detail").textContent = selRow ? selectionDetail(selRow) : "Select a process to stop it";
  }

  // ---- Hardware cores (built once) -------------------------------------------
  const coreEls = state.cores.map(() => {
    const cell = document.createElement("div");
    cell.className = "core-cell tnum";
    cell.innerHTML = '<span></span><div class="m-track"><div class="m-fill"></div></div>';
    $("hw-cores").appendChild(cell);
    return { val: cell.firstChild, fill: cell.querySelector(".m-fill") };
  });

  // ---- Main render -----------------------------------------------------------
  function render(dur = 450, linear = false) {
    const used = usedMb();
    const memPct = memPctNow();
    const cpuNow = last(state.cpuHist);
    const diskNow = last(state.diskHist);
    const rxNow = last(state.netRxHist);
    const txNow = last(state.netTxHist);
    const load1 = (0.7 + cpuNow / 34).toFixed(2);

    $("demo-host-meta").textContent = `workstation · Linux · up 4d 12h · load ${load1}`;
    setNum($("m-cpu-val"), cpuNow, fmtPct, dur, linear);
    $("m-cpu-load").textContent = `Load ${load1}`;
    $("hw-load").textContent = `4.42 GHz · load ${load1}`;

    setNum($("m-mem-val"), used, fmtMb, dur, linear);
    const hot = memPct >= HOT_PCT;
    cardMem.classList.toggle("hot", hot);
    stage.classList.toggle("is-hot", hot);

    // The finding: one sentence, the app responsible, and a way to get to it.
    const byApp = new Map();
    for (const p of state.procs) byApp.set(p.name, (byApp.get(p.name) || 0) + p.rssMb);
    const topApp = [...byApp.entries()].sort((a, b) => b[1] - a[1])[0];
    if (!hot) state.findDismissed = false;
    const showFind = hot && !state.findDismissed && !!topApp;
    $("demo-find").classList.toggle("show", showFind);
    if (showFind) {
      state.findApp = topApp[0];
      $("demo-find-text").textContent = `${topApp[0]} holds ${fmtMb(topApp[1])}.`;
      $("demo-find-show").textContent = `Show ${topApp[0]}`;
    }

    setNum($("m-disk-val"), diskNow, fmtRate, dur, linear);
    setNum($("m-net-val"), rxNow, (v) => `↓ ${fmtRate(v)}`, dur, linear);
    $("m-net-tx").textContent = `↑ ${fmtRate(txNow)}`;

    // Hardware summary
    const appsMb = used - BASE_SYSTEM_MB;
    const share = (mb) => `${((mb / TOTAL_MEM_MB) * 100).toFixed(1)}%`;
    $("hw-mem-right").textContent = `${fmtMb(used)} of 32.0 GB`;
    $("seg-apps").style.width = share(appsMb);
    $("seg-system").style.width = share(BASE_SYSTEM_MB);
    $("seg-cache").style.width = share(Math.min(CACHE_MB, TOTAL_MEM_MB - used));
    $("leg-apps").textContent = fmtMb(appsMb);
    $("leg-free").textContent = fmtMb(Math.max(0, TOTAL_MEM_MB - used - CACHE_MB));
    $("hw-disk-right").textContent = fmtRate(diskNow);
    $("hw-net-right").textContent = `↓ ${fmtRate(rxNow)} · ↑ ${fmtRate(txNow)}`;
    $("hw-t-cpu").textContent = `${Math.round(state.therm)}°C`;
    $("hw-gpu").textContent = `GPU AMD Radeon RX 7900 XTX · ${Math.round(state.gpu)}% · 4.2 GB of 24.0 GB`;
    $("hw-all").classList.toggle("show", state.allReadings);
    $("hw-all-btn").textContent = state.allReadings ? "Back to summary" : "All readings";

    state.cores.forEach((c, i) => {
      setNum(coreEls[i].val, c, fmtPctInt, dur, linear);
      coreEls[i].val.classList.toggle("busy", c >= 70);
      coreEls[i].fill.classList.toggle("ice", c >= 70);
      coreEls[i].fill.style.width = `${c.toFixed(0)}%`;
    });

    $("btn-hiram").classList.toggle("active", state.highRamOnly);
    $("btn-grouped").textContent = state.grouped ? "Grouped" : "Flat";
    $("btn-grouped").classList.toggle("active", state.grouped);

    currentRows = buildRows();
    if (state.selectedKey && !currentRows.some((r) => r.key === state.selectedKey)) state.selectedKey = null;
    $("proc-count").textContent = String(276 + state.procs.length);
    $("reset-demo-btn").classList.toggle("visible", state.dirty && !story.on);

    renderRows(currentRows, dur, linear);
    renderDock(currentRows.find((r) => r.key === state.selectedKey));
    kick();
  }

  // ---- Actions (shared by real clicks and the autoplay story) ----------------
  function selectRow(key) {
    state.selectedKey = key;
    render();
  }

  // "Show chrome" on a finding: clear any filter and land on that app's row.
  function focusApp(name) {
    state.query = "";
    $("demo-search").value = "";
    state.highRamOnly = false;
    const rows = buildRows();
    const row = rows.find((r) => r.isGroup && r.name === name) || rows.find((r) => r.name === name);
    selectRow(row ? row.key : null);
  }

  function openModal(row) {
    state.pendingKill = row;
    $("modal-title").textContent = `Kill ${row.name}?`;
    $("modal-target").textContent =
      row.pids.length > 1
        ? `Target: ${row.pids.length} processes · Combined Memory: ~${fmtMb(row.rssMb)}`
        : `Target: PID ${row.pids[0]} · Memory: ~${fmtMb(row.rssMb)}`;
    $("modal-pids").textContent = `PIDs: ${row.pids.join(", ")} · User: ${row.user}`;
    scrim.classList.add("open");
    scrim.setAttribute("aria-hidden", "false");
  }

  function closeModal() {
    state.pendingKill = null;
    scrim.classList.remove("open");
    scrim.setAttribute("aria-hidden", "true");
  }

  function requestKill() {
    const row = currentRows.find((r) => r.key === state.selectedKey);
    if (row) openModal(row);
  }

  function confirmKill() {
    const pk = state.pendingKill;
    if (!pk || state.killing) return;
    closeModal();
    state.killing = true;
    const killSet = new Set(pk.pids);
    for (const el of rowsEl.children) {
      if (el._pids && el._pids.every((pid) => killSet.has(pid))) el.classList.add("killing");
    }
    setTimeout(() => {
      state.killing = false;
      state.procs = state.procs.filter((p) => !killSet.has(p.pid));
      state.dirty = true;
      state.selectedKey = null;
      if (state.leak && killSet.has(state.leak.pid)) state.leak = null;
      state.memHist[state.memHist.length - 1] = memPctNow();
      const noun = pk.pids.length === 1 ? "process" : "processes";
      $("demo-toast-msg").textContent = `Killed ${pk.name} (${pk.pids.length} ${noun}, ~${fmtMb(pk.rssMb)} freed)`;
      toast.classList.add("show");
      render(600);
    }, reduceMotion ? 0 : 290);
  }

  function resetDemo() {
    state.procs = INITIAL_PROCS();
    state.dirty = false;
    state.leak = null;
    state.expanded = new Set(["chrome"]);
    state.findDismissed = false;
    state.selectedKey = null;
    state.memHist[state.memHist.length - 1] = memPctNow();
    toast.classList.remove("show");
    render(600);
  }

  // ---- Bindings --------------------------------------------------------------
  rowsEl.addEventListener("click", (e) => {
    const exp = e.target.closest(".p-exp");
    if (exp) {
      const g = exp.dataset.exp;
      if (state.expanded.has(g)) state.expanded.delete(g);
      else state.expanded.add(g);
      render();
      return;
    }
    const row = e.target.closest(".p-row");
    if (row) selectRow(state.selectedKey === row.dataset.row ? null : row.dataset.row);
  });
  $("dock-kill").addEventListener("click", requestKill);
  $("demo-find-show").addEventListener("click", () => focusApp(state.findApp));
  $("demo-find-x").addEventListener("click", () => {
    state.findDismissed = true;
    render();
  });
  $("hw-all-btn").addEventListener("click", () => {
    state.allReadings = !state.allReadings;
    render();
  });
  $("modal-cancel").addEventListener("click", closeModal);
  $("modal-confirm").addEventListener("click", confirmKill);
  scrim.addEventListener("click", (e) => {
    if (e.target === scrim) closeModal();
  });
  $("demo-toast-close").addEventListener("click", () => toast.classList.remove("show"));
  $("reset-demo-btn").addEventListener("click", resetDemo);

  const setTab = (tab) => {
    state.tab = tab;
    $("tab-overview").classList.toggle("active", tab === "overview");
    $("tab-hardware").classList.toggle("active", tab === "hardware");
    $("view-overview").classList.toggle("hidden", tab !== "overview");
    $("view-hardware").classList.toggle("active", tab === "hardware");
  };
  $("tab-overview").addEventListener("click", () => setTab("overview"));
  $("tab-hardware").addEventListener("click", () => setTab("hardware"));

  $("btn-grouped").addEventListener("click", () => {
    state.grouped = !state.grouped;
    render();
  });
  $("btn-hiram").addEventListener("click", () => {
    state.highRamOnly = !state.highRamOnly;
    render();
  });
  $("demo-search").addEventListener("input", (e) => {
    state.query = e.target.value;
    render();
  });
  // Column headings sort the table; the active one carries the arrow.
  const SORT_LABELS = { name: "NAME", pid: "PID", cpu: "CPU", disk: "DISK", mem: "MEMORY" };
  const sortBtns = document.querySelectorAll("[data-sort]");
  sortBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const k = btn.dataset.sort;
      if (state.sortKey === k) state.sortDesc = !state.sortDesc;
      else {
        state.sortKey = k;
        state.sortDesc = k !== "name" && k !== "pid";
      }
      sortBtns.forEach((b) => {
        const active = b.dataset.sort === state.sortKey;
        b.classList.toggle("active", active);
        b.textContent = active ? `${SORT_LABELS[b.dataset.sort]} ${state.sortDesc ? "↓" : "↑"}` : SORT_LABELS[b.dataset.sort];
      });
      render();
    });
  });

  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    if (state.pendingKill) closeModal();
    else if (state.selectedKey) selectRow(null);
  });

  // ---- Telemetry tick (runs only while the demo is on screen) ----------------
  function tick() {
    if (state.leak) {
      const L = state.leak;
      const p = state.procs.find((x) => x.pid === L.pid);
      if (p && L.i < LEAK_STEPS_MB.length) {
        p.grewMb += LEAK_STEPS_MB[L.i];
        p.rssMb += LEAK_STEPS_MB[L.i++];
        p.grewSecs = L.i;
        p.cpu0 = Math.min(44, p.cpu0 + 6);
      }
    }
    for (const p of state.procs) {
      p.cpu = p.cpu0 * (1 + (Math.random() - 0.5) * 0.5);
      p.disk = p.disk0 * (1 + (Math.random() - 0.5) * 0.7);
    }
    const procCpu = state.procs.reduce((a, b) => a + b.cpu, 0) * 0.45;
    const push = (arr, v) => {
      arr.shift();
      arr.push(v);
    };
    push(state.cpuHist, jitter(Math.max(6, procCpu), 5.5, 4, 92));
    push(state.memHist, memPctNow());
    // The card's rate is the sum of what the rows show, so the two always agree.
    push(state.diskHist, state.procs.reduce((a, b) => a + b.disk, 0));
    push(state.netRxHist, jitter(last(state.netRxHist), 1.8, 0.3, 8.5));
    push(state.netTxHist, jitter(last(state.netTxHist), 0.4, 0.08, 1.8));
    state.cores = state.cores.map((c) => jitter(c, 8, 4, 94));
    state.gpu = jitter(state.gpu, 5, 14, 68);
    state.therm = jitter(state.therm, 1.4, 52, 74);
    tickStart = performance.now();
    render(TICK_MS, true);
  }

  let tickTimer = 0;
  function syncTicking() {
    const run = demoVisible && !document.hidden;
    if (run && !tickTimer) {
      tick();
      tickTimer = setInterval(tick, TICK_MS);
    } else if (!run && tickTimer) {
      clearInterval(tickTimer);
      tickTimer = 0;
    }
  }
  new IntersectionObserver((entries) => {
    demoVisible = entries[entries.length - 1].isIntersecting;
    syncTicking();
  }).observe(win);
  document.addEventListener("visibilitychange", syncTicking);

  // =========================================================================
  // 5. Autoplay story: a leak builds, the pointer kills it, memory drops.
  //    Any real click or key press inside the window hands control over.
  // =========================================================================
  const cursor = $("demo-cursor");
  const chip = $("auto-chip");
  const story = { on: false, tok: 0 };
  const ABORT = new Error("story aborted");

  const sleep = (ms, tok) =>
    new Promise((res, rej) => setTimeout(() => (tok === story.tok ? res() : rej(ABORT)), ms));
  const until = (cond, tok) =>
    new Promise((res, rej) => {
      const poll = () => (tok !== story.tok ? rej(ABORT) : cond() ? res() : setTimeout(poll, 200));
      poll();
    });

  // Layout position inside the window, ignoring the 3D tilt transform.
  function posIn(el) {
    let x = 0, y = 0;
    for (let n = el; n && n !== win; n = n.offsetParent) {
      x += n.offsetLeft;
      y += n.offsetTop;
    }
    return { x, y, w: el.offsetWidth, h: el.offsetHeight };
  }

  function pointAt(el, fx = 0.5, fy = 0.5) {
    const p = posIn(el);
    cursor.style.setProperty("--cx", `${(p.x + p.w * fx).toFixed(0)}px`);
    cursor.style.setProperty("--cy", `${(p.y + p.h * fy).toFixed(0)}px`);
  }

  async function press(tok, el) {
    cursor.classList.remove("click");
    void cursor.offsetWidth;
    cursor.classList.add("click");
    if (el) el.classList.add("sim-press");
    await sleep(170, tok);
    if (el) el.classList.remove("sim-press");
  }

  // The table must be on screen before the pointer acts on it.
  function tableInView() {
    if (!demoVisible || document.hidden) return false;
    const a = rowsEl.getBoundingClientRect();
    const b = dockEl.getBoundingClientRect();
    if (a.top < 50) return false;
    const find = $("demo-find");
    if (find.classList.contains("show") && find.getBoundingClientRect().top < 50) return false;
    // Whole table fits, or (short viewports) at least its upper part plus the modal area.
    return b.bottom < innerHeight + 30 || a.top < innerHeight * 0.62;
  }

  async function runStory(tok) {
    for (;;) {
      await until(() => demoVisible && !document.hidden, tok);
      await sleep(1800, tok);

      // 1. A renderer starts leaking.
      state.dirty = true;
      state.leak = { pid: LEAK_PID, i: 0 };
      await until(() => !state.leak || state.leak.i >= LEAK_STEPS_MB.length, tok);
      await sleep(1300, tok);

      // 2. Pointer follows the finding to the app (or picks the row if it was dismissed).
      await until(tableInView, tok);
      const groupRow = rowEls.get("g:chrome");
      if (!groupRow) return;
      const findBtn = $("demo-find-show");
      const viaFinding = $("demo-find").classList.contains("show") && state.findApp === "chrome";
      cursor.classList.add("jump");
      pointAt(rowsEl, 0.72, 0.9);
      void cursor.offsetWidth;
      cursor.classList.remove("jump");
      cursor.classList.add("on");
      await sleep(250, tok);
      if (viaFinding) pointAt(findBtn);
      else pointAt(groupRow, 0.16, 0.55);
      await sleep(900, tok);
      await press(tok, viaFinding ? findBtn : null);
      if (viaFinding) focusApp("chrome");
      else selectRow("g:chrome");
      await sleep(750, tok);

      // 3. Kill → confirm.
      pointAt($("dock-kill"));
      await sleep(820, tok);
      await press(tok, $("dock-kill"));
      requestKill();
      await sleep(450, tok);
      pointAt($("modal-confirm"));
      await sleep(900, tok);
      await press(tok, $("modal-confirm"));
      confirmKill();
      await sleep(500, tok);
      cursor.classList.remove("on");

      // 4. Let the drop land, then quietly restore and go again.
      await sleep(6000, tok);
      resetDemo();
      await sleep(2600, tok);
    }
  }

  function startStory() {
    if (reduceMotion || story.on) return;
    story.on = true;
    chip.classList.add("on");
    runStory(++story.tok).catch(() => {});
  }

  function takeOver() {
    if (!story.on) return;
    story.on = false;
    story.tok++;
    state.leak = null;
    cursor.classList.remove("on", "click");
    chip.classList.remove("on");
    win.querySelectorAll(".sim-press").forEach((el) => el.classList.remove("sim-press"));
    render();
  }
  ["pointerdown", "keydown"].forEach((type) =>
    win.addEventListener(type, (e) => e.isTrusted && takeOver(), true)
  );

  // =========================================================================
  // 6. Scan reveal (once) and scroll-driven tilt
  // =========================================================================
  render(0);

  if (reduceMotion) {
    demoVisible = true; // draw sparklines once; ticks still refresh them
    drawSparks(performance.now());
  } else {
    let scanned = false;
    const endScan = () => {
      if (scanned) return;
      scanned = true;
      win.classList.remove("scanning");
      startStory();
    };
    win.classList.add("scanning");
    win.addEventListener("animationend", (e) => e.animationName === "scan-veil" && endScan());
    setTimeout(endScan, 2600);

    let tiltQueued = false;
    const applyTilt = () => {
      tiltQueued = false;
      if (innerWidth < 720) {
        win.style.removeProperty("--tilt");
        win.style.removeProperty("--tscale");
        return;
      }
      const top = stage.getBoundingClientRect().top;
      const flatAt = innerHeight * 0.12;
      const fullAt = innerHeight * 0.75;
      const p = clamp((top - flatAt) / (fullAt - flatAt), 0, 1);
      win.style.setProperty("--tilt", `${(p * 12).toFixed(2)}deg`);
      win.style.setProperty("--tscale", (1 - p * 0.035).toFixed(4));
    };
    const queueTilt = () => {
      if (!tiltQueued) {
        tiltQueued = true;
        requestAnimationFrame(applyTilt);
      }
    };
    addEventListener("scroll", queueTilt, { passive: true });
    addEventListener("resize", queueTilt);
    applyTilt();
  }
})();
