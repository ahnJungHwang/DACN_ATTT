/**
 * WinLog SOC - Frontend Application Controller
 * Handles Theme Switching (Light/Dark), Realtime SSE Stream / Mock Mode,
 * Editable Admin Profile, Interactive SVG Charts, and Detail Inspector.
 */

(function () {
  "use strict";

  // Application State
  const State = {
    theme: localStorage.getItem("winlog_theme") || "light",
    isMock: false,
    liveOnly: true,
    sound: true,
    activeView: "overview",
    seq: -1,
    events: [],
    analyses: [],
    agents: [],
    terminal: [],
    totals: { events: 0, alerts: 0, analyses: 0 },
    categories: {},
    distribution: null,
    drawerItem: null,
    autoScrollTerminal: true,
    adminProfile: {
      name: localStorage.getItem("winlog_admin_name") || "Admin SOC",
      role: localStorage.getItem("winlog_admin_role") || "SecOps Lead"
    }
  };

  const $ = selector => document.querySelector(selector);
  const $$ = selector => Array.from(document.querySelectorAll(selector));

  const escapeHtml = str => String(str ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));

  // Toast Notification System
  function showToast(message, type = "info") {
    const container = $("#toastContainer");
    if (!container) return;

    const toast = document.createElement("div");
    toast.className = `toast-item ${type}`;

    let iconSvg = "";
    if (type === "success") {
      iconSvg = `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="#10b981" stroke-width="2.5"><polyline points="20 6 9 17 4 12"></polyline></svg>`;
    } else if (type === "alert") {
      iconSvg = `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="#ef4444" stroke-width="2.5"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>`;
    } else {
      iconSvg = `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="#2563eb" stroke-width="2.5"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>`;
    }

    toast.innerHTML = `${iconSvg}<span>${escapeHtml(message)}</span>`;
    container.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = "0";
      toast.style.transform = "translateX(20px)";
      toast.style.transition = "all 0.25s ease-out";
      setTimeout(() => toast.remove(), 260);
    }, 3200);
  }

  // Date/Time formatting helpers
  const formatTime = iso => {
    const d = new Date(iso);
    return isNaN(d) ? escapeHtml(iso) : d.toLocaleString("vi-VN", {
      hour12: false, day: "2-digit", month: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit"
    });
  };

  const formatShortTime = iso => {
    const d = new Date(iso);
    return isNaN(d) ? "--:--" : d.toLocaleTimeString("vi-VN", { hour12: false, hour: "2-digit", minute: "2-digit" });
  };

  const timeAgo = iso => {
    const sec = Math.max(0, Math.floor((Date.now() - new Date(iso)) / 1000));
    if (sec < 5) return "Vừa xong";
    if (sec < 60) return `${sec}s trước`;
    if (sec < 3600) return `${Math.floor(sec / 60)} phút trước`;
    if (sec < 86400) return `${Math.floor(sec / 3600)} giờ trước`;
    return `${Math.floor(sec / 86400)} ngày trước`;
  };

  // -------------------------------------------------------------------------
  // 1. Theme Management (Light / Dark)
  // -------------------------------------------------------------------------
  function applyTheme(theme) {
    State.theme = theme;
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("winlog_theme", theme);

    const themeBtn = $("#themeToggleBtn");
    if (themeBtn) {
      themeBtn.innerHTML = theme === "dark"
        ? `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"></circle><line x1="12" y1="1" x2="12" y2="3"></line><line x1="12" y1="21" x2="12" y2="23"></line><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line><line x1="1" y1="12" x2="3" y2="12"></line><line x1="21" y1="12" x2="23" y2="12"></line><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line></svg>`
        : `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path></svg>`;
      themeBtn.title = theme === "dark" ? "Chuyển sang giao diện Sáng" : "Chuyển sang giao diện Tối";
    }

    renderCharts();
  }

  // Giao diện theo mùa. choice: "default" | "auto" (theo lịch Việt Nam, dương + âm lịch) | tên giao diện để xem thử.
  // Màu biểu đồ giữ cố định vì chúng mã hoá dữ liệu (khớp chú thích), chỉ đổi màu chủ đạo và thẻ chính.
  // sound chỉ bật khi người dùng tự chọn giao diện: trình duyệt chặn phát tiếng khi chưa có thao tác, và tiếng bất ngờ lúc mở trang gây khó chịu.
  function applySeason(choice, animate, sound) {
    const S = window.WinLogSeason;
    let season = null;
    if (choice === "auto") season = S.seasonFor(new Date());
    else if (S.previewFor(choice)) season = { key: choice, greeting: `${S.previewFor(choice)} (xem thử)` };

    const html = document.documentElement;
    const changed = html.getAttribute("data-season") !== (season ? season.key : null);
    if (season) html.setAttribute("data-season", season.key); else html.removeAttribute("data-season");
    const g = $("#seasonGreeting");
    if (g) { g.textContent = season ? season.greeting : ""; g.classList.toggle("active", !!season); }
    if (season && changed && animate) seasonFall();
    if (season && changed && sound && !seasonMuted()) playSeasonSound(season.key);
  }

  const seasonMuted = () => localStorage.getItem("winlog_season_mute") === "1";
  function renderSeasonMute() {
    const b = $("#seasonMuteBtn");
    if (!b) return;
    const muted = seasonMuted();
    b.textContent = muted ? "🔇" : "🔊";
    b.title = muted ? "Bật âm thanh dịp lễ" : "Tắt âm thanh dịp lễ";
    b.setAttribute("aria-label", b.title);
    b.setAttribute("aria-pressed", String(muted));
  }

  // Âm thanh từng dịp, tổng hợp bằng Web Audio nên không cần file. Mỗi hàm lên lịch nốt vào `out` và trả về số giây phát.
  const SEASON_SOUNDS = {
    // Tiếng "hú" kiểu hồn ma, giống đàn theremin
    halloween(ctx, out, t) {
      out.gain.setValueAtTime(0.0001, t);
      out.gain.exponentialRampToValueAtTime(0.18, t + 0.3);
      out.gain.exponentialRampToValueAtTime(0.0001, t + 2.6);
      const osc = ctx.createOscillator();
      osc.type = "sine";
      osc.frequency.setValueAtTime(520, t);
      osc.frequency.exponentialRampToValueAtTime(880, t + 0.8);
      osc.frequency.exponentialRampToValueAtTime(260, t + 2.6);
      const lfo = ctx.createOscillator(), depth = ctx.createGain();
      lfo.frequency.value = 6;     // rung giọng 6 lần/giây
      depth.gain.value = 18;
      lfo.connect(depth).connect(osc.frequency);
      osc.connect(out);
      [osc, lfo].forEach(o => { o.start(t); o.stop(t + 2.7); });
      return 2.7;
    },
    // Kèn hiệu: sol - đô - mi - sol, nốt cuối ngân dài
    national(ctx, out, t) {
      out.gain.value = 0.12;
      const brass = ctx.createBiquadFilter();
      brass.type = "lowpass";
      brass.frequency.value = 2200;  // cắt bớt tiếng rè của sóng răng cưa cho giống kèn đồng
      brass.connect(out);
      for (const [f, s, d] of [[392, 0, 0.18], [523.25, 0.2, 0.18], [659.25, 0.4, 0.18], [783.99, 0.6, 0.9]]) {
        const o = ctx.createOscillator(), g = ctx.createGain();
        o.type = "sawtooth";
        o.frequency.value = f;
        g.gain.setValueAtTime(0.0001, t + s);
        g.gain.exponentialRampToValueAtTime(1, t + s + 0.03);
        g.gain.setValueAtTime(1, t + s + d - 0.05);
        g.gain.exponentialRampToValueAtTime(0.0001, t + s + d);
        o.connect(g).connect(brass);
        o.start(t + s);
        o.stop(t + s + d + 0.02);
      }
      return 1.6;
    },
    // Tràng pháo Tết: 40 tiếng nổ ngắn, nhịp ngẫu nhiên
    tet(ctx, out, t) {
      out.gain.value = 0.35;
      return crackle(ctx, out, t, 40, 0.7, 1);
    },
    // Chuông "Jingle Bells": mi mi mi, mi mi mi, mi sol đô rê mi
    noel(ctx, out, t) {
      out.gain.value = 0.16;
      const E = 659.25, G = 783.99, C = 523.25, D = 587.33, q = 0.18;
      const tune = [[E, 0, 1], [E, 1, 1], [E, 2, 2], [E, 4, 1], [E, 5, 1], [E, 6, 2],
                    [E, 8, 1], [G, 9, 1], [C, 10, 1.5], [D, 11.5, 0.5], [E, 12, 3]];
      for (const [f, beat, len] of tune) bell(ctx, out, f, t + beat * q, len * q + 0.25);
      return 15 * q + 0.3;
    },
    // Ngày Phụ nữ: hộp nhạc dạo hợp âm đi lên nhẹ nhàng (đô mi sol si đô mi), nốt cuối ngân
    women(ctx, out, t) {
      out.gain.value = 0.12;
      [523.25, 659.25, 783.99, 987.77, 1046.5, 1318.51].forEach((f, i) => bell(ctx, out, f, t + i * 0.16, i === 5 ? 1.4 : 0.7));
      return 0.8 + 1.4;
    },
    // Ngày Nhà giáo: trống trường "tùng... tùng... tùng tùng tùng"
    teacher(ctx, out, t) {
      out.gain.value = 0.5;
      for (const s of [0, 0.55, 1.1, 1.45, 1.8]) drum(ctx, out, t + s, 130);
      return 2.3;
    },
    // Trung Thu: trống lân "tùng tùng cắc, tùng tùng cắc, tùng tùng tùng tùng" + chập chõa
    trungthu(ctx, out, t) {
      out.gain.value = 0.3;  // trống đánh dồn chồng tiếng lên nhau nên để nhỏ hơn trống trường
      const q = 0.16;
      for (const b of [0, 1, 4, 5, 8, 9, 10, 11]) drum(ctx, out, t + b * q, 110);
      for (const b of [2, 6]) {
        noiseHit(ctx, out, t + b * q, "bandpass", 2500, 1.2, 0.05);   // "cắc": gõ dùi vào tang trống
        noiseHit(ctx, out, t + b * q, "highpass", 5000, 0.25, 0.3);   // chập chõa đánh nhẹ
      }
      noiseHit(ctx, out, t + 12 * q, "highpass", 5000, 0.6, 0.9);     // chập chõa xoè mạnh kết thúc
      drum(ctx, out, t + 12 * q, 110);
      return 12 * q + 1;
    },
    // Pháo hoa Tết Dương lịch: 2 quả bay lên (tiếng rít), nổ trầm, rồi lấp lánh
    newyear(ctx, out, t) {
      out.gain.value = 0.3;
      for (const s of [t, t + 0.9]) {
        const o = ctx.createOscillator(), g = ctx.createGain();
        o.frequency.setValueAtTime(900, s);
        o.frequency.exponentialRampToValueAtTime(2600, s + 0.6);
        g.gain.setValueAtTime(0.0001, s);
        g.gain.exponentialRampToValueAtTime(0.25, s + 0.05);
        g.gain.exponentialRampToValueAtTime(0.0001, s + 0.6);
        o.connect(g).connect(out);
        o.start(s);
        o.stop(s + 0.62);
        noiseHit(ctx, out, s + 0.6, "lowpass", 400, 1.6, 1);   // tiếng nổ trầm
        crackle(ctx, out, s + 0.75, 12, 1.6, 0.35);
      }
      return 2.8;
    },
  };

  // Một tiếng chuông tần số f bắt đầu lúc s, dài d giây: nốt gốc + bồi âm quãng tám, đánh mạnh rồi tắt dần
  function bell(ctx, out, f, s, d) {
    for (const [mul, vol] of [[1, 1], [2, 0.3]]) {
      const o = ctx.createOscillator(), g = ctx.createGain();
      o.frequency.value = f * mul;
      g.gain.setValueAtTime(0.0001, s);
      g.gain.exponentialRampToValueAtTime(vol, s + 0.01);
      g.gain.exponentialRampToValueAtTime(0.0001, s + d);
      o.connect(g).connect(out);
      o.start(s);
      o.stop(s + d + 0.02);
    }
  }

  // Một tiếng trống lúc s: cao độ tụt nhanh từ `from` Hz xuống một nửa nghe như "tùng"
  function drum(ctx, out, s, from) {
    const o = ctx.createOscillator(), g = ctx.createGain();
    o.frequency.setValueAtTime(from, s);
    o.frequency.exponentialRampToValueAtTime(from * 0.42, s + 0.3);
    g.gain.setValueAtTime(0.0001, s);
    g.gain.exponentialRampToValueAtTime(1, s + 0.008);
    g.gain.exponentialRampToValueAtTime(0.0001, s + 0.45);
    o.connect(g).connect(out);
    o.start(s);
    o.stop(s + 0.47);
  }

  // Tiếng ồn trắng qua bộ lọc (type, freq), to `vol` rồi tắt dần trong `decay` giây: tiếng nổ, chập chõa, gõ tang trống
  function noiseHit(ctx, out, s, type, freq, vol, decay) {
    const buf = ctx.createBuffer(1, Math.ceil(ctx.sampleRate * decay), ctx.sampleRate), data = buf.getChannelData(0);
    for (let i = 0; i < data.length; i++) data[i] = Math.random() * 2 - 1;
    const src = ctx.createBufferSource(), f = ctx.createBiquadFilter(), g = ctx.createGain();
    src.buffer = buf;
    f.type = type;
    f.frequency.value = freq;
    g.gain.setValueAtTime(vol, s);
    g.gain.exponentialRampToValueAtTime(0.0001, s + decay);
    src.connect(f).connect(g).connect(out);
    src.start(s);
  }

  // n tiếng nổ lách tách ngắn từ tiếng ồn trắng; rate càng cao tiếng càng thanh, vol là độ lớn tối đa. Trả về thời điểm kết thúc (giây, tính từ t).
  function crackle(ctx, out, t, n, rate, vol) {
    const len = Math.floor(ctx.sampleRate * 0.05);
    const pop = ctx.createBuffer(1, len, ctx.sampleRate), data = pop.getChannelData(0);
    for (let i = 0; i < len; i++) data[i] = (Math.random() * 2 - 1) * Math.pow(1 - i / len, 4);
    let s = 0;
    for (let i = 0; i < n; i++) {
      s += 0.02 + Math.random() * 0.06;
      const src = ctx.createBufferSource(), g = ctx.createGain();
      src.buffer = pop;
      src.playbackRate.value = rate + Math.random() * 0.8;
      g.gain.value = vol * (0.4 + Math.random() * 0.6);
      src.connect(g).connect(out);
      src.start(t + s);
    }
    return s + 0.2;
  }

  function playSeasonSound(key) {
    const make = SEASON_SOUNDS[key], AC = window.AudioContext || window.webkitAudioContext;
    if (!make || !AC) return;
    const ctx = new AC(), out = ctx.createGain();
    out.connect(ctx.destination);
    const secs = make(ctx, out, ctx.currentTime);
    setTimeout(() => ctx.close(), secs * 1000 + 300);
  }

  function seasonFall() {
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const box = document.createElement("div");
    box.className = "season-fall";
    box.setAttribute("aria-hidden", "true");
    for (let i = 0; i < 22; i++) {
      const s = document.createElement("span");
      const rnd = (a, b) => a + Math.random() * (b - a);
      s.style.cssText = `--l:${rnd(0, 100)}%;--y:${rnd(5, 70)}%;--s:${rnd(10, 24)}px;--d:${rnd(3.5, 6)}s;--delay:${rnd(0, 1.5)}s;` +
        `--x:${rnd(-60, 60)}px;--r:${rnd(-180, 180)}deg`;
      box.appendChild(s);
    }
    document.body.appendChild(box);
    setTimeout(() => box.remove(), 8000);
  }

  // -------------------------------------------------------------------------
  // 2. Admin Profile Management (Editable)
  // -------------------------------------------------------------------------
  function getInitials(name) {
    if (!name) return "AD";
    const parts = name.trim().split(/\s+/);
    if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }

  function updateAdminUI(name, role) {
    State.adminProfile.name = name;
    State.adminProfile.role = role;

    if ($("#adminName")) $("#adminName").textContent = name;
    if ($("#adminRole")) $("#adminRole").textContent = role;
    if ($("#adminAvatar")) $("#adminAvatar").textContent = getInitials(name);
  }

  function openProfileModal() {
    const modal = $("#profileModalBackdrop");
    if (!modal) return;
    $("#inputAdminName").value = State.adminProfile.name;
    $("#inputAdminRole").value = State.adminProfile.role;
    modal.classList.add("active");
    $("#inputAdminName").focus();
  }

  function closeProfileModal() {
    const modal = $("#profileModalBackdrop");
    if (modal) modal.classList.remove("active");
  }

  function saveProfileModal() {
    const name = $("#inputAdminName").value.trim() || "Admin SOC";
    const role = $("#inputAdminRole").value.trim() || "SecOps Lead";

    localStorage.setItem("winlog_admin_name", name);
    localStorage.setItem("winlog_admin_role", role);

    updateAdminUI(name, role);
    closeProfileModal();
    showToast(`Đã lưu hồ sơ quản trị: ${name} (${role})`, "success");
  }

  // -------------------------------------------------------------------------
  // 3. Navigation & View Switcher
  // -------------------------------------------------------------------------
  function showView(viewName) {
    State.activeView = viewName;
    history.replaceState(null, "", "#" + viewName);  // F5 vẫn ở lại tab này
    $$(".nav-item").forEach(el => el.classList.toggle("active", el.dataset.view === viewName));
    $$(".tab-view").forEach(el => el.classList.toggle("active", el.id === `view-${viewName}`));

    const titles = {
      overview: "Security Operations Center",
      alerts: "Security Alerts & Incident Management",
      events: "Windows Event Logs Explorer",
      agents: "Monitored Endpoints & Agent Inventory",
      terminal: "Server Real-time Execution Logs"
    };
    if ($("#headerTitle")) $("#headerTitle").textContent = titles[viewName] || "SOC Dashboard";

    renderCurrentView();
  }

  // -------------------------------------------------------------------------
  // 4. Interactive SVG Charts (DealDeck Inspired)
  // -------------------------------------------------------------------------

  /**
   * Concentric Multi-Ring Arc Gauge (like DealDeck Product Statistic)
   */
  function renderConcentricRings(container, stats) {
    if (!container) return;
    const total = stats ? stats.totalEvents : (State.totals.events || State.events.length || 0);
    const w = 220, h = 180, cx = w / 2, cy = h / 2 + 10;

    // cả Live và Mock: đếm theo event_id trên toàn bộ siem.db (lấy từ /api/state), không giới hạn như sự kiện nạp trong RAM
    const cat = State.categories || {};
    const g = id => Number(cat[id] || 0);
    const c4688 = g(4688);
    const c4104 = g(4104) + g(4103);
    const c4624 = g(4624) + g(4625);

    // Update bottom breakdown rows to always match
    if ($("#catStat4688")) $("#catStat4688").textContent = c4688.toLocaleString();
    if ($("#catStat4104")) $("#catStat4104").textContent = c4104.toLocaleString();
    if ($("#catStat4624")) $("#catStat4624").textContent = c4624.toLocaleString();
    // tỷ trọng thật trên tổng sự kiện trong CSDL (thay số % gán cứng trong HTML)
    [["#catTrend4688", c4688], ["#catTrend4104", c4104], ["#catTrend4624", c4624]].forEach(([sel, c]) => {
      const el = $(sel);
      if (el) { el.textContent = (total ? Math.round(c / total * 1000) / 10 : 0) + "%"; el.className = "badge-trend positive"; }
    });

    const isDark = State.theme === "dark";
    const denom = Math.max(1, total);
    const pct1 = Math.min(1, Math.max(0.08, c4688 ? c4688 / denom * 2.2 : 0.05));
    const pct2 = Math.min(1, Math.max(0.08, c4104 ? c4104 / denom * 2.2 : 0.05));
    const pct3 = Math.min(1, Math.max(0.08, c4624 ? c4624 / denom * 2.2 : 0.05));

    const rings = [
      { r: 76, width: 8, pct: pct1, color: "#2563eb", bg: isDark ? "#1e293b" : "#edf2f7" },
      { r: 60, width: 8, pct: pct2, color: "#ef4444", bg: isDark ? "#1e293b" : "#edf2f7" },
      { r: 44, width: 8, pct: pct3, color: isDark ? "#475569" : "#cbd5e1", bg: isDark ? "#1e293b" : "#edf2f7" }
    ];

    const startAngle = (140 * Math.PI) / 180;
    const totalArc = (260 * Math.PI) / 180;

    let svg = `<svg viewBox="0 0 ${w} ${h}" width="100%" height="100%">`;

    rings.forEach(ring => {
      const bgEndAngle = startAngle + totalArc;
      const actEndAngle = startAngle + totalArc * ring.pct;

      const p = (ang, rad) => [cx + rad * Math.cos(ang), cy + rad * Math.sin(ang)];

      const [bgX1, bgY1] = p(startAngle, ring.r);
      const [bgX2, bgY2] = p(bgEndAngle, ring.r);
      svg += `<path d="M ${bgX1} ${bgY1} A ${ring.r} ${ring.r} 0 1 1 ${bgX2} ${bgY2}" 
                    fill="none" stroke="${ring.bg}" stroke-width="${ring.width}" stroke-linecap="round"/>`;

      const [actX1, actY1] = p(startAngle, ring.r);
      const [actX2, actY2] = p(actEndAngle, ring.r);
      const largeArcFlag = totalArc * ring.pct > Math.PI ? 1 : 0;
      svg += `<path d="M ${actX1} ${actY1} A ${ring.r} ${ring.r} 0 ${largeArcFlag} 1 ${actX2} ${actY2}" 
                    fill="none" stroke="${ring.color}" stroke-width="${ring.width}" stroke-linecap="round"/>`;
    });

    svg += `</svg>`;

    container.innerHTML = `
      <div class="ring-chart-wrap">
        ${svg}
        <div class="ring-chart-center">
          <div class="ring-center-value">${total.toLocaleString()}</div>
          <div class="ring-center-label">Sự kiện thu thập</div>
        </div>
      </div>
    `;
  }

  /**
   * Dual Bar Chart with Tooltips (like DealDeck Customer Habbits)
   */
  function renderDualBarChart(container, timelineData) {
    if (!container) return;
    const data = timelineData && timelineData.length ? timelineData : [
      { label: "00:00", normal: 0, attack: 0 },
      { label: "04:00", normal: 0, attack: 0 },
      { label: "08:00", normal: 0, attack: 0 },
      { label: "12:00", normal: 0, attack: 0 },
      { label: "16:00", normal: 0, attack: 0 },
      { label: "20:00", normal: 0, attack: 0 }
    ];

    const w = 700, h = 230, padLeft = 40, padBottom = 30, padTop = 15, padRight = 15;
    const chartW = w - padLeft - padRight;
    const chartH = h - padTop - padBottom;

    const maxVal = Math.max(10, ...data.map(d => Math.max(d.normal, d.attack * 10)));
    const stepX = chartW / data.length;
    const barW = Math.min(14, stepX * 0.28);

    const isDark = State.theme === "dark";
    const gridColor = isDark ? "#1e293b" : "#edf2f7";
    const textColor = isDark ? "#64748b" : "#94a3b8";

    let svg = `<svg viewBox="0 0 ${w} ${h}">`;

    for (let i = 0; i <= 4; i++) {
      const y = padTop + (chartH / 4) * i;
      const v = Math.round(maxVal * (1 - i / 4));
      svg += `<line x1="${padLeft}" y1="${y}" x2="${w - padRight}" y2="${y}" stroke="${gridColor}" stroke-dasharray="3 3"/>`;
      svg += `<text x="${padLeft - 8}" y="${y + 4}" fill="${textColor}" font-size="11" text-anchor="end">${v}</text>`;
    }

    data.forEach((d, idx) => {
      const groupX = padLeft + idx * stepX + stepX / 2;
      const hNormal = Math.max(3, (d.normal / maxVal) * chartH);
      const yNormal = padTop + chartH - hNormal;

      const normAttack = d.attack * 10;
      const hAttack = Math.max(3, (normAttack / maxVal) * chartH);
      const yAttack = padTop + chartH - hAttack;

      const bar1X = groupX - barW - 2;
      const bar2X = groupX + 2;

      svg += `<rect class="chart-bar" data-label="${d.label}" data-normal="${d.normal}" data-attack="${d.attack}"
                    x="${bar1X}" y="${yNormal}" width="${barW}" height="${hNormal}" rx="4" 
                    fill="${d.normal > 0 ? (isDark ? '#334155' : '#cbd5e1') : (isDark ? '#1a243b' : '#f1f5f9')}"/>`;

      svg += `<rect class="chart-bar" data-label="${d.label}" data-normal="${d.normal}" data-attack="${d.attack}"
                    x="${bar2X}" y="${yAttack}" width="${barW}" height="${hAttack}" rx="4" 
                    fill="${d.attack > 0 ? '#2563eb' : (isDark ? '#1e293b' : '#e2e8f0')}"/>`;

      if (d.tick !== false) svg += `<text x="${groupX}" y="${h - 8}" fill="${textColor}" font-size="11" text-anchor="middle">${d.label}</text>`;
    });

    svg += `</svg>`;
    container.innerHTML = svg + `<div class="chart-tooltip" id="barChartTooltip"></div>`;

    const tooltip = container.querySelector("#barChartTooltip");
    container.querySelectorAll(".chart-bar").forEach(bar => {
      bar.addEventListener("mouseenter", () => {
        const time = bar.dataset.label;
        const norm = Number(bar.dataset.normal).toLocaleString();
        const att = bar.dataset.attack;
        tooltip.innerHTML = `
          <div style="color: #94a3b8; font-size: 11px; margin-bottom: 2px;">Thời điểm ${time}</div>
          <div style="display:flex; align-items:center; gap:6px;"><span style="color:#60a5fa">●</span> Sự kiện: <b>${norm}</b></div>
          <div style="display:flex; align-items:center; gap:6px;"><span style="color:#ef4444">●</span> Cảnh báo: <b>${att}</b></div>
        `;
        tooltip.style.display = "block";
      });

      bar.addEventListener("mousemove", e => {
        const rect = container.getBoundingClientRect();
        tooltip.style.left = `${e.clientX - rect.left}px`;
        tooltip.style.top = `${e.clientY - rect.top}px`;
      });

      bar.addEventListener("mouseleave", () => {
        tooltip.style.display = "none";
      });
    });
  }

  function renderCharts() {
    renderConcentricRings($("#concentricRingChart"), State.distribution);
    const range = ($("#barChartFilter") || {}).value;
    renderDualBarChart($("#dualBarChart"), computeTimeline(State.events, State.analyses, range));
  }

  // Biểu đồ theo ô chọn: "today" = 24 cột theo giờ của hôm nay, "week"/"month" = 7/30 cột theo ngày (giờ máy người xem)
  // shortcut: chỉ đếm sự kiện đã nạp vào trình duyệt (Mock tối đa 5.000, Live 2.000 mới nhất); khi 30 ngày vượt số đó, chuyển sang đếm theo giờ bằng SQL trên server
  function computeTimeline(events, analyses, range) {
    const now = new Date();
    const days = { week: 7, month: 30 }[range] || 0;  // 0 = hôm nay, chia theo giờ
    const size = days ? 864e5 : 36e5, n = days || 24;
    const start = new Date(now.getFullYear(), now.getMonth(), now.getDate() - Math.max(days - 1, 0)).getTime();
    const two = x => String(x).padStart(2, "0");
    const pts = Array.from({ length: n }, (_, i) => {
      const d = new Date(start + i * size);
      return { label: days ? `${two(d.getDate())}/${two(d.getMonth() + 1)}` : `${i}h`, normal: 0, attack: 0,
               tick: n <= 24 || (n - 1 - i) % 5 === 0 };  // 30 cột: ghi nhãn cách 5 ngày để chữ không chồng nhau
    });
    const slot = ts => { const i = Math.floor((Date.parse(ts) - start) / size); return i >= 0 && i < n ? pts[i] : null; };
    events.forEach(e => { const p = slot(e.ts); if (p) p.normal++; });
    analyses.forEach(a => { const p = a.label === "ALERT" && slot(a.ts); if (p) p.attack++; });
    return pts;
  }

  // -------------------------------------------------------------------------
  // 5. Render Views & Tables
  // -------------------------------------------------------------------------

  function renderOverview() {
    const alerts = State.analyses.filter(a => a.label === "ALERT").sort(byTimeDesc);
    const activeAgents = State.agents.filter(a => a.status === "active");

    // KPI: Live = phiên đang kết nối, Mock = dữ liệu CSDL (State nạp từ /api/db), cùng một cách tính
    const cat = State.categories || {};
    const fails = Number(cat[4625] || 0);
    if ($("#kpiTotalAlerts")) {
      $("#kpiTotalAlerts").textContent = alerts.length;
    }
    if ($("#kpiTotalEvents")) {
      $("#kpiTotalEvents").textContent = Number(State.totals.events || State.events.length).toLocaleString();
    }
    if ($("#kpiFailedLogons")) {
      $("#kpiFailedLogons").textContent = fails;
    }
    if ($("#kpiActiveEndpoints")) {
      $("#kpiActiveEndpoints").textContent = `${activeAgents.length} Online`;
    }

    // Dynamic KPI Badges (Trends & Operation Status)
    if ($("#kpiBadgeAlerts")) {
      $("#kpiBadgeAlerts").textContent = State.isMock ? "Từ CSDL" : "Chống trùng AI/Rule";
    }
    if ($("#kpiBadgeEvents")) {
      const bEvents = $("#kpiBadgeEvents");
      bEvents.textContent = State.isMock ? "siem.db" : "Live SSE";
      bEvents.className = "badge-trend positive";
    }
    if ($("#kpiBadgeFailedLogons")) {
      const bFailed = $("#kpiBadgeFailedLogons");
      const totalLogons = fails + Number(cat[4624] || 0);
      const failRate = totalLogons ? Math.round((fails / totalLogons) * 100) : 0;
      bFailed.textContent = `${failRate}% lỗi auth`;
      bFailed.className = `badge-trend ${failRate > 10 ? "negative" : "positive"}`;
    }
    if ($("#kpiBadgeLatency")) {
      const bLatency = $("#kpiBadgeLatency");
      const elapseds = State.analyses.map(a => Number(a.elapsed)).filter(n => !isNaN(n) && n > 0);
      if (elapseds.length) {
        elapseds.sort((a, b) => a - b);
        bLatency.textContent = `${elapseds[Math.floor(elapseds.length * 0.95)].toFixed(1)}s P95`;
      } else {
        bLatency.textContent = "Chưa có số đo";
      }
      bLatency.className = "badge-trend positive";
    }
    if ($("#kpiBadgeCategory")) {
      $("#kpiBadgeCategory").textContent = "3 nguồn log";
    }

    renderCharts();

    // Endpoints Card
    const endpointList = $("#overviewEndpointsList");
    if (endpointList) {
      const ags = State.agents;
      if (!ags.length) {
        endpointList.innerHTML = `<div style="text-align:center; padding:16px; font-size:12px; color:var(--text-muted)">Chưa có agent nào kết nối. Hãy chạy client_agent.ps1 trên máy client.</div>`;
      } else {
        endpointList.innerHTML = ags.map(ag => `
          <div class="endpoint-row">
            <div class="endpoint-left">
              <div class="endpoint-icon">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"></rect><line x1="8" y1="21" x2="16" y2="21"></line><line x1="12" y1="17" x2="12" y2="21"></line></svg>
              </div>
              <div>
                <div class="endpoint-name">${escapeHtml(ag.hostname || ag.client_id)}</div>
                <div class="endpoint-ip">${escapeHtml(ag.client_id)}</div>
              </div>
            </div>
            <span class="endpoint-pill ${ag.status === "active" ? "online" : "alert"}">
              ${ag.status === "active" ? "Online" : "Offline"}
            </span>
          </div>
        `).join("");
      }
    }

    // Recent Incidents Table
    const recentTable = $("#overviewRecentIncidentsBody");
    if (recentTable) {
      const topAlerts = alerts.slice(0, 6);
      if (!topAlerts.length) {
        recentTable.innerHTML = `<tr><td colspan="5" style="text-align:center; padding:28px; color:var(--text-muted)">Chưa phát hiện sự cố an ninh nghiêm trọng nào.</td></tr>`;
      } else {
        recentTable.innerHTML = topAlerts.map(a => `
          <tr data-incident-id="${escapeHtml(a.id)}">
            <td class="mono-text">${formatShortTime(a.ts)}</td>
            <td><b>${escapeHtml(a.host)}</b></td>
            <td>${renderMitreBadges(a.stages)}</td>
            <td><span class="severity-pill critical">ALERT</span></td>
            <td style="max-width:320px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">
              ${escapeHtml(extractReasonHeadline(a.reason))}
            </td>
          </tr>
        `).join("");
      }
    }

    const navBadge = $("#alertsNavBadge");
    if (navBadge) {
      navBadge.textContent = alerts.length;
      navBadge.dataset.count = alerts.length;
    }
  }

  function renderMitreBadges(stages) {
    if (!stages || !stages.length) return `<span class="mitre-badge">T1059</span>`;
    return stages.map(st => {
      const m = String(st).match(/MITRE\s+([A-Z0-9.]+)/i);
      const code = m ? m[1] : st.slice(0, 10);
      return `<span class="mitre-badge">${escapeHtml(code)}</span>`;
    }).join(" ");
  }

  function extractReasonHeadline(reason) {
    if (!reason) return "Phát hiện chuỗi hành vi bất thường";
    const lines = String(reason).split("\n").map(l => l.trim()).filter(Boolean);
    const ruleLine = lines.find(l => l.startsWith("- "));
    if (ruleLine) return ruleLine.slice(2);
    const aiLine = lines.find(l => l.includes("Nhận định của AI"));
    if (aiLine) return aiLine.replace(/^Nhận định của AI:?\s*/i, "");
    return lines[0];
  }

  // Trạng thái xử lý (New / Investigating / Contained / False Positive) lưu ở SQLite, lấy qua /api/alerts
  const SocStatus = { map: {}, last: 0 };
  async function loadSocStatus(force) {
    if (!force && Date.now() - SocStatus.last < 5000) return;
    SocStatus.last = Date.now();
    try {
      const rows = await (await fetch("/api/alerts?limit=1000")).json();
      const map = {};
      rows.forEach(r => { map[r.id] = r; });
      const changed = JSON.stringify(map) !== JSON.stringify(SocStatus.map);
      SocStatus.map = map;
      if (changed && State.activeView === "alerts") renderAlertsView(true);
    } catch (e) { /* server cũ chưa có API -> bỏ qua */ }
  }

  function renderAlertsView(fromSoc) {
    const tableBody = $("#alertsTableBody");
    if (!tableBody) return;
    if (!fromSoc) loadSocStatus();

    const query = ($("#alertsSearchInput") ? $("#alertsSearchInput").value : "").toLowerCase().trim();
    let list = State.analyses.filter(a => a.label === "ALERT").sort(byTimeDesc);

    if (query) {
      list = list.filter(a => (a.host + " " + a.reason + " " + a.id).toLowerCase().includes(query));
    }

    if (!list.length) {
      tableBody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding:32px; color:var(--text-muted)">Không tìm thấy cảnh báo nào phù hợp</td></tr>`;
      return;
    }

    tableBody.innerHTML = list.map(a => `
      <tr data-incident-id="${escapeHtml(a.id)}">
        <td class="mono-text" style="white-space:nowrap">${formatTime(a.ts)}</td>
        <td><b>${escapeHtml(a.host)}</b><div style="font-size:11px; color:var(--text-muted)">${escapeHtml(a.agent)}</div></td>
        <td>${renderMitreBadges(a.stages)}</td>
        <td><span class="severity-pill critical">${escapeHtml(a.label)}</span></td>
        <td><span class="engine-source-tag">${escapeHtml(a.source.toUpperCase())}</span></td>
        <td><span class="mitre-badge">${escapeHtml((SocStatus.map[a.id] || {}).status || "New")}</span></td>
        <td class="reason-cell" style="max-width:380px;"><div>${escapeHtml(extractReasonHeadline(a.reason))}</div></td>
      </tr>
    `).join("");
  }

  function renderEventsView() {
    const tableBody = $("#eventsTableBody");
    if (!tableBody) return;

    const query = ($("#eventsSearchInput") ? $("#eventsSearchInput").value : "").toLowerCase().trim();
    const chanFilter = $("#eventsChannelFilter") ? $("#eventsChannelFilter").value : "";

    let list = State.events.slice().sort(byTimeDesc);
    if (chanFilter) list = list.filter(e => e.channel === chanFilter);
    if (query) {
      list = list.filter(e => (e.event_id + " " + e.host + " " + e.user + " " + e.rule + " " + e.summary).toLowerCase().includes(query));
    }

    if (!list.length) {
      tableBody.innerHTML = `<tr><td colspan="6" style="text-align:center; padding:32px; color:var(--text-muted)">Chưa có sự kiện nào</td></tr>`;
      return;
    }

    tableBody.innerHTML = list.slice(0, 300).map(e => `
      <tr data-event-id="${escapeHtml(e.id)}">
        <td class="mono-text" style="white-space:nowrap">${formatTime(e.ts)}</td>
        <td><span class="severity-pill ${e.level >= 12 ? 'critical' : (e.level >= 8 ? 'high' : (e.level >= 5 ? 'medium' : 'low'))}">Lv.${e.level}</span></td>
        <td><b>${e.event_id}</b> <span style="font-size:12px; color:var(--text-muted)">${escapeHtml(e.title)}</span></td>
        <td>${escapeHtml(e.host)}</td>
        <td>${escapeHtml(e.user || "-")}</td>
        <td class="mono-text" style="max-width:380px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(e.summary)}</td>
      </tr>
    `).join("");
  }

  function renderAgentsView() {
    const tableBody = $("#agentsTableBody");
    if (!tableBody) return;

    const list = State.agents;
    if (!list.length) {
      tableBody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding:32px; color:var(--text-muted)">Chưa có agent nào kết nối</td></tr>`;
      return;
    }
    tableBody.innerHTML = list.map(ag => `
      <tr>
        <td>
          <span class="endpoint-pill ${ag.status === "active" ? "online" : "alert"}">
            ${ag.status === "active" ? "● Active" : "Disconnected"}
          </span>
        </td>
        <td class="mono-text"><b>${escapeHtml(ag.client_id)}</b></td>
        <td>${escapeHtml(ag.hostname)}</td>
        <td>${ag.events || 0}</td>
        <td>${ag.alerts ? `<span class="severity-pill critical">${ag.alerts}</span>` : "0"}</td>
        <td>${ag.last_verdict ? `<span class="severity-pill ${ag.last_verdict === 'ALERT' ? 'critical' : 'low'}">${escapeHtml(ag.last_verdict)}</span>` : "-"}</td>
        <td>${ag.last_seen ? timeAgo(ag.last_seen) : "--"}</td>
      </tr>
    `).join("");
  }

  function renderTerminalView() {
    const termBox = $("#terminalWindow");
    if (!termBox) return;

    const filter = ($("#terminalFilter") ? $("#terminalFilter").value : "").toLowerCase().trim();
    const lines = State.terminal.filter(t => !filter || t.line.toLowerCase().includes(filter));

    termBox.innerHTML = lines.map(t => {
      let cls = "term-dim";
      if (/PHAT HIEN TAN CONG|ALERT/i.test(t.line)) cls = "term-alert";
      else if (/Error|Loi|Traceback|failed/i.test(t.line)) cls = "term-warn";
      else if (/\[OK\]|NORMAL|started/i.test(t.line)) cls = "term-ok";
      else if (/\[\+\]|\[\*\]/i.test(t.line)) cls = "term-info";

      return `<div class="term-line ${cls}"><span class="term-ts">${formatShortTime(t.ts)}</span>${escapeHtml(t.line)}</div>`;
    }).join("");

    if (State.autoScrollTerminal) {
      termBox.scrollTop = termBox.scrollHeight;
    }
  }

  function renderCurrentView() {
    if (State.activeView === "overview") { renderOverview(); renderMitreMttr(); }
    else if (State.activeView === "alerts") renderAlertsView();
    else if (State.activeView === "events") renderEventsView();
    else if (State.activeView === "agents") renderAgentsView();
    else if (State.activeView === "terminal") renderTerminalView();
  }

  // -------------------------------------------------------------------------
  // 6. Drawer Inspector
  // -------------------------------------------------------------------------
  function openIncidentDrawer(incident) {
    const drawer = $("#inspectorDrawer");
    const backdrop = $("#drawerBackdrop");
    const content = $("#drawerContent");
    if (!drawer || !backdrop || !content) return;

    content.innerHTML = `
      <div class="drawer-header">
        <div>
          <h3>Sự Cố: ${escapeHtml(incident.id)}</h3>
          <p style="font-size:12px; color:var(--text-muted)">Thời gian: ${formatTime(incident.ts)}</p>
        </div>
        <button class="drawer-close-btn" id="drawerCloseBtn">✕</button>
      </div>
      <div class="drawer-body">
        <div>
          <div class="drawer-section-title">Trạng Thái & Mức Độ</div>
          <div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap;">
            <span class="severity-pill critical">${escapeHtml(incident.label)}</span>
            <span class="engine-source-tag">${escapeHtml(incident.source.toUpperCase())}</span>
            <span class="mono-text" style="color:var(--text-muted)">Mô hình: ${escapeHtml(incident.model || "Local Engine")}</span>
          </div>
        </div>

        <div>
          <div class="drawer-section-title">Máy Đích (Endpoint Target)</div>
          <div style="background:var(--bg-surface-subtle); padding:12px; border-radius:var(--radius-md); font-size:13px;">
            <div><b>Host:</b> ${escapeHtml(incident.host)}</div>
            <div><b>IP Agent:</b> ${escapeHtml(incident.agent)}</div>
          </div>
        </div>

        <div>
          <div class="drawer-section-title">Kỹ Thuật Tấn Công (MITRE ATT&CK)</div>
          <div>${renderMitreBadges(incident.stages)}</div>
        </div>

        <div>
          <div class="drawer-section-title">Nhận Định Phân Tích Kỹ Thuật</div>
          <div class="drawer-raw-box" style="white-space:pre-wrap; line-height:1.5;">${escapeHtml(incident.reason)}</div>
        </div>

        <div>
          <div class="drawer-section-title">Hành Động SOAR <span id="socStatusLabel" class="mitre-badge">${escapeHtml((SocStatus.map[incident.id] || {}).status || "New")}</span></div>
          <div style="display:flex; gap:8px; flex-wrap:wrap;">
            ${[["isolate_host", "Isolate Host"], ["block_ip", "Block Source IP"], ["unblock_ip", "Unblock Source IP"], ["assign", "Assign to Analyst"], ["false_positive", "Mark as False Positive"]]
              .map(([k, l]) => `<button class="select-pill" data-soar="${k}">${l}</button>`).join("")}
          </div>
          <div id="socActionLog" style="font-size:11.5px; color:var(--text-muted); margin-top:8px;">Chỉ cập nhật trạng thái trong CSDL, không tác động lên máy thật.</div>
        </div>

        ${incident.evidence && incident.evidence.length ? `
          <div>
            <div class="drawer-section-title">Mã Sự Kiện Bằng Chứng</div>
            <div style="display:flex; gap:6px; flex-wrap:wrap;">
              ${incident.evidence.map(e => `<span class="mitre-badge">Event ${escapeHtml(e)}</span>`).join("")}
            </div>
          </div>
        ` : ""}
      </div>
    `;

    drawer.classList.add("active");
    backdrop.classList.add("active");

    const closeBtn = $("#drawerCloseBtn");
    if (closeBtn) closeBtn.onclick = closeDrawer;

    content.querySelectorAll("[data-soar]").forEach(btn => btn.onclick = async () => {
      try {
        const send = () => fetch("/api/alerts/" + encodeURIComponent(incident.id) + "/action", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Api-Key": localStorage.getItem("winlog_token") || "" },
          body: JSON.stringify({ action: btn.dataset.soar, analyst: ($("#adminName") || {}).textContent || "analyst" })
        });
        let r = await send();
        if (r.status === 401) {  // server bật API_TOKEN: hỏi một lần, lưu lại cho các lần sau
          const t = prompt("Nhập API_TOKEN của server (trong file .env) để thực hiện hành động SOAR:");
          if (!t) return;
          localStorage.setItem("winlog_token", t.trim());
          r = await send();
        }
        if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.status);
        const d = await r.json();
        $("#socStatusLabel").textContent = d.status;
        $("#socActionLog").innerHTML = fmtSocLog(d.actions);
        showToast("Đã cập nhật: " + btn.textContent, "info");
        loadSocStatus(true);
      } catch (e) { showToast("Lỗi: " + e.message, "alert"); }
    });

    // nạp trạng thái và lịch sử hành động đã lưu trong SQLite
    fetch("/api/alerts/" + encodeURIComponent(incident.id)).then(r => r.ok ? r.json() : null).then(d => {
      if (!d || !$("#socStatusLabel")) return;
      $("#socStatusLabel").textContent = d.status;
      if (d.actions.length) $("#socActionLog").innerHTML = fmtSocLog(d.actions);
    }).catch(() => {});
  }

  function fmtSocLog(actions) {
    return actions.map(x => `${escapeHtml(x.ts.replace("T", " "))} – ${escapeHtml(x.action)} (${escapeHtml(x.by)})` +
      (x.detail ? `<div style="opacity:.85">↳ ${escapeHtml(x.detail)}</div>` : "")).join("<br>");
  }

  // Top kỹ thuật MITRE (đếm từ các cảnh báo đang hiển thị) + MTTR lấy từ SQLite qua /api/stats
  const MttrCache = { at: 0, text: "" };
  function renderMitreMttr() {
    const list = $("#topMitreList");
    if (!list) return;
    const counts = {};
    State.analyses.filter(a => a.label === "ALERT").forEach(a => {
      new Set((a.stages || []).join(" ").match(/T\d{4}(?:\.\d{3})?/g) || []).forEach(t => { counts[t] = (counts[t] || 0) + 1; });
    });
    const top = Object.entries(counts).sort((x, y) => y[1] - x[1]).slice(0, 5);
    list.innerHTML = top.length ? top.map(([t, n]) => `
      <div class="category-stat-row">
        <div class="category-stat-name"><span class="mitre-badge">${escapeHtml(t)}</span></div>
        <div class="category-stat-value"><span>${n}</span></div>
      </div>`).join("") : `<div style="font-size:12.5px; color:var(--text-muted); padding:6px 0;">Chưa có cảnh báo nào.</div>`;

    const line = $("#mttrLine");
    if (!line) return;
    line.textContent = MttrCache.text || "MTTR: đang tải...";
    if (Date.now() - MttrCache.at < 10000) return;
    MttrCache.at = Date.now();
    fetch("/api/stats").then(r => r.json()).then(s => {
      MttrCache.text = s.mttr_minutes > 0 ? `MTTR trung bình: ${s.mttr_minutes} phút` : "MTTR: chưa có cảnh báo nào được xử lý";
      if ($("#mttrLine")) $("#mttrLine").textContent = MttrCache.text;
    }).catch(() => {});
  }

  function openEventDrawer(eventItem) {
    const drawer = $("#inspectorDrawer");
    const backdrop = $("#drawerBackdrop");
    const content = $("#drawerContent");
    if (!drawer || !backdrop || !content) return;

    content.innerHTML = `
      <div class="drawer-header">
        <div>
          <h3>Event ${eventItem.event_id} · ${escapeHtml(eventItem.title)}</h3>
          <p style="font-size:12px; color:var(--text-muted)">Kênh: ${escapeHtml(eventItem.channel)} · ${formatTime(eventItem.ts)}</p>
        </div>
        <button class="drawer-close-btn" id="drawerCloseBtn">✕</button>
      </div>
      <div class="drawer-body">
        <div>
          <div class="drawer-section-title">Thông Tin Cơ Bản</div>
          <div style="background:var(--bg-surface-subtle); padding:12px; border-radius:var(--radius-md); font-size:13px; line-height:1.6;">
            <div><b>Máy trạm:</b> ${escapeHtml(eventItem.host)} (${escapeHtml(eventItem.agent)})</div>
            <div><b>Tài khoản:</b> ${escapeHtml(eventItem.user || "-")}</div>
            <div><b>Địa chỉ IP:</b> ${escapeHtml(eventItem.ip || "-")}</div>
            <div><b>Mức độ nguy hại:</b> Level ${eventItem.level}</div>
            <div><b>Luật đối chiếu:</b> ${escapeHtml(eventItem.rule)}</div>
          </div>
        </div>

        <div>
          <div class="drawer-section-title">Tóm Tắt Tiến Trình / Lệnh</div>
          <div class="drawer-raw-box">${escapeHtml(eventItem.summary)}</div>
        </div>

        <div>
          <div class="drawer-section-title">Dữ Liệu Gốc (EventData)</div>
          <div class="drawer-raw-box">${escapeHtml(JSON.stringify(eventItem.data, null, 2))}</div>
        </div>
      </div>
    `;

    drawer.classList.add("active");
    backdrop.classList.add("active");

    const closeBtn = $("#drawerCloseBtn");
    if (closeBtn) closeBtn.onclick = closeDrawer;
  }

  function closeDrawer() {
    const drawer = $("#inspectorDrawer");
    const backdrop = $("#drawerBackdrop");
    if (drawer) drawer.classList.remove("active");
    if (backdrop) backdrop.classList.remove("active");
  }

  // -------------------------------------------------------------------------
  // 7. Data Mode Controller (Live Server vs Mock Demo)
  // -------------------------------------------------------------------------
  const byTimeDesc = (a, b) => (Date.parse(b.ts) || 0) - (Date.parse(a.ts) || 0);

  function categoryDistribution() {
    const c = id => Number((State.categories || {})[id] || 0);
    return {
      totalEvents: State.totals.events || State.events.length,
      categories: [
        { name: "Process (4688)", count: c(4688), change: "+0%", level: "med" },
        { name: "PowerShell (4104)", count: c(4104), change: "+0%", level: "high" },
        { name: "Logon / Auth (4624)", count: c(4624), change: "+0%", level: "crit" }
      ]
    };
  }

  // Mock Data: toàn bộ dữ liệu lấy từ CSDL thật siem.db (/api/db), không nhận realtime
  async function activateMockMode() {
    State.isMock = true;
    State.autoFallback = false;  // bấm Mock bằng tay thì không tự quay lại Live
    // đóng SSE: không trộn sự kiện realtime vào, và tránh onerror tự kéo về Live khi server đóng stream
    if (window._sseConnection) { window._sseConnection.close(); window._sseConnection = null; }

    const statusPill = $("#connStatusText");
    if (statusPill) statusPill.textContent = "Dữ liệu CSDL (siem.db)";
    const statusDot = $("#connStatusDot");
    if (statusDot) statusDot.className = "status-indicator-dot";

    $("#btnModeLive").classList.remove("active");
    $("#btnModeMock").classList.add("active");
    if ($("#modeDemoBanner")) $("#modeDemoBanner").classList.add("active");

    let d;
    try {
      const r = await fetch("/api/db");
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      d = await r.json();
    } catch (err) {
      d = { events: [], analyses: [], agents: [], terminal: [], categories: {}, totals: { events: 0, alerts: 0, analyses: 0 } };
      showToast("Không đọc được CSDL từ server: " + err.message, "alert");
    }
    if (!State.isMock) return;  // người dùng đã bấm Live trong lúc chờ

    Object.assign(State, {
      events: d.events || [],
      analyses: d.analyses || [],
      agents: d.agents || [],
      terminal: d.terminal || [],
      totals: d.totals,
      categories: d.categories || {}
    });
    State.distribution = categoryDistribution();

    showToast(`Mock Data từ CSDL: ${State.totals.events.toLocaleString()} sự kiện, ${State.totals.alerts} cảnh báo`, "info");
    renderCurrentView();
    loadSocStatus(true);
  }

  async function activateLiveMode() {
    State.isMock = false;
    $("#btnModeLive").classList.add("active");
    $("#btnModeMock").classList.remove("active");
    if ($("#modeDemoBanner")) $("#modeDemoBanner").classList.remove("active");

    const statusPill = $("#connStatusText");
    if (statusPill) statusPill.textContent = "Đang kết nối Server Live (8443)...";

    showToast("Đang đồng bộ dữ liệu thời gian thực từ Server (8443)...", "info");

    try {
      const res = await fetch("/api/state");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();

      Object.assign(State, {
        events: data.events || [],
        analyses: data.analyses || [],
        agents: data.agents || [],
        terminal: data.terminal || [],
        totals: data.totals || { events: (data.events || []).length, alerts: 0, analyses: 0 },
        categories: data.categories || {},
        seq: data.seq || 0
      });

      State.distribution = categoryDistribution();

      if (statusPill) statusPill.textContent = "Kết nối Server Live (8443)";
      const statusDot = $("#connStatusDot");
      if (statusDot) statusDot.className = "status-indicator-dot pulse";

      showToast(`Kết nối Live thành công: ${State.events.length} sự kiện, ${State.analyses.length} phân tích`, "success");
      renderCurrentView();
      startSSEStream();
    } catch (err) {
      console.warn("Live backend unreachable, falling back to mock mode:", err);
      showToast("Không thể kết nối Server 8443, tự động chuyển về chế độ Mock Demo", "alert");
      activateMockMode();
      // server có thể đang khởi động lại: tự thử Live lại, trừ khi người dùng đã bấm Mock
      State.autoFallback = true;
      setTimeout(() => { if (State.isMock && State.autoFallback) activateLiveMode(); }, 10000);
    }
  }

  function startSSEStream() {
    if (window._sseConnection) {
      window._sseConnection.close();
    }

    try {
      const es = new EventSource("/api/stream?since=" + State.seq);
      window._sseConnection = es;

      es.onopen = () => {
        const statusPill = $("#connStatusText");
        if (statusPill) statusPill.textContent = "Kết nối Live (SSE)";
      };

      es.onerror = () => {
        es.close();
        setTimeout(activateLiveMode, 4000);
      };

      es.addEventListener("event", m => {
        const ev = JSON.parse(m.data);
        State.events.unshift(ev);
        State.totals.events++;
        State.categories[ev.event_id] = (State.categories[ev.event_id] || 0) + 1;
        if (State.events.length > 3000) State.events.pop();
        if (State.activeView === "overview" || State.activeView === "events") renderCurrentView();
      });

      es.addEventListener("analysis", m => {
        const an = JSON.parse(m.data);
        State.analyses.unshift(an);
        if (an.label === "ALERT") State.totals.alerts++;
        if (State.activeView === "overview" || State.activeView === "alerts") renderCurrentView();
      });

      es.addEventListener("agent", m => {
        State.agents = JSON.parse(m.data);
        if (State.activeView === "overview" || State.activeView === "agents") renderCurrentView();
      });

      es.addEventListener("term", m => {
        const t = JSON.parse(m.data);
        State.terminal.push(t);
        if (State.terminal.length > 1000) State.terminal.shift();
        if (State.activeView === "terminal") renderTerminalView();
      });
    } catch (e) {
      console.error("SSE stream error", e);
    }
  }

  // -------------------------------------------------------------------------
  // 8. Initialization & Event Bindings
  // -------------------------------------------------------------------------
  document.addEventListener("DOMContentLoaded", () => {
    // 1. Setup Theme
    applyTheme(State.theme);
    $("#themeToggleBtn").addEventListener("click", () => {
      applyTheme(State.theme === "dark" ? "light" : "dark");
    });

    // Giao diện theo mùa: nhớ lựa chọn; mặc định "Theo lịch Việt Nam" (ngoài dịp lễ trông như giao diện mặc định)
    const seasonChoice = () => localStorage.getItem("winlog_season") || "auto";
    const seasonSel = $("#seasonSelect");
    if (seasonSel) {
      seasonSel.value = seasonChoice();
      seasonSel.addEventListener("change", () => {
        localStorage.setItem("winlog_season", seasonSel.value);
        applySeason(seasonSel.value, true, true);
      });
    }
    renderSeasonMute();
    $("#seasonMuteBtn")?.addEventListener("click", () => {
      localStorage.setItem("winlog_season_mute", seasonMuted() ? "0" : "1");
      renderSeasonMute();
      if (!seasonMuted()) playSeasonSound(document.documentElement.dataset.season);  // bật lại thì phát thử một lần để biết đã có tiếng
    });
    applySeason(seasonChoice(), true);
    setInterval(() => applySeason(seasonChoice(), false), 36e5);  // để trang mở qua ngày mới vẫn đổi đúng dịp lễ

    // 2. Setup Stored Admin Profile
    updateAdminUI(State.adminProfile.name, State.adminProfile.role);

    // Profile Click to Edit
    const adminBtn = $("#adminProfileBtn");
    if (adminBtn) adminBtn.addEventListener("click", openProfileModal);

    const btnCancelModal = $("#btnCancelProfileModal");
    if (btnCancelModal) btnCancelModal.addEventListener("click", closeProfileModal);

    const btnCancel = $("#btnCancelProfile");
    if (btnCancel) btnCancel.addEventListener("click", closeProfileModal);

    const btnSave = $("#btnSaveProfile");
    if (btnSave) btnSave.addEventListener("click", saveProfileModal);

    // Quick chips
    $$(".quick-chip").forEach(chip => {
      chip.addEventListener("click", () => {
        $("#inputAdminName").value = chip.dataset.name;
        $("#inputAdminRole").value = chip.dataset.role;
      });
    });

    // 3. Navigation items
    $$(".nav-item").forEach(item => {
      item.addEventListener("click", () => showView(item.dataset.view));
    });

    // 4. Mode Toggles (Live / Mock): nhớ chế độ người dùng bấm để F5 / "Làm Mới Trạng Thái" mở lại đúng chế độ
    const chooseMode = mode => () => {
      localStorage.setItem("winlog_mode", mode);
      (mode === "mock" ? activateMockMode : activateLiveMode)();
    };
    $("#btnModeLive").addEventListener("click", chooseMode("live"));
    const setSidebar = open => document.body.classList.toggle("sidebar-open", open);
    if ($("#menuToggleBtn")) $("#menuToggleBtn").addEventListener("click", () => setSidebar(!document.body.classList.contains("sidebar-open")));
    if ($("#sidebarBackdrop")) $("#sidebarBackdrop").addEventListener("click", () => setSidebar(false));
    $$(".nav-item").forEach(item => item.addEventListener("click", () => setSidebar(false)));
    $("#btnModeMock").addEventListener("click", chooseMode("mock"));

    const btnSwitchToLive = $("#btnSwitchToLiveBanner");
    if (btnSwitchToLive) btnSwitchToLive.addEventListener("click", chooseMode("live"));
    if ($("#barChartFilter")) $("#barChartFilter").addEventListener("change", renderCharts);

    // 5. Drawer Backdrop
    $("#drawerBackdrop").addEventListener("click", closeDrawer);
    document.addEventListener("keydown", e => {
      if (e.key === "Escape") {
        closeDrawer();
        closeProfileModal();
      }
    });

    // 6. Table Click Delegation (Incident / Event Inspector)
    document.body.addEventListener("click", e => {
      const incidentRow = e.target.closest("tr[data-incident-id]");
      if (incidentRow) {
        const id = incidentRow.dataset.incidentId;
        const item = State.analyses.find(a => a.id === id);
        if (item) openIncidentDrawer(item);
        return;
      }

      const eventRow = e.target.closest("tr[data-event-id]");
      if (eventRow) {
        const id = eventRow.dataset.eventId;
        const ev = State.events.find(x => x.id === id);
        if (ev) openEventDrawer(ev);
      }
    });

    // 7. Search Inputs
    ["alertsSearchInput", "eventsSearchInput", "terminalFilter"].forEach(id => {
      const el = $(`#${id}`);
      if (el) el.addEventListener("input", renderCurrentView);
    });

    const chanFilter = $("#eventsChannelFilter");
    if (chanFilter) chanFilter.addEventListener("change", renderCurrentView);

    // 8. Terminal Clear Button
    const termClear = $("#terminalClearBtn");
    if (termClear) termClear.addEventListener("click", () => {
      State.terminal = [];
      renderTerminalView();
    });

    // 9. Update Current Date in Header
    const dateEl = $("#currentDateDisplay");
    if (dateEl) {
      const now = new Date();
      const L = window.WinLogSeason.solarToLunar(now.getDate(), now.getMonth() + 1, now.getFullYear());
      dateEl.textContent = now.toLocaleDateString("vi-VN", {
        weekday: "long", year: "numeric", month: "long", day: "numeric"
      }) + ` (${L.day}/${L.month}${L.leap ? " nhuận" : ""} âm lịch)`;
    }

    // 10. Initial Load
    const savedView = location.hash.slice(1);
    if (document.getElementById("view-" + savedView)) showView(savedView);
    if (localStorage.getItem("winlog_mode") === "mock") activateMockMode(); else activateLiveMode();
  });

})();
