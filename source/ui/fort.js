// The fort: nine walls of five blocks, one block for each check, standing on contour-line
// terrain. Everything is projected and drawn by hand on a 2D canvas.
"use strict";

// R fits five blocks between two corner towers, and G scales everything around the walls to match.
const TAU = Math.PI * 2, SIDES = 9, PER = 5, LAMP = 100, R = 125, APO = R * Math.cos(Math.PI / SIDES), G = APO / 90;
const still = matchMedia("(prefers-reduced-motion: reduce)");
const LOOK = {
  holding: { h: 21, top: [232, 255, 250], in: [128, 240, 220], out: [26, 84, 96] },
  weak: { h: 12, top: [255, 232, 176], in: [255, 190, 70], out: [122, 78, 18] },
  gap: { h: 0, top: [255, 120, 120], in: [255, 77, 94], out: [120, 20, 34] },
  unused: { h: 21, top: [190, 202, 244], in: [122, 140, 206], out: [40, 50, 96] },
  unknown: { h: 21, top: [120, 160, 166], in: [90, 130, 138], out: [40, 72, 80], wire: true },
  waiting: { h: 1.6, top: [44, 84, 92], in: [34, 66, 74], out: [16, 40, 48] },
};
const css = (c, a = 1) => `rgba(${c[0] | 0},${c[1] | 0},${c[2] | 0},${a})`;
const mix = (a, b, t) => a.map((v, i) => v + (b[i] - v) * t);
const ease = (t) => 1 - Math.pow(1 - Math.min(1, Math.max(0, t)), 3);

// Contour lines of a made-up landscape, worked out once. Each is one long line, because drawing
// thousands of tiny ones is what makes a slow graphics card stutter: [band, height, x, y, x, y, ...].
const BANDS = [[150, 0.5], [230, 0.4], [300, 0.28], [370, 0.17], [430, 0.08]];
const TERRAIN = (() => {
  const rise = (x, y) => {
    const r = Math.hypot(x, y), edge = Math.min(1, Math.max(0, (r - 170) / 200));
    const n = Math.sin(x * 0.013 + 1.7) * Math.cos(y * 0.011 - 0.6) + 0.55 * Math.sin(x * 0.027 - y * 0.021 + 2.1) + 0.3 * Math.cos(x * 0.041 + y * 0.047);
    return edge * edge * (3 - 2 * edge) * (n + 0.75) * 46;
  };
  const step = 10, size = 480, lines = [];
  for (let x = -size; x < size; x += step) {
    for (let y = -size; y < size; y += step) {
      const c = [[x, y], [x + step, y], [x + step, y + step], [x, y + step]].map(([a, b]) => [a, b, rise(a, b)]);
      const hs = c.map((p) => p[2]);
      for (let lv = Math.ceil(Math.min(...hs) / 7) * 7 || 7; lv < Math.max(...hs); lv += 7) {
        const cut = [];
        for (let i = 0; i < 4; i++) {
          const p = c[i], q = c[(i + 1) % 4];
          if ((p[2] < lv) !== (q[2] < lv)) {
            const t = (lv - p[2]) / (q[2] - p[2]);
            cut.push([p[0] + (q[0] - p[0]) * t, p[1] + (q[1] - p[1]) * t]);
          }
        }
        for (let i = 0; i + 1 < cut.length; i += 2) {
          const d = Math.hypot(cut[i][0], cut[i][1]);
          if (d < size - 10) lines.push([...cut[i], ...cut[i + 1], lv, d]);
        }
      }
    }
  }
  // Join the pieces that touch.
  const at = (x, y, lv) => `${Math.round(x * 50)},${Math.round(y * 50)},${lv}`, ends = new Map(), used = new Set(), out = [];
  lines.forEach((l, i) => { for (const k of [at(l[0], l[1], l[4]), at(l[2], l[3], l[4])]) ends.set(k, [...(ends.get(k) || []), i]); });
  const follow = (pts, lv) => {
    for (;;) {
      const [x, y] = pts[pts.length - 1], next = (ends.get(at(x, y, lv)) || []).find((i) => !used.has(i));
      if (next === undefined) return pts;
      used.add(next);
      const l = lines[next];
      pts.push(at(l[0], l[1], lv) === at(x, y, lv) ? [l[2], l[3]] : [l[0], l[1]]);
    }
  };
  // Leave out points that sit on a straight line between their neighbors.
  const thin = (p) => {
    if (p.length < 3) return p;
    const [a, b] = [p[0], p[p.length - 1]], dx = b[0] - a[0], dy = b[1] - a[1], len = Math.hypot(dx, dy);
    let far = 0, best = 0;
    p.forEach((q, i) => { const d = len < 1e-6 ? Math.hypot(q[0] - a[0], q[1] - a[1]) : Math.abs(dy * (q[0] - a[0]) - dx * (q[1] - a[1])) / len; if (d > far) { far = d; best = i; } });
    return far < 0.3 ? [a, b] : [...thin(p.slice(0, best + 1)), ...thin(p.slice(best)).slice(1)];
  };
  const band = ([x, y]) => { const d = Math.hypot(x, y); let i = BANDS.length - 1; while (i && d < BANDS[i][0]) i--; return i; };
  lines.forEach((l, i) => {
    if (used.has(i)) return;
    used.add(i);
    const lv = l[4], whole = thin([...follow([[l[0], l[1]]], lv).slice(1).reverse(), ...follow([[l[0], l[1]], [l[2], l[3]]], lv)]);
    for (let n = 1, from = 0; n < whole.length; n++) if (n === whole.length - 1 || band(whole[n]) !== band(whole[from])) { out.push([band(whole[from]), lv, ...whole.slice(from, n + 1).flat()]); from = n; }
  });
  return out;
})();

class Fort {
  constructor(canvas, { small = false, onPick, names = [], walls = [], cx = 0.5, cy = 0.56, zoom = 1 } = {}) {
    Object.assign(this, { canvas, small, onPick, names, walls, cx, cy, zoom });
    this.g = canvas.getContext("2d");
    this.yaw = 0.25;
    this.pitch = small ? 0.78 : 0.66;
    this.spin = 0;
    this.blocks = Array.from({ length: SIDES * PER }, () => ({ state: "waiting", from: "waiting", at: -1e9 }));
    this.beam = -1.2;
    this.target = null; // block the searchlight is on while a check runs
    this.hover = this.picked = -1;
    this.frame = 0;
    this.near = 1; // how far the person has zoomed in
    this.pan = [0, 0];
    this.want = { near: 1, pan: [0, 0] }; // where the zoom is heading
    this.coast = 0; // turning left over from a drag
    this.calm = 1; // 1 when the fort turns by itself, 0 while someone holds it
    this.reach = 300;
    if (onPick) this.listen();
    new ResizeObserver(() => this.paint()).observe(canvas);
  }

  set(states, animate = true) {
    const now = performance.now();
    states.forEach((s, i) => {
      const b = this.blocks[i];
      if (b.state !== s) Object.assign(b, { from: b.state, state: s, at: animate && !still.matches ? now : -1e9 });
    });
    this.paint();
  }

  listen() {
    const c = this.canvas;
    let drag = null;
    c.addEventListener("pointerdown", (e) => { drag = { x: e.clientX, yaw: this.yaw, moved: false, last: e.clientX, at: e.timeStamp }; this.coast = 0; c.setPointerCapture(e.pointerId); });
    c.addEventListener("pointermove", (e) => {
      if (drag) {
        const dx = e.clientX - drag.x;
        if (Math.abs(dx) > 4) drag.moved = true;
        if (drag.moved) {
          const ms = Math.max(1, e.timeStamp - drag.at);
          this.coast += ((drag.last - e.clientX) * 0.006 / ms - this.coast) * Math.min(1, ms / 40);
          this.yaw = drag.yaw - dx * 0.006;
          this.swing = null;
          this.held = performance.now();
          this.grip = true;
          Object.assign(drag, { last: e.clientX, at: e.timeStamp });
        }
      }
      const r = c.getBoundingClientRect(), hit = this.at(e.clientX - r.left, e.clientY - r.top);
      if (hit !== this.hover) { this.hover = hit; c.style.cursor = hit >= 0 ? "pointer" : "grab"; }
      this.paint();
    });
    c.addEventListener("pointerup", (e) => { if (drag && !drag.moved && this.hover >= 0) this.onPick(this.hover); this.coast = drag && drag.moved && e.timeStamp - drag.at < 80 ? Math.max(-0.003, Math.min(0.003, this.coast)) : 0; drag = null; this.grip = false; });
    c.addEventListener("pointerleave", () => { this.hover = -1; this.paint(); });
    c.addEventListener("wheel", (e) => {
      if (e.ctrlKey) return; // that zooms the whole window
      e.preventDefault();
      const r = c.getBoundingClientRect();
      this.zoomBy(Math.exp(-e.deltaY * 0.0015), e.clientX - r.left, e.clientY - r.top);
    }, { passive: false });
  }

  // zoomBy keeps the point under the mouse where it is. Zooming back out recenters the fort.
  zoomBy(by, x = this.canvas.clientWidth * this.cx, y = this.canvas.clientHeight * this.cy) {
    const was = this.want, to = Math.min(3, Math.max(1, was.near * by)), k = to / was.near, px = x - this.canvas.clientWidth * this.cx, py = y - this.canvas.clientHeight * this.cy;
    this.want = { near: to, pan: to === 1 ? [0, 0] : [px - (px - was.pan[0]) * k, py - (py - was.pan[1]) * k] };
    if (still.matches || !this.frame) Object.assign(this, { near: to, pan: this.want.pan });
    this.canvas.parentNode.classList.toggle("near", to > 1);
    this.paint();
  }

  at(x, y) {
    let best = -1;
    for (const [i, path] of this.hits || []) if (this.g.isPointInPath(path, x * this.dpr, y * this.dpr)) best = i;
    return best;
  }

  // turnTo swings the camera so that a block faces the viewer.
  turnTo(i) {
    const mid = -Math.PI / 2 + Math.floor(i / PER) * TAU / SIDES;
    let d = (Math.PI / 2 - mid - this.yaw) % TAU;
    if (d > Math.PI) d -= TAU;
    if (d < -Math.PI) d += TAU;
    if (still.matches) { this.yaw += d; this.paint(); return; }
    this.swing = { from: this.yaw, by: d, at: performance.now() };
  }

  start() {
    if (this.frame) return;
    this.last = performance.now();
    let late = 0, before = 0;
    const tick = (t) => {
      if (!this.canvas.isConnected) return this.stop();
      this.frame = requestAnimationFrame(tick);
      if (document.hidden) return;
      // Turning by itself is slow, so 60 or so frames a second look the same as 240 and leave the laptop cool.
      if (t - this.last < 13 && !this.grip && !this.swing && Math.abs(this.want.near - this.near) < 0.002 && Math.abs(this.coast) < 1e-5) return;
      const gap = t - before; // a graphics card that can't keep up gets fewer pixels to draw, and the motion stays smooth
      before = t;
      if (gap > 24 && gap < 120) late++; else if (late > 0) late -= 0.5;
      if (late > 30 && Fort.detail > 0.6) { Fort.detail *= 0.82; late = 0; }
      this.draw(t);
    };
    this.frame = requestAnimationFrame(tick);
  }
  stop() { cancelAnimationFrame(this.frame); this.frame = 0; }
  paint() { if (!this.frame && !this.due) this.due = requestAnimationFrame((t) => { this.due = 0; this.draw(t); }); }

  p(x, y, z) {
    const a = x * this.c - y * this.s, b = x * this.s + y * this.c;
    const k = 620 / (620 - (b * this.cp + z * this.sp));
    return [this.ox + a * k * this.k, this.oy + (b * this.sp - z * this.cp) * k * this.k];
  }

  poly(pts, fill, stroke, width = 1) {
    const g = this.g;
    g.beginPath();
    pts.forEach((q, i) => (i ? g.lineTo(q[0], q[1]) : g.moveTo(q[0], q[1])));
    g.closePath();
    if (fill) { g.fillStyle = fill; g.fill(); }
    if (stroke) { g.strokeStyle = stroke; g.lineWidth = width * this.dpr; g.stroke(); }
  }

  // prism draws an upright shape from its outline, far faces hidden.
  prism(outline, z0, z1, look, glow = 0) {
    const g = this.g, n = outline.length;
    for (let i = 0; i < n; i++) {
      const a = outline[i], b = outline[(i + 1) % n], nx = b[1] - a[1], ny = a[0] - b[0], len = Math.hypot(nx, ny);
      if ((nx * this.s + ny * this.c) / len <= 0.02) continue; // faces away
      const mx = (a[0] + b[0]) / 2, my = (a[1] + b[1]) / 2, inward = -(nx * mx + ny * my) / (len * Math.hypot(mx, my) || 1);
      const base = mix(look.out, look.in, Math.max(0, inward) * 0.95 + 0.05 + glow * 0.4);
      const lo = this.p(mx, my, z0), hi = this.p(mx, my, z1), grad = g.createLinearGradient(0, lo[1], 0, hi[1] - 0.01);
      grad.addColorStop(0, css(mix(base, [4, 14, 20], inward > 0 ? 0.1 : 0.55)));
      grad.addColorStop(1, css(mix(base, look.top, 0.18)));
      this.poly([this.p(a[0], a[1], z0), this.p(b[0], b[1], z0), this.p(b[0], b[1], z1), this.p(a[0], a[1], z1)], grad);
    }
    this.poly(outline.map((q) => this.p(q[0], q[1], z1)), css(look.top, 0.96));
  }

  glow(x, y, z, r, color, a) {
    const g = this.g, [px, py] = this.p(x, y, z), rr = Math.max(1, r * this.k), gr = g.createRadialGradient(px, py, 0, px, py, rr);
    gr.addColorStop(0, css(color, a));
    gr.addColorStop(0.4, css(color, a * 0.32));
    gr.addColorStop(1, css(color, 0));
    g.fillStyle = gr;
    g.fillRect(px - rr, py - rr, rr * 2, rr * 2);
  }

  draw(t) {
    const c = this.canvas, w = c.clientWidth, h = c.clientHeight;
    if (!w || !h) return;
    this.dpr = Math.min(2, devicePixelRatio || 1) * (this.frame ? Fort.detail : 1);
    if (c.width !== Math.round(w * this.dpr) || c.height !== Math.round(h * this.dpr)) { c.width = Math.round(w * this.dpr); c.height = Math.round(h * this.dpr); }
    const g = this.g, dt = Math.min(60, t - (this.last || t));
    this.last = t;
    if (this.swing) {
      const k = (t - this.swing.at) / 900;
      this.yaw = this.swing.from + this.swing.by * ease(k);
      if (k >= 1) this.swing = null;
    } else if (this.frame && !still.matches) {
      const idle = this.picked < 0 && !(this.held && t - this.held < 4000);
      this.calm += ((idle ? 1 : 0) - this.calm) * Math.min(1, dt / 500); // so it never starts or stops with a jerk
      if (!this.grip) { this.yaw += dt * this.coast; this.coast *= Math.exp(-dt / 200); }
      this.yaw += dt * (this.spin || 0.00006) * this.calm;
    }
    if (this.frame) {
      const k = 1 - Math.exp(-dt / 75);
      this.near += (this.want.near - this.near) * k;
      this.pan = this.pan.map((v, i) => v + (this.want.pan[i] - v) * k);
    }
    Object.assign(this, { c: Math.cos(this.yaw), s: Math.sin(this.yaw), cp: Math.cos(this.pitch), sp: Math.sin(this.pitch) });
    this.k = Math.min(c.width / 330, c.height / (this.small ? 250 : 262)) * this.zoom * this.near / (G * 0.96);
    this.ox = c.width * this.cx + this.pan[0] * this.dpr;
    this.oy = c.height * this.cy + this.pan[1] * this.dpr;
    g.setTransform(1, 0, 0, 1, 0, 0);
    g.clearRect(0, 0, c.width, c.height);
    if (!this.small) this.terrain();
    this.ground();
    this.leaks(t);
    this.solids(t);
    this.light(t, dt); // last, because the beam passes over the walls
    this.tags();
  }

  terrain() {
    const g = this.g, { c, s, cp, sp, ox, oy } = this, paths = BANDS.map(() => new Path2D()), W = this.canvas.width, H = this.canvas.height;
    for (const l of TERRAIN) {
      const path = paths[l[0]], z = l[1];
      let out = 15; // which side of the picture the whole line is on, if any
      const pts = [];
      for (let i = 2; i < l.length; i += 2) { // p(), written out because this runs thousands of times a frame
        const b = l[i] * s + l[i + 1] * c, k = (620 / (620 - (b * cp + z * sp))) * this.k, x = ox + (l[i] * c - l[i + 1] * s) * k, y = oy + (b * sp - z * cp) * k;
        out &= (x < 0 ? 1 : 0) | (x > W ? 2 : 0) | (y < 0 ? 4 : 0) | (y > H ? 8 : 0);
        pts.push(x, y);
      }
      if (out) continue;
      path.moveTo(pts[0], pts[1]);
      for (let i = 2; i < pts.length; i += 2) path.lineTo(pts[i], pts[i + 1]);
    }
    g.lineWidth = this.dpr * 0.9;
    g.lineJoin = "round";
    BANDS.forEach((b, i) => { g.strokeStyle = `rgba(74,190,190,${b[1]})`; g.stroke(paths[i]); });
    g.lineJoin = "miter";
  }

  ring(r, turn = 0, other = r) {
    return Array.from({ length: SIDES * 2 }, (_, i) => {
      const a = -Math.PI / 2 + (i / 2) * TAU / SIDES + turn, q = i % 2 ? r : other;
      return this.p(Math.cos(a) * q, Math.sin(a) * q, 0);
    });
  }

  ground() {
    const g = this.g;
    g.globalCompositeOperation = "lighter";
    this.glow(0, 0, 0, this.small ? 165 : 230, [26, 150, 158], 0.34);
    g.globalCompositeOperation = "source-over";
    const f = Math.cos(Math.PI / SIDES);
    this.poly(this.ring(R + 38, 0, APO + 55), "rgba(12,42,52,.85)", "rgba(120,230,220,.28)");
    this.poly(this.ring(R + 24, 0, (R + 24) * f), "rgba(38,170,176,.30)");
    this.poly(this.ring(R + 13, 0, (R + 13) * f), "rgba(6,20,27,.92)", "rgba(140,250,235,.22)");
    const [x, y] = this.p(0, 0, 0), rr = 92 * G * this.k, yard = g.createRadialGradient(x, y, 0, x, y, rr);
    yard.addColorStop(0, "rgba(176,255,240,.62)");
    yard.addColorStop(0.5, "rgba(66,196,190,.30)");
    yard.addColorStop(1, "rgba(24,92,102,.18)");
    this.poly(this.ring(R - 6, 0, (R - 6) * f), yard);
    if (!this.small && this.walls.length) this.wallNames();
  }

  // Wall names lie flat on the ground, turned so they always read left to right.
  wallNames() {
    const g = this.g;
    g.textAlign = "center";
    g.textBaseline = "middle";
    g.font = '600 11px "Host Grotesk", "Segoe UI", sans-serif';
    this.walls.forEach((name, k) => { // names behind the far walls sit further out, or the walls would hide them
      const a = -Math.PI / 2 + k * TAU / SIDES, nx = Math.cos(a), ny = Math.sin(a), d = APO + 41 + 19 * Math.max(0, -ny), x = nx * d, y = ny * d;
      const o = this.p(x, y, 0), u = this.p(x - ny, y + nx, 0), v = this.p(x + nx, y + ny, 0);
      let ux = u[0] - o[0], uy = u[1] - o[1], vx = v[0] - o[0], vy = v[1] - o[1];
      if (ux < 0) { ux = -ux; uy = -uy; vx = -vx; vy = -vy; }
      if (ux * vy - uy * vx < 0) { vx = -vx; vy = -vy; }
      g.setTransform(ux, uy, vx, vy, o[0], o[1]);
      g.fillStyle = this.picked >= 0 && Math.floor(this.picked / PER) === k ? "#ffffff" : "rgba(170,240,232,.78)";
      g.fillText(name, 0, 0);
    });
    g.setTransform(1, 0, 0, 1, 0, 0);
  }

  spot(i) {
    const k = Math.floor(i / PER), a = -Math.PI / 2 + k * TAU / SIDES, nx = Math.cos(a), ny = Math.sin(a), t = (i % PER - 2) * 13.3;
    return { x: nx * APO - ny * t, y: ny * APO + nx * t, nx, ny };
  }

  // Light escapes through every gap in the wall.
  leaks(t) {
    const g = this.g;
    g.globalCompositeOperation = "lighter";
    this.blocks.forEach((b, i) => {
      if (b.state !== "gap") return;
      const { x, y, nx, ny } = this.spot(i), on = ease((t - b.at) / 900), beat = still.matches ? 1 : 0.86 + 0.14 * Math.sin(t / 420 + i);
      const from = this.p(x, y, 0), to = this.p(x + nx * 120, y + ny * 120, 0), gr = g.createLinearGradient(from[0], from[1], to[0], to[1]);
      gr.addColorStop(0, css([255, 86, 98], 0.4 * on * beat));
      gr.addColorStop(0.35, css([255, 60, 80], 0.14 * on * beat));
      gr.addColorStop(1, css([255, 40, 70], 0));
      const q = (d, s) => this.p(x + nx * d - ny * s, y + ny * d + nx * s, 0);
      for (const e of [1, 0.7, 0.4]) this.poly([q(-5, -5.5 * e), q(-5, 5.5 * e), q(130, 27 * e), q(130, -27 * e)], gr); // stacked, so the edges stay soft
      this.glow(x, y, 3, 30, [255, 70, 88], 0.75 * on * beat);
    });
    g.globalCompositeOperation = "source-over";
  }

  light(t, dt) {
    if (this.small && !this.frame) return;
    let to = this.beam;
    if (this.target != null) {
      const s = this.spot(this.target);
      let d = (Math.atan2(s.y, s.x) - this.beam) % TAU;
      if (d > Math.PI) d -= TAU;
      if (d < -Math.PI) d += TAU;
      to = this.beam + d * (still.matches ? 1 : Math.min(1, dt / 130));
    } else if (!still.matches) to += dt * 0.00032;
    this.beam = to;
    const strong = this.target != null, g = this.g, lamp = this.p(0, 0, LAMP);
    const reach = this.reach += ((strong ? APO + 14 : 300) - this.reach) * (still.matches ? 1 : Math.min(1, dt / 220)); // a checked block is lit directly
    const tip = this.p(Math.cos(to) * reach, Math.sin(to) * reach, 0), gr = g.createRadialGradient(lamp[0], lamp[1], 0, lamp[0], lamp[1], Math.max(40, Math.hypot(tip[0] - lamp[0], tip[1] - lamp[1]) * 0.96));
    gr.addColorStop(0, `rgba(236,255,250,${strong ? 0.42 : 0.17})`);
    gr.addColorStop(0.35, `rgba(140,246,228,${strong ? 0.17 : 0.06})`);
    gr.addColorStop(1, "rgba(80,210,205,0)");
    g.globalCompositeOperation = "lighter";
    for (const half of strong ? [0.17, 0.11, 0.05] : [0.24, 0.15, 0.07]) {
      const far = [];
      for (let i = 0; i <= 6; i++) { const a = to - half + (half * i) / 3; far.push(this.p(Math.cos(a) * reach, Math.sin(a) * reach, 0)); }
      this.poly([lamp, ...far], gr);
    }
    g.globalCompositeOperation = "source-over";
  }

  solids(t) {
    const items = [], g = this.g;
    this.hits = [];
    this.blocks.forEach((b, i) => {
      const s = this.spot(i);
      items.push([s.x * this.s + s.y * this.c, () => this.block(b, i, s, t)]);
    });
    for (let k = 0; k < SIDES; k++) {
      const a = -Math.PI / 2 + (k + 0.5) * TAU / SIDES, x = Math.cos(a) * R, y = Math.sin(a) * R;
      items.push([x * this.s + y * this.c, () => {
        const o = Array.from({ length: 8 }, (_, i) => [x + Math.cos(a + ((i + 0.5) * TAU) / 8) * 9.5, y + Math.sin(a + ((i + 0.5) * TAU) / 8) * 9.5]);
        this.prism(o, 0, 27, { top: [190, 246, 238], in: [88, 200, 190], out: [18, 60, 72] });
        g.globalCompositeOperation = "lighter";
        this.glow(x, y, 30, 15, [170, 255, 240], 0.5);
        g.globalCompositeOperation = "source-over";
      }]);
    }
    items.push([0, () => {
      const hex = (r) => Array.from({ length: SIDES }, (_, i) => [Math.cos((i * TAU) / SIDES) * r, Math.sin((i * TAU) / SIDES) * r]);
      const look = { top: [214, 255, 248], in: [150, 240, 226], out: [44, 118, 128] };
      this.prism(hex(17), 0, 6, look);
      this.prism(hex(9.5), 6, LAMP - 14, look);
      this.prism(hex(15), LAMP - 14, LAMP - 8, look);
      this.prism(hex(7.5), LAMP - 8, LAMP + 3, { top: [255, 255, 255], in: [255, 255, 255], out: [210, 255, 248] });
      this.prism(hex(11), LAMP + 3, LAMP + 6, look);
      g.globalCompositeOperation = "lighter";
      this.glow(0, 0, LAMP, this.target != null ? 62 : 44, [200, 255, 245], 0.8);
      g.globalCompositeOperation = "source-over";
    }]);
    items.sort((a, b) => a[0] - b[0]).forEach((i) => i[1]());
  }

  block(b, i, s, t) {
    const g = this.g, k = ease((t - b.at) / 620), A = LOOK[b.from], B = LOOK[b.state], z = A.h + (B.h - A.h) * k;
    const lift = i === this.picked ? 5 : i === this.hover ? 2.5 : 0;
    b.lift = this.frame && !still.matches ? (b.lift || 0) + (lift - (b.lift || 0)) * 0.24 : lift;
    const raise = b.lift < 0.05 ? 0 : b.lift;
    const w = 5.9, d = 4.6, at = (u, v) => [s.x + s.nx * v - s.ny * u, s.y + s.ny * v + s.nx * u];
    const o = [at(-w, -d), at(-w, d), at(w, d), at(w, -d)];
    const path = new Path2D();
    [[-w, -d], [-w, d], [w, d], [w, -d]].forEach(([u, v], n) => { const q = this.p(...at(u, v), Math.max(z, 8) + raise); n ? path.lineTo(...q) : path.moveTo(...q); });
    path.closePath();
    const foot = new Path2D();
    [[-w, 0], [w, 0]].forEach(([u, v], n) => { const q = this.p(...at(u, v), n ? 0 : 0); n ? foot.lineTo(...q) : foot.moveTo(...q); });
    [[w, 0], [-w, 0]].forEach(([u, v]) => foot.lineTo(...this.p(...at(u, v), Math.max(z, 8) + raise)));
    foot.closePath();
    path.addPath(foot);
    this.hits.push([i, path]);
    if (b.state === "gap") {
      [[-3.4, 1.5, 2.2, 3.2], [2.6, -1.6, 1.7, 2.2], [3.2, 5.5, 1.3, 1.5]].forEach(([u, v, r, h]) => this.prism([at(u - r, v - r), at(u - r, v + r), at(u + r, v + r), at(u + r, v - r)], 0, h * k, LOOK.gap));
      if (raise) this.poly(o.map((q) => this.p(q[0], q[1], 0)), null, "#fff", 1.5);
    } else if (B.wire && k > 0.5) {
      const top = o.map((q) => this.p(q[0], q[1], z + raise)), low = o.map((q) => this.p(q[0], q[1], 0));
      g.setLineDash([3 * this.dpr, 3 * this.dpr]);
      this.poly(low, null, "rgba(170,215,220,.6)");
      this.poly(top, "rgba(120,170,176,.16)", "rgba(190,230,234,.9)");
      g.beginPath();
      top.forEach((q, n) => { g.moveTo(...q); g.lineTo(...low[n]); });
      g.stroke();
      g.setLineDash([]);
    } else {
      const fresh = Math.max(0, 1 - (t - b.at) / 1100);
      this.prism(o, 0, z + raise, { top: mix(mix(A.top, B.top, k), [255, 255, 255], fresh * 0.6), in: mix(A.in, B.in, k), out: mix(A.out, B.out, k) }, fresh);
      if (raise) this.poly(o.map((q) => this.p(q[0], q[1], z + raise)), null, "#fff", 1.6);
      if (b.state === "weak") {
        g.globalCompositeOperation = "lighter";
        this.glow(s.x, s.y, z, 15, [255, 176, 50], 0.34 * k);
        g.globalCompositeOperation = "source-over";
      }
    }
  }

  // A name tag stands over the block being pointed at or read about.
  tags() {
    if (this.small || !this.names.length) return;
    const g = this.g, u = this.dpr;
    for (const i of new Set([this.picked, this.hover])) {
      if (i < 0) continue;
      const s = this.spot(i), b = this.blocks[i], base = this.p(s.x, s.y, LOOK[b.state].h + 6), y = base[1] - 46 * u;
      g.font = `600 ${13 * u}px "Host Grotesk", "Segoe UI", sans-serif`;
      const wide = g.measureText(this.names[i]).width + 24 * u, x = Math.min(this.canvas.width - wide - 8 * u, Math.max(8 * u, base[0] - wide / 2));
      g.strokeStyle = "rgba(255,255,255,.85)";
      g.lineWidth = u;
      g.beginPath();
      g.moveTo(base[0], base[1]);
      g.lineTo(base[0], y + 15 * u);
      g.stroke();
      g.fillStyle = "#fff";
      g.beginPath();
      g.roundRect(x, y - 15 * u, wide, 30 * u, 15 * u);
      g.fill();
      g.fillStyle = "#051017";
      g.textAlign = "left";
      g.textBaseline = "middle";
      g.fillText(this.names[i], x + 12 * u, y + u);
    }
  }

  // A still picture for the PDF.
  static picture(states, size = 900) {
    const c = document.createElement("canvas");
    c.style.cssText = `position:fixed;left:-9999px;width:${size / 2}px;height:${size / 2.6}px`;
    document.body.append(c);
    const f = new Fort(c, { small: true, zoom: 1.02, cy: 0.55 });
    f.set(states, false);
    f.yaw = 0.25;
    f.draw(performance.now());
    const url = c.toDataURL("image/png");
    c.remove();
    return url;
  }
}
Fort.detail = 1; // the share of full resolution that this PC can draw smoothly
