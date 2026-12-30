// The window's screens. All text goes in through textContent, so nothing read from a
// website can ever turn into markup here.
"use strict";

const $ = (s, r = document) => r.querySelector(s);
const calls = new Map();
let seq = 0, data = null, page = null, polling = 0;
const drafts = new Map(), writing = new Set(); // what was typed or written and not used yet, kept until Outpost closes

// ask sends a request to the app and waits for its answer.
const ask = (method, args = {}) => new Promise((ok, no) => {
  calls.set(++seq, { ok, no });
  window.chrome.webview.postMessage(JSON.stringify({ id: seq, method, args }));
});
window.outpostReply = (id, good, value) => {
  const c = calls.get(id);
  calls.delete(id);
  if (c) good ? c.ok(value) : c.no(new Error(value));
};

// el builds an element. Strings become text, "on..." become handlers.
function el(tag, props = {}, ...kids) {
  const [name, ...cls] = tag.split("."), n = document.createElement(name || "div");
  if (cls.length) n.className = cls.join(" ");
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (k in n && k !== "list" && typeof v !== "string") n[k] = v;
    else n.setAttribute(k, v === true ? "" : v);
  }
  n.append(...kids.flat(3).filter((k) => k != null && k !== false));
  return n;
}
const btn = (text, onclick, cls = "", props = {}) => el("button.btn" + cls, { type: "button", onclick, ...props }, text);
const n = (count, one, many = one + "s") => `${count} ${count === 1 ? one : many}`;
const words = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine"];
const word = (k) => words[k] || String(k);

let hush;
function toast(text, long) {
  const t = $("#toast");
  t.textContent = text;
  if (t.matches(":popover-open")) t.hidePopover();
  t.showPopover(); // the newest one is on top, so an open dialog can't cover it
  t.classList.add("on");
  clearTimeout(hush);
  hush = setTimeout(() => t.classList.remove("on"), long ? 9000 : 3600);
}
const sentence = (e) => { const s = String(e.message || e); return s[0].toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? "" : "."); };
const attempt = async (f) => { try { return await f(); } catch (e) { toast(sentence(e), true); } };
const copy = (text) => attempt(async () => {
  try { await navigator.clipboard.writeText(text); } catch {
    const t = el("textarea", { value: text, "aria-hidden": "true" });
    t.value = text;
    document.body.append(t);
    t.select();
    const done = document.execCommand("copy");
    t.remove();
    if (!done) throw new Error("copying didn't work. Select the text and press Ctrl+C");
  }
  toast("Copied");
});
// Backticks in a fix mark text to use exactly as it is. Clicking it copies it.
const step = (fix) => fix.split("`").map((t, i) => i % 2 ? el("button.value.mono" + (t.length > 90 ? ".long" : ""), { type: "button", title: "Copy", onclick: () => copy(t) }, t) : t);
const day = (iso) => new Date(iso).toLocaleDateString("en-US", { month: "long", day: "numeric", year: "numeric" });

const tally = (r) => {
  const c = { holding: 0, weak: 0, gap: 0, unused: 0, unknown: 0 };
  for (const x of (r && r.results) || []) c[x.state]++;
  return c;
};
const states = (r) => data.checks.map((c) => { const x = r && r.results.find((y) => y.id === c.id); return x ? x.state : "waiting"; });
const allHolding = () => data.checks.map(() => "holding");
const wallNames = () => [...new Set(data.checks.map((c) => c.wall))];
const checkNames = () => data.checks.map((c) => c.name);
const summary = (s) => {
  const c = tally(s.report);
  if (!s.report) return s.provenAt.startsWith("0001") ? "Waiting for approval" : "Not checked yet";
  return c.gap || c.weak ? [c.gap && n(c.gap, "gap"), c.weak && n(c.weak, "weak spot")].filter(Boolean).join(", ") : "Everything is holding";
};
const approved = (s) => !s.provenAt.startsWith("0001");
const localDate = (d) => new Date(d - d.getTimezoneOffset() * 6e4).toISOString().slice(0, 10);
const today = () => localDate(new Date());
const lapsed = (s) => s.until < today();

// whoReads names the AI that's switched on, if any. peek shows exactly what it would get.
const whoReads = () => ({ ollama: "Ollama, on this PC", groq: "Groq's servers" })[data.settings.ai];
const peek = (method, args, why = "") => {
  const facts = el("p.proof.mono.sent");
  return el("details", { ontoggle: (e) => { if (e.target.open && !facts.textContent) attempt(async () => { facts.textContent = await ask(method, args); }); } }, el("summary", {}, el("span.soft", {}, `See exactly what ${{ ollama: "Ollama", groq: "Groq" }[data.settings.ai]} gets${why}`)), facts);
};

// The progress bar and stopwatch of the check that's running.
const clock = (ms) => { const t = Math.max(0, Math.floor(ms / 1000)); return `${Math.floor(t / 60)}:${String(t % 60).padStart(2, "0")}`; };
function progress(node, label) {
  const job = data.job, done = (job.done || []).length, all = data.checks.length;
  if (!node.firstChild) node.append(el("span.label"), el("progress", { max: all, "aria-label": "Checks done" }), el("span.mono.count"), el("span.mono.clock", { title: "Time so far" }));
  const [name, bar, count, time] = node.children;
  name.textContent = label;
  bar.value = done;
  count.textContent = `${done} of ${all}`;
  time.textContent = clock(Date.now() - new Date(job.begun));
}

// The zoom control. It's in the top bar and in Settings, and Ctrl with + or - does the same.
let zoomed = 1;
const zoomTo = (name) => attempt(async () => {
  zoomed = await ask("zoom", { name });
  for (const b of document.querySelectorAll(".zoomer .now")) b.textContent = Math.round(zoomed * 100) + "%";
});
const zoomer = () => [el("span.soft", {}, "Zoom"), btn("\u2212", () => zoomTo("out"), "", { "aria-label": "Make everything smaller", title: "Smaller (Ctrl and -)" }),
  el("button.now", { type: "button", onclick: () => zoomTo("reset"), title: "Back to 100% (Ctrl and 0)" }, Math.round(zoomed * 100) + "%"), btn("+", () => zoomTo("in"), "", { "aria-label": "Make everything bigger", title: "Bigger (Ctrl and +)" })];

// ago says how long it's been since a check, in days, which is all that matters for one.
const ago = (iso) => { const d = Math.round((new Date(today() + "T12:00") - new Date(localDate(new Date(iso)) + "T12:00")) / 864e5); return d < 1 ? "Today" : d === 1 ? "Yesterday" : d < 60 ? `${d} days ago` : day(iso); };

// Home

let along = 0; // how far the row of sites is scrolled
function home() {
  const sites = [...data.sites].sort((a, b) => { const x = tally(a.report), y = tally(b.report); return y.gap - x.gap || y.weak - x.weak || a.host.localeCompare(b.host); });
  const canvas = el("canvas", { "aria-hidden": "true" });
  if (!sites.length) {
    page = { kind: "home", key: "none" };
    $("#main").replaceChildren(el("div.first", {}, el("section.hero", {}, canvas, el("div.say", {},
      el("h1", {}, "Keep watch over", el("em", {}, "every site you run.")),
      el("p", {}, "Outpost checks a website from the outside, tells you what to fix first, and writes the report your client can read."),
      el("a.btn.main", { href: "#add" }, "Add your first site")))));
    const f = new Fort(canvas, { cx: 0.73, cy: 0.55, zoom: 0.94 });
    f.set(allHolding(), false);
    f.start();
    return;
  }
  const bad = sites.filter((s) => tally(s.report).gap), fine = sites.filter((s) => s.report && !tally(s.report).gap).length, unseen = sites.filter((s) => !s.report).length;
  const top = bad.length ? `${word(bad.length)} ${bad.length === 1 ? "site has" : "sites have"} a gap.` : unseen === sites.length ? "Ready for a first look." : "Nothing urgent.";
  const rest = fine ? `${word(fine)} ${fine === 1 ? "is" : "are"} holding.` : unseen ? `${word(unseen)} not checked yet.` : "";
  const news = sites.flatMap((s) => (s.changes || []).map((c) => ({ ...c, s }))).sort((a, b) => ["gap", "weak", "fixed"].indexOf(a.kind) - ["gap", "weak", "fixed"].indexOf(b.kind));
  page = { kind: "home", key: homeKey() };
  $("#main").replaceChildren(
    el("section.hero", {}, canvas, el("div.say", {},
      el("h1", {}, top, rest && el("em", {}, rest)),
      data.notice && el("p.notice", {}, data.notice),
      el("div.row", {}, data.job ? btn("Stop checking", () => attempt(async () => { await ask("stop"); await refresh(); })) : btn("Check all sites", () => attempt(async () => { await ask("checkAll"); await refresh(); }), ".main", { disabled: !sites.some(approved) }), el("a.btn", { href: "#add" }, "Add a site")))),
    row(sites.map((s) => {
      const c = el("canvas", { "aria-hidden": "true" }), f = new Fort(c, { small: true, cy: 0.52 }), t = tally(s.report);
      f.yaw = 0.25;
      f.set(states(s.report), false);
      const busy = data.job && data.job.id === s.id;
      return el("a.card", { href: "#site-" + s.id, onpointerenter: () => { f.spin = 0.0005; f.start(); }, onpointerleave: () => { f.stop(); f.paint(); } }, c,
        el("strong", { title: s.host }, s.host), el("span.who", {}, el("span", {}, s.client), s.report && el("small", {}, ago(s.report.finished))),
        el("div.tally", {}, busy ? el("span", {}, "Checking now") : s.queued ? el("span", {}, "Next in line") : lapsed(s) ? el("span", {}, el("i.dot.weak"), "Approval ended") : s.report ? [t.gap > 0 && el("span", {}, el("i.dot.gap"), n(t.gap, "gap")), t.weak > 0 && el("span", {}, el("i.dot.weak"), n(t.weak, "weak spot")), !t.gap && !t.weak && el("span", {}, el("i.dot"), "Everything is holding"), t.unknown > 0 && el("span", {}, el("i.dot.unknown"), `${t.unknown} not checked`)] : el("span", {}, el("i.dot.unused"), summary(s))));
    })),
    el("section.news", {}, el("div", {}, el("h2", {}, "Changed since the last check"), el("p.soft", {}, news.length ? "Most urgent first." : "")),
      news.length ? el("ul", {}, news.slice(0, 12).map((c) => el("li", {}, el("i.dot." + (c.kind === "fixed" ? "holding" : c.kind)), el("span", {}, c.kind === "fixed" ? "Fixed: " + c.text : c.text), el("a", { href: `#site-${c.s.id}`, onclick: () => { spot = { id: c.s.id, open: c.check, top: -1 }; } }, c.s.host)))) : el("p.soft", {}, "Nothing has changed. Differences show up here after a site's second check.")));
  const f = new Fort(canvas, { cx: 0.76, cy: 0.62, zoom: 0.98 });
  f.set(states((bad[0] || sites.find((s) => s.report) || sites[0]).report), false);
  f.start();
}
// row lays the sites side by side. When they don't fit, it scrolls with the wheel, the bar or the arrows.
function row(cards) {
  const strip = el("div.strip", { tabindex: "-1" }, cards, el("a.card.new", { href: "#add" }, el("b", {}, "+"), "Add a site"));
  const go = (d) => () => strip.scrollBy({ left: d * strip.clientWidth * 0.8, behavior: still.matches ? "auto" : "smooth" });
  const back = btn("\u2039", go(-1), ".turn.back", { "aria-label": "Earlier sites" }), on = btn("\u203a", go(1), ".turn.on", { "aria-label": "More sites" });
  const look = () => { along = strip.scrollLeft; back.hidden = along < 4; on.hidden = along + strip.clientWidth > strip.scrollWidth - 4; };
  let goal = 0, gliding = 0;
  const glide = () => { // a mouse wheel moves in jumps, so the row catches up smoothly
    const left = goal - strip.scrollLeft;
    strip.scrollLeft += Math.abs(left) < 4 ? left : left * 0.22;
    gliding = Math.abs(left) < 4 ? 0 : requestAnimationFrame(glide);
  };
  strip.addEventListener("scroll", look);
  strip.addEventListener("wheel", (e) => {
    const end = e.deltaY > 0 ? on.hidden : back.hidden;
    if (e.ctrlKey || e.shiftKey || !e.deltaY || end) return; // at either end the page scrolls as usual
    e.preventDefault();
    goal = Math.min(strip.scrollWidth - strip.clientWidth, Math.max(0, (gliding ? goal : strip.scrollLeft) + e.deltaY));
    if (still.matches) strip.scrollLeft = goal;
    else if (!gliding) glide();
  }, { passive: false });
  new ResizeObserver(look).observe(strip);
  requestAnimationFrame(() => { strip.scrollLeft = along; look(); });
  return el("section.sites", { "aria-label": "Sites" }, strip, back, on);
}
const homeKey = () => JSON.stringify([data.sites.map((s) => [s.id, s.host, s.client, s.queued, s.until, s.report && s.report.finished]), data.job && data.job.id, data.notice]);

// One site

// spot is the place the person left on this site, if they're coming back to it.
function site(id, spot) {
  const s = data.sites.find((x) => x.id === id);
  if (!s) { location.hash = "sites"; return; }
  const canvas = el("canvas", { role: "img", "aria-label": `Fort for ${s.host}: ${summary(s)}. The list beside it holds the same results.` });
  const head = el("p.soft"), run = el("div.run", { hidden: true }), actions = el("div.row"), score = el("dl.score"), feed = el("div.feed.mono", { "aria-hidden": "true" }), side = el("div.side", { tabindex: "-1" });
  $("#main").replaceChildren(el("div.site", {}, el("div.stage", {}, canvas, el("header", {}, el("a.link", { href: "#sites" }, "\u2039 All sites"), el("h1", {}, s.host), head, run, actions), el("div.zoom.zoomer", {}, el("span.soft", {}, "Fort"), btn("\u2212", () => fort.zoomBy(1 / 1.35), "", { "aria-label": "Zoom out of the fort", title: "Zoom out" }), btn("+", () => fort.zoomBy(1.35), "", { "aria-label": "Zoom in on the fort", title: "Zoom in. The mouse wheel works too" })), el("footer", {}, score, feed)), side));
  const fort = new Fort(canvas, { names: checkNames(), walls: wallNames(), cx: 0.52, cy: 0.59, zoom: 0.93, onPick: (i) => open(data.checks[i].id, true) });
  fort.start();
  page = { kind: "site", id, key: "", seen: new Set(), lead: new Map(), logged: 0, open: spot ? spot.open : null, fort };

  function open(check, scroll) {
    const block = check;
    check = page.lead.get(check) || check; // checks stopped by the same thing share one line
    page.open = page.open === check && !scroll ? null : check;
    fort.picked = page.open ? data.checks.findIndex((c) => c.id === block) : -1;
    if (fort.picked >= 0) fort.turnTo(fort.picked);
    for (const it of side.querySelectorAll(".item")) toggle(it, it.dataset.id === page.open);
    const it = page.open && side.querySelector(`[data-id="${CSS.escape(page.open)}"]`);
    if (it && scroll) {
      const d = it.closest("details");
      if (d) d.open = true;
      it.scrollIntoView({ block: "center", behavior: still.matches ? "auto" : "smooth" });
    }
  }
  const toggle = (it, on) => {
    if (on === "open" in it.dataset) return;
    if (!on) { delete it.dataset.open; it.lastChild.remove(); it.firstChild.setAttribute("aria-expanded", "false"); return; }
    it.dataset.open = "";
    it.firstChild.setAttribute("aria-expanded", "true");
    const r = it.result, steps = r.fix || [];
    it.append(el("div.more", {}, r.why && el("p.soft", {}, r.why), r.proof && el("p.proof.mono", {}, r.proof),
      steps.length > 0 && [el("h3", {}, "How to fix it"), el("ol", {}, steps.map((f) => el("li", {}, step(f)))), el("button.link", { type: "button", onclick: () => copy(`${r.title}\n${steps.map((f, i) => `${i + 1}. ${f.replaceAll("`", "")}`).join("\n")}`) }, "Copy the steps")]));
  };
  const item = (r) => {
    const it = el("div.item" + (data.job && !page.seen.has(r.id) ? ".fresh" : ""), { "data-id": r.id }, el("button", { type: "button", "aria-expanded": "false", onclick: () => open(r.id) }, el("i.dot." + r.state), el("b", {}, r.title), el("small", {}, r.where || r.name)));
    it.result = r;
    page.seen.add(r.id);
    return it;
  };

  page.update = () => {
    const s = data.sites.find((x) => x.id === id), job = data.job && data.job.id === id ? data.job : null;
    if (!s) { location.hash = "sites"; return; }
    const report = job ? { results: job.done || [] } : s.report, t = tally(report);
    fort.set(states(report));
    fort.target = job ? Math.min((job.done || []).length, data.checks.length - 1) : null;
    run.hidden = !job;
    if (job) progress(run, (job.done || []).length ? "Checking " + data.checks[fort.target].wall.toLowerCase() : "Reading the site");
    if (job && fort.picked >= 0) { fort.picked = -1; page.open = null; }
    if (job) {
      const log = job.log || [];
      for (const line of log.slice(page.logged)) feed.append(el("span", {}, line));
      page.logged = log.length;
      while (feed.children.length > 9) feed.firstChild.remove();
    }
    const key = JSON.stringify([!!job, (job && job.done || []).length, s.report && s.report.finished, s.queued, s.until, s.provenAt, data.notice]);
    if (key === page.key) return;
    page.key = key;
    if (!job) { feed.replaceChildren(); page.logged = 0; }
    head.textContent = job ? "" : s.report ? `Checked ${new Date(s.report.finished).toLocaleString("en-US", { weekday: "long", month: "long", day: "numeric", hour: "numeric", minute: "2-digit" })}. It took ${clock(new Date(s.report.finished) - new Date(s.report.started))} and ${n(s.report.requests, "request")}.` : summary(s);
    const ready = approved(s) && !lapsed(s);
    actions.replaceChildren(...[job ? btn("Stop", () => attempt(async () => { await ask("stop"); await refresh(); })) : s.queued ? btn("Next in line", null, "", { disabled: true }) : ready ? btn(s.report ? "Check again" : "Run the first check", () => attempt(async () => { await ask("check", { id }); await refresh(); }), ".main") : el("a.btn.main", { href: "#add-" + id }, lapsed(s) ? "Renew the approval" : "Finish the approval"),
      s.report && !job && btn("Export", () => exporter(s))].filter(Boolean));
    score.replaceChildren(...(report ? [["holding", "holding", t.holding], ["weak", n(t.weak, "weak spot").replace(/^\d+ /, ""), t.weak], ["gap", t.gap === 1 ? "gap" : "gaps", t.gap], ...(t.unused ? [["unused", "not needed", t.unused]] : [])].map(([c, name, v]) => el("div." + c, {}, el("dt", {}, name), el("dd", {}, String(v)))) : []));
    const keep = page.open;
    const of = (st) => ((report && report.results) || []).filter((r) => r.state === st).sort((a, b) => a.rank - b.rank);
    // Checks that were stopped by the same thing are one line, not thirty.
    const together = (l) => {
      const by = Map.groupBy(l, (r) => r.why);
      page.lead.clear();
      return [...by.values()].map((g) => {
        if (g.length < 2) return g[0];
        for (const r of g) page.lead.set(r.id, g[0].id);
        return { ...g[0], title: `${n(g.length, "check")} couldn't run`, where: "Same reason", proof: g.map((r) => r.name).join(", ") };
      });
    };
    const alone = (host, text) => { // another address that needs its own approval and check
      const known = data.sites.find((x) => x.host === host);
      return el("div.line", {}, el("b.host", { title: host }, host), known ? el("a.link", { href: "#site-" + known.id }, "Open it") : btn(text, () => {
        drafts.set("form new", { host, client: s.client, approvedBy: s.approvedBy, until: lapsed(s) ? "" : s.until, method: s.method, names: "" });
        location.hash = "add";
      }));
    };
    const live = (!job && s.report && s.report.live) || [], sentTo = !job && s.report && s.report.sentTo;
    const group = (title, l) => l.length > 0 && el("section", {}, el("h2", {}, title), l.map(item));
    const fold = (title, l, count = l.length) => l.length > 0 && el("section", {}, el("details", {}, el("summary", {}, el("h3", {}, `${title} (${count})`)), l.map(item)));
    side.replaceChildren(...[
      data.notice && el("section", {}, el("p.notice", {}, data.notice)),
      s.problem && el("section", {}, el("p.notice", {}, s.problem)),
      !job && (s.changes || []).length > 0 && el("section", {}, el("h2", {}, "Changed since the last check"), el("ul.changes", {}, s.changes.map((c) => el("li", {}, el("button", { type: "button", onclick: () => open(c.check, true) }, el("i.dot." + (c.kind === "fixed" ? "holding" : c.kind)), el("span", {}, (c.kind === "fixed" ? "Fixed: " : "") + c.text)))))),
      sentTo && el("section", {}, el("h2", {}, "This address only leads to another"), el("p.soft", {}, "Its pages are on the site below, so that's the one to check. Outpost still checks this address's domain and email."), alone(sentTo, "Add it")),
      !report && el("section", {}, el("h2", {}, approved(s) ? "Ready when you are" : "Approval comes first"), el("p.soft", {}, approved(s) ? "A check takes two to three minutes. It only reads what any visitor could read, and it never signs in, sends a form or tries out a flaw." : "Outpost won't check a site until its owner has allowed it.")),
      !job && report && !t.gap && !t.weak && el("section", {}, el("h2", {}, "Nothing to fix"), el("p.soft", {}, t.unknown ? "Everything Outpost could check is holding." : "Every check is holding.")),
      !job && report && report.results.length < data.checks.length && el("section", {}, el("p.notice", {}, `Outpost learned ${data.checks.length - report.results.length} new checks since this result. Check again to run them.`)),
      group("Fix now", of("gap")), group("Make stronger", of("weak")), live.length > 0 && el("section", {}, el("h2", {}, "Not covered by this check"), el("p.soft", {}, `${live.length === 1 ? "This subdomain has" : "These subdomains have"} a page of ${live.length === 1 ? "its" : "their"} own. Outpost only made sure a stranger can't take ${live.length === 1 ? "it" : "them"} over.`), el("div.others", {}, live.map((h) => alone(h, "Add as its own site")))),
      fold("Couldn't check", together(of("unknown")), of("unknown").length), fold("Holding", of("holding")), fold("Not needed on this site", of("unused")),
      !job && el("section", {}, el("details", {}, el("summary", {}, el("h3", {}, "Approval")), el("p.soft", {}, `${s.client}. Approved by ${s.approvedBy} until ${day(s.until + "T12:00")}, ${{ dns: "confirmed by DNS record", file: "confirmed by a file on the site", letter: "in writing" }[s.method]}.`),
        el("div.row", {}, el("a.link", { href: "#add-" + id }, "Edit this site"), btn("Remove this site", () => removeSite(s), ".danger")))),
    ].filter(Boolean));
    if (keep && !job) { page.open = null; if (side.querySelector(`[data-id="${CSS.escape(keep)}"]`)) open(keep); }
  };
  page.update();
  if (!spot) return;
  const d = side.querySelector("details:has(.item[data-open])");
  if (d) d.open = true;
  if (spot.top >= 0) side.scrollTop = spot.top;
  else if (d || $(".item[data-open]", side)) $(".item[data-open]", side).scrollIntoView({ block: "center" });
}

function dialog(...kids) {
  const d = el("dialog", { onclose: () => d.remove() }, el("form", { method: "dialog", onsubmit: (e) => { if (!e.submitter || e.submitter.value !== "close") e.preventDefault(); } }, kids));
  document.body.append(d);
  d.showModal();
  return d;
}
const close = (text = "Cancel") => el("button.btn", { type: "submit", value: "close", formnovalidate: true }, text);

function removeSite(s) {
  const d = dialog(el("h2", {}, `Remove ${s.host}?`), el("p.soft", {}, "This deletes its approval record and every saved result. It can't be undone."),
    el("div.row", {}, btn("Remove the site", () => attempt(async () => { await ask("remove", { id: s.id }); d.close(); location.hash = "sites"; await refresh(); toast(`${s.host} was removed`); }), ".danger"), close()));
}

function exporter(s) {
  const key = "summary " + s.id + s.report.finished, who = whoReads();
  const had = () => drafts.get(key) || { text: "", by: "", first: "" };
  const label = el("p.ai", { id: "by" }), mark = () => { const d = had(); label.hidden = !d.by; label.replaceChildren(el("b", {}, "AI"), el("span", {}, d.text === d.first ? `Written by ${d.by}. The report says so under the summary.` : `Drafted by ${d.by}, then edited. The report says so under the summary.`)); };
  const text = el("textarea", { id: "summary", "data-key": key, maxlength: "2000", placeholder: "Leave this empty to use Outpost's own summary.", oninput: () => { drafts.set(key, text.value.trim() ? { ...had(), text: text.value } : { text: "", by: "", first: "" }); mark(); } }, had().text);
  mark();
  const write = who && btn(writing.has(key) ? "Writing" : "Write it with AI", async () => {
    writing.add(key);
    write.disabled = true;
    write.textContent = "Writing";
    await attempt(async () => { const d = await ask("draft", { id: s.id }); drafts.set(key, { text: d.text, by: d.by, first: d.text }); toast("The summary is ready. Read it over before you send it, because AI can get things wrong", true); });
    writing.delete(key);
    const box = $("#summary"); // the dialog may have been closed and opened again in the meantime
    if (box && box.dataset.key === key) { box.closest("dialog").close(); exporter(data.sites.find((x) => x.id === s.id)); }
  }, "", { id: "write", disabled: writing.has(key) });
  const choice = (kind, name, about) => el("button.choice", { type: "button", onclick: async (e) => {
    const all = [...d.querySelectorAll(".choice")], title = e.currentTarget.firstChild;
    all.forEach((b) => { b.disabled = true; });
    title.textContent = "Saving";
    if (await attempt(async () => { const file = await ask("export", { id: s.id, kind, text: text.value, by: had().by, edited: had().text !== had().first, image: Fort.picture(states(s.report)) }); toast(`Saved "${file}" in your Downloads folder`, true); return true; })) d.close();
    all.forEach((b) => { b.disabled = false; });
    title.textContent = name;
  } }, el("b", {}, name), el("span.soft", {}, about));
  const d = dialog(el("h2", {}, `Export ${s.host}`),
    el("div.choices", {}, choice("pdf", "PDF report", "For your client: plan, dates, progress and every fix."), choice("html", "Web page", "The same report, for any browser."), choice("csv", "Spreadsheet", "Every check in rows, for Excel.")),
    el("label.field", { for: "summary" }, "Opening summary for the report", text), label,
    who && peek("facts", { id: s.id }),
    el("div.row", {}, write, close("Close"), el("span.soft", {}, "Files go to Downloads. They aren't encrypted.")));
}

// Approval

function add(id) {
  const old = id && data.sites.find((x) => x.id === id), canvas = el("canvas", { "aria-hidden": "true" });
  let s = old && !approved(old) && !lapsed(old) ? old : null;
  page = { kind: "add" };
  const key = "form " + (id || "new"), field = (name, label, value, props = {}) => el("label.field", { for: name }, label, el("input", { id: name, name, value: value || "", autocomplete: "off", spellcheck: "false", required: true, ...props }));
  const later = localDate(new Date(new Date().setFullYear(new Date().getFullYear() + 1)));
  const ways = { dns: ["Add a DNS record", "Best when you manage the domain. Outpost reads it again before every check."], file: ["Upload a small file", "Best when you can edit the site but not its DNS."], letter: ["I have it in writing", "Outpost can't confirm this one itself, so it keeps the document you attach."] };
  const body = el("div.body");
  const details = () => {
    const err = el("p.error", { role: "alert" }), known = s || old;
    const was = drafts.get(key) || (known ? { ...known, names: (known.names || []).join("\n"), until: lapsed(known) ? later : known.until } : {});
    body.replaceChildren(el("h1", {}, !old ? "Add a site" : lapsed(old) ? "Renew approval" : "Edit site"), el("form", { oninput: (e) => drafts.set(key, Object.fromEntries(new FormData(e.currentTarget))), onsubmit: async (e) => {
      e.preventDefault();
      const f = new FormData(e.target);
      let host = f.get("host").trim();
      try { host = new URL(host.includes("://") ? host : "https://" + host).hostname; } catch {}
      try { s = await ask("saveSite", { site: { host, client: f.get("client"), approvedBy: f.get("approvedBy"), until: f.get("until"), method: f.get("method"), names: f.get("names").split("\n") } }); drafts.delete(key); await refresh(); if (approved(s)) { location.hash = "site-" + s.id; return; } proof(); } catch (x) { err.textContent = sentence(x); }
    } }, el("div.fields", {}, field("host", "Website address", was.host, { placeholder: "example.com", readOnly: !!known }), field("client", "Client", was.client), field("approvedBy", "Approved by", was.approvedBy, { placeholder: "Name and role" }), field("until", "Approval ends", was.until || later, { type: "date" })),
    el("label.field", { for: "names" }, "Subdomains (optional)", el("span.soft", { id: "names-help" }, "Paste the domain's DNS export, or type one name per line. Without a list, Outpost can miss forgotten ones."), el("textarea", { id: "names", name: "names", spellcheck: "false", maxlength: "200000", "aria-describedby": "names-help" }, was.names || "")),
    el("fieldset", {}, el("legend", {}, "How will you show it's approved?"), Object.entries(ways).map(([k, [a, b]]) => el("label.pick", {}, el("input", { type: "radio", name: "method", value: k, checked: k === (was.method || "dns") }), el("span", {}, el("h3", {}, a), el("span.soft", {}, b))))),
    err, el("div.row", {}, el("button.btn.main", { type: "submit" }, "Continue"), el("a.btn", { href: known ? "#site-" + known.id : "#sites", onclick: () => drafts.delete(key) }, "Cancel"))));
    body.querySelector("form").style.cssText = "display:flex;flex-direction:column;gap:28px";
    (known ? $("#until") : $("#host")).focus();
  };
  const proof = () => {
    const err = el("p.error", { role: "alert" }), value = "outpost-verify=" + s.token, file = el("input", { type: "file", id: "letter" });
    const line = (label, v) => el("div", {}, el("p.soft", {}, label), el("div.copy", {}, el("code.mono", {}, v), btn("Copy", () => copy(v))));
    const record = (data.sites.find((x) => x.id === s.id) || {}).record;
    const go = btn("Confirm and check now", async () => {
      go.disabled = true;
      err.textContent = "";
      try {
        const f = file.files[0], args = { id: s.id };
        if (s.method === "letter" && f) {
          if (f.size > 10485760) throw new Error("that file is over 10 MB");
          args.name = f.name;
          args.data = await new Promise((ok, no) => { const r = new FileReader(); r.onload = () => ok(r.result.slice(r.result.indexOf(",") + 1)); r.onerror = no; r.readAsDataURL(f); });
        }
        await ask("confirm", args);
        await ask("check", { id: s.id });
        await refresh();
        location.hash = "site-" + s.id;
      } catch (x) { err.textContent = sentence(x); }
      go.disabled = false;
    }, ".main");
    body.replaceChildren(el("h1", {}, "Show it's approved"), el("p.soft", {}, { dns: `Add this text record where ${s.host} keeps its DNS. In Cloudflare, that's DNS, then Add record, with type TXT.`, file: `Put a text file on ${s.host} at this address, holding exactly this line.`, letter: `Attach the signed letter or email from ${s.approvedBy}. It stays on this PC, encrypted.` }[s.method]),
      ...(s.method === "dns" ? [line("Name", record), line("Content", value)] : s.method === "file" ? [line("Address", "/.well-known/outpost.txt"), line("Content", value)] : [el("label.field", { for: "letter" }, "Signed approval", file)]),
      err, el("div.row", {}, go, btn("Back", details), el("a.btn", { href: "#site-" + s.id }, "Finish later")));
  };
  const list = (title, l) => el("div", {}, el("h2", {}, title), el("ul", {}, l.map((x) => el("li", {}, x))));
  $("#main").replaceChildren(el("div.split", {}, body, el("div.scene", {}, canvas,
    list("What a check does", ["Reads pages, DNS and certificates that anyone can read", "Asks for a short list of files that should never be public", "Sends at most 150 requests, two a second", "Names itself, so the owner's logs show who it was"]),
    list("What it never does", ["Signs in, sends a form or changes anything", "Tries out a flaw or a key it finds", "Follows a link off the approved site"]))));
  const f = new Fort(canvas, { cy: 0.56, zoom: 0.9 });
  f.start();
  s ? proof() : details();
}

// Settings

function settings() {
  page = { kind: "settings" };
  const c = { ...data.settings }, more = el("div.more"), best = "openai/gpt-oss-120b";
  const save = (patch) => attempt(async () => { await ask("saveSettings", { settings: { ...c, ...patch } }); Object.assign(c, patch); await refresh(); toast("Saved"); return true; });
  const tick = (name, label) => el("label.tick", {}, el("input", { type: "checkbox", checked: c[name], onchange: async (e) => { if (!(await save({ [name]: e.target.checked }))) e.target.checked = !e.target.checked; if (name === "weekly") settings(); } }), label);
  const link = (text, name) => el("button.link", { type: "button", onclick: () => attempt(() => ask("open", { name })) }, text);
  const about = { off: "Outpost writes its own summary. Every check works the same.", ollama: "Nothing leaves your computer.", groq: "For reports, Groq gets a short list of findings without names, addresses or keys. In Investigate, you see what goes first." };
  const ai = async () => {
    const mine = c.ai, model = el("div.line");
    more.replaceChildren(el("p.soft", {}, about[mine]), ...(mine !== "groq" ? [] : data.keys.includes("Groq") ?
      [el("div.line", {}, el("span.soft", {}, tested.has("Groq") ? tested.get("Groq").text : "Your Groq key is saved."), btn("Test", async (e) => { e.currentTarget.disabled = true; e.currentTarget.textContent = "Testing"; toast((await testKey("Groq")).text, true); ai(); }), btn("Remove", () => attempt(async () => { await ask("saveKey", { name: "Groq", text: "" }); tested.delete("Groq"); await refresh(); ai(); toast("The key was removed"); }), ".danger"))] :
      [el("form.line", { onsubmit: (e) => { e.preventDefault(); const f = e.target.elements.key; attempt(async () => { await ask("saveKey", { name: "Groq", text: f.value }); f.value = ""; await refresh(); ai(); toast("The key was saved"); }); } }, el("input", { id: "key", name: "key", type: "password", autocomplete: "off", placeholder: "Paste your key, gsk_...", "aria-label": "Groq key" }), el("button.btn", { type: "submit" }, "Save")),
        link("Get a key or sign up at Groq", "groq")]), model);
    if (mine === "off" || (mine === "groq" && !data.keys.includes("Groq"))) return;
    let l = [], problem = "";
    try { l = (await ask("models", { ai: mine })) || []; } catch (e) { problem = sentence(e); }
    if (c.ai !== mine) return; // another choice was made while this one was loading
    if (!l.length) { model.replaceChildren(el("span.soft", {}, problem || "No model is installed yet. In a terminal, run: ollama pull llama3.2"), mine === "ollama" && problem ? link("Get Ollama", "ollama") : ""); return; }
    model.replaceChildren(el("label", { for: "model" }, "Model"), el("select", { id: "model", onchange: (e) => save({ model: e.target.value }) },
      el("option", { value: "" }, l[0] === best ? `Recommended: ${best}` : `Automatic: ${l[0]}`), l.filter((m) => m !== best).map((m) => el("option", { value: m, selected: m === c.model }, m))));
  };
  const days = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
  $("#main").replaceChildren(el("div.settings", {}, el("header", {}, el("h1", {}, "Settings"), el("div.zoomer", {}, el("span.soft", {}, "Outpost reopens at the size and zoom you leave it."), zoomer())),
    el("div", {},
      el("section", {}, el("h2", {}, "Weekly check"), tick("weekly", "Check every approved site once a week"),
        c.weekly ? [el("div.line", {}, el("select", { id: "day", "aria-label": "Day", onchange: (e) => save({ day: +e.target.value }) }, days.map((d, i) => el("option", { value: String(i), selected: i === c.day }, d))), el("span", {}, "at"), el("input", { id: "time", type: "time", "aria-label": "Time", value: c.time, onchange: (e) => e.target.value && save({ time: e.target.value }) })), tick("catchUp", "Catch up later if this PC was off"),
          data.oldCopy && el("div.notice", {}, "It's still using an older Outpost. ", el("button.link", { type: "button", onclick: () => save({}) }, "Update it"))] : el("p.soft", {}, "It runs on its own, even when Outpost is closed.")),
      el("section", {}, el("h2", {}, "Alerts"), tick("onNew", "A site gets a new gap or weak spot"), tick("onEnds", "A certificate or domain needs renewing"), tick("onFail", "A site couldn't be checked"),
        el("p.soft", {}, "Alerts are Windows notifications on this PC, shown after a weekly check. Outpost never sends email."), el("button.link", { type: "button", onclick: () => attempt(async () => { await ask("testAlert"); toast("Look for it near the clock, in a few seconds"); }) }, "Show a test alert")),
      el("section", {}, el("h2", {}, "Lookup services"), el("div.line", {}, el("span.soft", {}, `${n(data.sources.filter((x) => !(c.off || []).includes(x.name) && (x.bare || !x.key || data.keys.includes(x.key))).length, "service")} ready. Add, test or turn off VirusTotal, Shodan and others.`), btn("Keys and services", () => services())))),
    el("div", {},
      el("section", {}, el("h2", {}, "Reports"),
        el("div.line", {}, el("label", { for: "from" }, "From"), el("input", { id: "from", maxlength: "60", placeholder: "Your name or company", value: c.brand || "", onchange: (e) => save({ brand: e.target.value.trim() }) })),
        el("p.soft", {}, "AI that drafts the opening, and helps in Investigate:"),
        el("fieldset.seg", { "aria-label": "Which AI helps" }, [["off", "Off"], ["ollama", "Ollama"], ["groq", "Groq"]].map(([k, a]) => el("label", {}, el("input", { type: "radio", name: "ai", value: k, checked: c.ai === k, onchange: async () => { await save({ ai: k, model: "" }); ai(); } }), a))), more),
      el("section", {}, el("h2", {}, "Saved results"), el("p.soft", {}, "Encrypted for your Windows account and kept on this PC, never in OneDrive. Outpost keeps each site's last 52 checks."),
        el("div.line", {}, btn("Delete all results", () => { const d = dialog(el("h2", {}, "Delete every saved result?"), el("p.soft", {}, "Your sites and approvals stay, and so do files you exported. The results can't be brought back."), el("div.row", {}, btn("Delete the results", () => attempt(async () => { await ask("forgetAll"); d.close(); await refresh(); toast("The results were deleted"); }), ".danger"), close())); }, ".danger"), btn(`About Outpost ${data.version}`, credits))))));
  ai();
}

// Investigate: find indicators in pasted text and ask threat lists about them

// Kept until Outpost closes. read is what AI made of the text, fix the changes it suggests, before the text without them,
// and said its explanation of the lookups.
const probe = { text: "", items: [], trap: null, kind: "all", open: "", busy: false, read: null, fix: null, before: null, said: null, example: false };

// Examples to try. Nothing in them is real or private: the bad address is Cloudflare's own test page,
// the file is the antivirus test file, and example.com and example.net are set aside for this.
const examples = [
  ["Fake delivery text", "Addresses spelled out in words. AI puts them back together.", "Got a weird text today. It said my package is stuck and to go to\nmalware DOT testcategory DOT com slash track\n\nIT says the attachment's fingerprint is\n44d88612 fea8a8f3 6de82e12 78abb02f\n\nThey also said it uses the log4j bug, CVE 2021 44228"],
  ["Message from the boss", "A scam with no address in it at all.", "Hi, it's Dana, your CEO. I'm stuck in a meeting and can't talk.\n\nI need you to buy five $100 gift cards in the next 30 minutes and text me the codes at 555-0142. Keep this between us, it's a surprise for the team."],
  ["Fake sign-in email", "A well-known name, and a letter that isn't what it seems.", "Subject: Your account is locked\nFrom: security@paypal.account-verify.example.net\nSign in within 24 hours: https://p\u0430ypal.example.net/login"],
  ["\u201cVerify you're human\u201d", "A page that asks people to paste a harmful command.", "To prove you're human, press Windows + R, then Ctrl + V, then Enter.\n\nmshta https://malware.testcategory.com/verify.hta"],
  ["Private details", "See what's taken out before AI reads it.", "I'm jane@example.com, my password is hunter2 and my PC is 192.168.1.20.\nThe page was malware dot testcategory dot com slash login"],
  ["One of each", "Shows which services answer for you.", "Address 9.9.9.9\nSite malware.testcategory.com\nFlaw CVE-2021-44228\nBitcoin 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa\nFile 44d88612fea8a8f36de82e1278abb02f"],
];
const verdicts = { bad: ["Malicious", "gap"], odd: ["Suspicious", "weak"], clean: ["Nothing bad known", "holding"], info: ["No verdict", "unused"], none: ["Not known", "unused"], error: ["Didn't answer", "unknown"], local: ["Private, never sent", "unused"], wait: ["Not looked up", "unknown"], nobody: ["No service to ask", "unknown"] };
const verdict = (i) => i.local ? "local" : !i.findings ? "wait" : !i.findings.length ? "nobody" : ["bad", "odd", "clean", "info", "none", "error"].find((v) => i.findings.some((f) => f.state === v)) || "none";
// nobody explains why nothing was asked, such as a file fingerprint when there's no key for one.
const nobody = (i) => {
  const can = data.sources.filter((s) => s.kinds.split(" ").includes(i.kind));
  if (!can.length) return el("p.soft", {}, "None of the services knows this kind. Try the websites below.");
  return el("p.soft", {}, `Nobody was asked, so this says nothing about it. ${can.map((s) => s.name).join(", ")} can look it up with a key. `, el("button.link", { type: "button", onclick: () => services() }, "Add a free key"));
};
const kinds = { ip: "IP address", domain: "Domain", url: "Link", email: "Email", md5: "MD5", sha1: "SHA-1", sha256: "SHA-256", cve: "Flaw (CVE)", btc: "Bitcoin", eth: "Ethereum" };
const safe = (i) => i.kind === "url" ? i.value.replace(/^http/i, "hxxp").replaceAll(".", "[.]") : ["ip", "domain", "email"].includes(i.kind) ? i.value.replaceAll(".", "[.]").replace("@", "[@]") : i.value;

function investigate() {
  page = { kind: "investigate" };
  const text = el("textarea.mono", { id: "paste", spellcheck: "false", maxlength: "2000000", "aria-label": "Text to search", placeholder: "Paste an alert, an email, a log or a strange command. Links written like hxxp://bad[.]site work too.", oninput: () => { probe.text = text.value; probe.read = probe.fix = probe.before = probe.said = null; probe.example = false; clearTimeout(page.soon); page.soon = setTimeout(find, 300); } }, probe.text);
  const list = el("div.found"), bar = el("div.row"), chips = el("div.chips"), trap = el("div"), undo = el("div");
  const redraw = () => { if (page.kind === "investigate") page.draw(); }; // the person may have left and come back since
  const find = () => attempt(async () => {
    const asked = probe.text, r = asked.trim() ? await ask("find", { text: asked }) : { items: [], trap: null };
    if (asked !== probe.text) return; // more was typed while this ran
    const old = new Map(probe.items.map((i) => [i.kind + i.value, i.findings]));
    probe.items = r.items.map((i) => ({ ...i, findings: old.get(i.kind + i.value) || null }));
    probe.trap = r.trap;
    probe.said = null;
    if (!probe.items.some((i) => i.kind === probe.kind)) probe.kind = "all";
    draw();
  });
  const look = (l) => attempt(async () => {
    if (probe.busy) { probe.busy = false; return; } // the same button stops it
    probe.busy = true;
    probe.said = null;
    for (const [n, i] of l.entries()) {
      if (!probe.busy) break;
      probe.at = `${n + 1} of ${l.length}`;
      redraw();
      try { i.findings = await ask("look", { item: { kind: i.kind, value: i.value } }); } catch (e) { i.findings = [{ source: "Outpost", state: "error", text: sentence(e) }]; }
    }
    probe.busy = false;
    redraw();
  });
  // AI says what the text is after and puts broken-up addresses back together. Nothing changes and nothing is looked up until it's approved.
  const readIt = async () => {
    const mine = probe.read = { busy: true };
    redraw();
    const r = await attempt(() => ask("read", { text: probe.text }));
    if (probe.read !== mine) return; // the text was changed while this ran
    probe.read = r || null;
    probe.fix = r && r.list.length ? { by: r.by, list: r.list.map((x) => ({ ...x, use: x.sure })) } : null;
    redraw();
    if (r && page.kind === "investigate") $(".found").scrollTop = 0;
  };
  const approve = async () => {
    const l = probe.fix.list.filter((x) => x.use).sort((a, b) => b.was.length - a.was.length), had = new Set(probe.items.map((i) => i.kind + i.value));
    if (!probe.example || probe.before === null) { probe.before = probe.text; probe.example = false; }
    text.value = probe.text = l.reduce((t, x) => t.split(x.was).join(x.now), probe.text);
    probe.fix = null;
    await find();
    look(probe.items.filter((i) => !i.local && !had.has(i.kind + i.value)));
  };
  const facts = () => ({ text: probe.text, signs: ((probe.read && probe.read.signs) || []).map((x) => x.sign), items: probe.items.map((i) => ({ ...i, findings: i.findings || [] })) });
  const explain = async () => {
    const mine = probe.said = { busy: true };
    redraw();
    const r = await attempt(() => ask("meaning", facts()));
    if (probe.said !== mine) return; // the results changed while this ran
    probe.said = r || null;
    redraw();
    if (r && page.kind === "investigate") $(".found").scrollTop = 0; // the answer is at the top
  };
  const swap = (t, before = null) => { // puts another text in the box
    text.value = probe.text = t;
    probe.before = before;
    probe.example = before !== null;
    probe.read = probe.fix = null;
    find();
  };
  const tryOne = () => {
    const d = dialog(el("h2", {}, "Try an example"), el("p.soft", {}, "They're made up or meant for testing, so nothing here is private. Don't open the links or run the command."),
      el("div.choices", {}, examples.map(([name, about, t]) => el("button.choice", { type: "button", onclick: () => { const mine = probe.example ? probe.before : probe.text; d.close(); swap(t, mine.trim() && !examples.some((x) => x[2] === mine) ? mine : null); text.focus(); } }, el("b", {}, name), el("span.soft", {}, about)))),
      el("div.row", {}, close("Close")));
  };
  const byAI = (...kids) => el("p.ai", {}, el("b", {}, "AI"), el("span", {}, ...kids));
  // suggestions returns AI's changes for the list, and the buttons that settle them.
  const suggestions = () => {
    const l = probe.fix.list, go = btn("", approve, ".main"), count = () => { const k = l.filter((x) => x.use).length; go.disabled = !k || probe.busy; go.textContent = k ? `Use ${k === l.length && k > 1 ? "all " : ""}${k} and look ${k === 1 ? "it" : "them"} up` : "Tick what to use"; };
    count();
    return [el("div.fixes", {}, el("h3", {}, `AI suggests ${n(l.length, "change")}`), byAI(`From ${probe.fix.by}. Nothing is used or looked up until you say so.`),
      l.map((x) => el("label.fix", {}, el("input", { type: "checkbox", checked: x.use, onchange: (e) => { x.use = e.target.checked; count(); } }), el("span.mono", {}, el("del", {}, x.was), el("ins", {}, x.now)), !x.sure && el("small", {}, "This changes letters or numbers, so AI may have guessed. Compare it with your text.")))),
      [go, btn("Discard", () => { probe.fix = null; draw(); })]];
  };
  const reading = () => {
    const r = probe.read, less = (probe.said && probe.said.text) || (r.level !== "bad" && probe.items.some((i) => verdict(i) === "bad")); // there's one verdict, and it's the strongest
    return el("div.said", {}, el("h3", {}, less ? "About the text" : r.verdict), r.wants && el("p", {}, r.wants),
      r.signs.length > 0 && el("ul.signs", {}, r.signs.map((x) => el("li", {}, el("b", {}, x.text), el("q", {}, x.quote)))),
      !less && el("p", {}, el("strong", {}, "What to do: "), r.advice), r.next && el("p", {}, el("strong", {}, "To check further: "), r.next),
      byAI(`${r.signs.length ? "The description and the quotes are" : "The description is"} from ${r.by}. It can miss things.${less ? "" : " The verdict and advice are Outpost's own."}`));
  };
  // help offers the AI: in full when nothing was found, and as one line under the results otherwise.
  const help = () => {
    const ai = whoReads(), busy = probe.read && probe.read.busy, none = !probe.items.length, can = "AI can say what this text wants, spot the signs of a scam, and put broken-up addresses back together. ";
    if (!ai) return none && el("p.soft", {}, can, el("a.link", { href: "#settings" }, "Turn on AI in Settings"));
    return el("div.help", {}, none && el("p.soft", {}, can + "You approve any change before something is looked up."),
      el("div.row", {}, btn(busy ? "Reading" : none ? "Ask AI to read it" : "Ask AI to read the whole text", readIt, none ? ".main" : "", { disabled: busy })), peek("forRead", { text: probe.text }, " to read it"));
  };
  const entry = (i) => {
    const v = verdict(i), id = i.kind + i.value, on = probe.open === id;
    return el("div.item", on ? { "data-open": "" } : {}, el("button", { type: "button", "aria-expanded": String(on), onclick: () => { probe.open = on ? "" : id; draw(); } }, el("i.dot." + verdicts[v][1]), el("b.mono", {}, safe(i)), el("small", {}, `${kinds[i.kind] || i.kind}, ${verdicts[v][0].toLowerCase()}`)),
      on && el("div.more", {}, i.note && !(i.findings || []).some((f) => f.source === "Outpost") && el("p.soft", {}, i.note + "."),
        verdict(i) === "nobody" && nobody(i),
        i.findings && i.findings.map((f) => el("div.says", {}, el("i.dot." + verdicts[f.state][1]), el("b", {}, f.source), el("span", {}, f.text))),
        !i.local && el("div.row", {}, btn(i.findings ? "Look up again" : "Look it up", () => look([i]), "", { disabled: probe.busy }), btn("Copy safely", () => copy(safe(i))), btn("Copy as is", () => copy(i.value))),
        (i.pages || []).length > 0 && el("p.pages", {}, el("span.soft", {}, "Open in your browser:"), i.pages.map((name) => el("button.link", { type: "button", onclick: () => attempt(() => ask("page", { name, item: { kind: i.kind, value: i.value } })) }, name)))));
  };
  const draw = () => {
    const shown = probe.items.filter((i) => probe.kind === "all" || i.kind === probe.kind || verdict(i) === probe.kind), rank = ["bad", "odd", "wait", "error", "nobody", "clean", "info", "none", "local"];
    const todo = shown.filter((i) => !i.local && (!i.findings || i.findings.some((f) => f.state === "error"))), count = (f) => probe.items.filter(f).length;
    const said = probe.said, [fixes, settle] = probe.fix && probe.fix.list && probe.fix.list.length ? suggestions() : [], tell = whoReads() && !probe.busy && probe.items.some((i) => i.findings && i.findings.length) && !(said && said.text);
    undo.replaceChildren(...(probe.before === null ? [] : [el("div.line", {}, el("span.soft", {}, probe.example ? "This is an example." : "AI's changes are in your text."), el("button.link", { type: "button", onclick: () => swap(probe.before) }, "Put my text back"))]));
    trap.replaceChildren(...(probe.trap ? [el("div.trap", {}, el("h3", {}, "Don't run this. It " + probe.trap.does.join(", and it ") + "."), probe.trap.hidden && [el("p.soft", {}, "Hidden inside:"), el("p.proof.mono", {}, probe.trap.hidden)])] : []));
    chips.replaceChildren(...(probe.items.length ? [["all", "All"], ["bad", "Malicious"], ["odd", "Suspicious"], ...[...new Set(probe.items.map((i) => i.kind))].map((k) => [k, kinds[k] || k])].map(([k, name]) => [k, name, k === "all" ? probe.items.length : count((i) => i.kind === k || verdict(i) === k)]).filter(([k, , c]) => c || k === "all").map(([k, name, c]) => el("button.chip", { type: "button", "aria-pressed": String(probe.kind === k), onclick: () => { probe.kind = k; draw(); } }, `${name} ${c}`)) : []));
    bar.replaceChildren(...(settle ? settle : probe.items.length ? [(probe.busy || todo.length || !tell) && btn(probe.busy ? `Stop (${probe.at})` : todo.length ? `Look up ${todo.length}` : "All looked up", () => look(todo), ".main", { disabled: !probe.busy && !todo.length }), tell && btn(said ? "Writing" : "Explain it with AI", explain, todo.length ? "" : ".main", { disabled: !!said }), btn("Copy safely", () => copy(shown.map(safe).join("\n"))), btn("Export", share)].filter(Boolean) : []));
    const some = probe.text.trim(), done = probe.read && !probe.read.busy, harm = probe.trap && !probe.items.length;
    list.replaceChildren(...[
      said && said.text && el("div.said", {}, el("h3", {}, said.verdict), said.text.split("\n\n").map((t) => el("p", {}, t)), el("p", {}, el("strong", {}, "What to do: "), said.advice), byAI(`The explanation is by ${said.by}. It can be wrong, so check it against the answers below. The verdict and advice are Outpost's own.`)),
      tell && !fixes && peek("forMeaning", facts(), " to explain it"),
      fixes,
      done && reading(),
      !shown.length && !fixes && !done && el("p" + (some ? "" : ".soft"), {}, harm ? "Don't run this command. There's no address in it to look up." : some ? "Outpost couldn't read an address, a file fingerprint or a known flaw in this text." : "What Outpost finds shows up here. Finding is done on this PC, and nothing is sent until you choose Look up."),
      ...[...shown].sort((a, b) => rank.indexOf(verdict(a)) - rank.indexOf(verdict(b))).map(entry),
      some && !probe.busy && !done && !harm && help(),
    ].filter(Boolean));
  };
  page.draw = draw;
  page.find = find;
  const share = () => {
    const one = (kind, name, about) => el("button.choice", { type: "button", onclick: () => attempt(async () => { const f = await ask("exportFound", { kind, items: probe.items.map((i) => ({ ...i, findings: i.findings || [] })) }); d.close(); toast(`Saved "${f}" in your Downloads folder`, true); }) }, el("b", {}, name), el("span.soft", {}, about));
    const d = dialog(el("h2", {}, "Export what was found"), el("div.choices", {}, one("md", "Notes", "A Markdown table, with addresses made safe."), one("json", "Data", "JSON with every answer."), one("stix", "STIX 2.1", "For other security tools. Private addresses are left out.")), el("div.row", {}, close("Close")));
  };
  $("#main").replaceChildren(el("div.probe", {}, el("header", {}, el("h1", {}, "Investigate"), el("p.soft", {}, "Paste something suspicious and see what's known about it."), el("div.row", {}, btn("Try an example", tryOne), btn("Lookup services", () => services()))),
    el("section", {}, text, undo, trap, el("p.soft", {}, "Looking something up sends that address or fingerprint to the sources. Mailbox names, private addresses and anything after a link's ? stay here. Don't look up a client's confidential details.")),
    el("section", {}, chips, bar, list)));
  draw();
}

// services holds the lookup services, their keys and the rules for finding things. It opens from
// Settings and from Investigate. top keeps the scroll position when it redraws itself.
const tested = new Map(); // what each key's last test said, kept until Outpost closes
async function testKey(name) {
  try { tested.set(name, { ok: true, text: await ask("testKey", { name }) }); } catch (e) { tested.set(name, { ok: false, text: sentence(e) }); }
  return tested.get(name);
}
const result = (name) => { const r = tested.get(name); return el("p.tested", { role: "status", "data-key": name, hidden: !r }, r && [el("i.dot." + (r.ok ? "holding" : "gap")), r.text]); };
function services(top = 0) {
  const c = data.settings, off = new Set(c.off || []), own = el("textarea.mono", { id: "own", spellcheck: "false", placeholder: "Ticket = INC-[0-9]+" }, c.patterns), skip = el("textarea.mono", { id: "skip", spellcheck: "false", placeholder: "example.com" }, c.ignore);
  const again = () => { const at = d.scrollTop; d.close(); services(at); retry(); };
  const retry = () => { // someone may be able to answer now
    for (const i of probe.items) if (i.findings && !i.findings.length) i.findings = null;
    if (page.draw) page.draw();
  };
  const save = (patch) => ask("saveSettings", { settings: { ...data.settings, ...patch } }).then(refresh);
  const onOff = (list, name) => el("label.tick", {}, el("input", { type: "checkbox", checked: list.some((x) => !off.has(x.name)), onchange: (e) => attempt(async () => {
    for (const x of list) off[e.target.checked ? "delete" : "add"](x.name);
    await save({ off: [...off] });
    retry();
    toast(e.target.checked ? "Turned on" : "Turned off. Outpost won't ask it");
  }) }), el("b", {}, name));
  const test = async (k) => { await testKey(k); const at = $(`.tested[data-key="${k}"]`); if (at) at.replaceWith(result(k)); };
  const keyed = (k) => {
    const mine = data.sources.filter((x) => x.key === k), has = data.keys.includes(k), box = el("input", { type: "password", autocomplete: "off", placeholder: has ? "Saved" : "Paste your key", "aria-label": k + " key", disabled: has });
    const busy = (b, f) => attempt(async () => { const was = b.textContent; b.disabled = true; b.textContent = "Testing"; try { await f(); } finally { b.disabled = false; b.textContent = was; } });
    return el("div", {}, onOff(mine, mine.map((x) => x.name).join(", ")), el("span.soft", {}, `${mine[0].about}. ${mine[0].terms}`), el("div.line", {}, box,
      has ? [btn("Test", (e) => busy(e.currentTarget, () => test(k))), btn("Remove", () => attempt(async () => { await ask("saveKey", { name: k, text: "" }); tested.delete(k); await refresh(); again(); toast("The key was removed"); }), ".danger")]
        : [btn("Save and test", (e) => busy(e.currentTarget, async () => {
          try { await ask("saveKey", { name: k, text: box.value }); } catch (x) { tested.set(k, { ok: false, text: sentence(x) }); $(`.tested[data-key="${k}"]`).replaceWith(result(k)); return; }
          await testKey(k);
          await refresh();
          again();
        })), el("button.link", { type: "button", onclick: () => attempt(() => ask("open", { name: k })) }, "Get a key")]), result(k));
  };
  const d = dialog(el("h2", {}, "Lookup services"), el("p.soft", {}, "Investigate asks these services about what you look up. Turn off any you don't want. Keys are yours, stay in Windows Credential Manager, and go only to the service they belong to."),
    el("div.keys", {}, [...new Set(data.sources.map((x) => x.key).filter(Boolean))].map(keyed), data.sources.filter((x) => !x.key).map((x) => el("div", {}, onOff([x], x.name), el("span.soft", {}, `${x.about}. ${x.terms}`)))),
    el("div.fields", {}, el("label.field", { for: "own" }, "Your own patterns", own), el("label.field", { for: "skip" }, "Names to leave out", skip)),
    el("div.row", {}, btn("Save the rules", () => attempt(async () => { await save({ patterns: own.value, ignore: skip.value }); d.close(); if (page.find) page.find(); toast("Saved"); }), ".main"), close("Close")));
  d.scrollTop = top;
}

function credits() {
  dialog(el("h2", {}, `Outpost ${data.version}`), el("p", {}, "Free and open source, under the MIT license. It comes with no warranty."),
    el("ul.about", {}, el("li", {}, "Only check sites you own or have permission to check. You're responsible for how you use it."), el("li", {}, "It's an outside check, not a full penetration test. It can miss problems, and it can be wrong."), el("li", {}, "Lookup services have their own terms. Your keys and what you do with them are between you and them."), el("li", {}, "Outpost isn't connected with Binalyze, Shodan, VirusTotal or any other company or product named in it, including others called Outpost.")),
    el("div.row", {}, btn("See the source code", () => attempt(() => ask("open", { name: "home" }))), close("Close")));
}

// Moving around

let last = "sites", spot = null; // where Sites goes back to from Investigate and Settings
// route fades from one screen to the next. A site's fort on the home screen grows into the one on its own page, and back.
function route() {
  const card = (id) => $(`.card[href="#site-${CSS.escape(id)}"] canvas`), to = location.hash.slice(6);
  if (!page || !document.startViewTransition || still.matches || document.hidden) return show();
  const from = page.kind === "site" ? page.id : null, small = page.kind === "home" && location.hash.startsWith("#site-") && card(to);
  if (small) small.style.viewTransitionName = "fort";
  let back = null;
  const fade = document.startViewTransition(() => {
    show();
    if (from && page.kind === "home" && (back = card(from))) back.style.viewTransitionName = "fort";
  });
  for (const p of [fade.ready, fade.updateCallbackDone, fade.finished]) p.catch(() => {}); // a newer change simply replaces this one
  fade.finished.catch(() => {}).then(() => { if (back) back.style.viewTransitionName = ""; });
}
function show() {
  const h = location.hash.slice(1) || "sites", aside = h === "settings" || h === "investigate", back = page && (page.kind === "settings" || page.kind === "investigate");
  if (page && page.kind === "site") spot = { id: page.id, open: page.open, top: $(".side").scrollTop };
  if (!aside) last = h;
  document.querySelectorAll("dialog").forEach((d) => d.close());
  if (h.startsWith("site-")) site(h.slice(5), spot && spot.id === h.slice(5) && (back || spot.top < 0) ? spot : null);
  else if (h === "add" || h.startsWith("add-")) add(h.slice(4));
  else if (h === "settings") settings();
  else if (h === "investigate") investigate();
  else home();
  for (const a of document.querySelectorAll("#bar nav a")) a.toggleAttribute("aria-current", a.hash === "#settings" || a.hash === "#investigate" ? a.hash === "#" + h : !aside);
  $("#bar nav a").hash = aside ? last : "sites";
  scrollTo(0, 0);
  if (!$("#main").contains(document.activeElement)) $("#main").focus({ preventScroll: true });
}

async function refresh(light) {
  const job = light && data.job ? await ask("job") : null;
  if (job && data.job && job.id === data.job.id) data.job = job; // the same check is still going, so nothing else has changed
  else data = await ask("view");
  const run = $("#run"), busy = data.job && data.sites.find((x) => x.id === data.job.id), left = data.sites.filter((x) => x.queued).length;
  run.hidden = !busy || location.hash === "#site-" + data.job.id; // that page shows its own
  if (busy) { run.href = "#site-" + busy.id; progress(run, busy.host + (left ? `, ${left} more after it` : "")); }
  $("#next").textContent = data.next && !busy ? "Next check " + data.next : "";
  if (page && page.kind === "site") page.update();
  if (page && page.kind === "home" && page.key !== homeKey() && !(page.key === "none" && !data.sites.length)) home();
  clearTimeout(polling);
  polling = setTimeout(() => refresh(true).catch(() => {}), data.job ? 350 : 15000);
}

addEventListener("hashchange", route);
let settle;
addEventListener("resize", () => { clearTimeout(settle); settle = setTimeout(() => zoomTo(""), 200); }); // Ctrl with the wheel zooms without asking
$("#zoom").append(...zoomer());
zoomTo("");
addEventListener("focus", () => data && refresh().catch(() => {}));
for (const t of ["dragover", "drop"]) addEventListener(t, (e) => { if (e.target.type !== "file") e.preventDefault(); });
document.fonts.load('600 12px "Host Grotesk"').catch(() => {}).then(() => refresh()).then(route).catch((e) => $("#main").replaceChildren(el("div.wide", {}, el("h1", {}, "Outpost can't open its data"), el("p.soft", {}, sentence(e)), el("p.soft", {}, "Nothing was changed. This happens when the files were copied from another PC or Windows account."))));
