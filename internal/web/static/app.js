// SPDX-License-Identifier: GPL-3.0-or-later
"use strict";

// humanDuration mirrors the Go helper of the same name (views.go), so that a relative time
// reads the same before and after this script rewrites it.
function humanDuration(ms) {
  const s = Math.floor(Math.abs(ms) / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 48) return m % 60 ? `${h}h ${m % 60}m` : `${h}h`;
  const d = Math.floor(h / 24);
  return h % 24 && d < 7 ? `${d}d ${h % 24}h` : `${d}d`;
}

// formatTime gives the text of a <time data-t="mode"> for the moment t, seen at now, in the
// browser's time zone; the modes are those of timeTag in views.go.
function formatTime(t, mode, now, locale) {
  const sameDay = t.toDateString() === now.toDateString();
  const clock = new Intl.DateTimeFormat(
    locale,
    sameDay ? { hour: "2-digit", minute: "2-digit" } : { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" },
  ).format(t);
  const diff = now - t;
  const ago = diff > 0 ? `${humanDuration(diff)} ago` : "just now";
  const left = diff < 0 ? `${humanDuration(-diff)} left` : "ended";
  switch (mode) {
    case "date":
      return new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" }).format(t);
    case "ago":
      return ago;
    case "left":
      return left;
    case "in":
      return diff < 0 ? `in ${humanDuration(-diff)}` : "now";
    case "clockago":
      return `${clock} (${ago})`;
    case "clockleft":
      return `${clock} (${left})`;
    default:
      return clock;
  }
}

if (typeof module !== "undefined") {
  module.exports = { humanDuration, formatTime };
}

if (typeof document !== "undefined") {
  (() => {
    const body = document.body;
    const basePath = body.getAttribute("data-base-path") || "";

    // Times: the browser's own zone, relative times kept current. An ended countdown marks
    // its row ([data-expires-row]) as over, so an expired root grant stops looking active.
    function renderTimes(root) {
      const now = new Date();
      const full = new Intl.DateTimeFormat(undefined, { dateStyle: "full", timeStyle: "long" });
      for (const el of root.querySelectorAll("time[data-t]")) {
        const t = new Date(el.getAttribute("datetime") || "");
        if (Number.isNaN(t.getTime())) continue;
        const mode = el.getAttribute("data-t") || "clock";
        const text = formatTime(t, mode, now);
        if (el.textContent !== text) el.textContent = text;
        if (!el.dataset.titled) {
          el.title = full.format(t);
          el.dataset.titled = "1";
        }
        if ((mode === "left" || mode === "clockleft") && t <= now) {
          const row = el.closest("[data-expires-row]");
          if (row && !row.classList.contains("ended")) {
            row.classList.add("ended");
            for (const b of row.querySelectorAll("button")) b.disabled = true;
          }
        }
      }
    }
    renderTimes(document);
    window.setInterval(() => renderTimes(document), 1000);

    // Confirmations, and one submission per form: a second tap while the first is on its way
    // would send a second decision. Buttons come back when the browser returns to the page.
    function confirmMessage(form) {
      if (form.hasAttribute("data-confirm-grant")) {
        const host = form.elements.namedItem("host");
        const minutes = form.elements.namedItem("minutes");
        if (!(host instanceof HTMLSelectElement) || !(minutes instanceof HTMLInputElement)) return "";
        const n = Number(minutes.value);
        const until = new Date(Date.now() + n * 60000);
        let msg = `Grant root on ${host.value} for ${n} minutes, until ${formatTime(until, "clock", new Date())}?`;
        const running = host.selectedOptions[0] && host.selectedOptions[0].getAttribute("data-until");
        if (running) {
          msg += ` This replaces the grant running until ${formatTime(new Date(running), "clock", new Date())}.`;
        }
        return msg;
      }
      return form.getAttribute("data-confirm") || "";
    }

    // The busy mark sits on the decision (both its forms) or the form, set before this event
    // returns: Approve and then Refuse on the same request is a second submission too.
    document.addEventListener("submit", (event) => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement)) return;
      const group = form.closest("[data-decision]") || form;
      if (group.getAttribute("aria-busy") === "true") {
        event.preventDefault();
        return;
      }
      const msg = confirmMessage(form);
      if (msg && !window.confirm(msg)) {
        event.preventDefault();
        return;
      }
      if (form.method.toLowerCase() !== "post") return;
      group.setAttribute("aria-busy", "true");
      const submitter = event.submitter;
      // After this event the browser has read the form: disabling now does not change it.
      window.setTimeout(() => {
        for (const b of group.querySelectorAll("button")) {
          if (b.disabled) continue;
          b.disabled = true;
          b.dataset.busyDisabled = "1";
        }
        if (submitter instanceof HTMLButtonElement && submitter.dataset.busyText) {
          submitter.dataset.idleText = submitter.textContent || "";
          submitter.textContent = submitter.dataset.busyText;
        }
      }, 0);
    });

    // Back to a page from the browser's cache: its buttons as they were before the submission.
    window.addEventListener("pageshow", (event) => {
      if (!event.persisted) return;
      for (const el of document.querySelectorAll("[aria-busy='true']")) el.removeAttribute("aria-busy");
      for (const b of document.querySelectorAll("button[data-busy-disabled]")) {
        b.disabled = false;
        delete b.dataset.busyDisabled;
      }
      for (const b of document.querySelectorAll("button[data-idle-text]")) {
        b.textContent = b.dataset.idleText || "";
        delete b.dataset.idleText;
      }
      poll();
    });

    // "Custom…" in a select shows the field it names, which is otherwise out of the way.
    for (const select of document.querySelectorAll("select[data-custom-toggle]")) {
      const target = document.getElementById(select.getAttribute("data-custom-toggle") || "");
      if (!target) continue;
      const sync = () => {
        target.hidden = select.value !== "custom";
        for (const input of target.querySelectorAll("[data-required-when-shown]")) input.required = !target.hidden;
      };
      select.addEventListener("change", sync);
      sync();
    }

    // Copy-to-clipboard buttons.
    document.addEventListener("click", async (event) => {
      const btn = event.target instanceof Element ? event.target.closest("[data-copy]") : null;
      if (!btn) return;
      const text = btn.getAttribute("data-copy") || "";
      if (!text) return;
      let ok = false;
      try {
        await navigator.clipboard.writeText(text);
        ok = true;
      } catch {
        // Without clipboard permission (plain HTTP): the old way, which says whether it worked.
        const area = document.createElement("textarea");
        area.value = text;
        area.setAttribute("readonly", "");
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        try {
          ok = document.execCommand("copy");
        } catch {
          ok = false;
        }
        document.body.removeChild(area);
      }
      const prev = btn.textContent;
      btn.textContent = ok ? "Copied" : "Copy failed: select the text";
      announce(ok ? "Copied" : "Copy failed: select the text and copy it yourself");
      window.setTimeout(() => {
        btn.textContent = prev;
      }, 1600);
    });

    // Instant filter on the nodes list, with its count and a "no match" row; Enter sends the
    // search to the server (the URL then holds it).
    const searchInput = document.querySelector("[data-node-search]");
    if (searchInput instanceof HTMLInputElement) {
      const rows = Array.from(document.querySelectorAll("tr[data-node-row]"));
      const countEl = document.querySelector("[data-node-count]");
      const none = document.querySelector("[data-node-none]");
      const queryEl = document.querySelector("[data-node-query]");
      let searchTimer = 0;
      searchInput.addEventListener("input", () => {
        const q = searchInput.value.trim().toLowerCase();
        let shown = 0;
        for (const row of rows) {
          const hay = (row.getAttribute("data-node-row") || "").toLowerCase();
          row.hidden = q !== "" && !hay.includes(q);
          if (!row.hidden) shown++;
        }
        if (countEl) countEl.textContent = String(shown);
        if (none && rows.length) {
          none.hidden = shown > 0;
          if (queryEl) queryEl.textContent = searchInput.value.trim();
        }
        window.clearTimeout(searchTimer);
        searchTimer = window.setTimeout(() => announce(shown === 1 ? "1 node matches" : `${shown} nodes match`), 600);
      });
    }

    // A link to a folded section (#connect) unfolds it.
    function openTarget() {
      const target = location.hash ? document.getElementById(location.hash.slice(1)) : null;
      if (target instanceof HTMLDetailsElement) target.open = true;
    }
    window.addEventListener("hashchange", openTarget);
    openTarget();

    const announcer = document.querySelector("[data-live-announce]");
    function announce(text) {
      if (!announcer) return;
      announcer.textContent = "";
      window.setTimeout(() => {
        announcer.textContent = text;
      }, 50);
    }

    // Live pending requests: every 3 seconds (and at once when the page comes back to the
    // foreground) /api/live tells the waiting IDs; when they differ from the panel's, the
    // panel alone is fetched and swapped in. Nothing else on the page reloads, so a key shown
    // once, a half-filled form and the scroll position stay. While focus is inside the panel
    // the swap waits until it leaves.
    const statusEl = document.querySelector("[data-live-status]");
    let lastOK = new Date();
    let deferred = false;
    let polling = false;
    let again = false;

    function panel() {
      return document.getElementById("pending-panel");
    }

    // busyInside reports whether focus or a running submission is inside the panel p.
    function busyInside(p) {
      const active = document.activeElement;
      return (active && active !== document.body && p.contains(active)) || p.querySelector("[aria-busy='true']") !== null;
    }

    async function refreshPanel() {
      const p = panel();
      if (!p) return;
      if (busyInside(p)) {
        deferred = true;
        return;
      }
      const params = new URLSearchParams({ view: p.getAttribute("data-view") || "overview" });
      const focus = p.getAttribute("data-focus");
      if (focus) params.set("focus", focus);
      const resp = await fetch(`${basePath}/api/pending?${params}`, { credentials: "same-origin" });
      if (!resp.ok) throw new Error(`pending panel: HTTP ${resp.status}`);
      const tpl = document.createElement("template");
      tpl.innerHTML = (await resp.text()).trim();
      const fresh = tpl.content.firstElementChild;
      if (!fresh || fresh.id !== "pending-panel") throw new Error("pending panel: unexpected answer");
      const current = panel();
      if (!current) return;
      // Focus may have entered the panel while the fragment was on its way.
      if (busyInside(current)) {
        deferred = true;
        return;
      }
      const before = new Set((current.getAttribute("data-ids") || "").split(",").filter(Boolean));
      const open = new Set(Array.from(current.querySelectorAll("details[open][data-key]"), (d) => d.getAttribute("data-key")));
      for (const d of fresh.querySelectorAll("details[data-key]")) {
        if (open.has(d.getAttribute("data-key"))) d.open = true;
      }
      current.replaceWith(fresh);
      renderTimes(fresh);
      deferred = false;
      const added = (fresh.getAttribute("data-ids") || "").split(",").filter((id) => id && !before.has(id));
      if (added.length) announce(added.length === 1 ? "A new SSH request is waiting." : `${added.length} new SSH requests are waiting.`);
    }

    document.addEventListener("focusout", (event) => {
      const p = panel();
      if (!deferred || !p) return;
      const next = event.relatedTarget;
      if (next instanceof Node && p.contains(next)) return;
      window.setTimeout(() => refreshPanel().catch(showFailure), 0);
    });

    // The paused notice is built once: its text changes, its Retry button (and the focus on
    // it) stays, and it is announced only when it appears.
    let statusText = null;
    function showFailure() {
      if (!statusEl) return;
      if (!statusText) {
        statusText = document.createElement("span");
        const retry = document.createElement("button");
        retry.type = "button";
        retry.className = "secondary small";
        retry.textContent = "Retry now";
        retry.addEventListener("click", poll);
        statusEl.replaceChildren(statusText, retry);
      }
      statusText.textContent = `Live updates paused: no answer from headpit since ${formatTime(lastOK, "clock", new Date())}.`;
      statusEl.hidden = false;
      const p = panel();
      if (p) p.classList.add("stale");
    }

    async function poll() {
      // A poll asked for while one runs (the page came back) runs right after it.
      if (polling) {
        again = true;
        return;
      }
      polling = true;
      try {
        const resp = await fetch(`${basePath}/api/live`, { credentials: "same-origin" });
        if (!resp.ok) throw new Error(`live: HTTP ${resp.status}`);
        const data = await resp.json();
        const count = Number(data.pending_count || 0);
        const badge = document.querySelector("[data-live-pending]");
        if (badge) {
          badge.textContent = String(count);
          badge.hidden = !count;
        }
        const stat = document.querySelector("[data-live-pending-stat]");
        if (stat) {
          const value = stat.querySelector(".value");
          if (value) value.textContent = String(count);
          stat.classList.toggle("warn", count > 0);
        }
        const onlineEl = document.querySelector("[data-live-online]");
        if (onlineEl && typeof data.nodes_online === "number") {
          onlineEl.textContent = `${data.nodes_online} / ${data.nodes_total}`;
        }
        const p = panel();
        if (p) {
          const known = [p.getAttribute("data-ids"), p.getAttribute("data-rev"), p.getAttribute("data-state")].join("|");
          const now = [data.pending_ids, data.pending_rev, data.pending_state].join("|");
          if (deferred || known !== now) await refreshPanel();
          const fresh = panel();
          if (fresh) fresh.classList.remove("stale");
        }
        lastOK = new Date();
        if (statusEl) statusEl.hidden = true;
      } catch {
        showFailure();
      } finally {
        polling = false;
        if (again) {
          again = false;
          poll();
        }
      }
    }

    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) poll();
    });
    window.setInterval(() => {
      if (!document.hidden) poll();
    }, 3000);
  })();
}
