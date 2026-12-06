// SPDX-License-Identifier: GPL-3.0-or-later
"use strict";

(() => {
  // Confirmation dialogs for destructive actions.
  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    const msg = form.getAttribute("data-confirm");
    if (msg && !window.confirm(msg)) {
      event.preventDefault();
    }
  });

  // Copy-to-clipboard buttons.
  document.addEventListener("click", async (event) => {
    const btn = event.target instanceof Element ? event.target.closest("[data-copy]") : null;
    if (!btn) return;
    const text = btn.getAttribute("data-copy") || "";
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      const prev = btn.textContent;
      btn.textContent = "Copied";
      window.setTimeout(() => {
        btn.textContent = prev;
      }, 1400);
    } catch {
      // Fallback when clipboard permission is unavailable.
      const area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      document.execCommand("copy");
      document.body.removeChild(area);
    }
  });

  // Instant client-side filter on node table.
  const searchInput = document.querySelector("[data-node-search]");
  if (searchInput instanceof HTMLInputElement) {
    const rows = Array.from(document.querySelectorAll("tr[data-node-row]"));
    searchInput.addEventListener("input", () => {
      const q = searchInput.value.trim().toLowerCase();
      for (const row of rows) {
        const hay = (row.getAttribute("data-node-row") || "").toLowerCase();
        row.hidden = q !== "" && !hay.includes(q);
      }
    });
  }

  // Live polling for pending SSH approvals and online node count.
  const body = document.body;
  const basePath = body.getAttribute("data-base-path") || "";
  const liveMode = body.getAttribute("data-live") || "";
  let knownPending = body.getAttribute("data-pending-ids") || "";

  async function poll() {
    if (document.hidden) return;
    try {
      const resp = await fetch(`${basePath}/api/live`, { credentials: "same-origin" });
      if (!resp.ok) return;
      const data = await resp.json();

      const badge = document.querySelector("[data-live-pending]");
      if (badge) {
        badge.textContent = String(data.pending_count || 0);
        badge.hidden = !data.pending_count;
      }
      const onlineEl = document.querySelector("[data-live-online]");
      if (onlineEl && typeof data.nodes_online === "number") {
        onlineEl.textContent = `${data.nodes_online} / ${data.nodes_total}`;
      }
      const nextPending = String(data.pending_ids || "");
      if ((liveMode === "ssh" || liveMode === "overview") && nextPending !== knownPending) {
        knownPending = nextPending;
        const active = document.activeElement;
        const editing =
          active instanceof HTMLInputElement ||
          active instanceof HTMLTextAreaElement ||
          active instanceof HTMLSelectElement;
        // A key shown once would be gone after a reload: then only the badge tells.
        const showingSecret = document.querySelector(".secret-box") !== null;
        if (!editing && !showingSecret) {
          window.location.reload();
        }
      }
    } catch {
      // Transient network errors are ignored; next poll retries.
    }
  }

  window.setInterval(poll, 3000);
})();
