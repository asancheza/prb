(() => {
  "use strict";
  const root = document.documentElement;
  const theme = document.querySelector(".theme-toggle");
  let savedTheme;
  try { savedTheme = localStorage.getItem("prb-theme"); } catch { /* Storage is optional for file previews. */ }
  const preferred = matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  root.dataset.theme = ["light", "dark"].includes(savedTheme) ? savedTheme : preferred;
  const updateThemeLabel = () => theme?.setAttribute("aria-label", `Switch to ${root.dataset.theme === "dark" ? "light" : "dark"} theme`);
  if (theme) {
    theme.hidden = false;
    updateThemeLabel();
    theme.addEventListener("click", () => {
      root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
      updateThemeLabel();
      try { localStorage.setItem("prb-theme", root.dataset.theme); } catch { /* The theme still works without persistence. */ }
    });
  }
  let toastTimer;
  const notify = (message) => {
    const toast = document.querySelector("#toast");
    if (!toast) return;
    toast.textContent = message;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { toast.textContent = ""; }, 3000);
  };
  document.querySelectorAll("[data-copy]").forEach((button) => {
    button.hidden = false;
    button.addEventListener("click", async () => {
      const source = document.getElementById(button.dataset.copy);
      if (!source) return;
      try {
        await navigator.clipboard.writeText(source.textContent);
        notify("Command copied.");
      } catch {
        const range = document.createRange();
        range.selectNodeContents(source);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        notify("Clipboard unavailable. Command selected; press Ctrl/Cmd+C.");
      }
    });
  });
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  const activateTab = (tab) => {
    for (const candidate of tabs) {
      const selected = candidate === tab;
      candidate.setAttribute("aria-selected", String(selected));
      candidate.tabIndex = selected ? 0 : -1;
      document.getElementById(candidate.getAttribute("aria-controls")).hidden = !selected;
    }
  };
  for (const tab of tabs) {
    tab.addEventListener("click", () => activateTab(tab));
    tab.addEventListener("keydown", (event) => {
      let next;
      if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
        const delta = event.key === "ArrowRight" ? 1 : -1;
        next = tabs[(tabs.indexOf(tab) + delta + tabs.length) % tabs.length];
      } else if (event.key === "Home") next = tabs[0];
      else if (event.key === "End") next = tabs[tabs.length - 1];
      if (!next) return;
      event.preventDefault();
      activateTab(next);
      next.focus();
    });
  }
  const evidence = {
    "22": ["SSH greeting", "SSH-2.0-OpenSSH_9.9p1 fixture"],
    "80": ["HTTP response", "HTTP/1.1 200 OK\r\nServer: nginx/1.26.0"],
    "443": ["TLS + HTTP response", "Verified TLS handshake; ALPN: http/1.1\r\nServer: nginx/1.26.0"],
    "8080": ["No identification", "Open TCP connection. No recognizable service evidence."],
  };
  document.querySelectorAll("[data-port]").forEach((button) => {
    button.addEventListener("click", () => {
      for (const endpoint of document.querySelectorAll("[data-port]")) {
        const selected = endpoint === button;
        endpoint.setAttribute("aria-pressed", String(selected));
        endpoint.closest("tr").classList.toggle("selected", selected);
      }
      const [label, value] = evidence[button.dataset.port];
      document.querySelector("#evidence-label").textContent = `${button.dataset.port}/tcp / ${label}`;
      document.querySelector("#evidence-value").textContent = value;
    });
  });
  document.querySelector("[data-port]")?.closest("tr").classList.add("selected");
  const replay = document.querySelector("#replay");
  if (replay) {
    replay.hidden = false;
    replay.addEventListener("click", () => {
      if (replay.disabled) return;
      replay.disabled = true;
      const status = document.querySelector("#demo-status");
      const progress = document.querySelector("#demo-progress");
      const rows = [...document.querySelectorAll(".port-table tbody tr")];
      activateTab(document.querySelector("#terminal-tab"));
      status.textContent = "Replaying synthetic data";
      rows.forEach((row) => { row.hidden = true; });
      let step = 0;
      progress.textContent = "0 / 1,024 checked";
      const timer = setInterval(() => {
        rows[step].hidden = false;
        step += 1;
        progress.textContent = `${(step * 256).toLocaleString("en-US")} / 1,024 checked`;
        if (step === rows.length) {
          clearInterval(timer);
          status.textContent = "Complete / synthetic data";
          replay.disabled = false;
        }
      }, matchMedia("(prefers-reduced-motion: reduce)").matches ? 1 : 350);
    });
  }
})();
