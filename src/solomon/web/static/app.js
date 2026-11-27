// Solomon dashboard: scan button, live refresh, host management, copy buttons.
// No inline scripts (strict CSP); talks only to this same origin.
(function () {
  "use strict";
  const csrf = document.querySelector('meta[name="csrf"]')?.content || "";
  const body = document.body;
  const pageRun = Number(body.dataset.runId || 0);
  const pageCycle = Number(body.dataset.cycle || 0);
  const live = body.dataset.live === "true";
  const toast = document.querySelector(".toast");
  const scanButton = document.querySelector('[data-action="scan"]');

  function say(text) {
    if (!toast) return;
    toast.textContent = text;
    toast.hidden = false;
    clearTimeout(say.timer);
    say.timer = setTimeout(() => { toast.hidden = true; }, 3500);
  }

  async function post(url, payload) {
    const response = await fetch(url, {
      method: "POST",
      headers: { "X-Solomon-CSRF": csrf, "Content-Type": "application/json" },
      body: payload === undefined ? undefined : JSON.stringify(payload),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || String(response.status));
    return data;
  }

  async function state() {
    const response = await fetch("/api/estado", { headers: { Accept: "application/json" } });
    if (!response.ok) throw new Error(String(response.status));
    return response.json();
  }

  function setBusy(busy) {
    if (!scanButton) return;
    scanButton.disabled = busy;
    scanButton.textContent = busy ? "VERIFICANDO…" : "VERIFICAR AGORA";
  }

  // Fast polling while a scan runs, slow otherwise. Live pages also follow monitor cycles.
  let interval = body.dataset.running === "true" || !pageRun ? 2000 : 15000;
  let timer = 0;

  async function watch() {
    try {
      const s = await state();
      setBusy(s.running);
      const newRun = s.last_run_id && s.last_run_id !== pageRun && !s.running;
      const newCycle = live && s.last_cycle && s.last_cycle !== pageCycle && !editing();
      if (newRun || newCycle) {
        location.reload();
        return;
      }
      if (s.last_error && !s.running) say("Falha na verificação: " + s.last_error);
      if (!s.running && pageRun) interval = 15000;
    } catch (error) {
      say("Painel sem resposta. O Solomon ainda está rodando?");
    }
    timer = setTimeout(watch, interval);
  }

  // Never reload while the user is typing in a form.
  function editing() {
    const el = document.activeElement;
    return Boolean(el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA"));
  }

  scanButton?.addEventListener("click", async () => {
    setBusy(true);
    try {
      const data = await post("/api/verificar");
      say(data.started ? "Verificação iniciada." : "Já existe uma verificação em andamento.");
      interval = 2000;
      clearTimeout(timer);
      timer = setTimeout(watch, interval);
    } catch (error) {
      setBusy(false);
      say("Não foi possível iniciar a verificação.");
    }
  });

  document.querySelector('[data-action="add-host"]')?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = new FormData(form);
    try {
      const data = await post("/api/hosts", {
        name: String(fields.get("name") || ""),
        address: String(fields.get("address") || ""),
        latency_ms: Number(fields.get("latency_ms") || 100),
      });
      location.href = "/hosts/" + encodeURIComponent(data.address);
    } catch (error) {
      say(error.message);
    }
  });

  document.querySelector('[data-action="remove-host"]')?.addEventListener("click", async (event) => {
    const button = event.currentTarget;
    if (!confirm("Parar de monitorar " + button.dataset.name + "? O histórico continua guardado.")) return;
    try {
      await post("/api/hosts/remover", { address: button.dataset.address });
      location.href = "/hosts";
    } catch (error) {
      say(error.message);
    }
  });

  document.querySelectorAll("[data-copy]").forEach((button) => {
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(button.dataset.copy);
        const label = button.textContent;
        button.textContent = "COPIADO";
        setTimeout(() => { button.textContent = label; }, 1500);
      } catch (error) {
        say("Não foi possível copiar. Selecione o comando e copie manualmente.");
      }
    });
  });

  timer = setTimeout(watch, interval);
})();
