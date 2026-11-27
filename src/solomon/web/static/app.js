// Solomon dashboard: "Verificar agora", auto-refresh when a new run lands, copy buttons.
// No inline scripts (strict CSP); talks only to this same origin.
(function () {
  "use strict";
  const csrf = document.querySelector('meta[name="csrf"]')?.content || "";
  const body = document.body;
  const pageRun = Number(body.dataset.runId || 0);
  const toast = document.querySelector(".toast");
  const scanButton = document.querySelector('[data-action="scan"]');

  function say(text) {
    if (!toast) return;
    toast.textContent = text;
    toast.hidden = false;
    clearTimeout(say.timer);
    say.timer = setTimeout(() => { toast.hidden = true; }, 3500);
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

  // Poll fast while a scan runs, slowly otherwise (scheduled scans also refresh the page).
  let interval = body.dataset.running === "true" || !pageRun ? 2000 : 15000;
  let timer = 0;

  async function watch() {
    try {
      const s = await state();
      setBusy(s.running);
      if (s.last_run_id && s.last_run_id !== pageRun && !s.running) {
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

  scanButton?.addEventListener("click", async () => {
    setBusy(true);
    try {
      const response = await fetch("/api/verificar", {
        method: "POST",
        headers: { "X-Solomon-CSRF": csrf },
      });
      if (!response.ok) throw new Error(String(response.status));
      const data = await response.json();
      say(data.started ? "Verificação iniciada." : "Já existe uma verificação em andamento.");
      interval = 2000;
      clearTimeout(timer);
      timer = setTimeout(watch, interval);
    } catch (error) {
      setBusy(false);
      say("Não foi possível iniciar a verificação.");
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
