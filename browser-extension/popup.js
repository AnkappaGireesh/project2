const DEFAULT_SETTINGS = {
  backendUrl: "http://127.0.0.1:8000",
  useOllama: false,
  apiKey: "",
  stats: { totalScans: 0, lastDecision: "NONE", lastRiskScore: 0 },
};

const REQUEST_TIMEOUT_MS = 10000;

async function fetchWithTimeout(url, options = {}) {
  const controller = new AbortController();
  const timeoutId = setTimeout(
    () => controller.abort(),
    REQUEST_TIMEOUT_MS
  );

  try {
    return await fetch(url, {
      ...options,
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timeoutId);
  }
}

function isLoopbackUrl(rawUrl) {
  try {
    if (typeof rawUrl !== "string" || rawUrl.trim() !== rawUrl) {
      return false;
    }

    const parsed = new URL(rawUrl);

    return (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost") &&
      parsed.username === "" &&
      parsed.password === "" &&
      parsed.pathname === "/" &&
      parsed.search === "" &&
      parsed.hash === ""
    );
  } catch {
    return false;
  }
}

async function loadStatsAndSettings() {
  const data = await chrome.storage.local.get(DEFAULT_SETTINGS);

  document.getElementById("backendUrl").value =
    data.backendUrl || DEFAULT_SETTINGS.backendUrl;

  document.getElementById("useOllama").checked =
    Boolean(data.useOllama);

  document.getElementById("apiKey").value =
    data.apiKey || "";

  const stats = data.stats || DEFAULT_SETTINGS.stats;

  document.getElementById("statsInfo").textContent =
    `Scans: ${stats.totalScans || 0} Ãƒâ€šÃ‚Â· Last: ${stats.lastDecision || "NONE"} (${stats.lastRiskScore || 0}/100)`;
}

async function check() {
  const el = document.getElementById("status");
  const badge = document.getElementById("badge");
  const policyEl = document.getElementById("policyInfo");

  let data;

  try {
    data = await chrome.storage.local.get(DEFAULT_SETTINGS);
  } catch {
    el.textContent = "Unable to load extension settings.";
    badge.textContent = "Settings error";
    badge.className = "badge badge-err";
    policyEl.textContent = "Check extension storage permissions.";
    return;
  }

  const backendUrl = isLoopbackUrl(data.backendUrl)
    ? data.backendUrl.replace(/\/+$/, "")
    : DEFAULT_SETTINGS.backendUrl;

  const headers = {};
  const apiKey = (data.apiKey || "").trim();

  if (apiKey) {
    headers["X-API-Key"] = apiKey;
  }

  let healthResp;

  try {
    healthResp = await fetchWithTimeout(`${backendUrl}/health`);

    if (!healthResp.ok) {
      throw new Error("Health endpoint returned an error");
    }
  } catch {
    el.textContent = "Backend unavailable. Start LeakScopeAI API first.";
    badge.textContent = "Offline";
    badge.className = "badge badge-err";
    policyEl.textContent = "Submissions blocked while backend is offline.";
    return;
  }

  let health;

  try {
    health = await healthResp.json();

    if (
      !health ||
      typeof health !== "object" ||
      typeof health.ollama_available !== "boolean" ||
      typeof health.fail_closed !== "boolean"
    ) {
      throw new Error("Invalid health response");
    }
  } catch {
    el.textContent = "Backend returned an invalid health response.";
    badge.textContent = "Error";
    badge.className = "badge badge-err";
    policyEl.textContent = "Unable to verify backend status.";
    return;
  }

  el.textContent =
    `Connected | Ollama ${health.ollama_available ? "available" : "not detected"}`;

  badge.textContent = "Online";
  badge.className = "badge badge-ok";

  try {
    const policyResp = await fetchWithTimeout(
      `${backendUrl}/api/v1/policies`,
      { headers }
    );

    if (policyResp.status === 401 || policyResp.status === 403) {
      policyEl.textContent =
        `Policy access denied. Check API key. Fail-closed: ${health.fail_closed ? "enabled" : "disabled"}`;
      return;
    }

    if (!policyResp.ok) {
      policyEl.textContent =
        `Policy service error (HTTP ${policyResp.status}). Backend is online.`;
      return;
    }

    const policy = await policyResp.json();

    const thresholds = [
      policy.warn_threshold,
      policy.redact_threshold,
      policy.block_threshold,
    ];

    if (
      thresholds.some(
        value =>
          !Number.isInteger(value) ||
          value < 1 ||
          value > 100
      ) ||
      policy.warn_threshold > policy.redact_threshold ||
      policy.redact_threshold > policy.block_threshold
    ) {
      throw new Error("Invalid policy response");
    }

    policyEl.textContent =
      `Thresholds: WARN >=${policy.warn_threshold} | REDACT >=${policy.redact_threshold} | BLOCK >=${policy.block_threshold}`;
  } catch (error) {
    policyEl.textContent =
      error && error.name === "AbortError"
        ? "Policy request timed out. Backend is online."
        : "Unable to retrieve policy settings. Backend is online.";
  }
}
document.getElementById("save").addEventListener("click", async () => {
  const backendUrl = document.getElementById("backendUrl").value.trim();
  const useOllama = document.getElementById("useOllama").checked;
  const apiKey = document.getElementById("apiKey").value.trim();
  const savedMsg = document.getElementById("savedMsg");

  if (!isLoopbackUrl(backendUrl)) {
    savedMsg.textContent =
      "Invalid URL. Only localhost or 127.0.0.1 is allowed.";
    return;
  }

  await chrome.storage.local.set({
    backendUrl: backendUrl.replace(/\/+$/, ""),
    useOllama,
    apiKey,
  });

  savedMsg.textContent = "Settings saved locally.";
  await check();
});

document.getElementById("check").addEventListener("click", async () => {
  await loadStatsAndSettings();
  await check();
});

loadStatsAndSettings();
check();
