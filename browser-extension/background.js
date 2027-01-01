
/**
 * LeakScopeAI MV3 Background Service Worker
 * Communicates strictly with the local FastAPI gateway on 127.0.0.1/localhost.
 */

const DEFAULT_SETTINGS = {
  backendUrl: "http://127.0.0.1:8000",
  apiKey: "",
  useOllama: false,
};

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

async function getSettings() {
  const stored = await chrome.storage.local.get(DEFAULT_SETTINGS);
  const url = isLoopbackUrl(stored.backendUrl)
    ? stored.backendUrl.replace(/\/+$/, "")
    : DEFAULT_SETTINGS.backendUrl;

  return {
    backendUrl: url,
    apiKey: (stored.apiKey || "").trim(),
    useOllama: Boolean(stored.useOllama),
  };
}

async function recordSafeScanSummary(
  decision,
  riskScore,
  findingCount,
  scanType
) {
  const data = await chrome.storage.local.get({
    stats: {
      totalScans: 0,
      lastDecision: "NONE",
      lastRiskScore: 0,
      lastFindingCount: 0,
      lastScanType: "none",
      lastScanAt: null,
    },
  });

  const stats = data.stats;
  stats.totalScans += 1;
  stats.lastDecision = decision || "UNKNOWN";
  stats.lastRiskScore = Number(riskScore || 0);
  stats.lastFindingCount = Number(findingCount || 0);
  stats.lastScanType = scanType || "text";
  stats.lastScanAt = new Date().toISOString();

  await chrome.storage.local.set({ stats });
}

const MAX_TEXT_CHARS = 100_000;
const MAX_FILE_BYTES = 15 * 1024 * 1024;
const MAX_BASE64_LENGTH = Math.ceil(MAX_FILE_BYTES / 3) * 4;

function base64ToUint8Array(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);

  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }

  return out;
}

async function scanText(payload) {
  const policyThreshold = payload?.policyThreshold ?? 30;

  if (
    !Number.isInteger(policyThreshold) ||
    policyThreshold < 1 ||
    policyThreshold > 100
  ) {
    return {
      ok: false,
      status: 400,
      error: "Policy threshold must be an integer between 1 and 100.",
    };
  }

  if (
    typeof payload?.text !== "string" ||
    Array.from(payload.text).length < 1 ||
    Array.from(payload.text).length > MAX_TEXT_CHARS
  ) {
    return {
      ok: false,
      status: 400,
      error: "Text must contain between 1 and 100000 characters.",
    };
  }

  const cfg = await getSettings();
  const headers = { "Content-Type": "application/json" };

  if (cfg.apiKey) {
    headers["X-API-Key"] = cfg.apiKey;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 30000);

  try {
    const resp = await fetch(`${cfg.backendUrl}/api/v1/scan/text`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        text: payload.text,
        use_ollama: cfg.useOllama,
        policy_threshold: policyThreshold,
        source: "chrome_extension",
      }),
      signal: controller.signal,
    });

    const data = await resp.json().catch(() => ({}));

    if (!resp.ok) {
      return {
        ok: false,
        status: resp.status,
        error: data.detail || `API returned ${resp.status}`,
      };
    }

    await recordSafeScanSummary(
      data.decision,
      data.risk_score,
      (data.findings || []).length,
      "text"
    );

    return { ok: true, status: resp.status, data };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      error:
        err && err.name === "AbortError"
          ? "Local scan timed out."
          : "LeakScopeAI backend unreachable.",
    };
  } finally {
    clearTimeout(timer);
  }
}

async function scanFile(payload) {
  const filename = payload?.filename;
  const mimeType = payload?.mimeType;

  if (
    filename !== undefined &&
    filename !== null &&
    typeof filename !== "string"
  ) {
    return {
      ok: false,
      status: 400,
      error: "Invalid filename.",
    };
  }

  const safeFilename = filename || "upload.bin";

  if (
    safeFilename.length > 255 ||
    safeFilename === "." ||
    safeFilename === ".." ||
    /[\/\\\u0000-\u001F\u007F]/.test(safeFilename)
  ) {
    return {
      ok: false,
      status: 400,
      error: "Invalid filename.",
    };
  }

  if (
    mimeType !== undefined &&
    mimeType !== null &&
    typeof mimeType !== "string"
  ) {
    return {
      ok: false,
      status: 400,
      error: "Invalid MIME type.",
    };
  }

  const safeMimeType = mimeType || "application/octet-stream";
  const mimePattern =
    /^[A-Za-z0-9][A-Za-z0-9!#$%&'*+.^_`|~-]{0,126}\/[A-Za-z0-9][A-Za-z0-9!#$%&'*+.^_`|~-]{0,126}$/;

  if (!mimePattern.test(safeMimeType)) {
    return {
      ok: false,
      status: 400,
      error: "Invalid MIME type.",
    };
  }

  if (
    typeof payload?.base64Data !== "string" ||
    payload.base64Data.length === 0 ||
    payload.base64Data.length > MAX_BASE64_LENGTH
  ) {
    return {
      ok: false,
      status: 400,
      error: "File data is empty or exceeds the 15 MB limit.",
    };
  }

  let bytes;

  try {
    bytes = base64ToUint8Array(payload.base64Data);
  } catch {
    return {
      ok: false,
      status: 400,
      error: "Invalid Base64 file data.",
    };
  }

  if (bytes.length === 0 || bytes.length > MAX_FILE_BYTES) {
    return {
      ok: false,
      status: 400,
      error: "File data must be between 1 byte and 15 MB.",
    };
  }

  const cfg = await getSettings();
  const headers = {};

  if (cfg.apiKey) {
    headers["X-API-Key"] = cfg.apiKey;
  }

  const blob = new Blob([bytes], { type: safeMimeType });
  const form = new FormData();

  form.append("file", blob, safeFilename);

  const query = new URLSearchParams({
    use_ollama: String(cfg.useOllama),
    source: "chrome_extension",
  });

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 45000);

  try {
    const resp = await fetch(
      `${cfg.backendUrl}/api/v1/scan/file?${query.toString()}`,
      {
        method: "POST",
        headers,
        body: form,
        signal: controller.signal,
      }
    );

    const data = await resp.json().catch(() => ({}));

    if (!resp.ok) {
      return {
        ok: false,
        status: resp.status,
        error: data.detail || `API returned ${resp.status}`,
      };
    }

    await recordSafeScanSummary(
      data.decision,
      data.risk_score,
      (data.findings || []).length,
      data.source_type || "file"
    );

    return { ok: true, status: resp.status, data };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      error:
        err && err.name === "AbortError"
          ? "Local file scan timed out."
          : "LeakScopeAI backend unreachable.",
    };
  } finally {
    clearTimeout(timer);
  }
}

async function checkHealth() {
  const cfg = await getSettings();

  try {
    const resp = await fetch(`${cfg.backendUrl}/health`);

    if (!resp.ok) {
      return { ok: false, error: `HTTP ${resp.status}` };
    }

    const data = await resp.json();
    return { ok: true, data };
  } catch {
    return { ok: false, error: "Backend unreachable" };
  }
}

function isAuthorizedSender(sender) {
  if (
    !sender ||
    sender.id !== chrome.runtime.id ||
    sender.frameId !== 0 ||
    typeof sender.url !== "string"
  ) {
    return false;
  }

  try {
    return new URL(sender.url).origin === "https://chatgpt.com";
  } catch {
    return false;
  }
}

if (
  typeof chrome !== "undefined" &&
  chrome.runtime &&
  chrome.runtime.onMessage
) {
  chrome.runtime.onMessage.addListener(
    (message, sender, sendResponse) => {
      if (!message || !message.type) return false;

      if (!isAuthorizedSender(sender)) {
        sendResponse({
          ok: false,
          error: "Unauthorized message sender",
        });
        return false;
      }

      (async () => {
        if (message.type === "LEAKSCOPE_HEALTH") {
          sendResponse(await checkHealth());
          return;
        }

        if (message.type === "LEAKSCOPE_SCAN_TEXT") {
          sendResponse(await scanText(message));
          return;
        }

        if (message.type === "LEAKSCOPE_SCAN_FILE") {
          sendResponse(await scanFile(message));
          return;
        }

        sendResponse({
          ok: false,
          error: "Unknown message type",
        });
      })();

      return true;
    }
  );
}

if (typeof globalThis !== "undefined") {
  globalThis.__LeakScopeWorkerUtils = {
    isLoopbackUrl,
    base64ToUint8Array,
  };
}
