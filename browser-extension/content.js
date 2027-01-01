/**
 * LeakScopeAI ChatGPT Prompt & File-Picker Guard (Manifest V3 Content Script)
 *
 * Scope & Limitations:
 * - Intercepts Send-button clicks, Enter-key submissions, and <input type="file"> selections on chatgpt.com.
 * - Drag-and-drop or clipboard image paste on custom web components may bypass <input type="file"> interception.
 */
(() => {
  const MAX_FILE_BYTES = 15 * 1024 * 1024;
  const SUPPORTED_EXTENSIONS = new Set([
    ".pdf", ".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".txt", ".docx", ".xlsx",
  ]);
  const MANDATORY_REDACTION_TYPES = new Set([
    "EMAIL_ADDRESS",
    "MEDICAL_RECORD_NUMBER",
    "MRN",
    "PASSWORD",
    "API_KEY",
    "AWS_ACCESS_KEY",
    "CREDIT_CARD",
  ]);

  const VALID_SCAN_DECISIONS = new Set(["ALLOW", "WARN", "REDACT", "BLOCK"]);

  function isValidScanResponse(result) {
    if (
      !result ||
      typeof result !== "object" ||
      Array.isArray(result) ||
      !VALID_SCAN_DECISIONS.has(result.decision) ||
      !Number.isInteger(result.risk_score) ||
      result.risk_score < 0 ||
      result.risk_score > 100 ||
      !Array.isArray(result.findings)
    ) {
      return false;
    }

    return result.findings.every((finding) =>
      finding &&
      typeof finding === "object" &&
      !Array.isArray(finding) &&
      typeof finding.text === "string" &&
      typeof finding.entity_type === "string" &&
      finding.entity_type.trim().length > 0 &&
      typeof finding.confidence === "number" &&
      Number.isFinite(finding.confidence) &&
      finding.confidence >= 0 &&
      finding.confidence <= 1 &&
      typeof finding.source === "string" &&
      Number.isInteger(finding.start) &&
      finding.start >= 0 &&
      Number.isInteger(finding.end) &&
      finding.end >= finding.start
    );
  }
  let replaying = false;
  let scanning = false;
  const bypassFileInputs = new WeakSet();


function editor(doc = document) {
  const selectors = [
    "#prompt-textarea",
    'div.ProseMirror[contenteditable="true"][aria-label="Ask ChatGPT"]',
    'textarea[placeholder]'
  ];

  const editors = Array.from(
    doc.querySelectorAll(selectors.join(","))
  );

  const isUsable = (el) => {
    if (!el) return false;

    if (el.closest?.('[aria-hidden="true"]')) {
      return false;
    }

    if (
      typeof el.getClientRects === "function" &&
      el.getClientRects().length === 0 &&
      el.tagName !== "TEXTAREA"
    ) {
      return false;
    }

    return true;
  };

  const active = doc.activeElement;

  if (editors.includes(active) && isUsable(active)) {
    return active;
  }

  return editors.find(isUsable) || null;
}
  function readText(el) {
    if (!el) return "";
    if (el.tagName === "TEXTAREA" || el.tagName === "INPUT") {
      return (el.value || "").trim();
    }
    return (el.innerText || el.textContent || "").replace(/\u200b/g, "").trim();
  }

  function writeText(el, value) {
    if (!el) throw new Error("Prompt editor not found.");
    if (el.tagName === "TEXTAREA" || el.tagName === "INPUT") {
      const proto = Object.getPrototypeOf(el);
      const setter = proto && Object.getOwnPropertyDescriptor(proto, "value")?.set;
      if (setter) setter.call(el, value);
      else el.value = value;
      el.dispatchEvent(new Event("input", { bubbles: true }));
    } else {
      el.focus();
      if (typeof el.replaceChildren === "function") {
        el.replaceChildren(document.createTextNode(value));
      } else {
        el.textContent = value;
      }
      if (typeof InputEvent !== "undefined") {
        el.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertText", data: value }));
      } else {
        el.dispatchEvent(new Event("input", { bubbles: true }));
      }
    }
  }

  function sendButton(doc = document) {
    return (
      doc.querySelector('button[data-testid="send-button"]') ||
      doc.querySelector('button[aria-label="Send prompt"]') ||
      doc.querySelector('button[aria-label="Send"]')
    );
  }

  function isSupportedFile(file) {
    if (!file || !file.name) return false;
    const dot = file.name.lastIndexOf(".");
    if (dot < 0) return false;
    const ext = file.name.slice(dot).toLowerCase();
    return SUPPORTED_EXTENSIONS.has(ext);
  }

  function arrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(binary);
  }

  function base64ToUint8Array(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }

  function maskSnippet(text) {
    const s = String(text || "");
    if (s.length <= 6) return "***";
    return `${s.slice(0, 2)}***${s.slice(-2)}`;
  }

  function sendBackgroundMessage(payload) {
    return new Promise((resolve) => {
      if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage(payload, (resp) => {
          if (chrome.runtime.lastError) {
            resolve({ ok: false, error: chrome.runtime.lastError.message });
            return;
          }
          resolve(resp || { ok: false, error: "Empty response from LeakScopeAI service worker." });
        });
      } else {
        resolve({ ok: false, error: "Extension runtime unavailable." });
      }
    });
  }

  function showDecisionModal({ title, decision, summary, findings = [], sanitizedPreview = null, primaryLabel = null, secondaryLabel = "Cancel & Edit" }) {
    return new Promise((resolve) => {
      if (typeof document === "undefined" || !document.body) {
        resolve(false);
        return;
      }
      const existing = document.getElementById("leakscope-modal-host");
      if (existing) existing.remove();

      const host = document.createElement("div");
      host.id = "leakscope-modal-host";
      host.style.cssText = "position:fixed;inset:0;z-index:2147483647;background:rgba(15,23,42,0.68);display:flex;align-items:center;justify-content:center;font-family:Inter,Segoe UI,sans-serif;";

      const card = document.createElement("div");
      card.style.cssText = "width:460px;max-width:92vw;background:#fff;color:#172033;border-radius:12px;padding:20px;box-shadow:0 24px 48px rgba(0,0,0,0.3);border:1px solid #dbe3ef;";

      const header = document.createElement("div");
      header.style.cssText = "display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;";
      const h3 = document.createElement("h3");
      h3.textContent = title;
      h3.style.cssText = "margin:0;font-size:16px;font-weight:700;";
      const pill = document.createElement("span");
      pill.textContent = decision;
      const pillColors = {
        BLOCK: "background:#fee2e2;color:#b91c1c;",
        REDACT: "background:#dbeafe;color:#1d4ed8;",
        WARN: "background:#fef3c7;color:#92400e;",
        ERROR: "background:#fee2e2;color:#b91c1c;",
      };
      pill.style.cssText = `font-size:11px;font-weight:700;padding:3px 9px;border-radius:999px;${pillColors[decision] || "background:#e2e8f0;color:#334155;"}`;
      header.append(h3, pill);

      const p = document.createElement("p");
      p.textContent = summary;
      p.style.cssText = "margin:0 0 12px;font-size:13px;color:#475569;line-height:1.45;";
      card.append(header, p);

      if (findings.length > 0) {
        const list = document.createElement("div");
        list.style.cssText = "background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:8px 10px;margin-bottom:12px;max-height:280px;overflow-y:auto;overflow-x:hidden;font-size:12px;";
        findings.slice(0, 10).forEach((f) => {
          const row = document.createElement("div");
          row.style.cssText = "display:flex;justify-content:space-between;padding:3px 0;border-bottom:1px solid #e2e8f0;";
          const left = document.createElement("strong");
          left.textContent = f.entity_type;
          const right = document.createElement("code");
          right.textContent = maskSnippet(f.text);
          row.append(left, right);
          list.appendChild(row);
        });
        card.appendChild(list);
      }

      if (sanitizedPreview) {
        const pre = document.createElement("pre");
        pre.textContent = sanitizedPreview.slice(0, 600);
        pre.style.cssText = "background:#0f172a;color:#e2e8f0;padding:10px;border-radius:8px;font-size:12px;max-height:130px;overflow:auto;white-space:pre-wrap;margin:0 0 12px;";
        card.appendChild(pre);
      }

      const actions = document.createElement("div");
      actions.style.cssText = "display:flex;justify-content:flex-end;gap:8px;";

      const cancelBtn = document.createElement("button");
      cancelBtn.type = "button";
      cancelBtn.textContent = secondaryLabel;
      cancelBtn.style.cssText = "border:1px solid #cbd5e1;background:#fff;color:#334155;border-radius:7px;padding:8px 13px;font-size:12px;font-weight:600;cursor:pointer;";
      cancelBtn.addEventListener("click", () => {
        host.remove();
        resolve(false);
      });
      actions.appendChild(cancelBtn);

      if (primaryLabel) {
        const okBtn = document.createElement("button");
        okBtn.type = "button";
        okBtn.textContent = primaryLabel;
        okBtn.style.cssText = "border:none;background:#2563eb;color:#fff;border-radius:7px;padding:8px 13px;font-size:12px;font-weight:600;cursor:pointer;";
        okBtn.addEventListener("click", () => {
          host.remove();
          resolve(true);
        });
        actions.appendChild(okBtn);
      }

      card.appendChild(actions);
      host.appendChild(card);
      document.body.appendChild(host);
    });
  }

  function ensureStatusPill(doc = document) {
    if (!doc || !doc.body) return;
    let pill = doc.getElementById("leakscope-status-pill");
    if (!pill) {
      pill = doc.createElement("div");
      pill.id = "leakscope-status-pill";
      pill.style.cssText = "position:fixed;bottom:12px;right:14px;z-index:2147483640;background:#111b2e;color:#e2e8f0;border:1px solid #263b60;border-radius:999px;padding:4px 10px;font-size:11px;font-weight:600;font-family:Inter,Segoe UI,sans-serif;pointer-events:none;box-shadow:0 4px 12px rgba(0,0,0,0.2);";
      doc.body.appendChild(pill);
    }
    const ed = editor(doc);
    pill.textContent = ed
      ? "LeakScopeAI Guard Active (Prompt + File Picker)"
      : "LeakScopeAI: Waiting for ChatGPT composer";
  }

  async function scanAndSend({
    doc = document,
    sendMsg = sendBackgroundMessage,
    promptModal = showDecisionModal,
  } = {}) {
    if (scanning || replaying) return { status: "skipped" };

    const el = editor(doc);
    const originalText = readText(el);
    if (!originalText) {
      return { status: "empty" };
    }

    scanning = true;
    try {
      const resp = await sendMsg({
        type: "LEAKSCOPE_SCAN_TEXT",
        text: originalText,
      });

      if (!resp || !resp.ok || !resp.data) {
        await promptModal({
          title: "LeakScopeAI Scan Unavailable",
          decision: "ERROR",
          summary: `${resp?.error || "Local backend unavailable."} Submission was stopped and your draft remains preserved.`,
          secondaryLabel: "Close (Keep Draft)",
        });
        return { status: "stopped_error" };
      }

      const result = resp.data;

      if (!isValidScanResponse(result)) {
        await promptModal({
          title: "Invalid Scan Response",
          decision: "ERROR",
          summary: "The local scanner returned an invalid or incomplete response. Submission was stopped and your draft remains preserved.",
          secondaryLabel: "Close & Edit Draft",
        });
        return { status: "stopped_invalid_response" };
      }
      const findings = result.findings;
      const entityTypes = new Set(findings.map((f) => f.entity_type));
      const mandatoryDetected = [...entityTypes].some((t) => MANDATORY_REDACTION_TYPES.has(t));

      if (result.decision === "BLOCK") {
        await promptModal({
          title: "Prompt Blocked by LeakScopeAI",
          decision: "BLOCK",
          summary: `Risk score ${result.risk_score}/100 exceeded block policy. Edit your prompt to remove sensitive data before sending.`,
          findings,
          secondaryLabel: "Close & Edit Draft",
        });
        return { status: "blocked" };
      }

      const mustRedact = mandatoryDetected || result.decision === "REDACT";
      if (mustRedact) {
        const sanitized = result.sanitized_text;
        if (typeof sanitized !== "string" || !sanitized.trim() || sanitized === originalText) {
          await promptModal({
            title: "Sanitization Verification Failed",
            decision: "ERROR",
            summary: "Sensitive data was detected, but valid sanitized text was unavailable. Submission stopped.",
            findings,
            secondaryLabel: "Close & Edit Draft",
          });
          return { status: "stopped_invalid_sanitization" };
        }

        const approved = await promptModal({
          title: "Sensitive Data Detected — Sanitized Prompt Ready",
          decision: "REDACT",
          summary: `Risk score ${result.risk_score}/100. Only the sanitized version below will replace your draft and be submitted.`,
          findings,
          sanitizedPreview: sanitized,
          primaryLabel: "Apply Sanitized & Send",
          secondaryLabel: "Cancel & Edit",
        });
        if (!approved) return { status: "cancelled" };

        writeText(el, sanitized);
        if (readText(el) !== sanitized.trim()) {
          await promptModal({
            title: "Editor Verification Failed",
            decision: "ERROR",
            summary: "Could not verify that the sanitized prompt replaced the editor contents. Submission stopped.",
            secondaryLabel: "Close",
          });
          return { status: "stopped_verify_failed" };
        }
      } else if (result.decision === "WARN") {
        const proceed = await promptModal({
          title: "Potentially Sensitive Content Warning",
          decision: "WARN",
          summary: `Risk score ${result.risk_score}/100. Review detected entities before sending your prompt.`,
          findings,
          primaryLabel: "Send Anyway",
          secondaryLabel: "Cancel & Edit",
        });
        if (!proceed) return { status: "cancelled" };
      }

      const button = sendButton(doc);
      if (!button) {
        await promptModal({
          title: "Send Button Not Found",
          decision: "ERROR",
          summary: "ChatGPT send button could not be located. Click send manually after review.",
          secondaryLabel: "Close",
        });
        return { status: "no_button" };
      }

      replaying = true;
      button.click();
      setTimeout(() => {
        replaying = false;
      }, 900);
      return { status: "sent", decision: result.decision };
    } finally {
      scanning = false;
    }
  }

  async function handleFileInputChange(event, {
    sendMsg = sendBackgroundMessage,
    promptModal = showDecisionModal,
  } = {}) {
    const input = event.target;
    if (!input || input.tagName !== "INPUT" || input.type !== "file") return;
    if (bypassFileInputs.has(input)) {
      bypassFileInputs.delete(input);
      return;
    }
    if (!input.files || input.files.length === 0) return;

    event.preventDefault();
    if (typeof event.stopImmediatePropagation === "function") event.stopImmediatePropagation();

    const files = Array.from(input.files);
    for (const file of files) {
      if (!isSupportedFile(file)) {
        input.value = "";
        await promptModal({
          title: "Unsupported Attachment Format",
          decision: "WARN",
          summary: `'${file.name}' cannot be scanned locally. Supported types: PDF, PNG, JPG, TIFF, BMP, TXT, DOCX, XLSX.`,
          secondaryLabel: "Remove File",
        });
        return;
      }
      if (file.size > MAX_FILE_BYTES) {
        input.value = "";
        await promptModal({
          title: "Attachment Exceeds 15 MB Limit",
          decision: "BLOCK",
          summary: `'${file.name}' exceeds the 15 MB local scanning limit and was cleared.`,
          secondaryLabel: "Remove File",
        });
        return;
      }
    }

    if (scanning) return;
    scanning = true;
    try {
      const dt = new DataTransfer();
      for (const file of files) {
        const buf = await file.arrayBuffer();
        const resp = await sendMsg({
          type: "LEAKSCOPE_SCAN_FILE",
          filename: file.name,
          mimeType: file.type,
          base64Data: arrayBufferToBase64(buf),
        });

        if (!resp || !resp.ok || !resp.data) {
          input.value = "";
          await promptModal({
            title: "Attachment Scan Failed",
            decision: "ERROR",
            summary: `${resp?.error || "Local backend unavailable."} Attachment upload stopped.`,
            secondaryLabel: "Dismiss",
          });
          return;
        }

        const scan = resp.data;
        if (!isValidScanResponse(scan)) {
          input.value = "";
          await promptModal({
            title: "Invalid Attachment Scan Response",
            decision: "ERROR",
            summary: "The local scanner returned an invalid or incomplete response. The original attachment was cleared.",
            secondaryLabel: "Remove File",
          });
          return;
        }
        if (scan.decision === "ALLOW" && scan.findings.length === 0) {
          dt.items.add(file);
          continue;
        }

        if (scan.decision === "BLOCK") {
          input.value = "";
          await promptModal({
            title: "Attachment Blocked by LeakScopeAI",
            decision: "BLOCK",
            summary: `The scanner blocked '${file.name}'. The original attachment was cleared.`,
            findings: scan.findings,
            secondaryLabel: "Remove File",
          });
          return;
        }

        if (scan.pdf_redaction_status === "verified" && scan.redacted_pdf_base64) {
          const cleanBytes = base64ToUint8Array(scan.redacted_pdf_base64);
          const cleanFile = new File([cleanBytes], `${file.name.replace(/\.pdf$/i, "")}_redacted.pdf`, {
            type: "application/pdf",
          });
          dt.items.add(cleanFile);
          await promptModal({
            title: "Sanitized PDF Ready",
            decision: "REDACT",
            summary: `Sensitive items in '${file.name}' were redacted and verified. Attaching sanitized copy.`,
            findings: scan.findings,
            primaryLabel: "Attach Sanitized PDF",
            secondaryLabel: "Cancel Upload",
          }).then((ok) => {
            if (!ok) throw new Error("USER_CANCELLED");
          });
          continue;
        }

        if (scan.txt_redaction_status === "verified" && scan.redacted_txt_base64) {
          const cleanBytes = base64ToUint8Array(scan.redacted_txt_base64);
          const cleanFile = new File(
            [cleanBytes],
            scan.redacted_txt_filename || `${file.name.replace(/\.txt$/i, "")}_redacted.txt`,
            { type: "text/plain;charset=utf-8" }
          );
          dt.items.add(cleanFile);
          await promptModal({
            title: "Sanitized Text File Ready",
            decision: "REDACT",
            summary: `Sensitive items in '${file.name}' were redacted and verified by a second detection pass. Attaching sanitized copy.`,
            findings: scan.findings,
            primaryLabel: "Attach Sanitized File",
            secondaryLabel: "Cancel Upload",
          }).then((ok) => {
            if (!ok) throw new Error("USER_CANCELLED");
          });
          continue;
        }

        if (scan.office_redaction_status === "verified" && scan.redacted_office_base64) {
          const cleanBytes = base64ToUint8Array(scan.redacted_office_base64);
          const cleanFile = new File([cleanBytes], scan.redacted_office_filename || `sanitized_${file.name}`, {
            type: file.type || "application/octet-stream",
          });
          dt.items.add(cleanFile);
          await promptModal({
            title: "Sanitized Office Document Ready",
            decision: "REDACT",
            summary: `Sensitive items in '${file.name}' were redacted and verified. Attaching sanitized copy.`,
            findings: scan.findings,
            primaryLabel: "Attach Sanitized File",
            secondaryLabel: "Cancel Upload",
          }).then((ok) => {
            if (!ok) throw new Error("USER_CANCELLED");
          });
          continue;
        }

        // Unsafe, incomplete, unverified, or non-rewritable format (e.g. image) with sensitive findings
        input.value = "";
        await promptModal({
          title: "Attachment Blocked by LeakScopeAI",
          decision: "BLOCK",
          summary:
            `'${file.name}' contains sensitive data (${scan.decision}, risk ${scan.risk_score}/100) ` +
            `and cannot be automatically verified/redacted (${scan.txt_redaction_status !== "not_applicable" ? scan.txt_redaction_status : scan.pdf_redaction_status !== "not_applicable" ? scan.pdf_redaction_status : scan.office_redaction_status !== "not_applicable" ? scan.office_redaction_status : scan.image_redaction_status}).`,
          findings: scan.findings,
          secondaryLabel: "Remove Attachment",
        });
        return;
      }

      input.files = dt.files;
      bypassFileInputs.add(input);
      input.dispatchEvent(new Event("change", { bubbles: true }));
    } catch (err) {
      if (err && err.message === "USER_CANCELLED") {
        input.value = "";
      } else {
        input.value = "";
      }
    } finally {
      scanning = false;
    }
  }

  if (typeof document !== "undefined") {
    document.addEventListener("click", (event) => {
      const target = event.target;
      if (!(target instanceof Element)) return;
      const button = target.closest(
        'button[data-testid="send-button"], button[aria-label="Send prompt"], button[aria-label="Send"]'
      );
      if (!button || replaying || scanning) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      scanAndSend();
    }, true);

    document.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" || event.shiftKey || event.isComposing || replaying || scanning) {
        return;
      }
      const el = editor();
      if (!el || !(event.target === el || el.contains(event.target))) {
        return;
      }
      event.preventDefault();
      event.stopImmediatePropagation();
      scanAndSend();
    }, true);

    document.addEventListener("change", (event) => {
      if (event.target && event.target.tagName === "INPUT" && event.target.type === "file") {
        handleFileInputChange(event);
      }
    }, true);

    ensureStatusPill();
    setInterval(() => ensureStatusPill(), 3000);
  }

  if (typeof globalThis !== "undefined") {
    globalThis.__LeakScopeTestAPI = {
      editor,
      readText,
      writeText,
      sendButton,
      isSupportedFile,
      scanAndSend,
      handleFileInputChange,
      resetState: () => { replaying = false; scanning = false; },
    };
  }
})();
