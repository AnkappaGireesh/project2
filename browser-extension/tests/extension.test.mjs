import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(__dirname, "..");

function createMockElement(tag = "div") {
  const el = {
    tagName: tag.toUpperCase(),
    id: "",
    type: "",
    value: "",
    textContent: "",
    innerText: "",
    files: null,
    style: { cssText: "" },
    children: [],
    clicks: 0,
    listeners: {},
    append(...nodes) { this.children.push(...nodes); },
    appendChild(node) { this.children.push(node); return node; },
    replaceChildren(node) { this.children = [node]; this.textContent = node.textContent; this.innerText = node.textContent; },
    addEventListener(type, fn) { this.listeners[type] = fn; },
    click() { this.clicks += 1; },
    focus() {},
    closest: () => null,
    getClientRects: () => [{ width: 200, height: 40 }],
    dispatchEvent() {},
    remove() { this.removed = true; },
  };
  return el;
}

function loadContentScript({ initialPrompt = "", sendButtonExists = true } = {}) {
  const textarea = createMockElement("textarea");
  textarea.id = "prompt-textarea";
  textarea.value = initialPrompt;

  const btn = sendButtonExists ? createMockElement("button") : null;
  const body = createMockElement("body");
  const byId = new Map();

  const mockDocument = {
    body: {
      appendChild(node) {
        body.children.push(node);
        if (node.id) byId.set(node.id, node);
      },
    },
    createElement: (tag) => createMockElement(tag),
    createTextNode: (txt) => ({ textContent: txt }),
    getElementById: (id) => byId.get(id) || null,
    querySelectorAll(sel) {
      if (sel.includes("#prompt-textarea")) return [textarea];
      return [];
    },
    querySelector(sel) {
      if (sel.includes("send-button") || sel.includes("Send")) return btn;
      return null;
    },
    addEventListener() {},
  };

  class MockEvent {
    constructor(type, opts = {}) {
      this.type = type;
      this.bubbles = Boolean(opts.bubbles);
      this.defaultPrevented = false;
    }
    preventDefault() { this.defaultPrevented = true; }
    stopImmediatePropagation() {}
  }

  class MockDataTransfer {
    constructor() {
      this._items = [];
      this.items = { add: (f) => this._items.push(f) };
    }
    get files() { return this._items; }
  }

  class MockFile {
    constructor(parts, name, opts = {}) {
      this.name = name;
      this.type = opts.type || "";
      this.size = parts.reduce((acc, p) => acc + (p.byteLength ?? p.length ?? 0), 0);
      this._parts = parts;
    }
  }

  const sandbox = {
    console,
    setTimeout: (fn) => { fn(); return 0; },
    setInterval: () => 0,
    btoa: (str) => Buffer.from(str, "binary").toString("base64"),
    atob: (b64) => Buffer.from(b64, "base64").toString("binary"),
    Element: function MockElem() {},
    Event: MockEvent,
    InputEvent: MockEvent,
    DataTransfer: MockDataTransfer,
    File: MockFile,
    document: mockDocument,
  };
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;
  vm.createContext(sandbox);

  const code = fs.readFileSync(path.join(EXT_ROOT, "content.js"), "utf8");
  vm.runInContext(code, sandbox, { filename: "content.js" });

  return {
    api: sandbox.__LeakScopeTestAPI,
    textarea,
    btn,
    mockDocument,
    Event: MockEvent,
  };
}

test("manifest.json is valid MV3 with background service worker and scoped permissions", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(EXT_ROOT, "manifest.json"), "utf8"));
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.background.service_worker, "background.js");
  assert.ok(manifest.host_permissions.includes("https://chatgpt.com/*"));
  assert.ok(manifest.host_permissions.includes("http://127.0.0.1:8000/*"));
  assert.ok(!manifest.host_permissions.includes("*://*/*"));
  assert.ok(fs.existsSync(path.join(EXT_ROOT, "background.js")));
  assert.ok(fs.existsSync(path.join(EXT_ROOT, "content.js")));
  assert.ok(fs.existsSync(path.join(EXT_ROOT, "popup.html")));
});

test("background.js restricts backend URLs to localhost/127.0.0.1", () => {
  const sandbox = { console, URL, btoa: (s) => s, atob: (s) => s };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  const code = fs.readFileSync(path.join(EXT_ROOT, "background.js"), "utf8");
  vm.runInContext(code, sandbox, { filename: "background.js" });

  const { isLoopbackUrl } = sandbox.__LeakScopeWorkerUtils;
  assert.equal(isLoopbackUrl("http://127.0.0.1:8000"), true);
  assert.equal(isLoopbackUrl("http://localhost:8000"), true);
  assert.equal(isLoopbackUrl("https://evil.example.com"), false);
});

test("content.js stops BLOCK decisions and preserves draft", async () => {
  const { api, textarea, btn, mockDocument } = loadContentScript({
    initialPrompt: "My API key is sk_test_1234567890abcdef",
  });
  const res = await api.scanAndSend({
    doc: mockDocument,
    sendMsg: async () => ({
      ok: true,
      data: {
        decision: "BLOCK",
        risk_score: 90,
        findings: [{ entity_type: "API_KEY", text: "sk_test_1234567890abcdef" }],
        sanitized_text: "My API key is [REDACTED_API_KEY]",
      },
    }),
    promptModal: async () => false,
  });

  assert.equal(res.status, "blocked");
  assert.equal(btn.clicks, 0);
  assert.equal(textarea.value, "My API key is sk_test_1234567890abcdef");
});

test("content.js requires confirmation for WARN decisions", async () => {
  const { api, btn, mockDocument } = loadContentScript({ initialPrompt: "Note for Jane Doe" });
  const cancelRes = await api.scanAndSend({
    doc: mockDocument,
    sendMsg: async () => ({
      ok: true,
      data: { decision: "WARN", risk_score: 20, findings: [{ entity_type: "PERSON", text: "Jane Doe" }], sanitized_text: "Note for [REDACTED_PERSON]" },
    }),
    promptModal: async () => false,
  });
  assert.equal(cancelRes.status, "cancelled");
  assert.equal(btn.clicks, 0);

  api.resetState();
  const okRes = await api.scanAndSend({
    doc: mockDocument,
    sendMsg: async () => ({
      ok: true,
      data: { decision: "WARN", risk_score: 20, findings: [{ entity_type: "PERSON", text: "Jane Doe" }], sanitized_text: "Note for [REDACTED_PERSON]" },
    }),
    promptModal: async () => true,
  });
  assert.equal(okRes.status, "sent");
  assert.equal(btn.clicks, 1);
});

test("content.js replaces text with sanitized_text on REDACT and verifies before sending", async () => {
  const { api, textarea, btn, mockDocument } = loadContentScript({
    initialPrompt: "Email me at demo@example.com",
  });

  const res = await api.scanAndSend({
    doc: mockDocument,
    sendMsg: async () => ({
      ok: true,
      data: {
        decision: "REDACT",
        risk_score: 40,
        findings: [{ entity_type: "EMAIL_ADDRESS", text: "demo@example.com" }],
        sanitized_text: "Email me at [REDACTED_EMAIL_ADDRESS]",
      },
    }),
    promptModal: async () => true,
  });

  assert.equal(res.status, "sent");
  assert.equal(textarea.value, "Email me at [REDACTED_EMAIL_ADDRESS]");
  assert.equal(btn.clicks, 1);
});

test("content.js stops submission when backend is unavailable", async () => {
  const { api, textarea, btn, mockDocument } = loadContentScript({
    initialPrompt: "Draft prompt stays intact",
  });

  const res = await api.scanAndSend({
    doc: mockDocument,
    sendMsg: async () => ({ ok: false, error: "LeakScopeAI backend unreachable." }),
    promptModal: async () => false,
  });

  assert.equal(res.status, "stopped_error");
  assert.equal(btn.clicks, 0);
  assert.equal(textarea.value, "Draft prompt stays intact");
});

test("content.js file-picker handler blocks unsupported files and attaches verified redacted PDFs", async () => {
  const { api, Event } = loadContentScript();
  assert.equal(api.isSupportedFile({ name: "doc.pdf" }), true);
  assert.equal(api.isSupportedFile({ name: "sheet.xlsx" }), true);
  assert.equal(api.isSupportedFile({ name: "archive.zip" }), false);

  // Unsupported file clears input.value
  const badInput = {
    tagName: "INPUT",
    type: "file",
    value: "C:\\fakepath\\archive.zip",
    files: [{ name: "archive.zip", size: 100 }],
  };
  await api.handleFileInputChange({ target: badInput, preventDefault() {}, stopImmediatePropagation() {} }, {
    promptModal: async () => false,
  });
  assert.equal(badInput.value, "");

  // Verified redacted PDF replaces input.files via DataTransfer
  const pdfBuf = Uint8Array.from([0x25, 0x50, 0x44, 0x46, 0x2d]).buffer;
  const goodInput = {
    tagName: "INPUT",
    type: "file",
    value: "C:\\fakepath\\report.pdf",
    files: [{ name: "report.pdf", type: "application/pdf", size: 5, arrayBuffer: async () => pdfBuf }],
    dispatched: [],
    dispatchEvent(ev) { this.dispatched.push(ev.type); },
  };
  await api.handleFileInputChange({ target: goodInput, preventDefault() {}, stopImmediatePropagation() {} }, {
    sendMsg: async () => ({
      ok: true,
      data: {
        decision: "REDACT",
        risk_score: 40,
        findings: [{ entity_type: "EMAIL_ADDRESS", text: "demo@example.com" }],
        pdf_redaction_status: "verified",
        redacted_pdf_base64: Buffer.from("%PDF-1.4 clean").toString("base64"),
      },
    }),
    promptModal: async () => true,
  });
  assert.equal(goodInput.files.length, 1);
  assert.equal(goodInput.files[0].name, "report_redacted.pdf");
  assert.deepEqual(goodInput.dispatched, ["change"]);
});
