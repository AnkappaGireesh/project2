const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const { File } = require("node:buffer");

class MockDataTransfer {
  constructor() {
    this._files = [];
    this.items = {
      add: (file) => this._files.push(file),
    };
  }

  get files() {
    return this._files;
  }
}

const source = fs.readFileSync(
  require("node:path").join(__dirname, "..", "..", "browser-extension", "content.js"),
  "utf8"
);

function createHarness() {
  const context = {
    File,
    DataTransfer: MockDataTransfer,
    atob,
    btoa,
    Uint8Array,
    ArrayBuffer,
    Set,
    WeakSet,
    Promise,
    Error,
    Event: class MockEvent {
      constructor(type, options = {}) {
        this.type = type;
        this.bubbles = options.bubbles || false;
      }
    },
    setInterval: () => 0,
    setTimeout: () => 0,
    console,
    globalThis: null,
  };

  context.globalThis = context;
  vm.runInNewContext(source, context, { filename: "content.js" });

  return context.__LeakScopeTestAPI;
}

function makeInput(file) {
  return {
    tagName: "INPUT",
    type: "file",
    files: [file],
    value: "selected",
    dispatched: [],
    dispatchEvent(event) {
      this.dispatched.push(event);
      return true;
    },
  };
}

function makeEvent(input) {
  return {
    target: input,
    prevented: false,
    stopped: false,
    preventDefault() {
      this.prevented = true;
    },
    stopImmediatePropagation() {
      this.stopped = true;
    },
  };
}

function makeScan(overrides = {}) {
  return {
    decision: "REDACT",
    risk_score: 55,
    findings: [{ text: "alex@example.com", entity_type: "EMAIL_ADDRESS", confidence: 0.99, source: "test", start: 7, end: 24 }],
    txt_redaction_status: "verified",
    redacted_txt_filename: "sample_redacted.txt",
    redacted_txt_base64: Buffer.from(
      "Email: [REDACTED_EMAIL_ADDRESS]\n",
      "utf8"
    ).toString("base64"),
    pdf_redaction_status: "not_applicable",
    office_redaction_status: "not_applicable",
    image_redaction_status: "not_applicable",
    ...overrides,
  };
}

async function runHandler(scan, modalResult = true) {
  const api = createHarness();
  const original = new File(
    ["Email: alex@example.com\n"],
    "sample.txt",
    { type: "text/plain" }
  );
  const input = makeInput(original);
  const event = makeEvent(input);
  const modals = [];

  await api.handleFileInputChange(event, {
    sendMsg: async () => ({ ok: true, data: scan }),
    promptModal: async (details) => {
      modals.push(details);
      return modalResult;
    },
  });

  return { input, event, modals, original };
}

test("verified TXT redaction attaches the sanitized replacement", async () => {
  const result = await runHandler(makeScan());

  assert.equal(result.input.files.length, 1);
  assert.equal(result.input.files[0].name, "sample_redacted.txt");
  assert.equal(
    await result.input.files[0].text(),
    "Email: [REDACTED_EMAIL_ADDRESS]\n"
  );
  assert.equal(result.modals[0].title, "Sanitized Text File Ready");
  assert.equal(result.input.dispatched.length, 1);
});

test("verification failure blocks and clears the original TXT file", async () => {
  const result = await runHandler(
    makeScan({
      txt_redaction_status: "verification_failed",
      redacted_txt_base64: null,
      redacted_txt_filename: null,
    })
  );

  assert.equal(result.input.value, "");
  assert.equal(result.input.dispatched.length, 0);
  assert.equal(result.modals[0].decision, "BLOCK");
  assert.match(result.modals[0].summary, /verification_failed/);
});

test("user cancellation clears the file selection", async () => {
  const result = await runHandler(makeScan(), false);

  assert.equal(result.input.value, "");
  assert.equal(result.input.dispatched.length, 0);
  assert.equal(result.modals[0].title, "Sanitized Text File Ready");
});

test("clean TXT file is retained without replacement", async () => {
  const cleanScan = makeScan({
    decision: "ALLOW",
    findings: [],
    txt_redaction_status: "not_applicable",
    redacted_txt_base64: null,
    redacted_txt_filename: null,
  });

  const result = await runHandler(cleanScan);

  assert.equal(result.input.files.length, 1);
  assert.equal(result.input.files[0].name, "sample.txt");
  assert.equal(result.input.dispatched.length, 1);
  assert.equal(result.modals.length, 0);
});

test("verified status without sanitized Base64 still blocks the original TXT file", async () => {
  const result = await runHandler(
    makeScan({
      txt_redaction_status: "verified",
      redacted_txt_base64: null,
    })
  );

  assert.equal(result.input.value, "");
  assert.equal(result.input.dispatched.length, 0);
  assert.equal(result.modals[0].decision, "BLOCK");
  assert.match(result.modals[0].summary, /verified/);
});

test("failure on second attachment prevents all files from being attached", async () => {
  const api = createHarness();

  const first = new File(
    ["Email: first@example.com\n"],
    "first.txt",
    { type: "text/plain" }
  );

  const second = new File(
    ["Email: second@example.com\n"],
    "second.txt",
    { type: "text/plain" }
  );

  const input = makeInput(first);
  input.files = [first, second];

  const event = makeEvent(input);
  const modals = [];
  let scanCount = 0;

  await api.handleFileInputChange(event, {
    sendMsg: async () => {
      scanCount++;

      if (scanCount === 1) {
        return { ok: true, data: makeScan({
          redacted_txt_filename: "first_redacted.txt",
        }) };
      }

      return {
        ok: true,
        data: makeScan({
          txt_redaction_status: "verification_failed",
          redacted_txt_base64: null,
          redacted_txt_filename: null,
        }),
      };
    },

    promptModal: async (details) => {
      modals.push(details);
      return true;
    },
  });

  assert.equal(scanCount, 2);
  assert.equal(input.value, "");
  assert.equal(input.dispatched.length, 0);
  assert.equal(modals.length, 2);
  assert.equal(modals[0].title, "Sanitized Text File Ready");
  assert.equal(modals[1].decision, "BLOCK");
});

test("unknown scan decision with empty findings blocks attachment", async () => {
  const result = await runHandler(
    makeScan({
      decision: "UNKNOWN",
      findings: [],
      txt_redaction_status: "not_applicable",
      redacted_txt_base64: null,
      redacted_txt_filename: null,
    })
  );

  assert.equal(result.input.value, "");
  assert.equal(result.input.dispatched.length, 0);
  assert.equal(result.modals.length, 1);
  assert.equal(result.modals[0].decision, "ERROR");
});

test("ALLOW response with missing findings blocks attachment", async () => {
  const scan = makeScan({
    decision: "ALLOW",
    txt_redaction_status: "not_applicable",
    redacted_txt_base64: null,
    redacted_txt_filename: null,
  });
  delete scan.findings;

  const result = await runHandler(scan);

  assert.equal(result.input.value, "");
  assert.equal(result.input.dispatched.length, 0);
  assert.equal(result.modals.length, 1);
  assert.equal(result.modals[0].decision, "ERROR");
});

test("WARN response with empty findings blocks original file", async () => {
  const result = await runHandler(
    makeScan({
      decision: "WARN",
      findings: [],
      txt_redaction_status: "not_applicable",
      redacted_txt_base64: null,
      redacted_txt_filename: null,
    })
  );

  assert.equal(result.input.value, "");
  assert.equal(result.input.dispatched.length, 0);
  assert.equal(result.modals.length, 1);
  assert.equal(result.modals[0].decision, "BLOCK");
});

test("ALLOW response with findings attaches only verified sanitized file", async () => {
  const result = await runHandler(
    makeScan({
      decision: "ALLOW",
    })
  );

  assert.equal(result.input.files.length, 1);
  assert.equal(result.input.files[0].name, "sample_redacted.txt");
  assert.notEqual(result.input.files[0].name, "sample.txt");
  assert.equal(result.input.dispatched.length, 1);
  assert.equal(result.modals[0].decision, "REDACT");
});
function createPromptHarness(scanResponse, modalResult = true) {
  const api = createHarness();
  const clicks = [];
  const modals = [];

  const textarea = {
    tagName: "TEXTAREA",
    type: "textarea",
    value: "Please review this document.",
    dispatchEvent() {
      return true;
    },
  };

  const button = {
    click() {
      clicks.push(true);
    },
  };

  const doc = {
    querySelectorAll() {
      return [textarea];
    },
    querySelector() {
      return button;
    },
  };

  return {
    api,
    textarea,
    clicks,
    modals,
    run: async () => {
      api.resetState();

      return api.scanAndSend({
        doc,
        sendMsg: async () => ({
          ok: true,
          data: scanResponse,
        }),
        promptModal: async (details) => {
          modals.push(details);
          return modalResult;
        },
      });
    },
  };
}

test("unknown prompt decision stops submission", async () => {
  const h = createPromptHarness({
    decision: "UNKNOWN",
    risk_score: 0,
    findings: [],
    sanitized_text: "Please review this document.",
  });

  await h.run();
  assert.equal(h.clicks.length, 0);
  assert.equal(h.modals.length, 1);
  assert.equal(h.modals[0].decision, "ERROR");
});

test("missing prompt findings stops submission", async () => {
  const h = createPromptHarness({
    decision: "ALLOW",
    risk_score: 0,
    sanitized_text: "Please review this document.",
  });

  await h.run();
  assert.equal(h.clicks.length, 0);
  assert.equal(h.modals.length, 1);
  assert.equal(h.modals[0].decision, "ERROR");
});

test("invalid prompt risk score stops submission", async () => {
  const h = createPromptHarness({
    decision: "ALLOW",
    risk_score: 150,
    findings: [],
    sanitized_text: "Please review this document.",
  });

  await h.run();
  assert.equal(h.clicks.length, 0);
  assert.equal(h.modals.length, 1);
  assert.equal(h.modals[0].decision, "ERROR");
});

test("valid ALLOW prompt response permits submission", async () => {
  const h = createPromptHarness({
    decision: "ALLOW",
    risk_score: 0,
    findings: [],
    sanitized_text: "Please review this document.",
  });

  const result = await h.run();
  assert.equal(result.status, "sent");
  assert.equal(h.clicks.length, 1);
  assert.equal(h.modals.length, 0);
});

test("valid WARN prompt response requires confirmation", async () => {
  const h = createPromptHarness({
    decision: "WARN",
    risk_score: 20,
    findings: [{ text: "John Smith", entity_type: "PERSON", confidence: 0.95, source: "test", start: 0, end: 10 }],
    sanitized_text: "Please review this document.",
  });

  const result = await h.run();
  assert.equal(result.status, "sent");
  assert.equal(h.clicks.length, 1);
  assert.equal(h.modals.length, 1);
  assert.equal(h.modals[0].decision, "WARN");
});

test("cancelled WARN prompt is not submitted", async () => {
  const h = createPromptHarness({
    decision: "WARN",
    risk_score: 20,
    findings: [{ text: "John Smith", entity_type: "PERSON", confidence: 0.95, source: "test", start: 0, end: 10 }],
    sanitized_text: "Please review this document.",
  }, false);

  const result = await h.run();
  assert.equal(result.status, "cancelled");
  assert.equal(h.clicks.length, 0);
  assert.equal(h.modals.length, 1);
});
