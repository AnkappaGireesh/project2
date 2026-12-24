
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source = fs.readFileSync(
  path.join(__dirname, "..", "..", "browser-extension", "background.js"),
  "utf8"
);

function createHarness() {
  let listener;
  const stored = {};
  let fetchCalls = 0;
  const fetchBodies = [];

  const context = {
    chrome: {
      storage: {
        local: {
          async get(defaults) {
            return { ...defaults, ...stored };
          },
          async set(values) {
            Object.assign(stored, values);
          },
        },
      },
      runtime: {
        id: "test-extension-id",
        onMessage: {
          addListener(fn) {
            listener = fn;
          },
        },
      },
    },

    fetch: async (url, options) => {
      fetchCalls += 1;
      fetchBodies.push({ url, options });
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            decision: "ALLOW",
            risk_score: 0,
            findings: [],
          };
        },
      };
    },

    AbortController,
    setTimeout,
    clearTimeout,
    URL,
    URLSearchParams,
    Uint8Array,
    ArrayBuffer,
    Blob,
    FormData,
    atob,
    Date,
    Promise,
    Boolean,
    Number,
    String,
    JSON,
    Error,
    globalThis: null,
  };

  context.globalThis = context;

  vm.runInNewContext(source, context, {
    filename: "background.js",
  });

  assert.equal(typeof listener, "function");

  return {
    context,
    stored,

    get fetchCalls() {
      return fetchCalls;
    },

    get fetchBodies() {
      return fetchBodies;
    },

    async send(
      message,
      sender = {
        id: "test-extension-id",
        url: "https://chatgpt.com/",
        frameId: 0,
      }
    ) {
      return new Promise((resolve) => {
        const keepChannelOpen = listener(message, sender, resolve);

        if (keepChannelOpen === false) {
          resolve(undefined);
        }
      });
    },
  };
}


test("text scan uses saved Ollama setting when message tries to enable it", async () => {
  const harness = createHarness();
  harness.stored.useOllama = false;

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_TEXT",
    text: "Test prompt",
    useOllama: true,
  });

  assert.equal(result.ok, true);
  assert.equal(
    JSON.parse(harness.fetchBodies[0].options.body).use_ollama,
    false
  );
});

test("text scan uses saved Ollama setting when message tries to disable it", async () => {
  const harness = createHarness();
  harness.stored.useOllama = true;

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_TEXT",
    text: "Test prompt",
    useOllama: false,
  });

  assert.equal(result.ok, true);
  assert.equal(
    JSON.parse(harness.fetchBodies[0].options.body).use_ollama,
    true
  );
});

// Existing worker tests

test("worker registers its message listener", () => {
  const harness = createHarness();
  assert.equal(typeof harness.send, "function");
});

test("worker rejects unknown message types", async () => {
  const harness = createHarness();
  const result = await harness.send({ type: "UNKNOWN" });

  assert.deepEqual(
    JSON.parse(JSON.stringify(result)),
    { ok: false, error: "Unknown message type" }
  );
});

test("worker utility validates loopback URLs", () => {
  const harness = createHarness();
  const utils = harness.context.__LeakScopeWorkerUtils;

  assert.equal(utils.isLoopbackUrl("http://127.0.0.1:8000"), true);
  assert.equal(utils.isLoopbackUrl("http://localhost:8000"), true);
  assert.equal(utils.isLoopbackUrl("https://example.com"), false);
});

test("worker decodes valid Base64 data", () => {
  const harness = createHarness();
  const bytes = harness.context.__LeakScopeWorkerUtils
    .base64ToUint8Array("SGVsbG8=");

  assert.equal(Buffer.from(bytes).toString("utf8"), "Hello");
});

test("worker rejects empty text without calling backend", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_TEXT",
    text: "",
  });

  assert.equal(result.ok, false);
  assert.equal(result.status, 400);
  assert.equal(harness.fetchCalls, 0);
});

test("worker rejects text exceeding 100000 characters", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_TEXT",
    text: "A".repeat(100001),
  });

  assert.equal(result.ok, false);
  assert.equal(result.status, 400);
  assert.equal(harness.fetchCalls, 0);
});

test("worker accepts text at the 100000-character limit", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_TEXT",
    text: "A".repeat(100000),
  });

  assert.equal(result.ok, true);
  assert.equal(harness.fetchCalls, 1);
});

test("worker counts Unicode code points for text length", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_TEXT",
    text: "😀".repeat(50000),
  });

  assert.equal(result.ok, true);
  assert.equal(harness.fetchCalls, 1);
});

test("worker rejects empty file data without calling backend", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_FILE",
    filename: "empty.txt",
    mimeType: "text/plain",
    base64Data: "",
  });

  assert.equal(result.ok, false);
  assert.equal(result.status, 400);
  assert.equal(harness.fetchCalls, 0);
});

test("worker rejects oversized Base64 file data without calling backend", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_FILE",
    filename: "large.txt",
    mimeType: "text/plain",
    base64Data: "A".repeat(20_971_521),
  });

  assert.equal(result.ok, false);
  assert.equal(result.status, 400);
  assert.equal(harness.fetchCalls, 0);
});

test("worker rejects invalid Base64 file data without calling backend", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_FILE",
    filename: "invalid.txt",
    mimeType: "text/plain",
    base64Data: "%%%!",
  });

  assert.equal(result.ok, false);
  assert.equal(result.status, 400);
  assert.equal(harness.fetchCalls, 0);
});

test("worker accepts a valid small file", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_FILE",
    filename: "sample.txt",
    mimeType: "text/plain",
    base64Data: "SGVsbG8=",
  });

  assert.equal(result.ok, true);
  assert.equal(harness.fetchCalls, 1);
});

// New sender-validation tests

test("worker accepts authorized ChatGPT sender", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_HEALTH",
  });

  assert.equal(result.ok, true);
});

test("worker rejects sender with incorrect extension ID", async () => {
  const harness = createHarness();

  const result = await harness.send(
    {
      type: "LEAKSCOPE_SCAN_TEXT",
      text: "test",
    },
    {
      id: "different-extension-id",
      url: "https://chatgpt.com/",
    }
  );

  assert.equal(result.ok, false);
  assert.equal(result.error, "Unauthorized message sender");
  assert.equal(harness.fetchCalls, 0);
});

test("worker rejects unauthorized website origin", async () => {
  const harness = createHarness();

  const result = await harness.send(
    {
      type: "LEAKSCOPE_SCAN_TEXT",
      text: "test",
    },
    {
      id: "test-extension-id",
      url: "https://example.com/",
    }
  );

  assert.equal(result.ok, false);
  assert.equal(result.error, "Unauthorized message sender");
  assert.equal(harness.fetchCalls, 0);
});

test("worker rejects missing sender information", async () => {
  const harness = createHarness();

  const result = await harness.send(
    {
      type: "LEAKSCOPE_HEALTH",
    },
    {}
  );

  assert.equal(result.ok, false);
  assert.equal(result.error, "Unauthorized message sender");
  assert.equal(harness.fetchCalls, 0);
});


test("worker rejects non-string filename without calling backend", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_FILE",
    filename: { unexpected: true },
    mimeType: "text/plain",
    base64Data: "SGVsbG8=",
  });

  assert.equal(result.ok, false);
  assert.equal(harness.fetchCalls, 0);
});

test("worker rejects non-string MIME type without calling backend", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_FILE",
    filename: "sample.txt",
    mimeType: { unexpected: true },
    base64Data: "SGVsbG8=",
  });

  assert.equal(result.ok, false);
  assert.equal(harness.fetchCalls, 0);
});

test("worker rejects filenames exceeding 255 characters", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_FILE",
    filename: "a".repeat(256) + ".txt",
    mimeType: "text/plain",
    base64Data: "SGVsbG8=",
  });

  assert.equal(result.ok, false);
  assert.equal(harness.fetchCalls, 0);
});

test("worker rejects filenames containing path separators", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_FILE",
    filename: "../sample.txt",
    mimeType: "text/plain",
    base64Data: "SGVsbG8=",
  });

  assert.equal(result.ok, false);
  assert.equal(harness.fetchCalls, 0);
});

test("worker rejects malformed MIME types", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_FILE",
    filename: "sample.txt",
    mimeType: "not-a-valid-mime",
    base64Data: "SGVsbG8=",
  });

  assert.equal(result.ok, false);
  assert.equal(harness.fetchCalls, 0);
});


test("worker rejects policy threshold below 1 without calling backend", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_TEXT",
    text: "Test prompt",
    policyThreshold: 0,
  });

  assert.equal(result.ok, false);
  assert.equal(harness.fetchCalls, 0);
});

test("worker rejects policy threshold above 100 without calling backend", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_TEXT",
    text: "Test prompt",
    policyThreshold: 101,
  });

  assert.equal(result.ok, false);
  assert.equal(harness.fetchCalls, 0);
});

test("worker rejects non-integer policy threshold without calling backend", async () => {
  const harness = createHarness();

  const result = await harness.send({
    type: "LEAKSCOPE_SCAN_TEXT",
    text: "Test prompt",
    policyThreshold: "50",
  });

  assert.equal(result.ok, false);
  assert.equal(harness.fetchCalls, 0);
});



test("worker rejects messages from non-top-level ChatGPT frames", async () => {
  const harness = createHarness();

  const result = await harness.send(
    {
      type: "LEAKSCOPE_SCAN_TEXT",
      text: "test",
    },
    {
      id: "test-extension-id",
      url: "https://chatgpt.com/",
      frameId: 3,
    }
  );

  assert.equal(result.ok, false);
  assert.equal(result.error, "Unauthorized message sender");
  assert.equal(harness.fetchCalls, 0);
});
