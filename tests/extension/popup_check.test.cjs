const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source = fs.readFileSync(
  path.join(__dirname, "..", "..", "browser-extension", "popup.js"),
  "utf8"
);

const uiStart = source.indexOf(
  '\ndocument.getElementById("save")'
);

if (uiStart === -1) {
  throw new Error("Could not locate popup UI initialization");
}

const helperSource = source.slice(0, uiStart);

function createHarness({ storage, fetchImpl }) {
  const elements = {
    status: {},
    badge: {},
    policyInfo: {},
  };

  const context = {
    URL,
    Promise,
    AbortController,
    setTimeout,
    clearTimeout,

    document: {
      getElementById(id) {
        return elements[id] || {};
      },
    },

    chrome: {
      storage: {
        local: {
          get: storage || (async () => ({
            backendUrl: "http://127.0.0.1:8000",
            apiKey: "",
          })),
        },
      },
    },

    fetch: fetchImpl,
  };

  vm.createContext(context);

  vm.runInContext(
    `${helperSource}
globalThis.__popupTest = { check, isLoopbackUrl };`,
    context,
    { filename: "popup.js" }
  );

  // return {
  //   check: context.__popupTest.check,
  //   elements,
  // };
  return {
  check: context.__popupTest.check,
  isLoopbackUrl: context.__popupTest.isLoopbackUrl,
  elements,
};
}

function response(status, data) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => data,
  };
}

const health = {
  status: "ok",
  service: "LeakScopeAI",
  ollama_available: true,
  ollama_model: "llama3.2",
  auth_enabled: false,
  fail_closed: true,
};

const policy = {
  warn_threshold: 15,
  redact_threshold: 40,
  block_threshold: 70,
  fail_closed: true,
  ollama_enabled: true,
  category_actions: {},
};

test("check displays online status with valid backend responses", async () => {
  let calls = 0;

  const harness = createHarness({
    fetchImpl: async () => {
      calls++;
      return calls === 1
        ? response(200, health)
        : response(200, policy);
    },
  });

  await harness.check();

  assert.match(harness.elements.status.textContent, /Connected/);
  assert.equal(harness.elements.badge.textContent, "Online");
  assert.match(harness.elements.policyInfo.textContent, /WARN/);
});

test("check rejects health response missing fail_closed", async () => {
  const harness = createHarness({
    fetchImpl: async () =>
      response(200, {
        ollama_available: true,
      }),
  });

  await harness.check();

  assert.equal(
    harness.elements.status.textContent,
    "Backend returned an invalid health response."
  );

  assert.equal(harness.elements.badge.textContent, "Error");
});

test("check reports backend offline when health request fails", async () => {
  const harness = createHarness({
    fetchImpl: async () => {
      throw new Error("Connection refused");
    },
  });

  await harness.check();

  assert.equal(harness.elements.badge.textContent, "Offline");
  assert.match(harness.elements.status.textContent, /Backend unavailable/);
});

test("check reports policy authentication failure separately", async () => {
  let calls = 0;

  const harness = createHarness({
    fetchImpl: async () => {
      calls++;
      return calls === 1
        ? response(200, health)
        : response(401, {});
    },
  });

  await harness.check();

  assert.equal(harness.elements.badge.textContent, "Online");
  assert.match(harness.elements.policyInfo.textContent, /Check API key/);
});

test("check rejects policy thresholds outside the allowed range", async () => {
  let calls = 0;

  const harness = createHarness({
    fetchImpl: async () => {
      calls++;
      return calls === 1
        ? response(200, health)
        : response(200, {
            ...policy,
            warn_threshold: 0,
          });
    },
  });

  await harness.check();

  assert.equal(harness.elements.badge.textContent, "Online");
  assert.match(
    harness.elements.policyInfo.textContent,
    /Unable to retrieve policy settings/
  );
});

test("check rejects incorrectly ordered policy thresholds", async () => {
  let calls = 0;

  const harness = createHarness({
    fetchImpl: async () => {
      calls++;
      return calls === 1
        ? response(200, health)
        : response(200, {
            ...policy,
            warn_threshold: 50,
            redact_threshold: 40,
            block_threshold: 70,
          });
    },
  });

  await harness.check();

  assert.match(
    harness.elements.policyInfo.textContent,
    /Unable to retrieve policy settings/
  );
});

test("check reports policy timeout while keeping backend online", async () => {
  let calls = 0;

  const harness = createHarness({
    fetchImpl: async () => {
      calls++;

      if (calls === 1) {
        return response(200, health);
      }

      const error = new Error("Request aborted");
      error.name = "AbortError";
      throw error;
    },
  });

  await harness.check();

  assert.equal(harness.elements.badge.textContent, "Online");
  assert.match(
    harness.elements.policyInfo.textContent,
    /Policy request timed out/
  );
});

test("check reports extension storage failure separately", async () => {
  const harness = createHarness({
    storage: async () => {
      throw new Error("Storage unavailable");
    },
    fetchImpl: async () => {
      throw new Error("Fetch should not be called");
    },
  });

  await harness.check();

  assert.equal(harness.elements.badge.textContent, "Settings error");
  assert.match(
    harness.elements.status.textContent,
    /Unable to load extension settings/
  );
});


test("accepts valid localhost and IPv4 loopback URLs", () => {
  const harness = createHarness({ fetchImpl: async () => response(200, health) });

  assert.equal(harness.isLoopbackUrl("http://127.0.0.1:8000"), true);
  assert.equal(harness.isLoopbackUrl("http://localhost:8000"), true);
  assert.equal(harness.isLoopbackUrl("https://localhost:8000"), true);
  assert.equal(harness.isLoopbackUrl("http://localhost:8000/"), true);
});

test("rejects loopback URLs containing credentials", () => {
  const harness = createHarness({ fetchImpl: async () => response(200, health) });

  assert.equal(harness.isLoopbackUrl("http://user@localhost:8000"), false);
  assert.equal(harness.isLoopbackUrl("http://user:pass@localhost:8000"), false);
});

test("rejects loopback URLs containing paths, queries or fragments", () => {
  const harness = createHarness({ fetchImpl: async () => response(200, health) });

  assert.equal(harness.isLoopbackUrl("http://localhost:8000/api"), false);
  assert.equal(harness.isLoopbackUrl("http://localhost:8000/?x=1"), false);
  assert.equal(harness.isLoopbackUrl("http://localhost:8000/#section"), false);
});

test("rejects non-loopback hosts and unsupported protocols", () => {
  const harness = createHarness({ fetchImpl: async () => response(200, health) });

  assert.equal(harness.isLoopbackUrl("https://example.com"), false);
  assert.equal(harness.isLoopbackUrl("ftp://localhost:8000"), false);
  assert.equal(harness.isLoopbackUrl("not-a-url"), false);
});
