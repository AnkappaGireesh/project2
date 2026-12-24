
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source = fs.readFileSync(
  path.join(__dirname, "..", "..", "browser-extension", "popup.js"),
  "utf8"
);

// Load only the helper definitions, excluding browser UI initialization.
const uiStart = source.indexOf(
  '\ndocument.getElementById("save")'
);

if (uiStart === -1) {
  throw new Error("Could not locate popup UI initialization");
}

const helperSource = source.slice(0, uiStart);

function loadFetchHelper(fetchImpl, timerOverrides = {}) {
  const context = {
    fetch: fetchImpl,
    AbortController,
    AbortSignal,
    setTimeout: timerOverrides.setTimeout || setTimeout,
    clearTimeout: timerOverrides.clearTimeout || clearTimeout,
    URL,
    Promise,
  };

  vm.createContext(context);

  vm.runInContext(
    `${helperSource}
globalThis.__popupTest = {
  fetchWithTimeout,
  REQUEST_TIMEOUT_MS
};`,
    context,
    { filename: "popup.js" }
  );

  return context.__popupTest;
}

test("popup timeout is configured for 10 seconds", () => {
  const helper = loadFetchHelper(async () => ({
    ok: true,
  }));

  assert.equal(helper.REQUEST_TIMEOUT_MS, 10000);
});

test("fetchWithTimeout returns a successful response", async () => {
  const helper = loadFetchHelper(async () => ({
    ok: true,
    status: 200,
  }));

  const response = await helper.fetchWithTimeout(
    "http://127.0.0.1:8000/health"
  );

  assert.equal(response.ok, true);
  assert.equal(response.status, 200);
});

test("fetchWithTimeout passes an AbortSignal", async () => {
  let receivedSignal;

  const helper = loadFetchHelper(async (url, options) => {
    receivedSignal = options.signal;
    return { ok: true };
  });

  await helper.fetchWithTimeout(
    "http://127.0.0.1:8000/health"
  );

  assert.ok(receivedSignal instanceof AbortSignal);
});

test("fetchWithTimeout propagates network errors", async () => {
  const helper = loadFetchHelper(async () => {
    throw new Error("Network failure");
  });

  await assert.rejects(
    helper.fetchWithTimeout(
      "http://127.0.0.1:8000/health"
    ),
    /Network failure/
  );
});

test("fetchWithTimeout clears its timeout after completion", async () => {
  let cleared = false;

  const helper = loadFetchHelper(
    async () => ({ ok: true }),
    {
      setTimeout: (callback, delay) => {
        assert.equal(delay, 10000);
        return 123;
      },
      clearTimeout: (id) => {
        assert.equal(id, 123);
        cleared = true;
      },
    }
  );

  await helper.fetchWithTimeout(
    "http://127.0.0.1:8000/health"
  );

  assert.equal(cleared, true);
});

// test("fetchWithTimeout aborts a pending request after timeout", async () => {
//   const helper = loadFetchHelper(
//     (url, options) =>
//       new Promise((resolve, reject) => {
//         options.signal.addEventListener(
//           "abort",
//           () => {
//             const error = new Error("Request aborted");
//             error.name = "AbortError";
//             reject(error);
//           },
//           { once: true }
//         );
//       })
//   );
test("fetchWithTimeout aborts a pending request after timeout", async () => {
  const helper = loadFetchHelper(
    (url, options) =>
      new Promise((resolve, reject) => {
        options.signal.addEventListener(
          "abort",
          () => {
            const error = new Error("Request aborted");
            error.name = "AbortError";
            reject(error);
          },
          { once: true }
        );
      }),
    {
      setTimeout: (callback, delay) =>
        setTimeout(callback, Math.min(delay, 50)),
    }
  );

  await assert.rejects(
    helper.fetchWithTimeout(
      "http://127.0.0.1:8000/health"
    ),
    { name: "AbortError" }
  );
});

//   await assert.rejects(
//     helper.fetchWithTimeout(
//       "http://127.0.0.1:8000/health"
//     ),
//     { name: "AbortError" }
//   );
// });
