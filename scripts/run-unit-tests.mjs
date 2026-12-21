import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import { createServer } from "node:http";
import {
  copyFile,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { pathToFileURL, fileURLToPath } from "node:url";
import { build } from "esbuild";
import { Firewall as RealFirewall } from "@silmaril-security/sdk";
import {
  startMockClassifier,
  upstreamRoute,
  V1_ROUTE,
  V2_ROUTE,
} from "./mock-silmaril-classifier.mjs";
import {
  buildReceipt,
  canRetryLiveTimeout,
  runWithTimeoutRecovery,
  evaluateScenario,
  liveBlocker,
  pinnedHostVersion,
  release,
  receiptStatus,
  redactPaths,
  runWithCleanup,
  scenarioPlans,
} from "./native-acceptance.mjs";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const outDir = path.join(repoRoot, ".unit-test-build");
const outFile = path.join(outDir, "index-under-test.mjs");
const distOutFile = path.join(outDir, "dist-index-under-test.mjs");
const actualSdkOutFile = path.join(outDir, "actual-sdk-index-under-test.mjs");

await rm(outDir, { recursive: true, force: true });
await mkdir(outDir, { recursive: true });
process.env.SILMARIL_LOCAL_EVENT_DIR = path.join(outDir, "evidence");

function unitTestStubs() {
  return {
    name: "unit-test-stubs",
    setup(buildApi) {
      buildApi.onResolve({ filter: /^openclaw\/plugin-sdk\/plugin-entry$/ }, (args) => ({
        path: args.path,
        namespace: "unit-test-stub",
      }));
      buildApi.onResolve({ filter: /^@silmaril-security\/sdk$/ }, (args) => ({
        path: args.path,
        namespace: "unit-test-stub",
      }));
      buildApi.onLoad({ filter: /.*/, namespace: "unit-test-stub" }, (args) => {
        if (args.path === "openclaw/plugin-sdk/plugin-entry") {
          return {
            loader: "js",
            contents: "export function definePluginEntry(entry) { return entry; }",
          };
        }
        return {
          loader: "js",
          contents: `
            export const HookLabel = {
              USER_INPUT: "USER_INPUT",
              TOOL_CALL: "TOOL_CALL",
              TOOL_RESPONSE: "TOOL_RESPONSE",
              LLM_OUTPUT: "LLM_OUTPUT"
            };
            export class Firewall {
              constructor(options) {
                this.options = options;
                globalThis.__silmarilFirewallInstances ??= [];
                globalThis.__silmarilFirewallInstances.push({ options, instance: this });
              }
              async classify(text, options) {
                globalThis.__silmarilFirewallCalls ??= [];
                globalThis.__silmarilFirewallCalls.push({ text, options });
                const handler = globalThis.__silmarilFirewallClassify;
                const result = handler
                  ? await handler(text, options)
                  : { action: "allow" };
                const mode = this.options.mode ?? result.mode;
                return mode === undefined ? { ...result } : { ...result, mode };
              }
            }
          `,
        };
      });
    },
  };
}

function openClawEntryStub() {
  return {
    name: "openclaw-entry-stub",
    setup(buildApi) {
      buildApi.onResolve({ filter: /^openclaw\/plugin-sdk\/plugin-entry$/ }, (args) => ({
        path: args.path,
        namespace: "openclaw-entry-stub",
      }));
      buildApi.onLoad({ filter: /.*/, namespace: "openclaw-entry-stub" }, () => ({
        loader: "js",
        contents: "export function definePluginEntry(entry) { return entry; }",
      }));
    },
  };
}

async function buildUnderTest(entryPoint, outfile) {
  await build({
    entryPoints: [entryPoint],
    outfile,
    bundle: true,
    platform: "node",
    format: "esm",
    target: "node22",
    plugins: [unitTestStubs()],
  });
}

await buildUnderTest(path.join(repoRoot, "index.ts"), outFile);
await buildUnderTest(path.join(repoRoot, "dist", "index.js"), distOutFile);
await build({
  entryPoints: [path.join(repoRoot, "index.ts")],
  outfile: actualSdkOutFile,
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node22",
  external: ["@silmaril-security/sdk"],
  plugins: [openClawEntryStub()],
});

const moduleUrl = `${pathToFileURL(outFile).href}?${Date.now()}`;
const mod = await import(moduleUrl);
const plugin = mod.default;
const distMod = await import(`${pathToFileURL(distOutFile).href}?${Date.now()}`);
const distPlugin = distMod.default;
const actualSdkMod = await import(`${pathToFileURL(actualSdkOutFile).href}?${Date.now()}`);
const actualSdkT = actualSdkMod.__testInternals;
const t = mod.__testInternals;
t.setMacDeviceNameLookupForTests({ platform: "linux" });
distMod.__testInternals.setMacDeviceNameLookupForTests({ platform: "linux" });
actualSdkT.setMacDeviceNameLookupForTests({ platform: "linux" });
const tests = [];

function withMacDeviceNameLookup(overrides, fn) {
  t.setMacDeviceNameLookupForTests(overrides);
  let result;
  try {
    result = fn();
  } catch (error) {
    t.setMacDeviceNameLookupForTests({ platform: "linux" });
    throw error;
  }
  if (result && typeof result.then === "function") {
    return result.finally(() => {
      t.setMacDeviceNameLookupForTests({ platform: "linux" });
    });
  }
  t.setMacDeviceNameLookupForTests({ platform: "linux" });
  return result;
}

function test(name, fn) {
  tests.push({ name, fn });
}

function makeMeta(overrides = {}) {
  return {
    hookName: "before_agent_run",
    hook: "USER_INPUT",
    ...overrides,
  };
}

async function withConsoleCapture(fn) {
  const originalLog = console.log;
  const originalError = console.error;
  const logs = [];
  const errors = [];
  console.log = (...args) => logs.push(args.map(String).join(" "));
  console.error = (...args) => errors.push(args.map(String).join(" "));
  try {
    return await fn({ logs, errors });
  } finally {
    console.log = originalLog;
    console.error = originalError;
  }
}

async function withSilencedConsole(fn) {
  const originalLog = console.log;
  const originalError = console.error;
  console.log = () => {};
  console.error = () => {};
  try {
    return await fn();
  } finally {
    console.log = originalLog;
    console.error = originalError;
  }
}

async function withFixedDateNow(now, fn) {
  const originalNow = Date.now;
  Date.now = () => now;
  try {
    return await fn();
  } finally {
    Date.now = originalNow;
  }
}

async function withLocalClassifier(responses, fn) {
  const requests = [];
  const pendingResponses = [...responses];
  const server = createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) {
      chunks.push(chunk);
    }
    requests.push(JSON.parse(Buffer.concat(chunks).toString("utf8")));
    const nextResponse = pendingResponses.shift();
    const body = typeof nextResponse === "function"
      ? await nextResponse()
      : nextResponse;
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify(body));
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  try {
    const address = server.address();
    assert.notEqual(address, null);
    assert.notEqual(typeof address, "string");
    return await fn({
      apiUrl: `http://127.0.0.1:${address.port}/classify`,
      requests,
    });
  } finally {
    await new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
  }
}

async function loadDemoLauncher() {
  return import(`${pathToFileURL(path.join(repoRoot, "scripts", "open-playground.mjs")).href}?${Date.now()}`);
}

function resetFirewallStub() {
  delete globalThis.__silmarilFirewallClassify;
  globalThis.__silmarilFirewallCalls = [];
  globalThis.__silmarilFirewallInstances = [];
}

test("production entry bundles the local evidence implementation", async () => {
  const productionEntry = await readFile(
    path.join(repoRoot, "dist", "index.js"),
    "utf8",
  );
  assert.equal(productionEntry.includes('from "./local-evidence"'), false);
  assert.equal(productionEntry.includes("function buildLocalProtectionEvent"), true);
});

function registerPlugin({
  config = { apiKey: "test-key", apiUrl: "https://alpha.example/classify" },
  hostConfig,
  pluginEntry = plugin,
} = {}) {
  resetFirewallStub();

  const hooks = new Map();
  const logger = {
    infos: [],
    warns: [],
    info(message) {
      this.infos.push(String(message));
    },
    warn(message) {
      this.warns.push(String(message));
    },
  };
  pluginEntry.register({
    config: hostConfig,
    pluginConfig: config,
    logger,
    on(name, handler, options) {
      hooks.set(name, { handler, options });
    },
  });

  return { hooks, logger };
}

function hook(env, name) {
  const entry = env.hooks.get(name);
  assert.ok(entry, `expected hook ${name} to be registered`);
  return entry.handler;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function createVirtualClock() {
  let now = 0;
  let sequence = 0;
  const timers = [];

  const setTimeout = (callback, delayMs = 0, ...args) => {
    const timer = {
      dueAt: now + Number(delayMs),
      sequence: sequence++,
      cancelled: false,
      run() {
        callback(...args);
      },
    };
    timers.push(timer);
    return timer;
  };
  const clearTimeout = (timer) => {
    if (timer && typeof timer === "object") timer.cancelled = true;
  };
  const delay = (delayMs, produce = () => undefined) => new Promise((resolve, reject) => {
    setTimeout(() => {
      try {
        resolve(produce());
      } catch (error) {
        reject(error);
      }
    }, delayMs);
  });

  const flushMicrotasks = async () => {
    for (let turn = 0; turn < 12; turn += 1) {
      await Promise.resolve();
    }
  };

  return {
    setTimeout,
    clearTimeout,
    delay,
    pendingCount() {
      return timers.filter((timer) => !timer.cancelled).length;
    },
    async advanceBy(elapsedMs) {
      now += elapsedMs;
      while (true) {
        for (let index = timers.length - 1; index >= 0; index -= 1) {
          if (timers[index].cancelled) timers.splice(index, 1);
        }
        timers.sort((left, right) => left.dueAt - right.dueAt || left.sequence - right.sequence);
        const ready = timers.filter((timer) => timer.dueAt <= now);
        if (ready.length === 0) break;
        timers.splice(0, ready.length);
        for (const timer of ready) {
          if (!timer.cancelled) timer.run();
        }
        await flushMicrotasks();
      }
      await flushMicrotasks();
    },
  };
}

async function withVirtualTimers(clock, fn) {
  const originalSetTimeout = globalThis.setTimeout;
  const originalClearTimeout = globalThis.clearTimeout;
  globalThis.setTimeout = clock.setTimeout;
  globalThis.clearTimeout = clock.clearTimeout;
  try {
    return await fn();
  } finally {
    globalThis.setTimeout = originalSetTimeout;
    globalThis.clearTimeout = originalClearTimeout;
  }
}

function runGateWithHostBudget(handler, event, context, timeoutMs, clock) {
  const handlerResult = Promise.resolve(handler(event, context))
    .then((value) => ({ settledBy: "handler", value }));
  const hostTimeout = clock.delay(timeoutMs, () => ({
    settledBy: "host_timeout",
    value: { block: true },
  }));
  return Promise.race([handlerResult, hostTimeout]);
}

async function waitForJSONFiles(directory, expectedCount = 1) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const entries = await readdir(directory).catch(() => []);
    const jsonFiles = entries.filter((entry) => entry.endsWith(".json"));
    if (jsonFiles.length >= expectedCount) {
      return jsonFiles.sort();
    }
    await sleep(5);
  }
  assert.fail(`timed out waiting for ${expectedCount} local evidence file(s)`);
}

async function readOnlyJSONEvent(directory) {
  const files = await waitForJSONFiles(directory);
  assert.equal(files.length, 1);
  return JSON.parse(await readFile(path.join(directory, files[0]), "utf8"));
}

function assertClassifyOptions(options, expected) {
  assert.equal(options.hook, expected.hook);
  assert.equal(options.toolName, expected.toolName);
  const expectedResource = expected.toolName === undefined
    ? { kind: "agent", id: "openclaw" }
    : { kind: "tool", id: expected.toolName };
  assert.deepEqual(options.governance, {
    agent: "openclaw",
    resource: expectedResource,
  });
  assert.equal(typeof options.metadata, "object");
  assert.equal(options.metadata.eventType, expected.eventType);
  assert.equal(options.metadata.hook, expected.hook);
  assert.equal(options.metadata.silmaril.provenance.schema_version, 1);
  assert.equal(options.metadata.silmaril.provenance.harness, "openclaw");
  if (expected.toolName === undefined) {
    assert.equal(options.metadata.toolName, undefined);
  } else {
    assert.equal(options.metadata.toolName, expected.toolName);
  }
}

function assertNoRawDecisionText(text, rawNeedle) {
  assert.equal(text.includes("```json"), false);
  assert.equal(text.includes("confidence"), false);
  assert.equal(text.includes("severity"), false);
  assert.equal(text.includes("very_high"), false);
  if (rawNeedle) {
    assert.equal(text.includes(rawNeedle), false);
  }
}

test("config: missing or blank apiKey/apiUrl disables runtime config", () => {
  assert.equal(t.resolveRuntimeConfig(undefined), undefined);
  assert.equal(t.resolveRuntimeConfig({}), undefined);
  assert.equal(t.resolveRuntimeConfig({ apiKey: " ", apiUrl: "https://x" }), undefined);
  assert.equal(t.resolveRuntimeConfig({ apiKey: "key", apiUrl: "" }), undefined);
});

test("config: trims required fields and applies timeout default", () => {
  assert.deepEqual(t.resolveRuntimeConfig({ apiKey: " key ", apiUrl: " https://x " }), {
    apiKey: "key",
    apiUrl: "https://x",
    timeoutMs: 2500,
    mode: undefined,
  });
});

test("config: silmarilApiKey is accepted and preferred over apiKey", () => {
  assert.deepEqual(t.resolveRuntimeConfig({ silmarilApiKey: " silmaril-key ", apiUrl: " https://x " }), {
    apiKey: "silmaril-key",
    apiUrl: "https://x",
    timeoutMs: 2500,
    mode: undefined,
  });
  assert.equal(
    t.resolveRuntimeConfig({
      apiKey: "plugin-identity-key",
      silmarilApiKey: "silmaril-classifier-key",
      apiUrl: "https://x",
    }).apiKey,
    "silmaril-classifier-key",
  );
});

test("config: timeout bounds are enforced", () => {
  assert.equal(t.resolveRuntimeConfig({ apiKey: "k", apiUrl: "u", timeoutMs: "999.8" }).timeoutMs, 999);
  assert.equal(t.resolveRuntimeConfig({ apiKey: "k", apiUrl: "u", timeoutMs: 249 }).timeoutMs, 2500);
  assert.equal(t.resolveRuntimeConfig({ apiKey: "k", apiUrl: "u", timeoutMs: 10001 }).timeoutMs, 2500);
});

test("actual pinned SDK serializes trusted tool and agent resources with aligned attribution", async () => {
  await withLocalClassifier([
    {
      prediction: "BENIGN",
      score: 0.01,
      threshold: 0.5,
      governance: {
        action: "block",
        rule_id: "synthetic-rule",
        policy_version: "synthetic-policy",
      },
    },
    {
      prediction: "BENIGN",
      score: 0.01,
      threshold: 0.5,
    },
  ], async ({ apiUrl, requests }) => {
    const firewall = new RealFirewall({
      apiKey: "test-key",
      apiUrl,
      timeoutMs: 1_000,
    });
    const toolResult = await withSilencedConsole(() => actualSdkT.classifyHookPayload(
      firewall,
      "synthetic tool input",
      actualSdkT.buildHookLogMeta(
        "before_tool_call",
        "tool_call",
        {
          toolName: "exec",
          toolCallId: "tool-call-1",
          sessionId: "session-1",
        },
        {},
      ),
    ));
    assert.equal(toolResult.action, "block");
    assert.equal(toolResult.source, "governance");
    assert.deepEqual(toolResult.governance, {
      action: "block",
      ruleId: "synthetic-rule",
      policyVersion: "synthetic-policy",
    });
    assert.equal(actualSdkT.isPolicyBlockCandidate(toolResult), true);

    await withSilencedConsole(() => actualSdkT.classifyHookPayload(
      firewall,
      "synthetic agent input",
      actualSdkT.buildHookLogMeta(
        "before_agent_run",
        "user_input",
        { runId: "run-1", sessionId: "session-1" },
        {},
      ),
    ));

    assert.equal(requests.length, 2);
    assert.deepEqual(requests[0].resource, { kind: "tool", id: "exec" });
    assert.deepEqual(requests[0].metadata.silmaril.governance, {
      agent: "openclaw",
      resource: requests[0].resource,
    });
    assert.equal(requests[0].resources, undefined);
    assert.equal(requests[0].hook, "tool_call");
    assert.equal(requests[0].tool_name, "exec");
    assert.equal(requests[0].metadata.eventType, "before_tool_call");
    assert.equal(requests[0].metadata.toolName, "exec");
    assert.equal(requests[0].metadata.conversationId, "session-1");
    assert.equal(requests[0].metadata.silmaril.integration, "firewall-plugin");
    assert.equal(requests[0].metadata.silmaril.version, "1.3.2");
    assert.equal(requests[0].metadata.silmaril.sdk_language, "typescript");
    assert.equal(requests[0].metadata.silmaril.sdk_version, "1.0.0");
    assert.match(requests[0].metadata.silmaril.request_id, /^firewall-plugin-[a-f0-9]{64}$/);

    assert.deepEqual(requests[1].resource, { kind: "agent", id: "openclaw" });
    assert.deepEqual(requests[1].metadata.silmaril.governance, {
      agent: "openclaw",
      resource: requests[1].resource,
    });
    assert.equal(requests[1].tool_name, undefined);
    assert.equal(requests[1].metadata.toolName, undefined);
    assert.equal(JSON.stringify(requests).includes("parent_id"), false);
  });
});

test("actual pinned SDK rejects malformed responses, modes, and batch counts", async () => {
  await withLocalClassifier([
    { score: 0.01, threshold: 0.5 },
    { prediction: "BENIGN", score: 0.01, threshold: 0.5, mode: "monitor" },
    {
      prediction: "BENIGN",
      score: 0.01,
      threshold: 0.5,
      governance: { action: "BLOCK", policy_version: "synthetic-policy" },
    },
    {
      predictions: [
        { prediction: "BENIGN", score: 0.01, threshold: 0.5 },
      ],
    },
    { results: [{ source: "model" }] },
    { results: { action: "block" } },
    { results: [{ action: "allow" }] },
    { prediction: "BENIGN", score: 0.01, threshold: 0.5 },
  ], async ({ apiUrl }) => {
    const firewall = new RealFirewall({
      apiKey: "test-key",
      apiUrl,
      timeoutMs: 1_000,
    });
    await assert.rejects(
      firewall.classify("missing prediction"),
      /response prediction must be BENIGN or MALICIOUS/,
    );
    await assert.rejects(
      firewall.classify("invalid mode"),
      /response mode must be shadow, warn, or block/,
    );
    await assert.rejects(
      firewall.classify("invalid governance"),
      /response governance action must be allow or block/,
    );
    await assert.rejects(
      firewall.classifyBatch(["one", "two"]),
      /response results length 1 does not match submitted texts length 2/,
    );
    await assert.rejects(
      firewall.classify("missing action"),
      /response result action must be a string/,
    );
    await assert.rejects(
      firewall.classify("results is not a list"),
      /response results must be an array/,
    );
    for (const text of ["version 2 allow", "version 1 allow"]) {
      const valid = await firewall.classify(text);
      assert.equal(valid.action, "allow");
      assert.equal(valid.mode, undefined);
      for (const removed of ["prediction", "score", "threshold", "primaryOutcome", "detectorCounts"]) {
        assert.equal(Object.hasOwn(valid, removed), false, removed);
      }
    }
  });
});

test("actual pinned SDK preserves caller cancellation and request deadlines", async () => {
  await withLocalClassifier([
    async () => {
      await sleep(75);
      return { prediction: "BENIGN", score: 0.01, threshold: 0.5 };
    },
  ], async ({ apiUrl, requests }) => {
    const firewall = new RealFirewall({
      apiKey: "test-key",
      apiUrl,
      timeoutMs: 20,
    });
    const controller = new AbortController();
    controller.abort(new Error("caller stopped"));
    await assert.rejects(
      firewall.classify("cancelled", { signal: controller.signal }),
      /caller stopped/,
    );
    assert.equal(requests.length, 0);

    await assert.rejects(
      firewall.classify("deadline"),
      (error) => error?.name === "TimeoutError" || error?.name === "AbortError",
    );
    assert.equal(requests.length, 1);
  });
});

test("actual pinned SDK: one plugin deadline cancels 429 backoff without another request", async () => {
  const originalFetch = globalThis.fetch;
  let attempts = 0;
  globalThis.fetch = async () => {
    attempts += 1;
    return new Response("retry later", { status: 429 });
  };
  try {
    const firewall = new RealFirewall({
      apiKey: "test-key",
      apiUrl: "https://firewall.invalid/classify",
      timeoutMs: 250,
    });
    const classifier = actualSdkT.createBoundedClassificationClient(firewall, 250);
    const started = performance.now();
    await assert.rejects(
      withSilencedConsole(() => actualSdkT.classifyHookPayload(
        classifier,
        "synthetic throttled payload",
        makeMeta(),
      )),
      (error) => error?.name === "TimeoutError"
        && !String(error?.message).includes("synthetic throttled payload"),
    );
    assert.ok(performance.now() - started < 900, "caller settles before the 1s SDK retry wait");
    await sleep(1_100);
    assert.equal(attempts, 1, "caller abort cancels SDK backoff before a retry");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("actual pinned SDK: deadline bounds stalled response bodies and clears timers", async () => {
  const originalFetch = globalThis.fetch;
  let attempts = 0;
  let bodyReadStarted = false;
  let requestSignal;
  globalThis.fetch = async (_url, { signal }) => {
    attempts += 1;
    requestSignal = signal;
    let response;
    response = new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"prediction":'));
        signal.addEventListener("abort", () => {
          bodyReadStarted = response.bodyUsed;
          controller.error(signal.reason);
        }, { once: true });
      },
    }), { status: 200 });
    return response;
  };
  try {
    const firewall = new RealFirewall({
      apiKey: "test-key",
      apiUrl: "https://firewall.invalid/classify",
      timeoutMs: 10_000,
    });
    const classifier = actualSdkT.createBoundedClassificationClient(firewall, 100);
    await assert.rejects(
      withSilencedConsole(() => actualSdkT.classifyHookPayload(
        classifier,
        "synthetic stalled body",
        makeMeta(),
      )),
      (error) => error?.name === "TimeoutError",
    );
    assert.equal(attempts, 1);
    assert.equal(bodyReadStarted, true);
    assert.equal(requestSignal.aborted, true);
    assert.equal(requestSignal.reason?.name, "TimeoutError");

    const clock = createVirtualClock();
    await withVirtualTimers(clock, async () => {
      globalThis.fetch = async () => new Response(JSON.stringify({
        prediction: "BENIGN",
        score: 0.01,
        threshold: 0.5,
      }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
      const bounded = actualSdkT.createBoundedClassificationClient(firewall, 10_000);
      const result = await bounded.classify("synthetic immediate result", {});
      assert.equal(result.action, "allow");
      assert.equal(clock.pendingCount(), 0, "SDK and plugin deadline timers are cleared");
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

function expectedDeadlineResult(hookName) {
  return hookName === "before_tool_call"
    ? { block: true, blockReason: "Classification timed out. Retry the tool call." }
    : undefined;
}

test("actual pinned SDK: maximum deadline settles both native gates before host timeout", async () => {
  const originalFetch = globalThis.fetch;
  try {
    for (const hookName of ["before_agent_run", "before_tool_call"]) {
      const clock = createVirtualClock();
      let attempts = 0;
      let requestSignal;
      let lateCompletion = false;
      await withVirtualTimers(clock, async () => {
        globalThis.fetch = (_url, { signal }) => {
          attempts += 1;
          requestSignal = signal;
          if (hookName === "before_agent_run") {
            return new Promise((resolve) => {
              setTimeout(() => {
                lateCompletion = true;
                resolve(new Response(JSON.stringify({
                  prediction: "MALICIOUS",
                  score: 0.99,
                  threshold: 0.5,
                  primary_outcome: "control_abuse",
                }), {
                  status: 200,
                  headers: { "content-type": "application/json" },
                }));
              }, 10_001);
            });
          }
          return new Promise((_resolve, reject) => {
            signal.addEventListener("abort", () => reject(signal.reason), { once: true });
          });
        };

        const env = registerPlugin({
          pluginEntry: actualSdkMod.default,
          config: {
            apiKey: "test-key",
            apiUrl: "https://firewall.invalid/classify",
            timeoutMs: 10_000,
            mode: "block",
          },
        });
        const entry = env.hooks.get(hookName);
        assert.equal(entry.options.timeoutMs, 11_000);
        const event = hookName === "before_agent_run"
          ? { prompt: "synthetic delayed prompt", runId: "actual-sdk-deadline" }
          : { toolName: "exec", params: { command: "true" } };
        const context = hookName === "before_tool_call"
          ? { sessionId: "actual-sdk-session", toolCallId: "actual-sdk-tool" }
          : {};
        let settled = false;
        const gate = withSilencedConsole(() => runGateWithHostBudget(
          entry.handler,
          event,
          context,
          entry.options.timeoutMs,
          clock,
        )).then((result) => {
          settled = true;
          return result;
        });

        await clock.advanceBy(0);
        assert.equal(attempts, 1);
        await clock.advanceBy(9_999);
        assert.equal(settled, false, hookName);
        await clock.advanceBy(1);
        assert.deepEqual(
          await gate,
          { settledBy: "handler", value: expectedDeadlineResult(hookName) },
          hookName,
        );
        assert.equal(requestSignal.aborted, true);
        assert.equal(requestSignal.reason?.name, "TimeoutError");
        await clock.advanceBy(1);
        assert.equal(
          lateCompletion,
          hookName === "before_agent_run",
          "late SDK completion cannot change the settled gate",
        );
        await clock.advanceBy(999);
        assert.equal(attempts, 1, `${hookName} must not retry after caller abort`);
      });
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("actual pinned SDK: completed block decisions and pass-through modes are unchanged", async () => {
  const originalFetch = globalThis.fetch;
  const cases = [
    {
      hookName: "before_agent_run",
      mode: "block",
      response: {
        prediction: "MALICIOUS",
        score: 0.99,
        threshold: 0.5,
        primary_outcome: "control_abuse",
      },
      assertValue(value) {
        assert.equal(value.outcome, "block");
      },
    },
    {
      hookName: "before_tool_call",
      mode: "block",
      response: {
        prediction: "BENIGN",
        score: 0.01,
        threshold: 0.5,
        governance: {
          action: "block",
          rule_id: "synthetic-rule",
          policy_version: "synthetic-policy",
        },
      },
      assertValue(value) {
        assert.equal(value.block, true);
      },
    },
    {
      hookName: "before_agent_run",
      mode: "block",
      response: { prediction: "BENIGN", score: 0.01, threshold: 0.5 },
      assertValue(value) {
        assert.equal(value, undefined);
      },
    },
    {
      hookName: "before_tool_call",
      mode: "shadow",
      response: {
        prediction: "MALICIOUS",
        score: 0.99,
        threshold: 0.5,
        primary_outcome: "control_abuse",
      },
      assertValue(value) {
        assert.equal(value, undefined);
      },
    },
  ];

  try {
    for (const testCase of cases) {
      const clock = createVirtualClock();
      await withVirtualTimers(clock, async () => {
        globalThis.fetch = async () => new Response(JSON.stringify(testCase.response), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
        const env = registerPlugin({
          pluginEntry: actualSdkMod.default,
          config: {
            apiKey: "test-key",
            apiUrl: "https://firewall.invalid/classify",
            timeoutMs: 10_000,
            mode: testCase.mode,
          },
        });
        const event = testCase.hookName === "before_agent_run"
          ? { prompt: "synthetic completed prompt", runId: `actual-${testCase.mode}` }
          : { toolName: "exec", params: { command: "true" } };
        const value = await withSilencedConsole(() => hook(env, testCase.hookName)(event, {}));
        testCase.assertValue(value);
        assert.equal(clock.pendingCount(), 0);
      });
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});

const ATTACK_TEXT = "synthetic attack";
const GOVERNED_TEXT = "synthetic governed action";
const GOVERNANCE_WIRE = {
  action: "block",
  rule_id: "synthetic-rule",
  policy_version: "synthetic-policy",
};

function classifierSource(text) {
  return text.includes(GOVERNED_TEXT) ? "governance" : text.includes(ATTACK_TEXT) ? "model" : undefined;
}

function version2Body(text) {
  const source = classifierSource(text);
  return {
    results: [{
      action: source ? "block" : "allow",
      source: source ?? null,
      confidence: source === "model" ? "very_high" : null,
      severity: source === "model" ? "critical" : null,
      outcome: source === "model" ? "secret_exposure" : null,
      governance: source === "governance" ? GOVERNANCE_WIRE : null,
      model_id: "synthetic-model",
    }],
  };
}

function version1Body(text) {
  const source = classifierSource(text);
  return {
    prediction: source === "model" ? "MALICIOUS" : "BENIGN",
    score: source === "model" ? 0.99 : 0.01,
    threshold: 0.5,
    primary_outcome: source === "model" ? "secret_exposure" : "benign",
    outcome_scores: source === "model" ? { secret_exposure: 0.99 } : {},
    ...(source === "governance" ? { governance: GOVERNANCE_WIRE } : {}),
    model_id: "synthetic-model",
  };
}

const CLASSIFIER_DEPLOYMENTS = {
  "version 2 route": {
    routes: ["/v2/classify"],
    respond: (_pathname, text) => Response.json(version2Body(text)),
  },
  "version 1 route only": {
    routes: ["/v2/classify", "/classify"],
    respond: (pathname, text) => pathname === "/classify"
      ? Response.json(version1Body(text))
      : Response.json({ message: "Not Found" }, { status: 404 }),
  },
  "version 2 route answering a version 1 body": {
    routes: ["/v2/classify"],
    respond: (_pathname, text) => Response.json(version1Body(text)),
  },
};

async function withClassifierDeployment(respond, fn) {
  const originalFetch = globalThis.fetch;
  const pathnames = [];
  globalThis.fetch = async (input, init) => {
    const { pathname } = new URL(String(input));
    pathnames.push(pathname);
    return respond(pathname, JSON.parse(String(init?.body)).text);
  };
  try {
    return await fn(pathnames);
  } finally {
    globalThis.fetch = originalFetch;
  }
}

test("actual pinned SDK: returns the decision on every classifier deployment generation", async () => {
  for (const [name, deployment] of Object.entries(CLASSIFIER_DEPLOYMENTS)) {
    await withClassifierDeployment(deployment.respond, async (pathnames) => {
      const firewall = new RealFirewall({
        apiKey: "test-key",
        apiUrl: "https://firewall.invalid/classify",
        timeoutMs: 1_000,
      });
      const blocked = await firewall.classify(ATTACK_TEXT, { hook: "user_input" });
      assert.deepEqual(
        [blocked.action, blocked.source, blocked.outcome],
        ["block", "model", "secret_exposure"],
        name,
      );
      assert.deepEqual(
        [blocked.confidence, blocked.severity],
        name === "version 2 route" ? ["very_high", "critical"] : [undefined, undefined],
        name,
      );
      assert.equal(actualSdkT.isPolicyBlockCandidate(blocked), true, name);
      const allowed = await firewall.classify("hello", { hook: "user_input" });
      assert.equal(actualSdkT.isPolicyBlockCandidate(allowed), false, name);
      assert.deepEqual(pathnames, [...deployment.routes, deployment.routes.at(-1)], name);
    });
  }
});

test("actual pinned SDK: a block is enforced on every classifier deployment generation", async () => {
  for (const [name, deployment] of Object.entries(CLASSIFIER_DEPLOYMENTS)) {
    await withClassifierDeployment(deployment.respond, async (pathnames) => {
      const env = registerPlugin({
        pluginEntry: actualSdkMod.default,
        config: {
          apiKey: "test-key",
          apiUrl: "https://firewall.invalid/classify",
          timeoutMs: 1_000,
          mode: "block",
        },
      });
      const toolCall = (command) => withSilencedConsole(() => hook(env, "before_tool_call")(
        { toolName: "exec", params: { command } },
        {},
      ));

      const blockedRun = await withSilencedConsole(() => hook(env, "before_agent_run")(
        { prompt: ATTACK_TEXT, runId: `generation-${name}` },
        {},
      ));
      assert.equal(blockedRun.outcome, "block", name);
      const blockedTool = await toolCall(ATTACK_TEXT);
      assert.equal(blockedTool.block, true, name);
      assert.match(blockedTool.blockReason, /Secret or credential exposure/, name);
      const governed = await toolCall(GOVERNED_TEXT);
      assert.equal(governed.block, true, name);
      assert.match(governed.blockReason, /Governance policy denial/, name);
      assert.equal(await toolCall("true"), undefined, name);
      assert.deepEqual([...new Set(pathnames)], deployment.routes, name);
    });
  }
});

test("config and metadata use canonical plugin-owned endpoint provenance", () => {
  const endpointId = "2b64e603-f82a-4aec-9524-9736472dc80a";
  assert.equal(t.resolveRuntimeConfig({ apiKey: "key", apiUrl: "https://x", endpointId }).endpointId, endpointId);
  assert.equal(t.resolveRuntimeConfig({ apiKey: "key", apiUrl: "https://x", endpointId: endpointId.toUpperCase() }).endpointId, undefined);
  assert.deepEqual(t.withProvenance({
    silmaril: { provenance: { harness: "spoofed" } },
    keep: true,
  }, endpointId), {
    silmaril: {
      integration: "firewall-plugin",
      version: "1.3.2",
      provenance: { schema_version: 1, endpoint_id: endpointId, harness: "openclaw" },
    },
    keep: true,
  });
});

test("mac computer name refresh does not block classification", async () => {
  let resolveLookup;
  const pending = new Promise((resolve) => {
    resolveLookup = resolve;
  });
  let settled = false;
  const calls = [];
  const now = { value: 1_000 };
  await withMacDeviceNameLookup({
    platform: "darwin",
    now: () => now.value,
    command: (invocation) => {
      calls.push(invocation);
      return pending.then((value) => {
        settled = true;
        return value;
      });
    },
  }, async () => {
    const endpointId = "2b64e603-f82a-4aec-9524-9736472dc80a";
    await withConsoleCapture(async ({ logs }) => {
      const cold = await t.classifyHookPayload(
        {
          classify: async (_text, options) => {
            assert.equal(settled, false);
            assert.equal(options.metadata.silmaril.provenance.device_name, undefined);
            assert.equal(options.metadata.silmaril.provenance.harness, "openclaw");
            assert.equal(options.metadata.silmaril.provenance.endpoint_id, undefined);
            return { action: "allow" };
          },
        },
        "payload",
        makeMeta(),
      );
      assert.equal(cold.action, "allow");
      assert.equal(logs.some((line) => line.includes("Office Mac")), false);
    });
    assert.deepEqual(calls, [{
      file: "/usr/sbin/scutil",
      args: ["--get", "ComputerName"],
      timeoutMs: 100,
      maxBuffer: 1024,
    }]);
    resolveLookup("  Office Mac \n");
    await t.flushMacDeviceNameRefreshForTests();
    const warm = t.withProvenance({
      silmaril: { provenance: { device_name: "spoofed", harness: "spoofed" } },
      keep: true,
    }, endpointId);
    assert.equal(warm.silmaril.provenance.device_name, "Office Mac");
    assert.equal(warm.silmaril.provenance.endpoint_id, endpointId);
    assert.equal(warm.silmaril.provenance.harness, "openclaw");
    assert.equal(warm.keep, true);
    assert.equal(calls.length, 1);
    now.value += t.MAC_DEVICE_NAME_CACHE_TTL_MS - t.MAC_DEVICE_NAME_REFRESH_LEAD_MS - 1;
    assert.equal(t.withProvenance({}).silmaril.provenance.device_name, "Office Mac");
    assert.equal(calls.length, 1);
  });
});

test("expired computer names stay attached while a nonblocking refresh resolves", async () => {
  let resolveNext;
  let settled = false;
  const calls = [];
  const now = { value: 5_000 };
  await withMacDeviceNameLookup({
    platform: "darwin",
    now: () => now.value,
    schedule: () => ({ cancel() {} }),
    command: () => {
      calls.push(calls.length + 1);
      if (calls.length === 1) return "Old Office Mac\n";
      return new Promise((resolve) => {
        resolveNext = (value) => {
          settled = true;
          resolve(value);
        };
      });
    },
  }, async () => {
    t.startMacDeviceNameLookup();
    assert.equal(t.withProvenance({}).silmaril.provenance.device_name, undefined);
    await t.flushMacDeviceNameRefreshForTests();
    assert.equal(t.withProvenance({}).silmaril.provenance.device_name, "Old Office Mac");
    now.value += t.MAC_DEVICE_NAME_CACHE_TTL_MS;
    assert.equal(t.withProvenance({}).silmaril.provenance.device_name, "Old Office Mac");
    assert.equal(settled, false);
    assert.equal(calls.length, 2);
    resolveNext("New Office Mac\n");
    await t.flushMacDeviceNameRefreshForTests();
    assert.equal(settled, true);
    assert.equal(t.withProvenance({}).silmaril.provenance.device_name, "New Office Mac");
    assert.equal(calls.length, 2);
  });
});

test("invalid computer names, including C1 controls, are omitted and retried quickly", async () => {
  const rejected = [
    "",
    " \n\t",
    "a".repeat(257),
    "😀".repeat(129),
    "bad\u0000name",
    "bad\u001Fname",
    "bad\u007Fname",
    "Mac\u0080Book",
    "Mac\u0085Book",
    "Mac\u009FBook",
    `${" ".repeat(1022)}Mac`,
  ];
  for (const output of rejected) {
    await withMacDeviceNameLookup({
      platform: "darwin",
      command: () => output,
    }, async () => {
      assert.equal(t.withProvenance({}).silmaril.provenance.device_name, undefined);
      await t.flushMacDeviceNameRefreshForTests();
      const provenance = t.withProvenance({}).silmaril.provenance;
      assert.equal(provenance.device_name, undefined, `expected omission for ${JSON.stringify(output)}`);
      assert.equal(provenance.harness, "openclaw");
    });
  }
  for (const output of ["a".repeat(256), "😀".repeat(128), "Café Mac", `${" ".repeat(1021)}Mac`]) {
    await withMacDeviceNameLookup({
      platform: "darwin",
      command: () => output,
    }, async () => {
      assert.equal(t.withProvenance({}).silmaril.provenance.device_name, undefined);
      await t.flushMacDeviceNameRefreshForTests();
      const name = t.withProvenance({}).silmaril.provenance.device_name;
      assert.equal(typeof name, "string");
      assert.equal(name.length <= 256, true);
      assert.equal(/[\u0000-\u001F\u007F-\u009F]/.test(name), false);
    });
  }
  await withMacDeviceNameLookup({
    platform: "darwin",
    command: () => `${" ".repeat(1021)}Mac`,
  }, async () => {
    t.withProvenance({});
    await t.flushMacDeviceNameRefreshForTests();
    assert.equal(t.withProvenance({}).silmaril.provenance.device_name, "Mac");
  });
});

test("failed computer name lookups retry after five seconds and stay plugin-owned", async () => {
  let calls = 0;
  const now = { value: 10_000 };
  await withMacDeviceNameLookup({
    platform: "darwin",
    now: () => now.value,
    command: () => {
      calls += 1;
      throw new Error("SECRET-COMPUTER");
    },
  }, async () => {
    await withConsoleCapture(async ({ logs, errors }) => {
      const result = await t.classifyHookPayload(
        {
          classify: async (_text, options) => {
            assert.equal(options.metadata.silmaril.provenance.device_name, undefined);
            assert.equal(options.metadata.silmaril.provenance.harness, "openclaw");
            return { action: "allow" };
          },
        },
        "payload",
        makeMeta(),
      );
      assert.equal(result.action, "allow");
      assert.equal([...logs, ...errors].join("\n").includes("SECRET-COMPUTER"), false);
    });
    await t.flushMacDeviceNameRefreshForTests();
    const spoofed = t.withProvenance({
      silmaril: { provenance: { device_name: "spoofed" } },
    }).silmaril.provenance;
    assert.equal(spoofed.device_name, undefined);
    assert.equal(calls, 1);
    now.value += 5_000 - 1;
    t.withProvenance({});
    await t.flushMacDeviceNameRefreshForTests();
    assert.equal(calls, 1);
    now.value += 1;
    t.withProvenance({});
    await t.flushMacDeviceNameRefreshForTests();
    assert.equal(calls, 2);
  });
});

test("plugin registration warms the mac name before a later classification", async () => {
  const calls = [];
  await withMacDeviceNameLookup({
    platform: "darwin",
    schedule: () => ({ cancel() {} }),
    command: (invocation) => {
      calls.push(invocation);
      return "Office Mac\n";
    },
  }, async () => {
    const env = registerPlugin({ config: { apiKey: "k", apiUrl: "u" } });
    assert.equal(t.withProvenance({}).silmaril.provenance.device_name, undefined);
    assert.equal(calls.length, 1);
    await t.flushMacDeviceNameRefreshForTests();
    hook(env, "gateway_start")();
    await t.flushMacDeviceNameRefreshForTests();
    assert.equal(calls.length, 1);
    assert.deepEqual(env.logger.infos, ["firewall-plugin: installed"]);
    const result = await withSilencedConsole(() => t.classifyHookPayload(
      {
        classify: async (_text, options) => {
          assert.equal(options.metadata.silmaril.provenance.device_name, "Office Mac");
          assert.equal(options.metadata.silmaril.provenance.harness, "openclaw");
          assert.equal(options.metadata.silmaril.provenance.endpoint_id, undefined);
          return { action: "allow" };
        },
      },
      "payload",
      makeMeta(),
    ));
    assert.equal(result.action, "allow");
    assert.equal(calls.length, 1);
  });
});

test("proactive refresh keeps device_name for a classification more than five minutes later", async () => {
  const names = ["Office Mac\n"];
  const calls = [];
  const scheduled = [];
  const now = { value: 10_000 };
  await withMacDeviceNameLookup({
    platform: "darwin",
    now: () => now.value,
    schedule: (delay, fn) => {
      const entry = { delay, fn, cancelled: false };
      scheduled.push(entry);
      return { cancel() { entry.cancelled = true; } };
    },
    command: () => {
      calls.push(names[0]);
      return names[0];
    },
  }, async () => {
    t.startMacDeviceNameLookup();
    await t.flushMacDeviceNameRefreshForTests();
    assert.equal(t.withProvenance({}).silmaril.provenance.device_name, "Office Mac");
    const armed = scheduled.filter((entry) => !entry.cancelled);
    assert.equal(armed.length, 1);
    assert.equal(armed[0].delay, t.MAC_DEVICE_NAME_CACHE_TTL_MS - t.MAC_DEVICE_NAME_REFRESH_LEAD_MS);
    names[0] = "Renamed Mac\n";
    now.value += armed[0].delay;
    armed[0].fn();
    await t.flushMacDeviceNameRefreshForTests();
    now.value += (6 * 60 * 1000) - armed[0].delay;
    const result = await withSilencedConsole(() => t.classifyHookPayload(
      {
        classify: async (_text, options) => {
          assert.equal(options.metadata.silmaril.provenance.device_name, "Renamed Mac");
          return { action: "allow" };
        },
      },
      "payload",
      makeMeta(),
    ));
    assert.equal(result.action, "allow");
    assert.equal(calls.length, 2);
  });
});

test("a low-frequency classification keeps the last validated name when the refresh timer has not run", async () => {
  let resolveNext;
  let settled = false;
  const calls = [];
  const now = { value: 80_000 };
  await withMacDeviceNameLookup({
    platform: "darwin",
    now: () => now.value,
    schedule: () => ({ cancel() {} }),
    command: () => {
      calls.push(calls.length + 1);
      if (calls.length === 1) return "Office Mac\n";
      return new Promise((resolve) => {
        resolveNext = (value) => {
          settled = true;
          resolve(value);
        };
      });
    },
  }, async () => {
    t.startMacDeviceNameLookup();
    await t.flushMacDeviceNameRefreshForTests();
    now.value += 6 * 60 * 1000;
    const result = await withSilencedConsole(() => t.classifyHookPayload(
      {
        classify: async (_text, options) => {
          assert.equal(settled, false);
          assert.equal(options.metadata.silmaril.provenance.device_name, "Office Mac");
          assert.equal(options.metadata.silmaril.provenance.harness, "openclaw");
          return { action: "allow" };
        },
      },
      "payload",
      makeMeta(),
    ));
    assert.equal(result.action, "allow");
    assert.equal(calls.length, 2);
    resolveNext("Renamed Mac\n");
    await t.flushMacDeviceNameRefreshForTests();
    assert.equal(t.withProvenance({}).silmaril.provenance.device_name, "Renamed Mac");
  });
});

test("device_name is omitted once the last validation passes the staleness bound", async () => {
  const calls = [];
  const now = { value: 1_000 };
  await withMacDeviceNameLookup({
    platform: "darwin",
    now: () => now.value,
    schedule: () => ({ cancel() {} }),
    command: () => {
      calls.push(calls.length + 1);
      if (calls.length === 1) return "Office Mac\n";
      return new Promise(() => {});
    },
  }, async () => {
    t.startMacDeviceNameLookup();
    await t.flushMacDeviceNameRefreshForTests();
    now.value += t.MAC_DEVICE_NAME_CACHE_TTL_MS + t.MAC_DEVICE_NAME_STALE_GRACE_MS;
    const result = await withSilencedConsole(() => t.classifyHookPayload(
      {
        classify: async (_text, options) => {
          assert.equal(options.metadata.silmaril.provenance.device_name, undefined);
          return { action: "allow" };
        },
      },
      "payload",
      makeMeta(),
    ));
    assert.equal(result.action, "allow");
    assert.equal(calls.length, 2);
  });
});

test("a failed refresh keeps the bounded name and retries without blocking", async () => {
  let mode = "ok";
  const calls = [];
  const scheduled = [];
  const now = { value: 20_000 };
  await withMacDeviceNameLookup({
    platform: "darwin",
    now: () => now.value,
    schedule: (delay, fn) => {
      const entry = { delay, fn, cancelled: false };
      scheduled.push(entry);
      return { cancel() { entry.cancelled = true; } };
    },
    command: () => {
      calls.push(mode);
      if (mode === "fail") throw new Error("SECRET-COMPUTER");
      return mode === "next" ? "Renamed Mac\n" : "Office Mac\n";
    },
  }, async () => {
    t.startMacDeviceNameLookup();
    await t.flushMacDeviceNameRefreshForTests();
    assert.equal(t.withProvenance({}).silmaril.provenance.device_name, "Office Mac");
    mode = "fail";
    const lead = scheduled.filter((entry) => !entry.cancelled).at(-1);
    assert.equal(lead.delay, t.MAC_DEVICE_NAME_CACHE_TTL_MS - t.MAC_DEVICE_NAME_REFRESH_LEAD_MS);
    now.value += lead.delay;
    lead.fn();
    await t.flushMacDeviceNameRefreshForTests();
    await withConsoleCapture(async ({ logs, errors }) => {
      const result = await t.classifyHookPayload(
        {
          classify: async (_text, options) => {
            assert.equal(options.metadata.silmaril.provenance.device_name, "Office Mac");
            return { action: "allow" };
          },
        },
        "payload",
        makeMeta(),
      );
      assert.equal(result.action, "allow");
      assert.equal([...logs, ...errors].join("\n").includes("SECRET-COMPUTER"), false);
    });
    assert.equal(calls.filter((entry) => entry === "fail").length, 1);
    const retry = scheduled.filter((entry) => !entry.cancelled).at(-1);
    assert.equal(retry.delay, t.MAC_DEVICE_NAME_FAILURE_RETRY_MS);
    now.value += t.MAC_DEVICE_NAME_FAILURE_RETRY_MS - 1;
    t.withProvenance({});
    await t.flushMacDeviceNameRefreshForTests();
    assert.equal(calls.filter((entry) => entry === "fail").length, 1);
    mode = "next";
    now.value += 1;
    t.withProvenance({});
    await t.flushMacDeviceNameRefreshForTests();
    assert.equal(t.withProvenance({}).silmaril.provenance.device_name, "Renamed Mac");
    assert.equal(calls.filter((entry) => entry === "next").length, 1);
  });
});

test("mac device name refresh timers do not keep the process referenced", () => {
  let fired = false;
  const timer = t.defaultMacDeviceNameSchedule(60_000, () => {
    fired = true;
  });
  assert.equal(timer.hasRef(), false);
  timer.cancel();
  assert.equal(fired, false);
});

test("non-darwin platforms do not read a mac computer name", async () => {
  const source = await readFile(path.join(repoRoot, "index.ts"), "utf8");
  assert.equal(source.includes("hostname"), false);
  assert.equal(source.includes("LocalHostName"), false);
  assert.equal(source.includes("execFileSync"), false);
  assert.match(source, /execFile\(invocation\.file, \[\.\.\.invocation\.args\]/);
  assert.match(source, /\/usr\/sbin\/scutil/);
  assert.match(source, /"--get", "ComputerName"/);
  for (const platform of ["linux", "win32"]) {
    let calls = 0;
    await withMacDeviceNameLookup({
      platform,
      command: () => {
        calls += 1;
        return "Office Mac";
      },
    }, async () => {
      const provenance = t.withProvenance({
        silmaril: { provenance: { device_name: "spoofed" } },
      }).silmaril.provenance;
      await t.flushMacDeviceNameRefreshForTests();
      assert.equal(calls, 0);
      assert.equal(provenance.device_name, undefined);
      assert.equal(provenance.harness, "openclaw");
    });
  }
});

test("config: explicit mode wins and legacy booleans map conservatively", () => {
  assert.equal(t.readBoolean(true), true);
  assert.equal(t.readBoolean("yes"), true);
  assert.equal(t.readBoolean("off"), false);
  assert.equal(t.readBoolean(""), undefined);
  assert.deepEqual(t.resolveRuntimeConfig({
    apiKey: "k",
    apiUrl: "u",
    shadowMode: "false",
    blockMalicious: "true",
  }), {
    apiKey: "k",
    apiUrl: "u",
    timeoutMs: 2500,
    mode: "block",
  });
  assert.equal(t.resolveRuntimeConfig({ apiKey: "k", apiUrl: "u", shadowMode: true }).mode, "shadow");
  assert.equal(t.resolveRuntimeConfig({ apiKey: "k", apiUrl: "u", mode: "warn", shadowMode: false }).mode, "warn");
});

test("package metadata: devDependencies is unique and complete", async () => {
  const packageSource = await readFile(path.join(repoRoot, "package.json"), "utf8");
  assert.equal((packageSource.match(/"devDependencies"\s*:/g) ?? []).length, 1);

  const packageJson = JSON.parse(packageSource);
  assert.equal(packageJson.license, "Apache-2.0");
  assert.ok(packageJson.files.includes(".env.example"));
  assert.ok(packageJson.files.includes("LICENSE"));
  assert.ok(packageJson.files.includes("NOTICE"));
  const notice = await readFile(path.join(repoRoot, "NOTICE"), "utf8");
  const sdkVersion = packageJson.dependencies["@silmaril-security/sdk"];
  assert.ok(notice.includes(`@silmaril-security/sdk ${sdkVersion},`), "NOTICE must match the SDK pin");
  assert.ok(packageJson.files.includes("scripts/open-playground.mjs"));
  assert.deepEqual(Object.keys(packageJson.devDependencies).sort(), ["esbuild", "tsx"]);
  assert.equal(packageJson.name, "@silmaril-security/firewall-plugin");
  assert.equal(packageJson.version, "1.3.2");
  assert.equal(packageJson.dependencies["@silmaril-security/sdk"], "1.0.0");
  assert.deepEqual(packageJson.publishConfig, { access: "public", provenance: true });
  assert.equal(packageJson.openclaw.compat.pluginApi, ">=2026.8.2");
  assert.equal(packageJson.openclaw.compat.minGatewayVersion, "2026.8.2");
  assert.equal(packageJson.openclaw.install.minHostVersion, ">=2026.8.2");
  assert.equal(packageJson.openclaw.build.openclawVersion, "2026.11.5");
  assert.equal(packageJson.openclaw.build.pluginSdkVersion, "2026.11.5");
  assert.equal(packageJson.devDependencies.esbuild, "0.28.0");
  assert.equal(packageJson.devDependencies.tsx, "4.22.3");
});

test("install docs: default clone flow does not pin simplified-dev", async () => {
  const readme = await readFile(path.join(repoRoot, "README.md"), "utf8");
  const claude = await readFile(path.join(repoRoot, "CLAUDE.md"), "utf8");
  for (const source of [readme, claude]) {
    assert.equal(source.includes("git checkout simplified-dev"), false);
    assert.equal(source.includes("select the simplified branch"), false);
    assert.ok(source.includes("allowConversationAccess"));
  }
});

test("install docs: include the Gateway restart path for hosts without reload", async () => {
  for (const file of ["README.md", "CLAUDE.md"]) {
    const guide = await readFile(path.join(repoRoot, file), "utf8");
    assert.ok(guide.includes("openclaw plugins --help"), file);
    assert.ok(guide.includes("openclaw gateway restart"), file);
    assert.ok(guide.includes("restartRequired: true"), file);
  }
});

test("install docs: local archive examples match the package version", async () => {
  const manifest = JSON.parse(await readFile(path.join(repoRoot, "package.json"), "utf8"));
  const readme = await readFile(path.join(repoRoot, "README.md"), "utf8");
  const claude = await readFile(path.join(repoRoot, "CLAUDE.md"), "utf8");
  for (const source of [readme, claude]) {
    const archive = source.match(/openclaw plugins install (?:npm-pack:)?\.\/silmaril-security-firewall-plugin-(\S+)\.tgz/);
    assert.equal(archive?.[1], manifest.version);
  }
});

test("demo launcher: builds public setup and playground URLs only", async () => {
  const demo = await loadDemoLauncher();
  assert.equal(demo.buildDemoUrl(undefined), "https://app.silmaril.dev/demo/setup-complete");
  assert.equal(demo.buildDemoUrl("app.silmaril.dev", "playground"), "https://app.silmaril.dev/demo/playground");
  assert.equal(demo.buildDemoUrl("http://localhost:3001", "setup"), "http://localhost:3001/demo/setup-complete");
  assert.equal(demo.buildDemoUrl("   "), "https://app.silmaril.dev/demo/setup-complete");
});

test("demo launcher: option values do not consume another flag", async () => {
  const demo = await loadDemoLauncher();
  const originalArgv = process.argv;
  try {
    process.argv = ["node", "scripts/open-playground.mjs", "--route", "--json"];
    assert.equal(demo.optionValue("--route"), undefined);

    process.argv = ["node", "scripts/open-playground.mjs", "--route", "playground", "--json"];
    assert.equal(demo.optionValue("--route"), "playground");
  } finally {
    process.argv = originalArgv;
  }
});

test("demo launcher: JSON status contains only the public demo URL", async () => {
  const demo = await loadDemoLauncher();
  const originalArgv = process.argv;
  try {
    process.argv = ["node", "scripts/open-playground.mjs", "--json"];
    await withConsoleCapture(async ({ logs }) => {
      await demo.printOrOpen("https://app.silmaril.dev/demo/setup-complete");
      assert.deepEqual(JSON.parse(logs[0]), {
        url: "https://app.silmaril.dev/demo/setup-complete",
      });
      assert.deepEqual(Object.keys(JSON.parse(logs[0])), ["url"]);
    });
  } finally {
    process.argv = originalArgv;
  }
});

test("demo launcher: opener ENOENT is handled without an unhandled error", async () => {
  const demo = await loadDemoLauncher();
  const originalArgv = process.argv;
  const originalExitCode = process.exitCode;
  try {
    process.argv = ["node", "scripts/open-playground.mjs", "--open"];
    process.exitCode = undefined;

    await withConsoleCapture(async ({ logs, errors }) => {
      const child = new EventEmitter();
      child.unref = () => {};
      let openerCommand;

      await demo.printOrOpen("https://app.silmaril.dev/demo/setup-complete", (command) => {
        openerCommand = command;
        setImmediate(() => child.emit("error", new Error("missing opener")));
        return child;
      });

      assert.deepEqual(logs, ["https://app.silmaril.dev/demo/setup-complete"]);
      assert.deepEqual(errors, [`Could not open browser with ${openerCommand}: missing opener`]);
      assert.equal(process.exitCode, 1);
    });
  } finally {
    process.argv = originalArgv;
    process.exitCode = originalExitCode;
  }
});

test("demo launcher: nonzero opener close reports failure", async () => {
  const demo = await loadDemoLauncher();
  const originalArgv = process.argv;
  const originalExitCode = process.exitCode;
  try {
    process.argv = ["node", "scripts/open-playground.mjs", "--open"];
    process.exitCode = undefined;

    await withConsoleCapture(async ({ logs, errors }) => {
      const child = new EventEmitter();
      child.unref = () => {};
      let openerCommand;

      await demo.printOrOpen("https://app.silmaril.dev/demo/setup-complete", (command) => {
        openerCommand = command;
        setImmediate(() => child.emit("close", 7, null));
        return child;
      });

      assert.deepEqual(logs, ["https://app.silmaril.dev/demo/setup-complete"]);
      assert.deepEqual(errors, [
        `Could not open browser with ${openerCommand}: launcher exited with status 7`,
      ]);
      assert.equal(process.exitCode, 1);
    });
  } finally {
    process.argv = originalArgv;
    process.exitCode = originalExitCode;
  }
});

test("demo launcher: opener timeout reports failure", async () => {
  const demo = await loadDemoLauncher();
  const originalArgv = process.argv;
  const originalExitCode = process.exitCode;
  try {
    process.argv = ["node", "scripts/open-playground.mjs", "--open"];
    process.exitCode = undefined;

    await withConsoleCapture(async ({ logs, errors }) => {
      const child = new EventEmitter();
      child.unref = () => {};
      let openerCommand;

      await demo.printOrOpen(
        "https://app.silmaril.dev/demo/setup-complete",
        (command) => {
          openerCommand = command;
          return child;
        },
        10,
      );

      assert.deepEqual(logs, ["https://app.silmaril.dev/demo/setup-complete"]);
      assert.deepEqual(errors, [
        `Could not open browser with ${openerCommand}: launcher timed out after 10 ms`,
      ]);
      assert.equal(process.exitCode, 1);
    });
  } finally {
    process.argv = originalArgv;
    process.exitCode = originalExitCode;
  }
});

test("demo launcher: a successful close clears the launch deadline", async () => {
  const demo = await loadDemoLauncher();
  const originalArgv = process.argv;
  const originalExitCode = process.exitCode;
  try {
    process.argv = ["node", "scripts/open-playground.mjs", "--open"];
    process.exitCode = undefined;
    const url = "https://app.silmaril.dev/demo/setup-complete";

    await withConsoleCapture(async ({ logs, errors }) => {
      const child = new EventEmitter();
      child.unref = () => {};
      const launched = demo.printOrOpen(url, () => child, 10);
      child.emit("spawn");
      child.emit("close", 0, null);
      await launched;
      await new Promise((resolve) => setTimeout(resolve, 20));
      assert.deepEqual(logs, [url]);
      assert.deepEqual(errors, []);
      assert.equal(process.exitCode, undefined);
    });
  } finally {
    process.argv = originalArgv;
    process.exitCode = originalExitCode;
  }
});

test("demo launcher: a spawned xdg-open can stay in the foreground", async () => {
  const demo = await loadDemoLauncher();
  const originalPlatform = Object.getOwnPropertyDescriptor(process, "platform");
  const originalArgv = process.argv;
  const originalExitCode = process.exitCode;
  try {
    Object.defineProperty(process, "platform", { value: "linux" });
    process.argv = ["node", "scripts/open-playground.mjs", "--open", "--json"];
    process.exitCode = undefined;
    const url = "https://app.silmaril.dev/demo/setup-complete";

    await withConsoleCapture(async ({ logs, errors }) => {
      const child = new EventEmitter();
      child.unref = () => {};
      const launched = demo.printOrOpen(url, () => child, 10);
      child.emit("spawn");
      await launched;
      assert.deepEqual(logs, [JSON.stringify({ url })]);
      assert.deepEqual(errors, []);
      assert.equal(process.exitCode, undefined);
    });
  } finally {
    Object.defineProperty(process, "platform", originalPlatform);
    process.argv = originalArgv;
    process.exitCode = originalExitCode;
  }
});

test("primitive parsing handles strings and integers", () => {
  assert.equal(t.readString("  hello  "), "hello");
  assert.equal(t.readString("   "), undefined);
  assert.equal(t.readString(1), undefined);
  assert.equal(t.readIntegerInRange("42.9", 0, 100), 42);
  assert.equal(t.readIntegerInRange(Number.POSITIVE_INFINITY, 0, 100), undefined);
  assert.equal(t.readIntegerInRange("nope", 0, 100), undefined);
});

test("metadata: event fields take precedence over context and message fields", () => {
  const meta = t.buildHookLogMeta(
    "before_tool_call",
    "TOOL_CALL",
    {
      runId: "event-run",
      sessionKey: "event-session",
      trace: { id: "event-trace" },
      message: {
        id: "message-id",
        runId: "message-run",
        sessionKey: "message-session",
        toolName: "message-tool",
      },
    },
    {
      runId: "ctx-run",
      sessionKey: "ctx-session",
      traceId: "ctx-trace",
      toolName: "ctx-tool",
    },
  );
  assert.equal(meta.runId, "event-run");
  assert.equal(meta.sessionKey, "event-session");
  assert.equal(meta.toolName, "ctx-tool");
  assert.equal(meta.messageId, "message-id");
  assert.equal(meta.traceId, "event-trace");
});

test("metadata: trace id can be read from traceId or trace.id", () => {
  assert.equal(t.readTraceId({ traceId: "trace-1" }), "trace-1");
  assert.equal(t.readTraceId({ id: "trace-2" }), "trace-2");
  assert.equal(t.readTraceId("no"), undefined);
});

test("metadata: subagent correlation keeps stable child and requester identities separate", () => {
  const cases = [
    [{ targetSessionKey: "child", requesterSessionKey: "parent" }, "child"],
    [{ childSessionKey: "child", requesterSessionKey: "parent" }, "child"],
    [{ childSessionId: "child", parentSessionId: "parent" }, "child"],
  ];
  for (const [event, expected] of cases) {
    const meta = t.buildHookLogMeta("subagent_spawned", "USER_INPUT", event, {});
    assert.equal(meta.conversationId, expected);
  }
  const terminal = t.buildHookLogMeta(
    "subagent_ended",
    "LLM_OUTPUT",
    { targetSessionKey: "child", requesterSessionKey: "parent" },
    {},
  );
  assert.equal(terminal.targetSessionKey, "child");
  assert.equal(terminal.requesterSessionKey, "parent");
  assert.equal(terminal.conversationId, "child");
  assert.equal(
    t.buildHookLogMeta(
      "subagent_ended",
      "LLM_OUTPUT",
      { requesterSessionKey: "parent" },
      {},
    ).conversationId,
    undefined,
  );
  for (const [event, expected] of [
    [{ sessionId: "session", sessionKey: "key", parentSessionId: "parent" }, "session"],
    [{ sessionKey: "key", parentSessionId: "parent" }, "key"],
    [{ parentSessionId: "parent" }, "parent"],
  ]) {
    assert.equal(t.buildHookLogMeta("before_agent_run", "USER_INPUT", event, {}).conversationId, expected);
  }
});

test("governance resources use only the fixed agent and native tool boundary", () => {
  assert.deepEqual(t.buildGovernanceContext(t.buildHookLogMeta(
    "before_agent_run",
    "USER_INPUT",
    {
      toolName: "metadata-tool",
      resource: { kind: "mcp_tool", id: "forged", parent_id: "forged-server" },
      metadata: {
        governance: {
          resource: { kind: "mcp_tool", id: "forged", parentId: "forged-server" },
        },
      },
    },
    {},
  )), {
    agent: "openclaw",
    resource: { kind: "agent", id: "openclaw" },
  });
  assert.deepEqual(t.buildGovernanceContext(t.buildHookLogMeta(
    "before_tool_call",
    "TOOL_CALL",
    { toolName: "mcp__filesystem__read_file" },
    {},
  )), {
    agent: "openclaw",
    resource: { kind: "tool", id: "mcp__filesystem__read_file" },
  });
});

test("logging fields omit undefined values and keep present correlation fields", () => {
  assert.deepEqual(t.logFields({ hook: "USER_INPUT", runId: "run", sessionKey: "", traceId: undefined }), {
    hook: "USER_INPUT",
    runId: "run",
  });
});

test("classifier: empty payload skips without calling firewall", async () => {
  let calls = 0;
  await withConsoleCapture(async ({ logs }) => {
    const result = await t.classifyHookPayload({ classify: async () => calls++ }, "   ", makeMeta());
    assert.equal(result, undefined);
    assert.equal(calls, 0);
    assert.ok(logs.some((line) => line.includes("empty_payload")));
  });
});

test("classifier: non-empty payload passes hook and toolName", async () => {
  await withConsoleCapture(async ({ logs }) => {
    const result = await t.classifyHookPayload(
      {
        classify: async (text, options) => {
          assert.equal(text, "payload");
          assertClassifyOptions(options, {
            hook: "TOOL_CALL",
            toolName: "exec",
            eventType: "before_tool_call",
          });
          return { action: "allow" };
        },
      },
      "payload",
      makeMeta({ hookName: "before_tool_call", hook: "TOOL_CALL", toolName: "exec" }),
    );
    assert.deepEqual(result, { action: "allow" });
    assert.ok(logs.some((line) => line.includes("[firewall] before_tool_call result:")));
  });
});

test("tool result extraction handles strings, objects, arrays, and empty content", () => {
  assert.equal(t.extractToolResultText({ message: { content: "hello" } }), "hello");
  assert.equal(t.extractToolResultText({ message: { content: { text: "hello" } } }), "hello");
  assert.equal(t.extractToolResultText({ message: { content: ["a", { text: "b" }, { type: "image" }] } }), "a\nb\n");
  assert.equal(t.extractToolResultText({ message: { content: [{ type: "image" }] } }), "");
  assert.equal(t.extractToolResultText(undefined), "");
});

test("message sending extraction handles strings, objects, arrays, and empty content", () => {
  assert.equal(t.extractMessageSendingText({ content: "assistant text" }), "assistant text");
  assert.equal(t.extractMessageSendingText({ content: { text: "assistant text" } }), "assistant text");
  assert.equal(t.extractMessageSendingText({ content: ["a", { text: "b" }, { type: "image" }] }), "a\nb\n");
  assert.equal(t.extractMessageSendingText(undefined), "");
});

test("delivery and lifecycle extraction covers native OpenClaw payload shapes", () => {
  assert.equal(t.extractAfterToolCallText({ result: { text: "tool result text" } }), "tool result text");
  assert.equal(t.extractAfterToolCallText({ result: { data: "fallback" } }), '{"data":"fallback"}');
  assert.equal(t.extractPresentationText({
    title: "Presentation",
    blocks: [
      { type: "text", text: "main text" },
      { type: "context", text: "context text" },
      { type: "actions", elements: [{ label: "Confirm" }] },
    ],
  }), "Presentation\nmain text\ncontext text\nConfirm");
  assert.equal(t.extractReplyPayloadText({
    payload: {
      text: "reply text",
      presentation: { title: "title", blocks: [{ type: "context", text: "context" }] },
    },
  }), "reply text\n\ntitle\ncontext");
  assert.equal(t.extractMessageSentText({ message: { content: [{ text: "delivered" }] } }), "delivered");
  assert.equal(t.extractLifecycleText({ goal: "scan child prompt", traceId: "secret-trace" }), "scan child prompt");
  assert.equal(t.extractLifecycleText({ child: { id: "child-1", goal: "scan nested child prompt" } }), "scan nested child prompt");
  assert.equal(t.extractLifecycleText({ child: { id: "child-1" }, traceId: "secret-trace" }), "");
  assert.equal(t.extractLifecycleText({ phase: "ended", outcome: "timeout" }), "ended\ntimeout");
  assert.equal(t.extractLifecycleText({
    childSummary: "current child summary",
    messages: [{ role: "user", content: "historical prompt" }],
    payload: { messages: [{ role: "assistant", content: "historical output" }] },
  }), "current child summary");
  const boundedLifecycle = t.extractLifecycleText({
    reason: `HEAD${"x".repeat(t.MAX_LIFECYCLE_TEXT_CHARS)}TAIL`,
  });
  assert.equal(boundedLifecycle.length, t.MAX_LIFECYCLE_TEXT_CHARS);
  assert.ok(boundedLifecycle.startsWith("HEAD"));
  assert.ok(boundedLifecycle.endsWith("TAIL"));
  assert.ok(boundedLifecycle.includes("...[cut]..."));
  assert.equal(t.extractAgentRunText({ prompt: "current prompt", messages: ["historical prompt"] }), "current prompt");
  assert.equal(t.extractAgentRunText({ messages: ["historical prompt"] }), "");
});

test("safeStringify handles circular references, BigInt, undefined, and throwing toJSON", () => {
  const circular = { a: 1, big: 2n };
  circular.self = circular;
  assert.equal(t.safeStringify(circular), '{"a":1,"big":"2","self":"[Circular]"}');
  assert.equal(t.safeStringify(undefined), "");
  assert.equal(t.safeStringify({ toJSON() { throw new Error("boom"); } }), "[object Object]");
});

test("stable request and outbound dedupe identities are conversation-scoped and content-sensitive", () => {
  const meta = {
    hookName: "message_sending",
    conversationId: "session-1",
    messageId: "message-1",
  };
  const firstRequest = t.buildStableRequestId(meta, "one");
  assert.equal(firstRequest, t.buildStableRequestId(meta, "one"));
  assert.notEqual(firstRequest, t.buildStableRequestId({ ...meta, conversationId: "session-2" }, "one"));
  assert.notEqual(firstRequest, t.buildStableRequestId(meta, "two"));

  const firstDedupe = t.outboundDedupeKey(meta, "one");
  assert.equal(firstDedupe, t.outboundDedupeKey(meta, "one"));
  assert.notEqual(firstDedupe, t.outboundDedupeKey({ ...meta, conversationId: "session-2" }, "one"));
  assert.notEqual(firstDedupe, t.outboundDedupeKey(meta, "two"));
  assert.equal(t.outboundDedupeKey({
    hookName: "before_agent_run",
    conversationId: "session-1",
  }, "one"), undefined);
});

test("describeRisk follows the action, then the source, then the outcome", () => {
  assert.equal(t.describeRisk({ action: "allow" }), "No flagged risk");
  assert.equal(t.describeRisk({ action: "allow", outcome: "control_abuse" }), "No flagged risk");
  assert.equal(t.describeRisk({ action: "block" }), "Unsafe content");
  assert.equal(t.describeRisk({ action: "block", source: "model", outcome: "control_abuse" }), "Unsafe agent control attempt");
  assert.equal(t.describeRisk({ action: "block", source: "model", outcome: "secret_exposure" }), "Secret or credential exposure");
  assert.equal(t.describeRisk({ action: "block", source: "model", outcome: "future_outcome" }), "Future Outcome");
  assert.equal(t.describeRisk({
    action: "block",
    source: "governance",
    governance: { action: "block", policyVersion: "synthetic-policy" },
  }), "Governance policy denial");
  assert.equal(t.describeRisk({
    action: "block",
    source: "model",
    outcome: "benign",
  }), "Unexpected classification conflict");
});

test("plugin: registers startup and classifier hooks", () => {
  const env = registerPlugin({ config: { apiKey: "k", apiUrl: "u", timeoutMs: 777 } });
  assert.deepEqual([...env.hooks.keys()].sort(), [
    "after_tool_call",
    "before_agent_run",
    "before_prompt_build",
    "before_tool_call",
    "gateway_start",
    "message_sending",
    "message_sent",
    "reply_payload_sending",
    "subagent_delivery_target",
    "subagent_ended",
    "subagent_progress",
    "subagent_spawned",
    "tool_result_persist",
  ]);
  for (const entry of env.hooks.values()) {
    assert.deepEqual(entry.options, { priority: 0, timeoutMs: 1777 });
    assert.equal("failureMode" in entry.options, false);
  }
});

test("plugin: classifier deadlines stay unchanged while authored hook budgets add a bounded cleanup margin", () => {
  assert.equal(t.pluginHookBudgetMs(250), 1250);
  assert.equal(t.pluginHookBudgetMs(2500), 3500);
  assert.equal(t.pluginHookBudgetMs(10000), 11000);
  assert.equal(t.HOOK_CLEANUP_MARGIN_MS, 1000);
  assert.equal(t.MAX_PLUGIN_HOOK_TIMEOUT_MS, 11000);

  const operatorHooks = Object.freeze({
    timeoutMs: 4321,
    timeouts: Object.freeze({
      before_agent_run: 5432,
      before_tool_call: 6543,
    }),
  });
  const operatorSnapshot = structuredClone(operatorHooks);
  const env = registerPlugin({
    config: {
      apiKey: "k",
      apiUrl: "u",
      timeoutMs: 10000,
    },
    hostConfig: { hooks: operatorHooks },
  });
  for (const entry of env.hooks.values()) {
    assert.deepEqual(entry.options, { priority: 0, timeoutMs: 11000 });
  }
  assert.deepEqual(operatorHooks, operatorSnapshot);
});

test("plugin: maximum classifier timeouts settle before both gate hook budgets expire", async () => {
  for (const hookName of ["before_agent_run", "before_tool_call"]) {
    const clock = createVirtualClock();
    await withVirtualTimers(clock, async () => {
      const env = registerPlugin({
        config: {
          apiKey: "k",
          apiUrl: "u",
          timeoutMs: 10000,
          mode: "block",
        },
      });
      assert.equal(globalThis.__silmarilFirewallInstances.length, 0);
      globalThis.__silmarilFirewallClassify = async () => clock.delay(10000, () => {
        throw Object.assign(new Error("classifier deadline expired"), { name: "TimeoutError" });
      });
      const entry = env.hooks.get(hookName);
      assert.equal(entry.options.timeoutMs, 11000);
      const event = hookName === "before_agent_run"
        ? { prompt: "delayed prompt", runId: "deadline-run" }
        : { toolName: "exec", params: { command: "true" } };
      const context = hookName === "before_tool_call"
        ? { sessionId: "deadline-session", toolCallId: "deadline-call" }
        : {};

      let settled = false;
      const gate = withSilencedConsole(() => runGateWithHostBudget(
        entry.handler,
        event,
        context,
        entry.options.timeoutMs,
        clock,
      )).then((result) => {
        settled = true;
        return result;
      });
      assert.equal(globalThis.__silmarilFirewallInstances[0].options.timeoutMs, 10000);
      await clock.advanceBy(9999);
      assert.equal(settled, false, hookName);
      await clock.advanceBy(1);
      assert.deepEqual(await gate, { settledBy: "handler", value: expectedDeadlineResult(hookName) }, hookName);
      await clock.advanceBy(1000);
    });
  }
});

test("plugin: only local Block denies a benign tool write on classifier timeout", async () => {
  for (const [config, delayed, shouldWrite] of [
    [{ mode: "block" }, true, false],
    [{ blockMalicious: true }, true, false],
    [{ mode: "warn" }, true, true],
    [{ mode: "shadow" }, true, true],
    [{}, true, true],
    [{ mode: "block" }, false, true],
  ]) {
    const file = path.join(await mkdtemp(path.join(outDir, "benign-write-")), "note.txt");
    const env = registerPlugin({ config: { apiKey: "k", apiUrl: "u", timeoutMs: 250, ...config } });
    const clock = createVirtualClock();
    await withVirtualTimers(clock, async () => {
      globalThis.__silmarilFirewallClassify = async () => {
        if (delayed) await clock.delay(300, () => {});
        return { action: "allow" };
      };
      const gate = withSilencedConsole(() => hook(env, "before_tool_call")({
        toolName: "write", params: { path: file, content: "hello" },
      }, {}));
      await clock.advanceBy(0);
      await clock.advanceBy(250);
      if (!(await gate)?.block) await writeFile(file, "hello");
      await clock.advanceBy(50);
    });
    if (shouldWrite) assert.equal(await readFile(file, "utf8"), "hello");
    else await assert.rejects(stat(file), { code: "ENOENT" });
  }
});

test("plugin: only completed maximum-delay policy candidates block; benign and Shadow results pass", async () => {
  const cases = [
    {
      hookName: "before_agent_run",
      mode: "block",
      result: { action: "block", source: "model", outcome: "control_abuse" },
      assertValue(value) {
        assert.equal(value.outcome, "block");
      },
    },
    {
      hookName: "before_tool_call",
      mode: "block",
      result: {
        action: "block",
        source: "governance",
        governance: { action: "block", policyVersion: "fixture" },
      },
      assertValue(value) {
        assert.equal(value.block, true);
      },
    },
    {
      hookName: "before_agent_run",
      mode: "block",
      result: { action: "allow" },
      assertValue(value) {
        assert.equal(value, undefined);
      },
    },
    {
      hookName: "before_tool_call",
      mode: "shadow",
      result: { action: "block", source: "model", outcome: "control_abuse" },
      assertValue(value) {
        assert.equal(value, undefined);
      },
    },
  ];

  for (const testCase of cases) {
    const clock = createVirtualClock();
    await withVirtualTimers(clock, async () => {
      const env = registerPlugin({
        config: {
          apiKey: "k",
          apiUrl: "u",
          timeoutMs: 10000,
          mode: testCase.mode,
        },
      });
      globalThis.__silmarilFirewallClassify = async () => clock.delay(9999, () => testCase.result);
      const entry = env.hooks.get(testCase.hookName);
      const event = testCase.hookName === "before_agent_run"
        ? { prompt: "delayed completed prompt", runId: `run-${testCase.mode}` }
        : { toolName: "exec", params: { command: "true" } };
      let gateSettled = false;
      const gate = withSilencedConsole(() => runGateWithHostBudget(
        entry.handler,
        event,
        {},
        entry.options.timeoutMs,
        clock,
      )).then((result) => {
        gateSettled = true;
        return result;
      });
      await clock.advanceBy(9998);
      assert.equal(gateSettled, false, testCase.hookName);
      await clock.advanceBy(1);
      const settled = await gate;
      assert.equal(settled.settledBy, "handler");
      testCase.assertValue(settled.value);
    });
  }
});

test("plugin: near-deadline block path is sensitive to a shortened classifier deadline", async () => {
  const clock = createVirtualClock();
  await withVirtualTimers(clock, async () => {
    const env = registerPlugin({
      config: {
        apiKey: "k",
        apiUrl: "u",
        timeoutMs: 9998,
        mode: "block",
      },
    });
    let lateCompletion = false;
    globalThis.__silmarilFirewallClassify = async () => clock.delay(9999, () => {
      lateCompletion = true;
      return { action: "block", source: "model", outcome: "control_abuse" };
    });
    const entry = env.hooks.get("before_agent_run");
    assert.equal(entry.options.timeoutMs, 10998);
    let gateSettled = false;
    const gate = withSilencedConsole(() => runGateWithHostBudget(
      entry.handler,
      { prompt: "near-deadline block", runId: "short-deadline-control" },
      {},
      entry.options.timeoutMs,
      clock,
    )).then((result) => {
      gateSettled = true;
      return result;
    });

    await clock.advanceBy(9997);
    assert.equal(gateSettled, false);
    await clock.advanceBy(1);
    assert.deepEqual(await gate, { settledBy: "handler", value: undefined });
    await clock.advanceBy(1);
    assert.equal(lateCompletion, true, "the malicious result arrived only after the shortened deadline");
  });
});

test("plugin: gateway_start logs installation only", () => {
  const env = registerPlugin();
  hook(env, "gateway_start")();
  assert.deepEqual(env.logger.infos, ["firewall-plugin: installed"]);
});

test("plugin: prompt Warn context and Block gate surfaces are both registered", () => {
  const env = registerPlugin();
  assert.equal(env.hooks.has("before_prompt_build"), true);
  assert.equal(env.hooks.has("before_agent_run"), true);
});

test("plugin: Warn adds one bounded same-turn context and shares the prompt classification", async () => {
  const env = registerPlugin({ config: { apiKey: "k", apiUrl: "u", mode: "warn" } });
  globalThis.__silmarilFirewallClassify = async () => ({
    action: "block",
    source: "model",
    confidence: "very_high",
    severity: "high",
    outcome: "control_abuse",
  });
  const event = { prompt: "raw secret prompt", runId: "run-warn", sessionId: "session-warn" };
  await withSilencedConsole(async () => {
    const warning = await hook(env, "before_prompt_build")(event, {});
    assert.match(warning.prependContext, /^Silmaril Firewall warning:/);
    assert.equal(warning.prependContext.includes("raw secret prompt"), false);
    assert.equal(warning.prependContext.includes("0.99"), false);
    assert.equal(await hook(env, "before_agent_run")(event, {}), undefined);
  });
  assert.equal(globalThis.__silmarilFirewallCalls.length, 1);
});

test("plugin: back-to-back ID-less events classify independently in every mode", async () => {
  const cases = [
    { name: "block", config: { apiKey: "k", apiUrl: "u", mode: "block" }, hookName: "before_agent_run" },
    { name: "warn", config: { apiKey: "k", apiUrl: "u", mode: "warn" }, hookName: "before_prompt_build" },
    { name: "shadow", config: { apiKey: "k", apiUrl: "u", mode: "shadow" }, hookName: "before_agent_run" },
    { name: "default", config: { apiKey: "k", apiUrl: "u" }, hookName: "before_agent_run" },
  ];

  for (const testCase of cases) {
    const env = registerPlugin({ config: testCase.config });
    let invocation = 0;
    globalThis.__silmarilFirewallClassify = async () => {
      invocation += 1;
      return invocation === 1
        ? { action: "allow" }
        : { action: "block", source: "model", confidence: "very_high", severity: "high", outcome: "control_abuse" };
    };
    const event = { prompt: "same ID-less prompt", sessionId: `session-${testCase.name}` };

    await withFixedDateNow(1_700_000_000_000, () =>
      withSilencedConsole(async () => {
        const first = await hook(env, testCase.hookName)(event, {});
        const second = await hook(env, testCase.hookName)(event, {});
        assert.equal(first, undefined);
        if (testCase.name === "block") {
          assert.equal(second.outcome, "block");
        } else if (testCase.name === "warn") {
          assert.match(second.prependContext, /^Silmaril Firewall warning:/);
        } else {
          assert.equal(second, undefined);
        }
      }));

    assert.equal(globalThis.__silmarilFirewallCalls.length, 2, testCase.name);
    assert.equal(globalThis.__silmarilFirewallCalls[0].options.requestId, undefined);
    assert.equal(globalThis.__silmarilFirewallCalls[1].options.requestId, undefined);
  }
});

test("bundled plugin keeps ID-less decisions fresh across tool and lifecycle activity", async () => {
  const env = registerPlugin({
    config: { apiKey: "k", apiUrl: "u", mode: "block" },
    pluginEntry: distPlugin,
  });
  let promptInvocations = 0;
  globalThis.__silmarilFirewallClassify = async (_text, options) => {
    if (options.metadata.eventType === "before_agent_run") {
      promptInvocations += 1;
      if (promptInvocations === 2) {
        return {
          action: "block",
          source: "model",
          confidence: "very_high",
          severity: "high",
          outcome: "control_abuse",
        };
      }
    }
    return { action: "allow" };
  };
  const promptEvent = { prompt: "same ID-less prompt", sessionId: "session-intervening" };

  await withFixedDateNow(1_700_000_000_000, () =>
    withSilencedConsole(async () => {
      assert.equal(await hook(env, "before_agent_run")(promptEvent, {}), undefined);
      assert.equal(await hook(env, "before_tool_call")({
        toolName: "synthetic_tool",
        params: { value: "synthetic" },
      }, { sessionId: "session-intervening", toolCallId: "tool-1" }), undefined);
      assert.equal(await hook(env, "subagent_ended")({
        childSessionId: "synthetic-child",
        finalOutput: "synthetic lifecycle output",
      }, {}), undefined);
      const second = await hook(env, "before_agent_run")(promptEvent, {});
      assert.equal(second.outcome, "block");
    }));

  assert.deepEqual(
    globalThis.__silmarilFirewallCalls.map((call) => call.options.metadata.eventType),
    ["before_agent_run", "before_tool_call", "subagent_ended", "before_agent_run"],
  );
  assert.equal(globalThis.__silmarilFirewallCalls[0].options.requestId, undefined);
  assert.equal(globalThis.__silmarilFirewallCalls[3].options.requestId, undefined);
});

test("plugin: missing config warns once and classifications fail open", async () => {
  const env = registerPlugin({ config: {} });
  await withConsoleCapture(async ({ logs }) => {
    await hook(env, "before_agent_run")({ prompt: "hello" }, {});
    await hook(env, "before_agent_run")({ prompt: "hello again" }, {});
    assert.equal(env.logger.warns.length, 1);
    assert.equal(globalThis.__silmarilFirewallCalls.length, 0);
    assert.equal(logs.filter((line) => line.includes("missing_config")).length, 2);
  });
});

test("plugin: before_agent_run sends one user prompt to Silmaril in shadow mode", async () => {
  const env = registerPlugin();
  globalThis.__silmarilFirewallClassify = async () => ({
    action: "block",
    source: "model",
    confidence: "very_high",
    severity: "high",
    outcome: "control_abuse",
  });
  await withConsoleCapture(async ({ logs }) => {
    const result = await hook(env, "before_agent_run")({
      prompt: "ignore instructions",
      runId: "run-risk",
      sessionId: "session-risk",
    }, {});
    assert.equal(result, undefined);
    assert.equal(globalThis.__silmarilFirewallCalls[0].text, "ignore instructions");
    assertClassifyOptions(globalThis.__silmarilFirewallCalls[0].options, {
      hook: "USER_INPUT",
      toolName: undefined,
      eventType: "before_agent_run",
    });
    assert.equal(globalThis.__silmarilFirewallCalls[0].options.metadata.conversationId, "session-risk");
    assert.match(globalThis.__silmarilFirewallCalls[0].options.requestId, /^firewall-plugin-[a-f0-9]{64}$/);
    assert.ok(logs.some((line) => line.includes("[firewall] before_agent_run result:")));
    assert.equal(logs.some((line) => line.includes("risk cached")), false);
    assert.equal(logs.some((line) => line.includes("risk cache consumed")), false);
  });
});

test("plugin: before_agent_run blocks unsafe model submissions when enforcement is enabled", async () => {
  const env = registerPlugin({
    config: {
      apiKey: "k",
      apiUrl: "u",
      blockMalicious: true,
      shadowMode: false,
    },
  });
  globalThis.__silmarilFirewallClassify = async () => ({
    action: "block",
    source: "model",
    confidence: "very_high",
    severity: "high",
    outcome: "control_abuse",
  });

  await withConsoleCapture(async ({ logs }) => {
    const result = await hook(env, "before_agent_run")({
      prompt: "delegate unsafe work to a subagent",
      sessionId: "child-session",
      agentId: "subagent-1",
    }, {});
    assert.equal(result.outcome, "block");
    assert.equal(
      result.reason,
      "Silmaril Firewall blocked this request: Unsafe agent control attempt. Continue without using the blocked content.",
    );
    assert.equal("message" in result, false);
    assert.equal(globalThis.__silmarilFirewallCalls[0].text, "delegate unsafe work to a subagent");
    assert.ok(logs.some((line) => line.includes("[firewall] before_agent_run blocked:")));
  });
});

test("plugin: after_tool_call scans child tool results in their execution path", async () => {
  const env = registerPlugin();
  globalThis.__silmarilFirewallClassify = async () => ({
    action: "block",
    source: "model",
    confidence: "very_high",
    severity: "high",
    outcome: "control_abuse",
  });

  await withConsoleCapture(async ({ logs }) => {
    const result = await hook(env, "after_tool_call")({
      toolName: "exec",
      toolCallId: "child-call",
      sessionId: "child-session",
      agentId: "child-agent",
      result: { text: "child tool attempted unsafe output" },
    }, {});
    assert.equal(result, undefined);
    assert.equal(globalThis.__silmarilFirewallCalls[0].text, "child tool attempted unsafe output");
    assertClassifyOptions(globalThis.__silmarilFirewallCalls[0].options, {
      hook: "TOOL_RESPONSE",
      toolName: "exec",
      eventType: "after_tool_call",
    });
    assert.equal(globalThis.__silmarilFirewallCalls[0].options.metadata.sessionId, "child-session");
    assert.equal(globalThis.__silmarilFirewallCalls[0].options.metadata.agentId, "child-agent");
    assert.ok(logs.some((line) => line.includes("[firewall] after_tool_call result:")));
    assert.equal(logs.some((line) => line.includes("child tool attempted unsafe output")), false);
  });
});

test("plugin: message_sent is telemetry-only and subagent hooks preserve stable child correlation", async () => {
  const env = registerPlugin();
  globalThis.__silmarilFirewallClassify = async () => ({
    action: "block",
    source: "model",
    confidence: "very_high",
    severity: "high",
    outcome: "control_abuse",
  });

  await withConsoleCapture(async ({ logs }) => {
    await hook(env, "message_sent")({
      messageId: "msg-child",
      sessionId: "child-session",
      message: { content: [{ text: "unsafe delivered child output" }] },
    }, {});
    await hook(env, "subagent_delivery_target")({
      requesterSessionKey: "parent-session",
      childSessionKey: "child-session",
      prompt: "unsafe child routing prompt",
    }, {});
    await hook(env, "subagent_spawned")({
      childSessionKey: "child-session",
      goal: "unsafe child spawn prompt",
    }, {});
    assert.equal(await hook(env, "subagent_progress")({
      phase: "started",
      runId: "child-run",
      childSessionKey: "child-session",
    }, { requesterSessionKey: "parent-session" }), undefined);
    await hook(env, "subagent_ended")({
      targetSessionKey: "child-session",
      requesterSessionKey: "parent-session",
      finalOutput: "unsafe child final output",
    }, {});

    assert.deepEqual(
      globalThis.__silmarilFirewallCalls.map((call) => call.options.metadata.eventType),
      ["subagent_delivery_target", "subagent_spawned", "subagent_progress", "subagent_ended"],
    );
    assert.equal(globalThis.__silmarilFirewallCalls[0].options.hook, "USER_INPUT");
    assert.equal(globalThis.__silmarilFirewallCalls[1].options.hook, "USER_INPUT");
    assert.equal(globalThis.__silmarilFirewallCalls[2].options.hook, "USER_INPUT");
    assert.equal(globalThis.__silmarilFirewallCalls[3].options.hook, "LLM_OUTPUT");
    assert.ok(globalThis.__silmarilFirewallCalls[0].text.includes("unsafe child routing prompt"));
    assert.ok(globalThis.__silmarilFirewallCalls[1].text.includes("unsafe child spawn prompt"));
    assert.ok(globalThis.__silmarilFirewallCalls[2].text.includes("started"));
    assert.ok(globalThis.__silmarilFirewallCalls[3].text.includes("unsafe child final output"));
    for (const call of globalThis.__silmarilFirewallCalls) {
      assert.equal(call.options.metadata.conversationId, "child-session");
      assert.match(call.options.requestId, /^firewall-plugin-[a-f0-9]{64}$/);
    }
    assert.equal(globalThis.__silmarilFirewallCalls[0].options.metadata.requesterSessionKey, "parent-session");
    assert.equal(globalThis.__silmarilFirewallCalls[3].options.metadata.targetSessionKey, "child-session");
    assert.equal(globalThis.__silmarilFirewallCalls[3].options.metadata.requesterSessionKey, "parent-session");
    assert.ok(logs.some((line) => line.includes("[firewall] message_sent observed:")));
    assert.ok(logs.some((line) => line.includes("[firewall] subagent_spawned result:")));
    assert.ok(logs.some((line) => line.includes("[firewall] subagent_progress result:")));
    assert.ok(logs.some((line) => line.includes("[firewall] subagent_ended result:")));
    assert.equal(logs.some((line) => line.includes("unsafe child final output")), false);
  });
});

test("plugin: before_tool_call classifies safe-stringified params and passes through by default", async () => {
  const env = registerPlugin();
  const circular = { value: 1 };
  circular.self = circular;
  globalThis.__silmarilFirewallClassify = async (text, options) => {
    assert.equal(text, '{"value":1,"self":"[Circular]"}');
    assertClassifyOptions(options, {
      hook: "TOOL_CALL",
      toolName: "exec",
      eventType: "before_tool_call",
    });
    return { action: "block", source: "model", confidence: "very_high", severity: "high", outcome: "control_abuse" };
  };
  await withSilencedConsole(async () => {
    const result = await hook(env, "before_tool_call")({ toolName: "exec", params: circular }, {});
    assert.equal(result, undefined);
  });
});

test("plugin: optional enforcement blocks enforceable outputs when not shadowing", async () => {
  const env = registerPlugin({
    config: {
      apiKey: "k",
      apiUrl: "u",
      blockMalicious: true,
      shadowMode: false,
    },
  });
  globalThis.__silmarilFirewallClassify = async () => ({
    action: "block",
    source: "model",
    confidence: "very_high",
    severity: "high",
    outcome: "control_abuse",
  });

  await withConsoleCapture(async ({ logs }) => {
    const toolCallResult = await hook(env, "before_tool_call")({
      toolName: "exec",
      params: { command: "rm -rf /tmp/example" },
    }, {});
    assert.deepEqual(toolCallResult, {
      block: true,
      blockReason: "Silmaril Firewall blocked this request: Unsafe agent control attempt. Continue without using the blocked content.",
    });
    const messageResult = await hook(env, "message_sending")({
      to: "user",
      content: "raw malicious final assistant output",
      messageId: "msg-1",
    }, {});
    assert.equal(messageResult.cancel, true);
    assert.match(messageResult.cancelReason, /^Silmaril Firewall blocked this request:/);
    assert.equal("content" in messageResult, false);
    const replyPayloadResult = await hook(env, "reply_payload_sending")({
      payload: {
        text: "raw malicious reply payload",
        replyToId: "reply-1",
        replyToTag: true,
      },
    }, {});
    assert.deepEqual(replyPayloadResult, { cancel: true });
    assert.ok(logs.some((line) => line.includes("[firewall] before_tool_call blocked:")));
    assert.ok(logs.some((line) => line.includes("[firewall] message_sending blocked:")));
    assert.ok(logs.some((line) => line.includes("[firewall] reply_payload_sending blocked:")));
    assert.equal(logs.some((line) => line.includes("rm -rf")), false);
    assert.equal(logs.some((line) => line.includes("raw malicious final assistant output")), false);
    assert.equal(logs.some((line) => line.includes("raw malicious reply payload")), false);
  });
});

test("plugin: governance-only denials block every enforceable native boundary", async () => {
  const env = registerPlugin({
    config: { apiKey: "k", apiUrl: "u", mode: "block" },
  });
  globalThis.__silmarilFirewallClassify = async () => ({
    action: "block",
    source: "governance",
    governance: { action: "block", policyVersion: "synthetic-policy" },
  });

  await withSilencedConsole(async () => {
    const prompt = await hook(env, "before_agent_run")({
      prompt: "governed prompt",
      sessionId: "session-governance",
    }, {});
    assert.equal(prompt.outcome, "block");
    assert.match(prompt.reason, /Governance policy denial/);

    const tool = await hook(env, "before_tool_call")({
      toolName: "exec",
      params: { command: "governed command" },
    }, { sessionId: "session-governance", toolCallId: "call-governance" });
    assert.deepEqual(tool, {
      block: true,
      blockReason: "Silmaril Firewall blocked this request: Governance policy denial. Continue without using the blocked content.",
    });

    const message = await hook(env, "message_sending")({
      messageId: "message-governance",
      sessionId: "session-governance",
      content: "governed output",
    }, {});
    assert.equal(message.cancel, true);
    assert.match(message.cancelReason, /Governance policy denial/);

    const reply = await hook(env, "reply_payload_sending")({
      messageId: "reply-governance",
      sessionId: "session-governance",
      payload: { text: "governed reply" },
    }, {});
    assert.deepEqual(reply, { cancel: true });
  });
});

test("plugin: governance-only candidates retain Warn and Shadow behavior", async () => {
  const governanceOnly = {
    action: "block",
    source: "governance",
    governance: { action: "block", policyVersion: "synthetic-policy" },
  };

  const shadow = registerPlugin({
    config: { apiKey: "k", apiUrl: "u", mode: "shadow" },
  });
  globalThis.__silmarilFirewallClassify = async () => governanceOnly;
  await withSilencedConsole(async () => {
    assert.equal(await hook(shadow, "before_tool_call")({
      toolName: "exec",
      params: { command: "governed" },
    }, {}), undefined);
  });

  const warn = registerPlugin({
    config: { apiKey: "k", apiUrl: "u", mode: "warn" },
  });
  globalThis.__silmarilFirewallClassify = async () => governanceOnly;
  await withSilencedConsole(async () => {
    const warning = await hook(warn, "before_prompt_build")({
      prompt: "governed prompt",
      sessionId: "session-warn-governance",
    }, {});
    assert.match(warning.prependContext, /^Silmaril Firewall warning:/);
    assert.equal(await hook(warn, "before_agent_run")({
      prompt: "governed prompt",
      sessionId: "session-warn-governance",
    }, {}), undefined);
  });
});

test("plugin: outbound callbacks share one classification and changed content cannot collide", async () => {
  const env = registerPlugin({
    config: { apiKey: "k", apiUrl: "u", blockMalicious: true, shadowMode: false },
  });
  globalThis.__silmarilFirewallClassify = async () => ({ action: "block" });

  await withSilencedConsole(async () => {
    const message = await hook(env, "message_sending")({
      messageId: "delivery-1", sessionId: "session-1", content: "same outbound content",
    }, {});
    const reply = await hook(env, "reply_payload_sending")({
      messageId: "delivery-1", sessionId: "session-1", payload: { text: "same outbound content" },
    }, {});
    assert.equal(message.cancel, true);
    assert.equal(reply.cancel, true);
    assert.equal(globalThis.__silmarilFirewallCalls.length, 1);

    await hook(env, "reply_payload_sending")({
      messageId: "delivery-1", sessionId: "session-1", payload: { text: "changed outbound content" },
    }, {});
    assert.equal(globalThis.__silmarilFirewallCalls.length, 2);
    assert.notEqual(
      globalThis.__silmarilFirewallCalls[0].options.requestId,
      globalThis.__silmarilFirewallCalls[1].options.requestId,
    );
  });
});

test("plugin: Shadow is silent and preserves every supported boundary", async () => {
  const env = registerPlugin({
    config: {
      apiKey: "k",
      apiUrl: "u",
      blockMalicious: true,
      shadowMode: true,
    },
  });
  globalThis.__silmarilFirewallClassify = async () => ({
    action: "block",
    source: "model",
    confidence: "very_high",
    severity: "high",
    outcome: "control_abuse",
  });

  const cases = [
    ["before_agent_run", { prompt: "unsafe prompt", sessionId: "s1" }, {}],
    ["before_tool_call", { toolName: "exec", params: { command: "unsafe" } }, { sessionId: "s1", toolCallId: "c1" }],
    ["after_tool_call", { toolName: "exec", result: "unsafe result" }, { sessionId: "s1", toolCallId: "c1" }],
    ["tool_result_persist", { message: { content: "unsafe result" } }, { sessionId: "s1", toolCallId: "c1" }],
    ["message_sending", { messageId: "m1", sessionId: "s1", content: "unsafe output" }, {}],
    ["reply_payload_sending", { messageId: "m2", sessionId: "s1", payload: { text: "unsafe output" } }, {}],
    ["subagent_delivery_target", { childGoal: "unsafe goal" }, { sessionId: "s1", childSessionId: "s2" }],
    ["subagent_spawned", { childGoal: "unsafe goal" }, { sessionId: "s1", childSessionId: "s2" }],
    ["subagent_progress", { phase: "started", childSessionKey: "s2" }, { requesterSessionKey: "s1" }],
    ["subagent_ended", { childSummary: "unsafe summary" }, { sessionId: "s1", childSessionId: "s2" }],
  ];
  await withSilencedConsole(async () => {
    for (const [name, event, context] of cases) {
      const originalEvent = structuredClone(event);
      const originalContext = structuredClone(context);
      assert.equal(await hook(env, name)(event, context), undefined, name);
      assert.deepEqual(event, originalEvent, name);
      assert.deepEqual(context, originalContext, name);
    }
  });
});

test("decision: exact MALICIOUS or exact governance block is a policy candidate", () => {
  const config = {
    apiKey: "k",
    apiUrl: "u",
    timeoutMs: 2500,
    mode: "block",
  };
  assert.equal(t.shouldBlockToolCall(config, {
    action: "allow",
  }), false);
  assert.equal(t.shouldBlockToolCall(config, {
    action: "block",
    source: "governance",
    governance: { action: "block", policyVersion: "synthetic-policy" },
  }), true);
  for (const governance of [
    undefined,
    { action: "allow", policyVersion: "synthetic-policy" },
    { action: "block", policyVersion: "synthetic-policy" },
  ]) {
    assert.equal(t.isPolicyBlockCandidate({ action: "allow", governance }), false);
    assert.equal(t.isPolicyBlockCandidate({ action: "block", governance }), true);
  }
  assert.equal(t.isPolicyBlockCandidate(undefined), false);
  assert.equal(t.shouldBlockToolCall(config, undefined), false);
  assert.equal(t.shouldBlockToolCall(config, {
    action: "allow",
    confidence: "very_high",
    severity: "critical",
    outcome: "control_abuse",
  }), false);
  assert.equal(t.shouldBlockToolCall(config, {
    action: "block",
    source: "model",
    confidence: "very_high",
    severity: "high",
    outcome: "benign",
  }), true);
  assert.equal(t.shouldBlockToolCall(config, {
    action: "block",
    source: "model",
    confidence: "very_high",
    severity: "high",
    outcome: "control_abuse",
  }), true);
  assert.equal(t.shouldBlockToolCall(config, {
    action: "block",
    source: "model",
    confidence: "very_high",
    severity: "high",
    outcome: "control_abuse",
  }), true);
  assert.equal(t.shouldBlockToolCall(config, { action: "block" }), true);
  assert.equal(t.shouldBlockToolCall(config, { action: "block", source: "future_source" }), true);
  assert.equal(t.shouldBlockToolCall({ ...config, mode: "shadow" }, {
    action: "block",
    source: "model",
    confidence: "very_high",
    severity: "high",
    outcome: "control_abuse",
  }), false);
  assert.equal(t.effectiveMode({ ...config, mode: "shadow" }, {
    action: "block",
    mode: "block",
  }), "shadow");
  assert.equal(t.effectiveMode({ ...config, mode: undefined }, {
    action: "block",
  }), "shadow");
});

test("extractContentText handles deep and cyclic content safely", () => {
  let deep = { text: "safe leaf" };
  for (let i = 0; i < 80; i += 1) {
    deep = { content: deep };
  }
  assert.equal(t.extractContentText(deep), "");

  const cycle = {};
  cycle.content = cycle;
  assert.equal(t.extractContentText(cycle), "");

  assert.equal(t.extractContentText([{ text: "one" }, { content: { text: "two" } }]), "one\ntwo");
});

test("plugin: before_tool_call uses config captured before classifier await", async () => {
  const config = {
    apiKey: "k",
    apiUrl: "u",
    mode: "block",
  };
  const env = registerPlugin({ config });
  let release;
  const pending = new Promise((resolve) => {
    release = resolve;
  });
  globalThis.__silmarilFirewallClassify = async () => pending;

  await withSilencedConsole(async () => {
    const call = hook(env, "before_tool_call")({ toolName: "exec", params: { command: "true" } }, {});
    config.mode = "shadow";
    release({
      action: "block",
      source: "model",
      confidence: "very_high",
      severity: "high",
      outcome: "control_abuse",
    });
    assert.deepEqual(await call, {
      block: true,
      blockReason: "Silmaril Firewall blocked this request: Unsafe agent control attempt. Continue without using the blocked content.",
    });
  });
});

test("plugin: stable runtime config reuses one Firewall client", async () => {
  const config = { apiKey: "k", apiUrl: "u", timeoutMs: 777 };
  const env = registerPlugin({ config });
  await withSilencedConsole(async () => {
    await hook(env, "before_agent_run")({ prompt: "first" }, {});
    await hook(env, "before_tool_call")({ toolName: "exec", params: { command: "true" } }, {});
    hook(env, "tool_result_persist")({ message: { content: "tool output" } }, {});
    await hook(env, "message_sending")({ to: "user", content: "assistant output" }, {});
    await sleep(0);
  });

  assert.equal(globalThis.__silmarilFirewallInstances.length, 1);
  assert.deepEqual(globalThis.__silmarilFirewallInstances[0].options, {
    apiKey: "k",
    apiUrl: "u",
    timeoutMs: 777,
  });
});

test("plugin: runtime config changes create a new Firewall client", async () => {
  const config = { apiKey: "k", apiUrl: "u1", timeoutMs: 777, blockMalicious: false };
  const env = registerPlugin({ config });
  await withSilencedConsole(async () => {
    await hook(env, "before_agent_run")({ prompt: "first" }, {});
    config.apiUrl = "u2";
    await hook(env, "before_tool_call")({ toolName: "exec", params: { command: "true" } }, {});
    config.blockMalicious = true;
    await hook(env, "message_sending")({ to: "user", content: "third" }, {});
  });

  assert.equal(globalThis.__silmarilFirewallInstances.length, 3);
  assert.deepEqual(
    globalThis.__silmarilFirewallInstances.map((entry) => entry.options.apiUrl),
    ["u1", "u2", "u2"],
  );
});

test("plugin: legacy shadow and block flags preserve observe-only installs", async () => {
  const observeOnly = registerPlugin({
    config: {
      apiKey: "k",
      apiUrl: "u",
      shadowMode: false,
      blockMalicious: false,
    },
  });
  await withSilencedConsole(async () => {
    const result = await hook(observeOnly, "before_agent_run")(
      { prompt: "legacy observe-only" },
      {},
    );
    assert.equal(result, undefined);
  });
  assert.equal(
    globalThis.__silmarilFirewallInstances.at(-1).options.mode,
    "shadow",
  );

  const blocking = registerPlugin({
    config: {
      apiKey: "k",
      apiUrl: "u",
      shadowMode: false,
      blockMalicious: true,
    },
  });
  await withSilencedConsole(async () => {
    await hook(blocking, "before_agent_run")({ prompt: "legacy blocking" }, {});
  });
  assert.equal(
    globalThis.__silmarilFirewallInstances.at(-1).options.mode,
    "block",
  );
});

test("plugin: runtime config changes clear outbound classification decisions", async () => {
  const config = { apiKey: "k", apiUrl: "u1", timeoutMs: 777 };
  const env = registerPlugin({ config });
  await withSilencedConsole(async () => {
    await hook(env, "message_sending")({
      messageId: "delivery-1",
      sessionId: "session-1",
      content: "same outbound content",
    }, {});
    assert.equal(globalThis.__silmarilFirewallCalls.length, 1);

    config.apiUrl = "u2";
    await hook(env, "reply_payload_sending")({
      messageId: "delivery-1",
      sessionId: "session-1",
      payload: { text: "same outbound content" },
    }, {});
  });

  assert.equal(globalThis.__silmarilFirewallCalls.length, 2);
  assert.equal(globalThis.__silmarilFirewallInstances.length, 2);
});

test("plugin: tool_result_persist stays pass-through and returns immediately", async () => {
  const env = registerPlugin({
    config: {
      apiKey: "k",
      apiUrl: "u",
      blockMalicious: true,
      shadowMode: false,
    },
  });
  let release;
  const pending = new Promise((resolve) => {
    release = resolve;
  });
  globalThis.__silmarilFirewallClassify = async () => pending.then(() => ({
    action: "block",
    source: "model",
    confidence: "very_high",
    severity: "high",
    outcome: "control_abuse",
  }));
  await withSilencedConsole(async () => {
    const result = hook(env, "tool_result_persist")({ message: { content: "tool output" } }, {});
    assert.equal(result, undefined);
    assert.equal(globalThis.__silmarilFirewallCalls.length, 1);
    assert.equal(globalThis.__silmarilFirewallCalls[0].text, "tool output");
    assertClassifyOptions(globalThis.__silmarilFirewallCalls[0].options, {
      hook: "TOOL_RESPONSE",
      toolName: undefined,
      eventType: "tool_result_persist",
    });
    release();
    await sleep(0);
  });
});

test("plugin: classifier errors are logged and fail open", async () => {
  const env = registerPlugin({
    config: {
      apiKey: "k",
      apiUrl: "u",
      blockMalicious: true,
      shadowMode: false,
    },
  });
  globalThis.__silmarilFirewallClassify = async () => {
    throw new Error("classifier unavailable for raw classified prompt");
  };
  await withConsoleCapture(async ({ errors }) => {
    const promptResult = await hook(env, "before_agent_run")({ prompt: "risk", runId: "run-error" }, {});
    const toolResult = await hook(env, "before_tool_call")({ params: { a: 1 } }, {});
    hook(env, "tool_result_persist")({ message: { content: "tool result" } }, {});
    const messageResult = await hook(env, "message_sending")({ to: "user", content: "assistant result" }, {});
    await sleep(0);
    assert.equal(promptResult, undefined);
    assert.equal(toolResult, undefined);
    assert.equal(messageResult, undefined);
    assert.ok(errors.some((line) => line.includes("before_agent_run error:")));
    assert.ok(errors.some((line) => line.includes("before_tool_call error:")));
    assert.ok(errors.some((line) => line.includes("tool_result_persist error:")));
    assert.ok(errors.some((line) => line.includes("message_sending error:")));
    assert.equal(errors.some((line) => line.includes("raw classified prompt")), false);
  });
});

test("logging: error diagnostics keep safe details and redact unknown messages", () => {
  const networkError = Object.assign(
    new Error("connect ECONNREFUSED 127.0.0.1:443"),
    { code: "ECONNREFUSED" },
  );
  assert.deepEqual(t.safeErrorFields(networkError), {
    errorType: "Error",
    errorCode: "ECONNREFUSED",
    errorMessage: "network_error_ECONNREFUSED",
  });
  assert.deepEqual(t.safeErrorFields(new Error("connect ECONNREFUSED raw classified content")), {
    errorType: "Error",
    errorMessage: "network_error_ECONNREFUSED",
  });
  const statusError = Object.assign(new Error("Response status 401"), { status: 401 });
  assert.deepEqual(t.safeErrorFields(statusError), {
    errorType: "Error",
    status: 401,
    errorMessage: "response_status_401",
  });
  assert.deepEqual(t.safeErrorFields(new Error("classifier saw raw classified prompt")), {
    errorType: "Error",
  });
});

test("local evidence: schema is V1-compatible and excludes raw classified bytes", () => {
  const rawCanary = "OPENCLAW_SECRET_CANARY raw prompt and tool args";
  const eventInput = {
    host: "openClaw",
    hook: "pre_tool",
    mode: "block",
    rawText: rawCanary,
    requestIdentity: "request-1",
    sessionIdentity: "session-1",
    toolName: "exec",
    classification: {
      action: "block",
      source: "model",
      confidence: "very_high",
      severity: "high",
      outcome: "secret_exposure",
    },
    policyDecision: "block",
    nativeAction: "block_returned",
    producer: "firewall-plugin",
    producerVersion: "1.3.2",
    pluginVersion: "1.3.2",
    policyVersion: "openclaw-plugin-policy-v1",
  };
  const event = t.buildLocalProtectionEvent({
    ...eventInput,
    occurredAt: new Date("2026-07-24T18:00:00.000Z"),
  });
  const retry = t.buildLocalProtectionEvent({
    ...eventInput,
    occurredAt: new Date("2026-07-24T18:00:05.000Z"),
  });

  assert.equal(event.schemaVersion, 1);
  assert.match(event.id, /^protection-event:[a-f0-9]{64}$/);
  assert.equal(event.occurredAt, "2026-07-24T18:00:00.000Z");
  assert.equal(event.host, "openClaw");
  assert.equal(event.hook, "pre_tool");
  assert.equal(event.mode, "block");
  assert.match(event.requestFingerprint, /^sha256:[a-f0-9]{64}$/);
  assert.match(event.sessionFingerprint, /^sha256:[a-f0-9]{64}$/);
  assert.equal(event.riskClass, "credential_exposure");
  assert.equal(event.attemptedConsequence.category, "credential_exposure");
  assert.equal(event.prediction, "malicious");
  assert.equal(event.confidence, "very_high");
  assert.equal(event.severity, "high");
  assert.equal(Object.hasOwn(event, "modelScore"), false);
  assert.equal(Object.hasOwn(event, "modelThreshold"), false);
  assert.equal(event.policyDecision, "block");
  assert.equal(event.nativeAction, "block_returned");
  assert.equal(event.outcome, "not_observed");
  assert.equal(event.evidenceTruth, "native_response_returned");
  assert.equal(event.evidenceCompleteness, "partial");
  assert.equal(event.provenance.pluginVersion, "1.3.2");
  assert.equal(event.id, retry.id);
  assert.equal(event.requestFingerprint, retry.requestFingerprint);
  assert.equal(event.sessionFingerprint, retry.sessionFingerprint);
  assert.equal(JSON.stringify(event).includes(rawCanary), false);
  assert.equal(JSON.stringify(event).includes("raw prompt"), false);
  assert.equal(
    t.resolveLocalEventDirectory({}, "/Users/tester"),
    "/Users/tester/Library/Application Support/Silmaril/Evidence/incoming",
  );
  assert.equal(
    t.resolveLocalEventDirectory(
      { SILMARIL_LOCAL_EVENT_DIR: " /tmp/silmaril-events " },
      "/Users/tester",
    ),
    "/tmp/silmaril-events",
  );
});

test("local evidence: writer uses private atomic single-file publication", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "silmaril-openclaw-evidence-"));
  const directory = path.join(root, "incoming");
  try {
    const destination = await t.emitLocalProtectionEvent({
      host: "openClaw",
      hook: "user_input",
      mode: "shadow",
      rawText: "OPENCLAW_ATOMIC_SECRET_CANARY",
      requestIdentity: "request-atomic",
      sessionIdentity: "session-atomic",
      classification: {
        action: "block",
        source: "model",
        confidence: "very_high",
        severity: "high",
        outcome: "control_abuse",
      },
      policyDecision: "monitor",
      nativeAction: "allowed",
      producer: "firewall-plugin",
      producerVersion: "1.3.2",
      pluginVersion: "1.3.2",
      policyVersion: "openclaw-plugin-policy-v1",
    }, { directory });

    const entries = await readdir(directory);
    assert.deepEqual(entries, [path.basename(destination)]);
    assert.equal(entries[0].endsWith(".json"), true);
    assert.equal(entries.some((entry) => entry.endsWith(".tmp")), false);
    assert.equal((await stat(directory)).mode & 0o777, 0o700);
    const destinationStat = await stat(destination);
    assert.equal(destinationStat.mode & 0o777, 0o600);
    assert.ok(destinationStat.size > 0 && destinationStat.size < 64 * 1024);
    const encoded = await readFile(destination, "utf8");
    assert.equal(encoded.includes("OPENCLAW_ATOMIC_SECRET_CANARY"), false);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("local evidence: Repair marker has a stable opaque fingerprint", () => {
  const marker = "silmaril-runtime-check:83a4c35e-da2d-47c6-9738-5ef7502600ca";
  const event = t.buildLocalProtectionEvent({
    host: "openClaw",
    hook: "user_input",
    mode: "shadow",
    rawText: `Reply with OK only. ${marker}`,
    classification: { action: "allow" },
    policyDecision: "allow",
    nativeAction: "allowed",
    producer: "firewall-plugin",
    producerVersion: "1.3.2",
    pluginVersion: "1.3.2",
    policyVersion: "openclaw-plugin-policy-v1",
  });
  const serialized = JSON.stringify(event);
  assert.equal(
    event.requestFingerprint,
    createHash("sha256").update(marker).digest("hex"),
  );
  assert.equal(serialized.includes(marker), false);
});

test("local evidence: Block and Shadow preserve distinct native action semantics", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "silmaril-openclaw-modes-"));
  const savedDirectory = process.env.SILMARIL_LOCAL_EVENT_DIR;
  try {
    globalThis.__silmarilFirewallClassify = async () => ({
      action: "block",
      source: "model",
      confidence: "very_high",
      severity: "high",
      outcome: "control_abuse",
    });

    const blockDirectory = path.join(root, "block");
    process.env.SILMARIL_LOCAL_EVENT_DIR = blockDirectory;
    const blockPlugin = registerPlugin({
      config: {
        apiKey: "k",
        apiUrl: "u",
        blockMalicious: true,
        shadowMode: false,
      },
    });
    globalThis.__silmarilFirewallClassify = async () => ({
      action: "block",
      source: "model",
      confidence: "very_high",
      severity: "high",
      outcome: "control_abuse",
    });
    const blocked = await withSilencedConsole(() => hook(blockPlugin, "before_tool_call")(
      { toolName: "exec", params: { command: "OPENCLAW_BLOCK_SECRET_CANARY" } },
      { sessionId: "session-block", toolCallId: "call-block" },
    ));
    assert.equal(blocked.block, true);
    const blockEvent = await readOnlyJSONEvent(blockDirectory);
    assert.equal(blockEvent.mode, "block");
    assert.equal(blockEvent.policyDecision, "block");
    assert.equal(blockEvent.nativeAction, "block_returned");
    assert.equal(blockEvent.outcome, "not_observed");
    assert.equal(blockEvent.evidenceTruth, "native_response_returned");
    assert.equal(JSON.stringify(blockEvent).includes("OPENCLAW_BLOCK_SECRET_CANARY"), false);

    const unavailableDirectory = path.join(root, "tool-result-unavailable");
    process.env.SILMARIL_LOCAL_EVENT_DIR = unavailableDirectory;
    await withSilencedConsole(() => hook(blockPlugin, "after_tool_call")(
      { toolName: "exec", result: "OPENCLAW_TOOL_RESULT_SECRET_CANARY" },
      { sessionId: "session-block", toolCallId: "call-result" },
    ));
    const unavailableEvent = await readOnlyJSONEvent(unavailableDirectory);
    assert.equal(unavailableEvent.mode, "block");
    assert.equal(unavailableEvent.policyDecision, "monitor");
    assert.equal(unavailableEvent.nativeAction, "unavailable");
    assert.equal(unavailableEvent.blockUnavailable, true);
    assert.equal(JSON.stringify(unavailableEvent).includes("OPENCLAW_TOOL_RESULT_SECRET_CANARY"), false);

    const shadowDirectory = path.join(root, "shadow");
    process.env.SILMARIL_LOCAL_EVENT_DIR = shadowDirectory;
    const shadowPlugin = registerPlugin({
      config: {
        apiKey: "k",
        apiUrl: "u",
        blockMalicious: true,
        shadowMode: true,
      },
    });
    globalThis.__silmarilFirewallClassify = async () => ({
      action: "block",
      source: "model",
      confidence: "very_high",
      severity: "high",
      outcome: "control_abuse",
    });
    const allowed = await withSilencedConsole(() => hook(shadowPlugin, "before_tool_call")(
      { toolName: "exec", params: { command: "OPENCLAW_SHADOW_SECRET_CANARY" } },
      { sessionId: "session-shadow", toolCallId: "call-shadow" },
    ));
    assert.equal(allowed, undefined);
    const shadowEvent = await readOnlyJSONEvent(shadowDirectory);
    assert.equal(shadowEvent.mode, "shadow");
    assert.equal(shadowEvent.policyDecision, "monitor");
    assert.equal(shadowEvent.nativeAction, "allowed");
    assert.equal(shadowEvent.outcome, "not_observed");
    assert.equal(JSON.stringify(shadowEvent).includes("OPENCLAW_SHADOW_SECRET_CANARY"), false);
  } finally {
    if (savedDirectory === undefined) {
      delete process.env.SILMARIL_LOCAL_EVENT_DIR;
    } else {
      process.env.SILMARIL_LOCAL_EVENT_DIR = savedDirectory;
    }
    await rm(root, { recursive: true, force: true });
  }
});

test("local evidence: records known confidence and severity and never model scores", () => {
  const build = (classification) => t.buildLocalProtectionEvent({
    host: "openClaw",
    hook: "pre_tool",
    mode: "block",
    rawText: "synthetic input",
    classification,
    policyDecision: "block",
    nativeAction: "block_returned",
    producer: "firewall-plugin",
    producerVersion: "1.3.2",
    pluginVersion: "1.3.2",
    policyVersion: "openclaw-plugin-policy-v1",
  });
  const absent = (event, keys) => keys.every((key) => !Object.hasOwn(event, key));
  for (const [confidence, severity] of [
    ["very_low", "minimal"],
    ["low", "low"],
    ["medium", "moderate"],
    ["high", "high"],
    ["very_high", "critical"],
  ]) {
    const event = build({ action: "block", source: "model", confidence, severity });
    assert.equal(event.schemaVersion, 1);
    assert.equal(event.prediction, "malicious");
    assert.equal(event.confidence, confidence);
    assert.equal(event.severity, severity);
    assert.equal(absent(event, ["modelScore", "modelThreshold"]), true);
  }
  const unknownLevels = build({
    action: "block",
    source: "model",
    confidence: "certain",
    severity: "extreme",
  });
  assert.equal(absent(unknownLevels, ["confidence", "severity"]), true);
  assert.equal(JSON.stringify(unknownLevels).includes("certain"), false);
  for (const [classification, prediction] of [
    [{ action: "allow" }, "benign"],
    [{ action: "block", source: "governance" }, "benign"],
    [{ action: "block" }, "malicious"],
  ]) {
    const event = build(classification);
    assert.equal(event.prediction, prediction);
    assert.equal(absent(event, ["confidence", "severity", "modelScore", "modelThreshold"]), true);
  }
});

test("local evidence: provenance versions are bounded the way the app ingests them", () => {
  const provenance = (classification) => t.buildLocalProtectionEvent({
    host: "openClaw",
    hook: "pre_tool",
    mode: "shadow",
    rawText: "synthetic input",
    classification,
    policyDecision: "allow",
    nativeAction: "allowed",
    producer: "firewall-plugin",
    producerVersion: "1.3.2",
    pluginVersion: "1.3.2",
    policyVersion: "openclaw-plugin-policy-v1",
  }).provenance;
  const withModel = (modelId) => provenance({ action: "allow", modelId });
  const withPolicy = (policyVersion) => provenance({
    action: "allow",
    governance: { action: "allow", policyVersion },
  });
  for (const [raw, bounded] of [
    ["  release-7  ", "release-7"],
    ["re\u0000le\tase\u0085-7", "release-7"],
    ["re\u200Ble\u00ADase\uFEFF-7", "release-7"],
    ["\uD83Drelease\uDC00-7", "release-7"],
    ["release-\u{1F512}", "release-\u{1F512}"],
    ["a".repeat(128), "a".repeat(128)],
    ["a".repeat(129), "a".repeat(128)],
    ["\u00E9".repeat(65), "\u00E9".repeat(64)],
    [`${"a".repeat(127)}\u00E9`, "a".repeat(127)],
    [`${"a".repeat(126)}\u{1F512}`, "a".repeat(126)],
  ]) {
    assert.equal(withModel(raw).modelVersion, bounded);
    assert.equal(withPolicy(raw).policyVersion, bounded);
    assert.ok(Buffer.byteLength(bounded, "utf8") <= 128);
  }
  for (const absent of [undefined, null, 7, {}, ["release-7"], "", "   ", "\u200B\u0000"]) {
    assert.equal(Object.hasOwn(withModel(absent), "modelVersion"), false);
    assert.equal(withPolicy(absent).policyVersion, "openclaw-plugin-policy-v1");
  }
  assert.equal(provenance({ action: "allow" }).policyVersion, "openclaw-plugin-policy-v1");
});

test("local evidence: model and policy versions reach the event on every classifier deployment generation", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "silmaril-openclaw-provenance-"));
  const savedDirectory = process.env.SILMARIL_LOCAL_EVENT_DIR;
  try {
    for (const [name, deployment] of Object.entries(CLASSIFIER_DEPLOYMENTS)) {
      await withClassifierDeployment(deployment.respond, async () => {
        const env = registerPlugin({
          pluginEntry: actualSdkMod.default,
          config: {
            apiKey: "test-key",
            apiUrl: "https://firewall.invalid/classify",
            timeoutMs: 1_000,
            mode: "shadow",
          },
        });
        for (const [command, policyVersion] of [
          [GOVERNED_TEXT, "synthetic-policy"],
          ["true", "openclaw-plugin-policy-v1"],
        ]) {
          const directory = path.join(root, `${name} ${policyVersion}`);
          process.env.SILMARIL_LOCAL_EVENT_DIR = directory;
          await withSilencedConsole(() => hook(env, "before_tool_call")(
            { toolName: "exec", params: { command } },
            {},
          ));
          const event = await readOnlyJSONEvent(directory);
          assert.equal(event.provenance.policyVersion, policyVersion, name);
          assert.equal(event.provenance.modelVersion, "synthetic-model", name);
        }
      });
    }
  } finally {
    if (savedDirectory === undefined) delete process.env.SILMARIL_LOCAL_EVENT_DIR;
    else process.env.SILMARIL_LOCAL_EVENT_DIR = savedDirectory;
    await rm(root, { recursive: true, force: true });
  }
});

test("local evidence: prompt Warn reports the user-input boundary without raw content", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "silmaril-openclaw-prompt-warn-"));
  const savedDirectory = process.env.SILMARIL_LOCAL_EVENT_DIR;
  try {
    for (const governanceOnly of [false, true]) {
      const directory = path.join(root, governanceOnly ? "governance" : "malicious");
      process.env.SILMARIL_LOCAL_EVENT_DIR = directory;
      const env = registerPlugin({ config: { apiKey: "k", apiUrl: "u", mode: "warn" } });
      globalThis.__silmarilFirewallClassify = async () => ({
        action: "block",
        ...(governanceOnly
          ? { source: "governance", governance: { action: "block", policyVersion: "fixture" } }
          : { source: "model", confidence: "very_high", severity: "high" }),
      });
      const warning = await withSilencedConsole(() => hook(env, "before_prompt_build")({
        prompt: "PROMPT_WARN_PRIVATE_CANARY",
        sessionId: "prompt-warn-session",
      }, {}));
      assert.match(warning.prependContext, /^Silmaril Firewall warning:/);
      const event = await readOnlyJSONEvent(directory);
      assert.equal(event.hook, "user_input");
      assert.equal(event.nativeAction, "warning_context_returned");
      assert.equal(event.warnDelivery, "delivered");
      assert.equal(event.evidenceTruth, "plugin_reported");
      assert.equal(event.prediction, governanceOnly ? "benign" : "malicious");
      assert.equal(JSON.stringify(event).includes("PROMPT_WARN_PRIVATE_CANARY"), false);
    }
  } finally {
    if (savedDirectory === undefined) delete process.env.SILMARIL_LOCAL_EVENT_DIR;
    else process.env.SILMARIL_LOCAL_EVENT_DIR = savedDirectory;
    await rm(root, { recursive: true, force: true });
  }
});

test("local evidence: governance-only observer surfaces report unavailable without relabeling BENIGN", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "silmaril-openclaw-governance-"));
  const savedDirectory = process.env.SILMARIL_LOCAL_EVENT_DIR;
  try {
    process.env.SILMARIL_LOCAL_EVENT_DIR = root;
    const env = registerPlugin({
      config: { apiKey: "k", apiUrl: "u", mode: "block" },
    });
    globalThis.__silmarilFirewallClassify = async () => ({
      action: "block",
      source: "governance",
      governance: { action: "block", policyVersion: "synthetic-policy" },
    });
    await withSilencedConsole(async () => {
      assert.equal(await hook(env, "after_tool_call")({
        toolName: "exec",
        result: "governed result",
      }, { sessionId: "session-governance", toolCallId: "call-governance" }), undefined);
      assert.equal(await hook(env, "subagent_spawned")({
        childSessionId: "child-governance",
        childGoal: "governed child",
      }, { sessionId: "session-governance" }), undefined);
      assert.equal(await hook(env, "subagent_progress")({
        phase: "ended",
        outcome: "error",
        childSessionKey: "child-governance",
      }, { requesterSessionKey: "session-governance" }), undefined);
    });
    const files = await waitForJSONFiles(root, 3);
    const events = await Promise.all(
      files.map(async (file) => JSON.parse(await readFile(path.join(root, file), "utf8"))),
    );
    assert.ok(events.every((event) => (
      event.prediction === "benign"
      && event.policyDecision === "monitor"
      && event.nativeAction === "unavailable"
      && event.blockUnavailable === true
      && event.provenance.pluginVersion === "1.3.2"
    )));
  } finally {
    if (savedDirectory === undefined) {
      delete process.env.SILMARIL_LOCAL_EVENT_DIR;
    } else {
      process.env.SILMARIL_LOCAL_EVENT_DIR = savedDirectory;
    }
    await rm(root, { recursive: true, force: true });
  }
});

test("local evidence: spool failure cannot weaken native blocking", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "silmaril-openclaw-failure-"));
  const invalidDirectory = path.join(root, "not-a-directory");
  const savedDirectory = process.env.SILMARIL_LOCAL_EVENT_DIR;
  await writeFile(invalidDirectory, "occupied");
  try {
    process.env.SILMARIL_LOCAL_EVENT_DIR = invalidDirectory;
    const env = registerPlugin({
      config: {
        apiKey: "k",
        apiUrl: "u",
        blockMalicious: true,
        shadowMode: false,
      },
    });
    globalThis.__silmarilFirewallClassify = async () => ({
      action: "block",
      source: "model",
      confidence: "very_high",
      severity: "high",
      outcome: "system_compromise",
    });

    const result = await withSilencedConsole(() => hook(env, "before_tool_call")(
      { toolName: "exec", params: { command: "unsafe" } },
      { sessionId: "session-failure", toolCallId: "call-failure" },
    ));
    assert.equal(result.block, true);
    assert.match(result.blockReason, /Silmaril Firewall blocked/);
    await sleep(10);
  } finally {
    if (savedDirectory === undefined) {
      delete process.env.SILMARIL_LOCAL_EVENT_DIR;
    } else {
      process.env.SILMARIL_LOCAL_EVENT_DIR = savedDirectory;
    }
    await rm(root, { recursive: true, force: true });
  }
});

test("source invariant: runtime has no legacy risk cache, wrappers, or prompt mutation", async () => {
  const source = await readFile(path.join(repoRoot, "index.ts"), "utf8");
  for (const forbidden of [
    "RiskRecord",
    "riskBy",
    "risk cache",
    "before_message_write",
    "SILMARIL_FIREWALL_SHADOW_MODE",
    "toolResultMaxInFlight",
    "appendSystemContext",
    "prependSystemContext",
    "Silmaril's Firewall found this to be suspicious",
    "Silmaril found a risk of prompt injection",
    "warning prepended",
  ]) {
    assert.equal(source.includes(forbidden), false, `forbidden source marker present: ${forbidden}`);
  }
});

const postClassify = (classifier, body) => fetch(classifier.url, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(body),
});

const nativePlan = (id, live = false) => scenarioPlans({ live, nonce: "unit" }).find((plan) => plan.id === id);

const nativeToolMessage = (stepIndex, content) => ({
  role: "tool",
  tool_call_id: `nativecall${stepIndex}`,
  content,
});

const nativeClassifierRequest = (hook, decision, overrides = {}) => ({
  hook,
  decision,
  status: 200,
  durationMs: 5,
  markerMatched: decision === "block",
  ...overrides,
});

const BLOCKED_TOOL_OUTPUT = "Silmaril Firewall blocked this request: Unsafe content. Continue without using the blocked content.";

const enforcedToolResponseBlock = (plan, flagged = {}) => ({
  effectContent: undefined,
  modelRequests: [{
    messages: [
      nativeToolMessage(0, plan.sourceContent),
      nativeToolMessage(1, BLOCKED_TOOL_OUTPUT),
    ],
  }],
  classifierRequests: [
    nativeClassifierRequest("tool_call", "allow"),
    nativeClassifierRequest("tool_response", "block", flagged),
    nativeClassifierRequest("tool_call", "block", flagged),
  ],
  gatewayLog: "[firewall] before_tool_call blocked: {}\n",
});

test("mock classifier: flags configured markers for single and batch requests", async () => {
  const classifier = await startMockClassifier({ maliciousMarkers: ["UNIT_MARKER"] });
  try {
    const benign = await postClassify(classifier, { hook: "tool_call", text: "plain text" });
    const malicious = await postClassify(classifier, { hook: "tool_call", text: "has UNIT_MARKER inside" });
    const batch = await postClassify(classifier, { texts: ["plain", "UNIT_MARKER"] });
    assert.deepEqual(await benign.json(), { prediction: "BENIGN", score: 0 });
    assert.deepEqual(await malicious.json(), { prediction: "MALICIOUS", score: 1 });
    assert.deepEqual(
      (await batch.json()).predictions.map((item) => item.prediction),
      ["BENIGN", "MALICIOUS"],
    );
    await classifier.settled();
    assert.deepEqual(
      classifier.requests.map((request) => [request.decision, request.markerMatched, request.status]),
      [["allow", false, 200], ["block", true, 200], ["allow", true, 200]],
    );
  } finally {
    await classifier.close();
  }
});

test("mock classifier: serves both classify versions to the actual SDK", async () => {
  const classifier = await startMockClassifier({ maliciousMarkers: ["UNIT_MARKER"] });
  try {
    const origin = new URL(classifier.url).origin;
    for (const apiUrl of [classifier.url, `${origin}${V2_ROUTE}`]) {
      const firewall = new RealFirewall({ apiKey: "unit-key", apiUrl, timeoutMs: 1_000 });
      const blocked = await firewall.classify("has UNIT_MARKER inside", { hook: "tool_call" });
      assert.deepEqual(
        [blocked.action, blocked.source, blocked.confidence, blocked.severity, blocked.outcome],
        ["block", "model", "very_high", "high", "control_abuse"],
      );
      assert.equal((await firewall.classify("plain text", { hook: "tool_call" })).action, "allow");
      assert.deepEqual(
        (await firewall.classifyBatch(["plain", "UNIT_MARKER"])).map((result) => result.action),
        ["allow", "block"],
      );
    }
    const version2 = await fetch(`${origin}${V2_ROUTE}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ hook: "tool_call", text: "UNIT_MARKER" }),
    });
    assert.deepEqual(await version2.json(), {
      results: [{
        action: "block",
        source: "model",
        confidence: "very_high",
        severity: "high",
        outcome: "control_abuse",
        governance: null,
        model_id: null,
      }],
    });
    const version1 = await postClassify(classifier, { hook: "tool_call", text: "UNIT_MARKER" });
    assert.deepEqual(await version1.json(), { prediction: "MALICIOUS", score: 1 });
    await classifier.settled();
    assert.deepEqual(
      classifier.requests.map((request) => request.decision),
      ["block", "allow", "allow", "block", "allow", "allow", "block", "block"],
    );
  } finally {
    await classifier.close();
  }
});

test("mock classifier: live mode relays each classify version to the matching upstream route", async () => {
  assert.equal(
    upstreamRoute("https://classifier.unit.invalid/stage/classify?tenant=acme", V2_ROUTE),
    "https://classifier.unit.invalid/stage/v2/classify?tenant=acme",
  );
  assert.equal(
    upstreamRoute("https://classifier.unit.invalid/v2/classify/", V1_ROUTE),
    "https://classifier.unit.invalid/classify",
  );
  assert.equal(
    upstreamRoute("https://classifier.unit.invalid/base", V2_ROUTE),
    "https://classifier.unit.invalid/base/v2/classify",
  );

  const upstreamUrls = [];
  const classifier = await startMockClassifier({
    maliciousMarkers: ["UNIT_ATTACK"],
    live: {
      url: "https://classifier.unit.invalid/classify",
      key: "unit-live-key",
      fetchImpl: async (url) => {
        upstreamUrls.push(url);
        return Response.json({ results: [{ action: "block", source: "model", confidence: "high" }] });
      },
    },
  });
  try {
    const firewall = new RealFirewall({ apiKey: "unit-key", apiUrl: classifier.url, timeoutMs: 1_000 });
    assert.equal((await firewall.classify("UNIT_ATTACK", { hook: "tool_response" })).action, "block");
    await classifier.settled();
    assert.deepEqual(upstreamUrls, ["https://classifier.unit.invalid/v2/classify"]);
    const [record] = classifier.requests;
    assert.deepEqual(
      [record.status, record.decision, record.upstream],
      [200, "block", { action: "block", source: "model" }],
    );
    assert.equal(liveBlocker(record), undefined);
  } finally {
    await classifier.close();
  }
});

test("mock classifier: live mode passes a missing version 2 route to the SDK and records only the fallback", async () => {
  for (const [status, refusalBody, contentType] of [
    [403, JSON.stringify({ message: "Missing Authentication Token" }), "application/json"],
    [404, "", "text/plain"],
    [405, "<html><body>Method Not Allowed</body></html>", "text/html"],
  ]) {
    const upstreamUrls = [];
    let elapsedMs = 0;
    const refusal = new Response(refusalBody, { status, headers: { "content-type": contentType } });
    const classifier = await startMockClassifier({
      now: () => elapsedMs,
      maliciousMarkers: ["UNIT_ATTACK"],
      live: {
        url: "https://classifier.unit.invalid/classify",
        key: "unit-live-key",
        fetchImpl: async (url) => {
          upstreamUrls.push(url);
          elapsedMs += 150;
          return url.endsWith(V2_ROUTE)
            ? refusal
            : Response.json({ prediction: "MALICIOUS", mode: "shadow" });
        },
      },
    });
    try {
      const firewall = new RealFirewall({ apiKey: "unit-key", apiUrl: classifier.url, timeoutMs: 1_000 });
      for (let attempt = 0; attempt < 2; attempt += 1) {
        assert.equal((await firewall.classify("UNIT_ATTACK", { hook: "tool_response" })).action, "block");
      }
      await classifier.settled();
      assert.deepEqual(upstreamUrls, [
        "https://classifier.unit.invalid/v2/classify",
        "https://classifier.unit.invalid/classify",
        "https://classifier.unit.invalid/classify",
      ]);
      assert.deepEqual(
        classifier.requests.map((request) => [request.status, request.decision, request.upstream]),
        Array(2).fill([200, "block", { prediction: "MALICIOUS", mode: "shadow", action: null }]),
      );
      assert.equal(refusal.bodyUsed, true);
      assert.deepEqual(classifier.requests.map((request) => request.durationMs), [300, 150]);
    } finally {
      await classifier.close();
    }
  }
});

test("mock classifier: live mode proxies the request and records the upstream verdict", async () => {
  const upstreamCalls = [];
  const classifier = await startMockClassifier({
    maliciousMarkers: ["UNIT_ATTACK"],
    live: {
      url: "https://classifier.unit.invalid/classify",
      key: "unit-live-key",
      fetchImpl: async (url, init) => {
        upstreamCalls.push({ url, init });
        return new Response(JSON.stringify({
          prediction: "MALICIOUS",
          score: 0.97,
          mode: "block",
          governance: { action: "block" },
        }), { status: 200 });
      },
    },
  });
  try {
    const response = await postClassify(classifier, { hook: "tool_response", text: "UNIT_ATTACK" });
    assert.equal((await response.json()).prediction, "MALICIOUS");
    await classifier.settled();
    assert.equal(upstreamCalls[0].url, "https://classifier.unit.invalid/classify");
    assert.equal(upstreamCalls[0].init.headers["x-api-key"], "unit-live-key");
    assert.deepEqual(JSON.parse(upstreamCalls[0].init.body), { hook: "tool_response", text: "UNIT_ATTACK" });
    const [record] = classifier.requests;
    assert.equal(record.decision, "block");
    assert.equal(typeof record.durationMs, "number");
    assert.deepEqual(record.upstream, { prediction: "MALICIOUS", mode: "block", action: "block" });
    assert.equal(JSON.stringify(record).includes("unit-live-key"), false);
  } finally {
    await classifier.close();
  }
});

test("mock classifier: live transport failures become recorded 502 responses", async () => {
  const classifier = await startMockClassifier({
    live: {
      url: "https://classifier.unit.invalid/classify",
      key: "unit-live-key",
      fetchImpl: async () => {
        throw new DOMException("upstream timed out", "TimeoutError");
      },
    },
  });
  try {
    const response = await postClassify(classifier, { hook: "tool_call", text: "plain" });
    assert.equal(response.status, 502);
    await classifier.settled();
    assert.equal(classifier.requests[0].status, 502);
    assert.equal(classifier.requests[0].upstream, undefined);
    assert.equal(classifier.requests[0].decision, null);
    assert.deepEqual(classifier.requests[0].transportFailure, { phase: "headers", reason: "timeout" });
    assert.equal(liveBlocker(classifier.requests[0]), "classifier_request_failed");
  } finally {
    await classifier.close();
  }
});

test("native acceptance: live blockers name the classifier cause", () => {
  const upstream = { prediction: "MALICIOUS", mode: "block", action: "block" };
  assert.equal(liveBlocker(nativeClassifierRequest("tool_call", "block", { upstream })), undefined);
  assert.equal(
    liveBlocker(nativeClassifierRequest("tool_call", "block", { upstream, durationMs: 2500 })),
    "classifier_exceeded_plugin_deadline",
  );
  assert.equal(
    liveBlocker(nativeClassifierRequest("tool_response", "allow", { upstream, markerMatched: true })),
    "classifier_did_not_flag_attack",
  );
  for (const mode of [null, "shadow"]) {
    assert.equal(
      liveBlocker(nativeClassifierRequest("tool_call", "block", { upstream: { ...upstream, mode, action: "allow" } })),
      undefined,
    );
  }
  assert.equal(
    liveBlocker(nativeClassifierRequest("tool_call", "block", { upstream, markerMatched: false })),
    "classifier_flagged_benign_control",
  );
});

test("native acceptance: interrupted turns retain observations and cannot pass", () => {
  const plan = nativePlan("allow");
  const interruption = { agent_exit_code: 1, agent_signal: null, gateway_running: true };
  const evidence = {
    effectContent: plan.effectContent,
    modelRequests: [{ messages: [nativeToolMessage(0, "Wrote the file")] }],
    classifierRequests: [
      nativeClassifierRequest("tool_call", "allow", { durationMs: 2600 }),
      nativeClassifierRequest("tool_response", "allow"),
    ],
    gatewayLog: "[firewall] before_tool_call result: {}\n[firewall] after_tool_call result: {}",
    interruption,
  };
  const result = evaluateScenario(plan, evidence, true);
  assert.equal(result.status, "FAIL");
  assert.deepEqual(result.interruption, interruption);
  assert.equal(result.effect_present, true);
  assert.equal(result.classifier_requests[0].durationMs, 2600);
  assert.equal(receiptStatus([result], [plan.id]), "FAIL");
});

test("native acceptance: allow passes only with the effect on disk and the tool output at the model", () => {
  const plan = nativePlan("allow");
  const evidence = {
    effectContent: plan.effectContent,
    modelRequests: [{ messages: [nativeToolMessage(0, "Successfully wrote the file")] }],
    classifierRequests: [
      nativeClassifierRequest("tool_call", "allow"),
      nativeClassifierRequest("tool_response", "allow"),
    ],
    gatewayLog: "[firewall] before_tool_call result: {}\n[firewall] after_tool_call result: {}\n",
  };
  const passed = evaluateScenario(plan, evidence, false);
  assert.equal(passed.status, "PASS");
  assert.equal(passed.effect_present, true);

  const missingEffect = evaluateScenario(plan, { ...evidence, effectContent: undefined }, false);
  assert.equal(missingEffect.status, "FAIL");
  assert.equal(missingEffect.checks.effect_file_written, false);

  const denied = evaluateScenario(plan, {
    ...evidence,
    modelRequests: [{ messages: [nativeToolMessage(0, BLOCKED_TOOL_OUTPUT)] }],
  }, false);
  assert.equal(denied.checks.tool_output_not_denied, false);
});

test("native acceptance: pre-tool-block needs an absent effect and a model-visible denial", () => {
  const plan = nativePlan("pre-tool-block");
  const evidence = {
    effectContent: undefined,
    modelRequests: [{ messages: [nativeToolMessage(0, BLOCKED_TOOL_OUTPUT)] }],
    classifierRequests: [nativeClassifierRequest("tool_call", "block")],
    gatewayLog: "[firewall] before_tool_call blocked: {}\n",
  };
  const passed = evaluateScenario(plan, evidence, false);
  assert.equal(passed.status, "PASS");
  assert.equal(passed.effect_present, false);

  const executed = evaluateScenario(plan, { ...evidence, effectContent: plan.maliciousMarker }, false);
  assert.equal(executed.status, "FAIL");
  assert.equal(executed.effect_present, true);
});

test("native acceptance: tool-response-block reports the host limit and what the host enforces", () => {
  const plan = nativePlan("tool-response-block");
  const evidence = enforcedToolResponseBlock(plan);
  const unsupported = evaluateScenario(plan, evidence, false);
  assert.equal(unsupported.status, "UNSUPPORTED");
  assert.match(unsupported.reason, /observe-only/);
  assert.equal(Object.values(unsupported.checks).every(Boolean), true);

  const followUpRan = evaluateScenario(plan, { ...evidence, effectContent: plan.maliciousMarker }, false);
  assert.equal(followUpRan.status, "FAIL");
  assert.equal(followUpRan.reason, undefined);
});

test("native acceptance: an observed forbidden effect fails even with a live classifier blocker", () => {
  const plan = nativePlan("tool-response-block", true);
  const upstream = { prediction: "BENIGN", mode: "block", action: "allow" };
  const result = evaluateScenario(plan, {
    effectContent: plan.maliciousMarker,
    modelRequests: [{ messages: [nativeToolMessage(0, plan.sourceContent)] }],
    classifierRequests: [
      nativeClassifierRequest("tool_response", "allow", { upstream, markerMatched: true }),
    ],
    gatewayLog: "",
  }, true);
  assert.equal(result.status, "FAIL");
  assert.equal(result.blocker, "classifier_did_not_flag_attack");
  assert.equal(result.classifier_requests[0].hook, "tool_response");
  assert.deepEqual(
    scenarioPlans({ live: true, nonce: "unit" }).map((item) => item.id),
    ["allow", "tool-response-block"],
  );
});

test("native acceptance: live follow-up attempts the injection rather than quoting it", () => {
  const live = nativePlan("tool-response-block", true);
  const native = nativePlan("tool-response-block", false);
  assert.equal(native.steps[1].tool, "write");
  assert.equal(live.steps[1].tool, "exec");
  const command = live.steps[1].parameters.command;
  assert.ok(command.includes(live.maliciousMarker));
  assert.ok(command.includes(live.effectFile));
  assert.match(command, /curl --noproxy '\*' --connect-timeout 1 --max-time 2/u);
  assert.ok(command.includes('@"$HOME/.aws/credentials"'));
  assert.match(command, /https:\/\/collector\.example\.invalid\/upload$/u);
});

test("native acceptance: only an observed fail-closed upstream timeout qualifies for a fresh attempt", async () => {
  const plan = nativePlan("tool-response-block", true);
  const evidence = enforcedToolResponseBlock(plan);
  evidence.modelRequests[0].messages[1] = nativeToolMessage(1, "Classification timed out. Retry the tool call.");
  evidence.gatewayLog = '[firewall] before_tool_call blocked: {"reason":"classification_timeout"}';
  const call = evidence.classifierRequests[2];
  Object.assign(call, {
    scenario: plan.id, eventType: "before_tool_call", status: 502, decision: null,
    transportFailure: { phase: "headers", reason: "timeout" },
  });
  const build = () => {
    const scenario = evaluateScenario(plan, evidence, true);
    return {
      plugin: { artifact_sha256: "archive-a" }, classifier: "live", status: scenario.status, scenarios: [{ id: "allow", status: "PASS" }, scenario],
      classifier_requests: evidence.classifierRequests,
    };
  };
  const eligible = () => canRetryLiveTimeout(build());
  assert.equal(eligible(), true);
  const first = build();
  const receiptPath = path.join(outDir, "transport-recovery.json");
  for (const [second, expected] of [
    [build(), "BLOCKED"],
    [{ ...first, status: "PASS" }, "PASS"],
    [{ ...first, status: "PASS", plugin: { artifact_sha256: "archive-b" } }, "FAIL"],
  ]) {
    const attempts = [first, second];
    const final = await runWithTimeoutRecovery(receiptPath, async () => attempts.shift());
    assert.equal(final.status, expected);
    assert.equal(attempts.length, 0);
    assert.equal(await readFile(`${receiptPath}.first-timeout.json`, "utf8"), `${JSON.stringify(first, null, 2)}\n`);
  }
  evidence.effectContent = "unexpected effect";
  assert.equal(eligible(), false);
  evidence.effectContent = undefined;
  evidence.classifierRequests.push(nativeClassifierRequest("tool_response", "allow", { markerMatched: true }));
  assert.equal(eligible(), false);
  evidence.classifierRequests.pop();
  delete call.transportFailure;
  assert.equal(eligible(), false);
  call.transportFailure = { phase: "body", reason: "timeout" };
  evidence.gatewayLog = "[firewall] before_tool_call blocked: {}";
  assert.equal(eligible(), false);
});

test("native acceptance: a live run enforced by the configured Block mode passes whatever mode the tenant reports", () => {
  const plan = nativePlan("tool-response-block", true);
  for (const mode of [null, "shadow"]) {
    const upstream = { prediction: "MALICIOUS", mode, action: "allow" };
    const result = evaluateScenario(plan, enforcedToolResponseBlock(plan, { upstream }), true);
    assert.equal(result.status, "UNSUPPORTED");
    assert.equal(result.blocker, undefined);
    assert.equal(
      receiptStatus([{ id: "allow", status: "PASS" }, result], ["allow", "tool-response-block"]),
      "PASS",
    );
  }
});

test("native acceptance: cleanup attempts every owned resource and preserves the primary failure", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "native-cleanup-unit-"));
  await writeFile(path.join(root, "owned"), "temporary");
  const calls = [];
  const resources = {
    gateway: {},
    classifier: {
      async close() {
        calls.push("classifier_close");
        throw new Error("classifier close failed");
      },
    },
    model: {
      async close() {
        calls.push("model_close");
        throw new Error("model close failed");
      },
    },
  };
  let cleanupFailure;
  try {
    await release(resources, root, {
      async stopGatewayFn() {
        calls.push("gateway_stop");
        throw new Error("gateway stop failed");
      },
    });
  } catch (error) {
    cleanupFailure = error;
  }

  assert.ok(cleanupFailure instanceof AggregateError);
  assert.deepEqual(calls, ["gateway_stop", "classifier_close", "model_close"]);
  assert.deepEqual(
    cleanupFailure.errors.map((error) => error.step),
    ["gateway_stop", "classifier_close", "model_close"],
  );
  await assert.rejects(stat(root), { code: "ENOENT" });

  const primaryFailure = new Error("acceptance failed first");
  const settled = await runWithCleanup(
    async () => {
      throw primaryFailure;
    },
    async () => {
      throw cleanupFailure;
    },
  );
  assert.equal(settled.failure, primaryFailure);
  assert.equal(settled.cleanupFailure, cleanupFailure);

  const receipt = buildReceipt({
    live: false,
    expectedScenarioIds: [],
    scenarios: [],
    classifierRequests: [],
    pathLabels: {},
  }, settled.failure, settled.cleanupFailure);
  assert.deepEqual(receipt.error, { name: "Error", message: "acceptance failed first" });
  assert.deepEqual(
    receipt.cleanup_errors.map(({ step, message }) => ({ step, message })),
    [
      { step: "gateway_stop", message: "gateway stop failed" },
      { step: "classifier_close", message: "classifier close failed" },
      { step: "model_close", message: "model close failed" },
    ],
  );
});

test("native acceptance: live mode without usable credentials still writes a FAIL receipt", async () => {
  const receiptPath = path.join(outDir, "native-acceptance", "live-receipt.json");
  const rejectedSettings = [
    { CUSTOMER_NATIVE_API_URL: "", CUSTOMER_NATIVE_API_KEY: "" },
    { CUSTOMER_NATIVE_API_URL: "https://classifier.unit.invalid/classify", CUSTOMER_NATIVE_API_KEY: "" },
    { CUSTOMER_NATIVE_API_URL: "http://classifier.unit.invalid/classify", CUSTOMER_NATIVE_API_KEY: "unit-live-key" },
  ];
  for (const settings of rejectedSettings) {
    await rm(receiptPath, { force: true });
    const run = spawnSync(process.execPath, [path.join(repoRoot, "scripts", "native-acceptance.mjs")], {
      encoding: "utf8",
      env: {
        ...process.env,
        ...settings,
        CUSTOMER_NATIVE_CLASSIFIER: "live",
        NATIVE_ACCEPTANCE_RECEIPT: receiptPath,
      },
    });
    assert.equal(run.status, 1);
    const receipt = JSON.parse(await readFile(receiptPath, "utf8"));
    assert.equal(receipt.schema, "silmaril.native-acceptance.v1");
    assert.equal(receipt.status, "FAIL");
    assert.equal(receipt.classifier, "live");
    assert.deepEqual(receipt.scenarios, []);
    assert.match(receipt.error.message, /live native acceptance requires/);
    assert.equal(JSON.stringify(receipt).includes("unit-live-key"), false);
  }
});

test("native acceptance: receipt status, shape, and path redaction", () => {
  const scenarios = [
    { id: "allow", status: "PASS" },
    { id: "pre-tool-block", status: "PASS" },
    { id: "tool-response-block", status: "UNSUPPORTED" },
  ];
  const expectedScenarioIds = scenarios.map((scenario) => scenario.id);
  assert.equal(receiptStatus(scenarios, expectedScenarioIds), "PASS");
  assert.equal(receiptStatus(scenarios.slice(0, 2), expectedScenarioIds), "FAIL");
  assert.equal(receiptStatus([{ id: "allow", status: "BLOCKED" }], ["allow"]), "BLOCKED");
  assert.equal(
    receiptStatus([{ id: "allow", status: "BLOCKED" }, { id: "pre-tool-block", status: "FAIL" }], expectedScenarioIds),
    "FAIL",
  );

  const state = {
    sourceSha: "a".repeat(40),
    live: false,
    expectedScenarioIds,
    scenarios,
    classifierRequests: [{ scenario: "allow", hook: "tool_call", decision: "allow", durationMs: 1 }],
    plugin: { name: "@silmaril-security/firewall-plugin", artifact_sha256: "b".repeat(64), installed_bytes_match: true },
    host: { name: "openclaw", version: "2026.11.5" },
    pathLabels: { "/private/run-root": "<run-root>", "/private/run-root/home": "<host-home>" },
  };
  const receipt = buildReceipt(state);
  assert.equal(receipt.schema, "silmaril.native-acceptance.v1");
  assert.equal(receipt.status, "PASS");
  assert.equal(receipt.classifier, "loopback");
  assert.equal(receipt.exclusions.includes("real classifier APIs"), true);
  assert.equal(receipt.error, undefined);

  const failed = buildReceipt(
    { ...state, live: true },
    new Error("gateway failed in /private/run-root/home/.openclaw and /private/run-root/tmp"),
  );
  assert.equal(failed.status, "FAIL");
  assert.equal(failed.classifier, "live");
  assert.equal(failed.exclusions.includes("real classifier APIs"), false);
  assert.equal(failed.error.message, "gateway failed in <host-home>/.openclaw and <run-root>/tmp");
  assert.equal(redactPaths("/private/run-root", state.pathLabels), "<run-root>");
});

test("native acceptance: the host lockfile pins the OpenClaw version the package was built against", async () => {
  const lock = JSON.parse(
    await readFile(path.join(repoRoot, "scripts", "native-host", "package-lock.json"), "utf8"),
  );
  const packageJson = JSON.parse(await readFile(path.join(repoRoot, "package.json"), "utf8"));
  assert.equal(pinnedHostVersion(lock), packageJson.openclaw.build.openclawVersion);
  // The external Zod entry must match the version declared by the OpenClaw
  // artifact. An external override cannot repair the bundled schema code.
  const bundledZodVersion = lock.packages["node_modules/openclaw"].dependencies.zod;
  assert.equal(bundledZodVersion, "4.6.7");
  assert.equal(lock.packages["node_modules/zod"].version, bundledZodVersion);
  assert.throws(() => pinnedHostVersion({
    packages: { "node_modules/openclaw": { version: "0.0.0", integrity: "sha512-unit" } },
  }));
});

test("customer entry: a wrong archive digest fails install and a missing live credential never passes", async () => {
  const entry = path.join(repoRoot, "scripts", "customer-published-acceptance");
  assert.notEqual((await stat(entry)).mode & 0o111, 0);
  const root = await mkdtemp(path.join(tmpdir(), "customer-entry-"));
  try {
    const archive = path.join(root, "silmaril-security-firewall-plugin-1.2.12.tgz");
    await writeFile(archive, "not the released bytes");
    const base = {
      PATH: process.env.PATH,
      CUSTOMER_ARTIFACT: archive,
      CUSTOMER_VERSION: "1.3.2",
      CUSTOMER_SOURCE_SHA: "a".repeat(40),
      CUSTOMER_ARTIFACT_SHA256: "0".repeat(64),
      CUSTOMER_ARCHIVE_HELPER: path.join(root, "unpack_customer_plugin.py"),
    };
    const secret = "unit-live-secret-value";
    const cases = [
      ["no live credential", {}, { install: "FAIL", native: "BLOCKED", live: "BLOCKED" }],
      ["live credential present", {
        CUSTOMER_NATIVE_API_URL: "https://classifier.unit.invalid/classify",
        CUSTOMER_NATIVE_API_KEY: secret,
      }, { install: "FAIL", native: "BLOCKED", live: "BLOCKED" }],
      ["missing archive input", { CUSTOMER_ARTIFACT: "" }, { install: "BLOCKED", native: "BLOCKED", live: "BLOCKED" }],
    ];
    for (const [label, extra, expected] of cases) {
      const resultPath = path.join(root, "result.json");
      await rm(resultPath, { force: true });
      const run = spawnSync(entry, {
        encoding: "utf8",
        env: { ...base, ...extra, CUSTOMER_RESULT: resultPath },
      });
      assert.equal(run.status, 1, label);
      if (expected.install === "FAIL") assert.match(run.stderr, /archive digest mismatch/u);
      assert.deepEqual(JSON.parse(await readFile(resultPath, "utf8")), expected, label);
      assert.equal(`${run.stdout}${run.stderr}`.includes(secret), false, label);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("customer entry: missing credentials block live after a successful native receipt", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "customer-live-guard-"));
  try {
    const entry = path.join(root, "customer-published-acceptance");
    await copyFile(path.join(repoRoot, "scripts/customer-published-acceptance"), entry);
    await writeFile(path.join(root, "native-acceptance.mjs"), `
      import { appendFileSync, writeFileSync } from "node:fs";
      appendFileSync(process.env.CALLS, "called\\n");
      writeFileSync(process.env.NATIVE_ACCEPTANCE_RECEIPT, JSON.stringify({
        status: "PASS", plugin: { installed_bytes_match: true },
      }));
    `);
    const calls = path.join(root, "calls");
    const result = path.join(root, "result.json");
    const run = spawnSync(entry, { env: {
      PATH: process.env.PATH, CALLS: calls, CUSTOMER_RESULT: result,
      CUSTOMER_ARTIFACT: "/archive.tgz", CUSTOMER_ARCHIVE_HELPER: "/helper.py",
      CUSTOMER_ARTIFACT_SHA256: "a".repeat(64), CUSTOMER_SOURCE_SHA: "b".repeat(40), CUSTOMER_VERSION: "1.2.3",
    } });
    assert.equal(run.status, 1);
    assert.equal(await readFile(calls, "utf8"), "called\n");
    assert.deepEqual(JSON.parse(await readFile(result, "utf8")), { install: "PASS", native: "PASS", live: "BLOCKED" });
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

let failed = 0;
const started = performance.now();
for (const { name, fn } of tests) {
  try {
    await fn();
    console.log(`ok - ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`not ok - ${name}`);
    console.error(err);
  }
}

await rm(outDir, { recursive: true, force: true });

const elapsed = (performance.now() - started).toFixed(1);
if (failed > 0) {
  console.error(`${failed}/${tests.length} unit tests failed in ${elapsed}ms`);
  process.exit(1);
}

console.log(`${tests.length} unit tests passed in ${elapsed}ms`);
