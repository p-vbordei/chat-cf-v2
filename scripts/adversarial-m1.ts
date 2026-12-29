/**
 * chat-cf-v2 Milestone 1 Adversarial Challenge Test Harness
 * 
 * Target: Discovery, CORS, Routing Edge Cases, D1 Migrations, and Crypto
 * Mode: Adversarial Boundary & Stress Testing
 * 
 * Dimensions Tested:
 *   1. Malformed and disallowed HTTP methods on discovery endpoints
 *   2. Unusual Origin and Access-Control-Request-Headers combinations on OPTIONS preflight
 *   3. URL-encoded characters and route dispatching edge cases
 *   4. D1 migration replay and schema idempotency checks
 *   5. Cryptographic boundary, timing safety, and random ID collisions
 */

import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import { DatabaseSync } from "node:sqlite";
import process from "node:process";
import {
  b64u8,
  buildDeviceId,
  buildEventId,
  buildMediaId,
  buildRoomId,
  buildToken,
  buildUser,
  hashPassword,
  newSalt,
  timingSafeEqual,
  u8b64,
  verifyPassword,
} from "../src/ids.ts";

const args = process.argv.slice(2);
const getArg = (flag: string): string | null => {
  const match = args.find((a) => a.startsWith(`${flag}=`));
  if (match) return match.split("=")[1];
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) return args[idx + 1];
  return null;
};
const hasFlag = (flag: string): boolean => args.includes(flag);

const TEST_URL = process.env.TEST_URL || getArg("--url") || "http://127.0.0.1:8788";
const SKIP_SERVER = hasFlag("--skip-server") || Boolean(process.env.SKIP_SERVER);
const VERBOSE = hasFlag("--verbose") || Boolean(process.env.VERBOSE);

const parsedUrl = new URL(TEST_URL);
const SERVER_HOST = parsedUrl.hostname;
const SERVER_PORT = parseInt(parsedUrl.port || "8788", 10);

let serverProcess: ChildProcess | null = null;
let totalExecuted = 0;
let totalPassed = 0;
let totalFailed = 0;
const testCaseResults: Array<{
  category: string;
  name: string;
  passed: boolean;
  details?: string;
}> = [];

function recordResult(category: string, name: string, condition: boolean, details?: string) {
  totalExecuted++;
  if (condition) {
    totalPassed++;
    testCaseResults.push({ category, name, passed: true });
    if (VERBOSE) {
      console.log(`  ✅ [PASS] ${category}: ${name}`);
    }
  } else {
    totalFailed++;
    testCaseResults.push({ category, name, passed: false, details });
    console.error(`  ❌ [FAIL] ${category}: ${name}${details ? ` -> ${details}` : ""}`);
  }
}

async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

interface ApiResponse {
  status: number;
  headers: Headers;
  text: string;
  json: any;
  durationMs: number;
}

async function req(path: string, options: RequestInit = {}): Promise<ApiResponse> {
  const url = path.startsWith("http") ? path : `${TEST_URL}${path}`;
  const t0 = performance.now();
  try {
    const res = await fetch(url, options);
    const durationMs = Math.round(performance.now() - t0);
    const text = await res.text();
    let json: any = null;
    try {
      json = JSON.parse(text);
    } catch {}
    return { status: res.status, headers: res.headers, text, json, durationMs };
  } catch (err: any) {
    const durationMs = Math.round(performance.now() - t0);
    return {
      status: 0,
      headers: new Headers(),
      text: err.message || String(err),
      json: null,
      durationMs,
    };
  }
}

interface RawResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
  raw: string;
}

function rawRequest(method: string, path: string, headers: Record<string, string> = {}): Promise<RawResponse> {
  return new Promise((resolve) => {
    const client = net.createConnection({ host: SERVER_HOST, port: SERVER_PORT }, () => {
      let reqStr = `${method} ${path} HTTP/1.1\r\nHost: ${SERVER_HOST}:${SERVER_PORT}\r\nConnection: close\r\n`;
      for (const [k, v] of Object.entries(headers)) {
        reqStr += `${k}: ${v}\r\n`;
      }
      reqStr += "\r\n";
      client.write(reqStr);
    });
    client.setTimeout(2000, () => {
      client.destroy();
      finish();
    });
    let data = "";
    client.on("data", (chunk) => {
      data += chunk.toString();
      // If we got headers and Content-Length, check if full body received
      const splitIdx = data.indexOf("\r\n\r\n");
      if (splitIdx !== -1) {
        const head = data.slice(0, splitIdx);
        const match = /content-length:\s*(\d+)/i.exec(head);
        if (match) {
          const expectedLen = parseInt(match[1], 10);
          if (data.length >= splitIdx + 4 + expectedLen) {
            client.end();
            finish();
          }
        }
      }
    });
    let done = false;
    function finish() {
      if (done) return;
      done = true;
      const splitIdx = data.indexOf("\r\n\r\n");
      const head = splitIdx !== -1 ? data.slice(0, splitIdx) : data;
      const body = splitIdx !== -1 ? data.slice(splitIdx + 4) : "";
      const lines = head.split("\r\n");
      const statusLine = lines[0] || "";
      const statusParts = statusLine.split(" ");
      const status = parseInt(statusParts[1] || "0", 10);
      const parsedHeaders: Record<string, string> = {};
      for (let i = 1; i < lines.length; i++) {
        const colon = lines[i].indexOf(":");
        if (colon !== -1) {
          parsedHeaders[lines[i].slice(0, colon).toLowerCase().trim()] = lines[i].slice(colon + 1).trim();
        }
      }
      resolve({ status, headers: parsedHeaders, body, raw: data });
    }
    client.on("end", finish);
    client.on("error", (err) => {
      if (done) return;
      done = true;
      resolve({ status: 0, headers: {}, body: err.message, raw: "" });
    });
  });
}

async function isServerHealthy(): Promise<boolean> {
  try {
    const res = await fetch(`${TEST_URL}/_matrix/client/versions`, {
      signal: AbortSignal.timeout(1500),
    });
    return res.status === 200;
  } catch {
    return false;
  }
}

async function startServerIfNeeded(): Promise<void> {
  if (SKIP_SERVER) {
    console.log(`[Lifecycle] --skip-server specified. Using server at ${TEST_URL}`);
    return;
  }

  if (await isServerHealthy()) {
    console.log(`[Lifecycle] Server is already active at ${TEST_URL}`);
    return;
  }

  console.log(`[Lifecycle] Starting local wrangler dev on ${TEST_URL}...`);
  serverProcess = spawn(
    "npx",
    [
      "wrangler",
      "dev",
      "--port",
      String(SERVER_PORT),
      "--ip",
      SERVER_HOST,
      "--var",
      "ALLOW_OPEN_REGISTRATION:true",
      "--var",
      `SERVER_NAME:${SERVER_HOST}:${SERVER_PORT}`,
    ],
    {
      stdio: "pipe",
      shell: true,
      detached: false,
    }
  );

  serverProcess.stdout?.on("data", (chunk) => {
    if (VERBOSE) process.stdout.write(chunk.toString());
  });
  serverProcess.stderr?.on("data", (chunk) => {
    if (VERBOSE) process.stderr.write(chunk.toString());
  });

  for (let i = 0; i < 40; i++) {
    await sleep(500);
    if (await isServerHealthy()) {
      console.log(`[Lifecycle] Server is healthy and responsive at ${TEST_URL}`);
      return;
    }
  }

  throw new Error(`[Lifecycle] Server failed to start at ${TEST_URL} within timeout.`);
}

async function stopServer(): Promise<void> {
  if (serverProcess) {
    console.log("\n[Lifecycle] Stopping spawned server process...");
    serverProcess.kill("SIGTERM");
    await sleep(800);
    if (!serverProcess.killed) {
      serverProcess.kill("SIGKILL");
    }
    serverProcess = null;
  }
}

process.on("exit", () => {
  if (serverProcess) {
    try {
      serverProcess.kill("SIGKILL");
    } catch {}
  }
});
process.on("SIGINT", async () => {
  await stopServer();
  process.exit(1);
});
process.on("SIGTERM", async () => {
  await stopServer();
  process.exit(1);
});

// ==============================================================================
// ADVERSARIAL TEST SUITE
// ==============================================================================

async function runAdversarialSuite() {
  console.log("================================================================================");
  console.log(" chat-cf-v2 ADVERSARIAL CHALLENGE TEST SUITE (MILESTONE 1)");
  console.log(` Target Server: ${TEST_URL}`);
  console.log("================================================================================\n");

  await startServerIfNeeded();

  // ----------------------------------------------------------------------------
  // SECTION 1: MALFORMED & DISALLOWED HTTP METHODS ON DISCOVERY ENDPOINTS
  // ----------------------------------------------------------------------------
  console.log("\n── Section 1: Malformed & Disallowed HTTP Methods on Discovery Endpoints ──");

  const discoveryEndpoints = [
    "/.well-known/matrix/client",
    "/.well-known/matrix/server",
    "/_matrix/client/versions",
    "/_matrix/client/v3/capabilities",
    "/_matrix/client/v3/login",
    "/",
  ];

  // Standard HTTP methods that are disallowed on GET discovery endpoints
  const disallowedStandardMethods = ["POST", "PUT", "DELETE", "PATCH", "PROPFIND"];

  for (const ep of discoveryEndpoints) {
    for (const m of disallowedStandardMethods) {
      const res = await req(ep, { method: m });
      const is404 = res.status === 404;
      const not500 = res.status !== 500 && res.status !== 0;
      const hasCors = res.headers.get("access-control-allow-origin") === "*";
      const isJsonErr = res.json?.errcode === "M_NOT_FOUND";

      recordResult(
        "HTTP Standard Disallowed",
        `${m} ${ep} -> 404 M_NOT_FOUND with CORS`,
        is404 && not500 && hasCors && isJsonErr,
        `status=${res.status}, body=${res.text.slice(0, 100)}, cors=${res.headers.get("access-control-allow-origin")}`
      );
    }
  }

  // Raw TCP socket tests for low-level HTTP methods:
  // 1. TRACE: handled by worker router -> must return 404 M_NOT_FOUND with CORS
  for (const ep of discoveryEndpoints) {
    const rawTrace = await rawRequest("TRACE", ep);
    const is404 = rawTrace.status === 404;
    const hasCors = rawTrace.headers["access-control-allow-origin"] === "*";
    const hasJsonErr = rawTrace.body.includes("M_NOT_FOUND");
    recordResult(
      "HTTP TRACE Handling",
      `TRACE ${ep} (raw socket) -> 404 M_NOT_FOUND with CORS`,
      is404 && hasCors && hasJsonErr,
      `status=${rawTrace.status}, cors=${rawTrace.headers["access-control-allow-origin"]}`
    );
  }

  // 2. RFC non-standard arbitrary verbs (FOOBAR, CUSTOM_VERB):
  // Workerd runtime rejects non-standard verbs with 501 Not Implemented before entering JS
  for (const ep of ["/.well-known/matrix/client", "/_matrix/client/versions"]) {
    for (const customVerb of ["FOOBAR", "CUSTOM_VERB"]) {
      const rawCustom = await rawRequest(customVerb, ep);
      // Workerd returns 501 Not Implemented (clean rejection, no 500 server crash or isolate panic)
      const isCleanRejection = rawCustom.status === 501 && rawCustom.body.includes("Unrecognized request method");
      recordResult(
        "HTTP Non-Standard Verb",
        `${customVerb} ${ep} (raw socket) -> 501 Not Implemented clean platform rejection`,
        isCleanRejection,
        `status=${rawCustom.status}, body=${rawCustom.body.trim()}`
      );
    }
  }

  // 3. Client fetch constraint: verify WHATWG fetch blocks forbidden method (TRACE, CONNECT)
  let fetchBlocksTrace = false;
  try {
    await fetch(`${TEST_URL}/_matrix/client/versions`, { method: "TRACE" });
  } catch (e: any) {
    fetchBlocksTrace = e.message.includes("unsupported") || e.message.includes("forbidden");
  }
  recordResult(
    "HTTP Client Fetch Safety",
    "WHATWG fetch correctly forbids client-side TRACE execution",
    fetchBlocksTrace
  );

  let fetchBlocksConnect = false;
  try {
    await fetch(`${TEST_URL}/_matrix/client/versions`, { method: "CONNECT" });
  } catch (e: any) {
    fetchBlocksConnect = e.message.includes("unsupported") || e.message.includes("forbidden");
  }
  recordResult(
    "HTTP Client Fetch Safety",
    "WHATWG fetch correctly forbids client-side CONNECT execution",
    fetchBlocksConnect
  );

  // 4. HEAD on discovery endpoints
  for (const ep of discoveryEndpoints) {
    const headRes = await req(ep, { method: "HEAD" });
    recordResult(
      "HTTP HEAD Method",
      `HEAD ${ep} -> handled cleanly without 500 error`,
      headRes.status !== 500 && headRes.status !== 0,
      `status=${headRes.status}`
    );
  }

  // ----------------------------------------------------------------------------
  // SECTION 2: UNUSUAL ORIGIN & ACCESS-CONTROL-REQUEST-HEADERS COMBINATIONS (OPTIONS)
  // ----------------------------------------------------------------------------
  console.log("\n── Section 2: Unusual Origin & Preflight Header Combinations (OPTIONS) ──");

  const testOrigins = [
    { label: "null origin (iframe/sandbox)", origin: "null" },
    { label: "file origin", origin: "file://" },
    { label: "standard localhost", origin: "http://localhost:3000" },
    { label: "Cinny web client", origin: "https://cinny.in" },
    { label: "FluffyChat web client", origin: "https://chat.fluffychat.im" },
    { label: "third-party untrusted domain", origin: "https://malicious-attacker.evil.example.org" },
    { label: "custom port & scheme", origin: "https://sub.domain.corp:9443" },
    { label: "Firefox extension origin", origin: "moz-extension://a1b2c3d4-e5f6-7890-abcd-ef1234567890" },
    { label: "Chrome extension origin", origin: "chrome-extension://abcdefghijklmnopqrstuvwxyz123456" },
    { label: "IPv6 host origin", origin: "https://[::1]:8080" },
    { label: "wildcard origin request", origin: "*" },
    { label: "4000-char giant origin", origin: `https://${"a".repeat(3900)}.example.com` },
  ];

  const testHeaderCombinations = [
    { label: "empty string", headers: "" },
    { label: "standard minimal", headers: "Authorization, Content-Type" },
    { label: "all standard preflights", headers: "Authorization, Content-Type, Accept, X-Requested-With, Origin" },
    { label: "Matrix MSC headers", headers: "X-Matrix-Client-Version, Org-Matrix-MSC3575, X-Device-ID" },
    { label: "unusual casing", headers: "AuThOrIzAtIoN, cOnTeNt-TyPe, x-ReQuEsTeD-wItH" },
    { label: "special characters", headers: "!@#$%^&*()_+~" },
    { label: "whitespace padded", headers: "  Authorization  ,   Content-Type  " },
    {
      label: "massive 100-header list",
      headers: Array.from({ length: 100 }, (_, i) => `X-Custom-Header-${i}`).join(", "),
    },
  ];

  const targetRoutesForPreflight = [
    "/.well-known/matrix/client",
    "/_matrix/client/versions",
    "/_matrix/client/v3/capabilities",
    "/_matrix/client/v3/login",
    "/_matrix/client/v3/rooms/!fake:server/send/m.room.message/txn123",
    "/non_existent_route_preflight",
  ];

  for (const route of targetRoutesForPreflight) {
    for (const originCase of testOrigins) {
      const res = await req(route, {
        method: "OPTIONS",
        headers: {
          Origin: originCase.origin,
          "Access-Control-Request-Method": "POST",
          "Access-Control-Request-Headers": "Authorization, Content-Type",
        },
      });

      const is204 = res.status === 204;
      const emptyBody = res.text === "" || res.text === null;
      const corsOrigin = res.headers.get("access-control-allow-origin") === "*";
      const corsMethods = res.headers.get("access-control-allow-methods");
      const hasMethods =
        corsMethods?.includes("GET") &&
        corsMethods?.includes("POST") &&
        corsMethods?.includes("PUT") &&
        corsMethods?.includes("DELETE") &&
        corsMethods?.includes("OPTIONS");
      const hasMaxAge = Boolean(res.headers.get("access-control-max-age"));

      recordResult(
        "CORS Preflight",
        `OPTIONS ${route} with ${originCase.label} -> 204 No Content with wildcard CORS`,
        is204 && emptyBody && corsOrigin && Boolean(hasMethods) && hasMaxAge,
        `status=${res.status}, bodyLen=${res.text.length}, allow-origin=${res.headers.get("access-control-allow-origin")}`
      );
    }

    for (const hdrCase of testHeaderCombinations) {
      const res = await req(route, {
        method: "OPTIONS",
        headers: {
          Origin: "http://localhost:3000",
          "Access-Control-Request-Method": "PUT",
          "Access-Control-Request-Headers": hdrCase.headers,
        },
      });

      const is204 = res.status === 204;
      const emptyBody = res.text === "" || res.text === null;
      const corsOrigin = res.headers.get("access-control-allow-origin") === "*";
      const corsHeaders = res.headers.get("access-control-allow-headers");
      const hasReqHeaders = Boolean(corsHeaders);

      recordResult(
        "CORS Headers",
        `OPTIONS ${route} with ACRH (${hdrCase.label}) -> 204 No Content`,
        is204 && emptyBody && corsOrigin && hasReqHeaders,
        `status=${res.status}, allow-headers=${corsHeaders}`
      );
    }
  }

  // Preflight with unexpected payload body (defensive against malformed clients)
  const optWithBody = await req("/_matrix/client/versions", {
    method: "OPTIONS",
    headers: {
      Origin: "http://localhost:3000",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ unexpected: "preflight payload" }),
  });
  recordResult(
    "CORS Preflight",
    "OPTIONS with request payload body -> 204 No Content with empty response body",
    optWithBody.status === 204 && optWithBody.text === "",
    `status=${optWithBody.status}, text="${optWithBody.text}"`
  );

  // ----------------------------------------------------------------------------
  // SECTION 3: URL-ENCODED CHARACTERS & ROUTE DISPATCHING BOUNDARIES
  // ----------------------------------------------------------------------------
  console.log("\n── Section 3: URL-Encoded Characters & Route Dispatching Boundaries ──");

  // Slash normalization
  const doubleSlashRes = await req("//.well-known//matrix/client");
  recordResult(
    "Route Normalization",
    "Double slashes: `//.well-known//matrix/client` -> resolves to 200",
    doubleSlashRes.status === 200 && doubleSlashRes.json?.["m.homeserver"]?.base_url !== undefined,
    `status=${doubleSlashRes.status}`
  );

  const tripleSlashRes = await req("///_matrix///client///versions");
  recordResult(
    "Route Normalization",
    "Triple slashes: `///_matrix///client///versions` -> resolves to 200",
    tripleSlashRes.status === 200 && Array.isArray(tripleSlashRes.json?.versions),
    `status=${tripleSlashRes.status}`
  );

  const trailingSlashWk = await req("/.well-known/matrix/client/");
  recordResult(
    "Route Normalization",
    "Trailing slash: `/.well-known/matrix/client/` -> resolves to 200",
    trailingSlashWk.status === 200 && trailingSlashWk.json?.["m.homeserver"]?.base_url !== undefined,
    `status=${trailingSlashWk.status}`
  );

  const trailingSlashVers = await req("/_matrix/client/versions/");
  recordResult(
    "Route Normalization",
    "Trailing slash: `/_matrix/client/versions/` -> resolves to 200",
    trailingSlashVers.status === 200 && Array.isArray(trailingSlashVers.json?.versions),
    `status=${trailingSlashVers.status}`
  );

  // Path traversal attempts
  const dotDotPath = await req("/_matrix/client/../../_matrix/client/versions");
  recordResult(
    "Path Traversal",
    "Path with `..`: `/_matrix/client/../../_matrix/client/versions` -> resolved or 404, never 500",
    (dotDotPath.status === 200 || dotDotPath.status === 404) && dotDotPath.status !== 500,
    `status=${dotDotPath.status}`
  );

  const encodedDots = await req("/_matrix/client/%2e%2e/versions");
  recordResult(
    "Path Traversal",
    "Encoded dots `%2e%2e` -> safe 404 M_NOT_FOUND, never 500 or directory leak",
    encodedDots.status === 404 && encodedDots.json?.errcode === "M_NOT_FOUND",
    `status=${encodedDots.status}, json=${JSON.stringify(encodedDots.json)}`
  );

  // Encoded slash (%2F)
  const encodedSlash = await req("/_matrix%2Fclient%2Fversions");
  recordResult(
    "Encoded Characters",
    "Encoded slash `%2F` in route path -> safe 404 M_NOT_FOUND",
    encodedSlash.status === 404 && encodedSlash.json?.errcode === "M_NOT_FOUND",
    `status=${encodedSlash.status}`
  );

  // Null byte injection
  const nullByteInPath = await req("/_matrix/client/versions%00");
  recordResult(
    "Null Byte Injection",
    "Null byte `%00` in endpoint path -> safe 404 M_NOT_FOUND, never 500 crash",
    nullByteInPath.status === 404 && nullByteInPath.json?.errcode === "M_NOT_FOUND",
    `status=${nullByteInPath.status}`
  );

  const nullByteInSegment = await req("/_matrix/client/%00/capabilities");
  recordResult(
    "Null Byte Injection",
    "Null byte in version parameter `%00` -> safe response (200 wildcard or 404), never 500",
    (nullByteInSegment.status === 200 || nullByteInSegment.status === 404) && nullByteInSegment.status !== 500,
    `status=${nullByteInSegment.status}`
  );

  // Malformed percent encodings
  const malformedPercents = [
    { label: "unterminated percent (%)", path: "/_matrix/client/versions%" },
    { label: "single hex digit (%2)", path: "/_matrix/client/versions%2" },
    { label: "invalid hex chars (%ZZ)", path: "/_matrix/client/versions%ZZ" },
    { label: "incomplete UTF-8 sequence (%E0%A4%A)", path: "/_matrix/client/versions%E0%A4%A" },
  ];

  for (const mp of malformedPercents) {
    const res = await req(mp.path);
    recordResult(
      "Malformed URL Encoding",
      `Malformed encoding: ${mp.label} -> safe handled response, never 500`,
      res.status !== 500 && res.status !== 0 && (res.status === 404 || res.status === 200),
      `status=${res.status}, body=${res.text.slice(0, 80)}`
    );
  }

  // Unicode & Emoji in paths
  const unicodePath = await req("/_matrix/client/versions/日本語");
  recordResult(
    "Unicode in Path",
    "Unicode CJK in extra segment -> 404 M_NOT_FOUND with CORS",
    unicodePath.status === 404 && unicodePath.headers.get("access-control-allow-origin") === "*",
    `status=${unicodePath.status}`
  );

  const emojiPath = await req("/_matrix/client/versions/🚀");
  recordResult(
    "Unicode in Path",
    "Emoji in extra segment -> 404 M_NOT_FOUND with CORS",
    emojiPath.status === 404 && emojiPath.headers.get("access-control-allow-origin") === "*",
    `status=${emojiPath.status}`
  );

  // Very long URLs & deep segment nesting
  const deeplyNested = await req("/_matrix/client/" + "sub/".repeat(100) + "versions");
  recordResult(
    "Extreme URLs",
    "Deeply nested path (100 segments) -> 404 M_NOT_FOUND without stack overflow",
    deeplyNested.status === 404 && deeplyNested.status !== 500,
    `status=${deeplyNested.status}`
  );

  const giantSegment = await req("/_matrix/client/" + "x".repeat(3500));
  recordResult(
    "Extreme URLs",
    "Giant URL segment (3500 chars) -> safe 404 M_NOT_FOUND without crash",
    giantSegment.status === 404 && giantSegment.status !== 500,
    `status=${giantSegment.status}`
  );

  // Query parameter variations
  const queryEmpty = await req("/_matrix/client/versions?");
  recordResult(
    "Query Parameters",
    "Trailing `?` on versions -> 200 OK",
    queryEmpty.status === 200 && Array.isArray(queryEmpty.json?.versions),
    `status=${queryEmpty.status}`
  );

  const queryWithParams = await req("/_matrix/client/versions?client=cinny&foo=bar&num=123");
  recordResult(
    "Query Parameters",
    "Query string on versions -> 200 OK ignored without error",
    queryWithParams.status === 200 && Array.isArray(queryWithParams.json?.versions),
    `status=${queryWithParams.status}`
  );

  // Version wildcard {ver} matching
  const testVersions = ["v3", "r0", "v1.11", "v1.9", "unstable", "v0"];
  for (const v of testVersions) {
    const capRes = await req(`/_matrix/client/${v}/capabilities`);
    recordResult(
      "Version Wildcard",
      `GET /_matrix/client/${v}/capabilities -> 200 OK via {ver} routing`,
      capRes.status === 200 && capRes.json?.capabilities !== undefined,
      `status=${capRes.status}`
    );

    const loginRes = await req(`/_matrix/client/${v}/login`);
    recordResult(
      "Version Wildcard",
      `GET /_matrix/client/${v}/login -> 200 OK via {ver} routing`,
      loginRes.status === 200 && Array.isArray(loginRes.json?.flows),
      `status=${loginRes.status}`
    );
  }

  // ----------------------------------------------------------------------------
  // SECTION 4: D1 MIGRATION REPLAY & SCHEMA IDEMPOTENCY CHECKS
  // ----------------------------------------------------------------------------
  console.log("\n── Section 4: D1 Migration Replay & Schema Idempotency Checks ──");

  const migration0 = fs.readFileSync("migrations/0000_init.sql", "utf-8");
  const migration1 = fs.readFileSync("migrations/0001_performance_idx.sql", "utf-8");

  // In-memory test using Node.js DatabaseSync
  const testDb = new DatabaseSync(":memory:");

  // Test 4.1: Initial application of 0000_init.sql
  let m0Run1Ok = false;
  try {
    testDb.exec(migration0);
    m0Run1Ok = true;
  } catch (e: any) {
    m0Run1Ok = false;
  }
  recordResult("D1 Migrations", "0000_init.sql first execution succeeds", m0Run1Ok);

  // Test 4.2: Replay of 0000_init.sql (Idempotency)
  let m0Run2Ok = false;
  try {
    testDb.exec(migration0);
    m0Run2Ok = true;
  } catch (e: any) {
    m0Run2Ok = false;
  }
  recordResult("D1 Migrations", "0000_init.sql replay is fully idempotent (no error on re-exec)", m0Run2Ok);

  // Test 4.3: Initial application of 0001_performance_idx.sql
  let m1Run1Ok = false;
  try {
    testDb.exec(migration1);
    m1Run1Ok = true;
  } catch (e: any) {
    m1Run1Ok = false;
  }
  recordResult("D1 Migrations", "0001_performance_idx.sql first execution succeeds", m1Run1Ok);

  // Test 4.4: Replay of 0001_performance_idx.sql (Idempotency)
  let m1Run2Ok = false;
  try {
    testDb.exec(migration1);
    m1Run2Ok = true;
  } catch (e: any) {
    m1Run2Ok = false;
  }
  recordResult("D1 Migrations", "0001_performance_idx.sql replay is fully idempotent", m1Run2Ok);

  // Test 4.5: Verify all 5 tables exist
  const tables = (
    testDb
      .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;")
      .all() as Array<{ name: string }>
  ).map((r) => r.name);
  const expectedTables = ["events", "room_aliases", "room_members", "rooms", "users"];
  const allTablesExist = expectedTables.every((t) => tables.includes(t));
  recordResult(
    "D1 Schema",
    "All 5 expected tables exist in SQLite schema",
    allTablesExist,
    `found: ${JSON.stringify(tables)}`
  );

  // Test 4.6: Verify all 5 performance indexes exist
  const indexes = (
    testDb
      .prepare("SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_autoindex_%' ORDER BY name;")
      .all() as Array<{ name: string }>
  ).map((r) => r.name);
  const expectedIndexes = [
    "idx_events_room_seq",
    "idx_events_seq",
    "idx_events_state",
    "idx_room_aliases_room_id",
    "idx_room_members_user_membership",
  ];
  const allIndexesExist = expectedIndexes.every((idx) => indexes.includes(idx));
  recordResult(
    "D1 Schema",
    "All 5 performance indexes exist in SQLite schema",
    allIndexesExist,
    `found: ${JSON.stringify(indexes)}`
  );

  // Test 4.7: Monotonic seq in events table
  const insertEvent = testDb.prepare(`
    INSERT INTO events (event_id, room_id, sender, type, content, origin_server_ts)
    VALUES (?, ?, ?, ?, ?, ?)
  `);
  insertEvent.run("$ev1", "!room1", "@alice:localhost", "m.room.message", "{}", 1000);
  insertEvent.run("$ev2", "!room1", "@bob:localhost", "m.room.message", "{}", 1001);
  insertEvent.run("$ev3", "!room1", "@alice:localhost", "m.room.message", "{}", 1002);

  const seqs = (
    testDb.prepare("SELECT seq, event_id FROM events ORDER BY seq ASC;").all() as Array<{
      seq: number;
      event_id: string;
    }>
  ).map((r) => r.seq);
  const seqsMonotonic = seqs.length === 3 && seqs[0] === 1 && seqs[1] === 2 && seqs[2] === 3;
  recordResult(
    "D1 Data Integrity",
    "events.seq increments strictly monotonically (1, 2, 3)",
    seqsMonotonic,
    `seqs=${JSON.stringify(seqs)}`
  );

  // Test 4.8: Primary Key & Unique Constraints Enforcement
  let dupUserBlocked = false;
  try {
    testDb.prepare("INSERT INTO users (user_id, username, password_hash, salt, created_at) VALUES (?, ?, ?, ?, ?)")
      .run("@user1:localhost", "user1", "hash1", "salt1", Date.now());
    // Attempt duplicate primary key
    testDb.prepare("INSERT INTO users (user_id, username, password_hash, salt, created_at) VALUES (?, ?, ?, ?, ?)")
      .run("@user1:localhost", "user2", "hash2", "salt2", Date.now());
  } catch (e: any) {
    dupUserBlocked = e.message.includes("UNIQUE");
  }
  recordResult("D1 Constraints", "Duplicate users.user_id correctly blocked by PRIMARY KEY constraint", dupUserBlocked);

  let dupUsernameBlocked = false;
  try {
    testDb.prepare("INSERT INTO users (user_id, username, password_hash, salt, created_at) VALUES (?, ?, ?, ?, ?)")
      .run("@user2:localhost", "user1", "hash3", "salt3", Date.now());
  } catch (e: any) {
    dupUsernameBlocked = e.message.includes("UNIQUE");
  }
  recordResult("D1 Constraints", "Duplicate users.username correctly blocked by UNIQUE constraint", dupUsernameBlocked);

  let dupEventIdBlocked = false;
  try {
    insertEvent.run("$ev1", "!room2", "@alice:localhost", "m.room.message", "{}", 2000);
  } catch (e: any) {
    dupEventIdBlocked = e.message.includes("UNIQUE");
  }
  recordResult("D1 Constraints", "Duplicate events.event_id correctly blocked by UNIQUE constraint", dupEventIdBlocked);

  // Test 4.9: Migration Replay with existing data preserves rows
  let reapplyWithDataOk = false;
  try {
    testDb.exec(migration0);
    testDb.exec(migration1);
    const count = (testDb.prepare("SELECT COUNT(*) as c FROM events;").get() as { c: number }).c;
    reapplyWithDataOk = count === 3;
  } catch {
    reapplyWithDataOk = false;
  }
  recordResult(
    "D1 Migrations",
    "Migration replay on populated database preserves existing data cleanly",
    reapplyWithDataOk
  );

  // Test 4.10: Wrangler migration idempotency check via command line
  let wranglerMigrationsOk = false;
  try {
    const migCheck = spawn("npx", ["wrangler", "d1", "migrations", "apply", "chat_db", "--local"], {
      shell: true,
      stdio: "pipe",
    });
    let out = "";
    migCheck.stdout?.on("data", (c) => (out += c.toString()));
    migCheck.stderr?.on("data", (c) => (out += c.toString()));
    const exitCode = await new Promise<number>((res) => migCheck.on("close", res));
    wranglerMigrationsOk = exitCode === 0 && (out.includes("No migrations to apply") || out.includes("applied"));
  } catch {
    wranglerMigrationsOk = false;
  }
  recordResult(
    "D1 Migrations",
    "Wrangler D1 local migration runner reports idempotency ('No migrations to apply') cleanly",
    wranglerMigrationsOk
  );

  // ----------------------------------------------------------------------------
  // SECTION 5: CRYPTOGRAPHIC BOUNDARY, TIMING SAFETY & ID GENERATOR STRESS
  // ----------------------------------------------------------------------------
  console.log("\n── Section 5: Cryptographic Boundary, Timing Safety & ID Collision ──");

  // 5.1 Password hashing & verification
  const emptyPwd = await hashPassword("");
  const emptyVerify = await verifyPassword("", emptyPwd.hash, emptyPwd.salt);
  const emptyWrongVerify = await verifyPassword("notEmpty", emptyPwd.hash, emptyPwd.salt);
  recordResult(
    "Crypto PBKDF2",
    "Empty string password hashes and verifies correctly without false positives",
    emptyVerify === true && emptyWrongVerify === false
  );

  const giantPwdStr = "P@ssw0rd!".repeat(1000); // 9000 chars
  const giantPwd = await hashPassword(giantPwdStr);
  const giantVerify = await verifyPassword(giantPwdStr, giantPwd.hash, giantPwd.salt);
  const giantWrongVerify = await verifyPassword(giantPwdStr + "x", giantPwd.hash, giantPwd.salt);
  recordResult(
    "Crypto PBKDF2",
    "9,000-character password hashes and verifies correctly",
    giantVerify === true && giantWrongVerify === false
  );

  const unicodePwdStr = "🔑P@ssw0rd!_中文_العربية_🚀_🔒";
  const unicodePwd = await hashPassword(unicodePwdStr);
  const unicodeVerify = await verifyPassword(unicodePwdStr, unicodePwd.hash, unicodePwd.salt);
  recordResult(
    "Crypto PBKDF2",
    "Multi-byte Unicode & Emoji password hashes and verifies correctly",
    unicodeVerify === true
  );

  // 5.2 Defensive guard: Swapped parameters in verifyPassword(password, salt, hash)
  const normalPwd = await hashPassword("defensiveTest123");
  const swappedVerify = await verifyPassword("defensiveTest123", normalPwd.salt, normalPwd.hash);
  recordResult(
    "Crypto Defensive Guard",
    "verifyPassword handles swapped (salt, hash) arguments transparently",
    swappedVerify === true
  );

  // 5.3 Timing safe equal
  const bufA = new TextEncoder().encode("secret_token_12345");
  const bufB = new TextEncoder().encode("secret_token_12345");
  const bufDiffLength = new TextEncoder().encode("secret_token_1234");
  const bufDiffFirst = new TextEncoder().encode("xecret_token_12345");
  const bufDiffMid = new TextEncoder().encode("secret_tXken_12345");
  const bufDiffLast = new TextEncoder().encode("secret_token_1234X");

  recordResult(
    "Timing Safe Equal",
    "timingSafeEqual returns true for identical buffers",
    timingSafeEqual(bufA, bufB) === true
  );
  recordResult(
    "Timing Safe Equal",
    "timingSafeEqual returns false for different length buffers",
    timingSafeEqual(bufA, bufDiffLength) === false
  );
  recordResult(
    "Timing Safe Equal",
    "timingSafeEqual returns false for diff at index 0",
    timingSafeEqual(bufA, bufDiffFirst) === false
  );
  recordResult(
    "Timing Safe Equal",
    "timingSafeEqual returns false for diff at mid index",
    timingSafeEqual(bufA, bufDiffMid) === false
  );
  recordResult(
    "Timing Safe Equal",
    "timingSafeEqual returns false for diff at last index",
    timingSafeEqual(bufA, bufDiffLast) === false
  );
  recordResult(
    "Timing Safe Equal",
    "timingSafeEqual returns true for two empty buffers",
    timingSafeEqual(new Uint8Array(0), new Uint8Array(0)) === true
  );

  // 5.4 Base64URL encoding/decoding fidelity
  let b64FidelityOk = true;
  for (let i = 0; i < 50; i++) {
    const raw = crypto.getRandomValues(new Uint8Array(i));
    const encoded = u8b64(raw);
    const decoded = b64u8(encoded);
    if (!timingSafeEqual(raw, decoded)) {
      b64FidelityOk = false;
      break;
    }
    // Check URL-safe characters
    if (/[+/=]/.test(encoded)) {
      b64FidelityOk = false;
      break;
    }
  }
  recordResult(
    "Base64URL",
    "u8b64 and b64u8 maintain 100% roundtrip fidelity without padding or URL-unsafe chars",
    b64FidelityOk
  );

  // 5.5 Random ID generators & collision stress test
  const testTokens = new Set<string>();
  const testRooms = new Set<string>();
  const testEvents = new Set<string>();
  const testMedia = new Set<string>();
  const testDevices = new Set<string>();

  const ITERATIONS = 1000;
  for (let i = 0; i < ITERATIONS; i++) {
    testTokens.add(buildToken());
    testRooms.add(buildRoomId("localhost"));
    testEvents.add(buildEventId("localhost"));
    testMedia.add(buildMediaId());
    testDevices.add(buildDeviceId());
  }

  const zeroCollisions =
    testTokens.size === ITERATIONS &&
    testRooms.size === ITERATIONS &&
    testEvents.size === ITERATIONS &&
    testMedia.size === ITERATIONS &&
    testDevices.size === ITERATIONS;

  recordResult(
    "ID Entropy & Collisions",
    `1,000 iterations of random IDs generated with 0 collisions (Tokens: ${testTokens.size}, Rooms: ${testRooms.size}, Events: ${testEvents.size})`,
    zeroCollisions
  );

  // 5.6 buildUser formatting
  const formattedUser = buildUser("  Alice_Bob  ", "chat.example.com");
  recordResult(
    "ID Format",
    "buildUser trims whitespace and lowercases username: `@alice_bob:chat.example.com`",
    formattedUser === "@alice_bob:chat.example.com"
  );

  // ==============================================================================
  // SUMMARY & VERDICT
  // ==============================================================================
  console.log("\n================================================================================");
  console.log(" ADVERSARIAL CHALLENGE EXECUTION SUMMARY");
  console.log("================================================================================");
  console.log(` Total Assertions Executed: ${totalExecuted}`);
  console.log(`   Passed:  ${totalPassed}`);
  console.log(`   Failed:  ${totalFailed}`);

  const verdict = totalFailed === 0 ? "APPROVE" : "CHALLENGE_FAILED";
  console.log(`\n Verdict: ${verdict}`);
  console.log("================================================================================\n");

  await stopServer();

  if (totalFailed > 0) {
    process.exit(1);
  } else {
    process.exit(0);
  }
}

runAdversarialSuite().catch(async (e) => {
  console.error("Uncaught exception in adversarial suite:", e);
  await stopServer();
  process.exit(1);
});
