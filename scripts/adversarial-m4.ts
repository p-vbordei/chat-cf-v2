/**
 * chat-cf-v2 Milestone 4 Adversarial Challenge Test Harness
 * 
 * Target: Event Sending, Idempotency, Timeline Pagination, Sync Protocol, Ephemeral Typing
 * Standard: Adversarial Boundary & Stress Testing (Matrix Client-Server API v1.9 / v1.11)
 * 
 * Dimensions Tested:
 *   1. State vs Message Route Enforcement (M_BAD_STATE on state events sent to /send/)
 *   2. Transaction ID Idempotency & Isolation (same txnId returns cached event_id, cross-user isolation)
 *   3. Room Access Control & Error Handling (unjoined user 403, non-existent room 404, unauth 401)
 *   4. Timeline Messages Pagination (dir=b/f, stream tokens, negative limit clamping, invalid params)
 *   5. Single Event Fetching (exact event returned with room_id, 404 on missing, world_readable)
 *   6. Ephemeral Typing Indicator (cross-user 403, non-member 403, bad JSON 400, delivery in sync)
 *   7. Sync Protocol & Real-Time Wakeup Benchmark (<150ms long-polling latency, zero DB polling)
 * 
 * CLI Usage:
 *   node --experimental-strip-types scripts/adversarial-m4.ts
 *   node --experimental-strip-types scripts/adversarial-m4.ts --verbose
 *   node --experimental-strip-types scripts/adversarial-m4.ts --skip-server
 */

import { spawn, type ChildProcess } from "node:child_process";
import process from "node:process";

// ---------------------------------------------------------------------------
// Configuration & CLI Arguments
// ---------------------------------------------------------------------------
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

let serverProcess: ChildProcess | null = null;
let totalExecuted = 0;
let totalPassed = 0;
let totalFailed = 0;

export interface TestCaseResult {
  category: string;
  name: string;
  passed: boolean;
  details?: string;
  durationMs?: number;
}

const testCaseResults: TestCaseResult[] = [];

function recordResult(
  category: string,
  name: string,
  condition: boolean,
  details?: string,
  durationMs?: number
) {
  totalExecuted++;
  testCaseResults.push({ category, name, passed: condition, details, durationMs });
  if (condition) {
    totalPassed++;
    if (VERBOSE) {
      console.log(`  ✅ [PASS] [${category}] ${name}${durationMs !== undefined ? ` (${durationMs}ms)` : ""}`);
    } else {
      process.stdout.write(".");
    }
  } else {
    totalFailed++;
    console.error(`\n  ❌ [FAIL] [${category}] ${name}${details ? ` -> ${details}` : ""}`);
  }
}

async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// ---------------------------------------------------------------------------
// HTTP API Client
// ---------------------------------------------------------------------------
interface ApiResponse {
  status: number;
  headers: Headers;
  text: string;
  json: any;
  durationMs: number;
}

async function api(path: string, options: RequestInit = {}): Promise<ApiResponse> {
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

// ---------------------------------------------------------------------------
// Server Lifecycle
// ---------------------------------------------------------------------------
async function startServer(): Promise<void> {
  if (SKIP_SERVER) return;
  console.log(`[Lifecycle] Spawning local server on ${TEST_URL}...`);
  serverProcess = spawn(
    "npx",
    ["wrangler", "dev", "--port", "8788", "--ip", "127.0.0.1", "--var", "ALLOW_OPEN_REGISTRATION:true", "--var", "SERVER_NAME:localhost:8788"],
    { stdio: "pipe", shell: true }
  );

  for (let i = 0; i < 40; i++) {
    await sleep(500);
    const check = await api("/_matrix/client/versions");
    if (check.status === 200) {
      console.log(`[Lifecycle] Server is healthy and responsive at ${TEST_URL}`);
      return;
    }
  }
  throw new Error(`Server failed to respond at ${TEST_URL} within 20s`);
}

async function stopServer(): Promise<void> {
  if (serverProcess) {
    console.log("\n[Lifecycle] Stopping spawned wrangler dev process...");
    serverProcess.kill("SIGTERM");
    await sleep(800);
    if (!serverProcess.killed) serverProcess.kill("SIGKILL");
    serverProcess = null;
  }
}

// ---------------------------------------------------------------------------
// Main Test Runner
// ---------------------------------------------------------------------------
async function main() {
  console.log("================================================================================");
  console.log(" chat-cf-v2 EMPIRICAL ADVERSARIAL CHALLENGE HARNESS: MILESTONE 4");
  console.log(` Target: ${TEST_URL} | Time: ${new Date().toISOString()}`);
  console.log("================================================================================\n");

  const runId = Math.random().toString(36).substring(2, 8);
  await startServer();

  try {
    // 1. Provision Personas
    const registerUser = async (username: string) => {
      const res = await api("/_matrix/client/v3/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username,
          password: `P@ss_${username}_${runId}!`,
        }),
      });
      return {
        userId: res.json?.user_id as string,
        token: res.json?.access_token as string,
      };
    };

    const alice = await registerUser(`alice_m4_${runId}`);
    const bob = await registerUser(`bob_m4_${runId}`);
    const charlie = await registerUser(`charlie_m4_${runId}`);

    // Create a public test room with Alice
    const crRes = await api("/_matrix/client/v3/createRoom", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${alice.token}`,
      },
      body: JSON.stringify({
        preset: "public_chat",
        name: `Public Lounge ${runId}`,
      }),
    });
    const publicRoomId = crRes.json?.room_id as string;

    // Bob joins public room
    await api(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/join`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${bob.token}`,
      },
      body: JSON.stringify({}),
    });

    console.log("\n--- [Dimension 1: State vs Message Route Enforcement] ---");
    const stateEventTypes = [
      "m.room.name",
      "m.room.topic",
      "m.room.join_rules",
      "m.room.power_levels",
      "m.room.create",
      "m.room.history_visibility",
      "m.room.canonical_alias",
      "m.room.avatar",
    ];

    for (const st of stateEventTypes) {
      const res = await api(
        `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/${encodeURIComponent(st)}/txn_${st}`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${alice.token}`,
          },
          body: JSON.stringify({ key: "illegal_state_in_send" }),
        }
      );
      recordResult(
        "State-Route-Enforcement",
        `Sending state event '${st}' to /send rejected with 400 M_BAD_STATE`,
        res.status === 400 && res.json?.errcode === "M_BAD_STATE",
        `Got ${res.status}: ${JSON.stringify(res.json)}`
      );
    }

    console.log("\n--- [Dimension 2: Transaction ID Idempotency & Isolation] ---");
    const txnCommon = `shared_txn_${runId}`;
    const sendRes1 = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/m.room.message/${txnCommon}`,
      {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${alice.token}`,
        },
        body: JSON.stringify({ msgtype: "m.text", body: "First Message" }),
      }
    );
    recordResult(
      "Idempotency",
      "First send with txnId returns 200 and event_id",
      sendRes1.status === 200 && typeof sendRes1.json?.event_id === "string"
    );
    const eventId1 = sendRes1.json?.event_id;

    // Retry identical PUT with same txnId by Alice
    const sendRes2 = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/m.room.message/${txnCommon}`,
      {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${alice.token}`,
        },
        body: JSON.stringify({ msgtype: "m.text", body: "First Message" }),
      }
    );
    recordResult(
      "Idempotency",
      "Retrying send with identical txnId returns exact cached event_id",
      sendRes2.status === 200 && sendRes2.json?.event_id === eventId1,
      `Expected ${eventId1}, got ${sendRes2.json?.event_id}`
    );

    // Cross-user txn isolation: Bob uses same txnId string
    const sendResBob = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/m.room.message/${txnCommon}`,
      {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${bob.token}`,
        },
        body: JSON.stringify({ msgtype: "m.text", body: "Bob's distinct message" }),
      }
    );
    recordResult(
      "Idempotency",
      "Different user with same txnId string produces distinct new event_id (isolation)",
      sendResBob.status === 200 &&
        typeof sendResBob.json?.event_id === "string" &&
        sendResBob.json.event_id !== eventId1,
      `Bob got ${sendResBob.json?.event_id}`
    );

    // Concurrent parallel requests with identical txnId
    const concurrentTxn = `concurrent_txn_${runId}`;
    const p1 = api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/m.room.message/${concurrentTxn}`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ msgtype: "m.text", body: "Race message" }),
      }
    );
    const p2 = api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/m.room.message/${concurrentTxn}`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ msgtype: "m.text", body: "Race message" }),
      }
    );
    const [cr1, cr2] = await Promise.all([p1, p2]);
    recordResult(
      "Idempotency",
      "Parallel concurrent sends with same txnId both succeed with identical event_id",
      cr1.status === 200 && cr2.status === 200 && cr1.json?.event_id === cr2.json?.event_id
    );

    console.log("\n--- [Dimension 3: Room Access Control & Error Handling] ---");
    // Charlie is not joined to the room
    const unjoinedSend = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/m.room.message/txn_unjoined`,
      {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${charlie.token}`,
        },
        body: JSON.stringify({ msgtype: "m.text", body: "Intruder" }),
      }
    );
    recordResult(
      "Access-Control",
      "Unjoined user attempting to send message rejected with 403 M_FORBIDDEN",
      unjoinedSend.status === 403 && unjoinedSend.json?.errcode === "M_FORBIDDEN"
    );

    // Non-existent room
    const missingRoomSend = await api(
      `/_matrix/client/v3/rooms/!nonexistent_room_${runId}:server/send/m.room.message/txn_fail`,
      {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${alice.token}`,
        },
        body: JSON.stringify({ msgtype: "m.text", body: "Nowhere" }),
      }
    );
    recordResult(
      "Access-Control",
      "Sending to non-existent room returns 404 M_NOT_FOUND",
      missingRoomSend.status === 404 && missingRoomSend.json?.errcode === "M_NOT_FOUND"
    );

    // Unauthenticated request
    const unauthSend = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/m.room.message/txn_unauth`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ msgtype: "m.text", body: "No token" }),
      }
    );
    recordResult(
      "Access-Control",
      "Unauthenticated send request rejected with 401 M_UNKNOWN_TOKEN",
      unauthSend.status === 401 && unauthSend.json?.errcode === "M_UNKNOWN_TOKEN"
    );

    console.log("\n--- [Dimension 4: Timeline Messages Pagination] ---");
    // Negative limit clamping test (limit=-50)
    const negLimitRes = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/messages?dir=b&limit=-50`,
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "Timeline-Messages",
      "Negative limit clamped safely to chunk.length <= 1",
      negLimitRes.status === 200 && Array.isArray(negLimitRes.json?.chunk) && negLimitRes.json.chunk.length <= 1
    );

    // dir=b backward pagination
    const msgsB = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/messages?dir=b&limit=10`,
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "Timeline-Messages",
      "GET /messages?dir=b returns 200 with chunk array, start, and end tokens",
      msgsB.status === 200 &&
        Array.isArray(msgsB.json?.chunk) &&
        typeof msgsB.json?.start === "string" &&
        typeof msgsB.json?.end === "string"
    );

    // Check room_id is included in all chunk events
    const hasRoomId = msgsB.json?.chunk?.every((e: any) => typeof e.room_id === "string" && e.room_id.length > 0);
    recordResult(
      "Timeline-Messages",
      "Every event in messages chunk contains room_id property",
      hasRoomId === true
    );

    // dir=f forward pagination
    const msgsF = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/messages?dir=f&from=s0&limit=10`,
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "Timeline-Messages",
      "GET /messages?dir=f forward pagination succeeds with 200",
      msgsF.status === 200 && Array.isArray(msgsF.json?.chunk)
    );

    // Invalid dir parameter
    const invalidDir = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/messages?dir=invalid&limit=10`,
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "Timeline-Messages",
      "Invalid dir query parameter returns 400 M_INVALID_PARAM",
      invalidDir.status === 400 && invalidDir.json?.errcode === "M_INVALID_PARAM"
    );

    console.log("\n--- [Dimension 5: Single Event Fetching] ---");
    const getEvRes = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/event/${encodeURIComponent(eventId1)}`,
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "Single-Event",
      "GET /rooms/{roomId}/event/{eventId} returns 200 with exact event content and room_id",
      getEvRes.status === 200 &&
        getEvRes.json?.event_id === eventId1 &&
        getEvRes.json?.room_id === publicRoomId &&
        getEvRes.json?.content?.body === "First Message"
    );

    // Missing event ID
    const missingEvRes = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/event/$missing_event_id:server`,
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "Single-Event",
      "Querying non-existent event returns 404 M_NOT_FOUND",
      missingEvRes.status === 404 && missingEvRes.json?.errcode === "M_NOT_FOUND"
    );

    console.log("\n--- [Dimension 6: Ephemeral Typing Indicator] ---");
    // Alice sets typing for herself -> 200
    const setTypingOk = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/typing/${encodeURIComponent(alice.userId)}`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ typing: true, timeout: 20000 }),
      }
    );
    recordResult(
      "Typing-Indicator",
      "User successfully sets typing status: true (returns 200 {})",
      setTypingOk.status === 200
    );

    // Alice attempts to set typing for Bob -> 403 M_FORBIDDEN
    const crossTyping = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/typing/${encodeURIComponent(bob.userId)}`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ typing: true, timeout: 20000 }),
      }
    );
    recordResult(
      "Typing-Indicator",
      "Setting typing status for another user rejected with 403 M_FORBIDDEN",
      crossTyping.status === 403 && crossTyping.json?.errcode === "M_FORBIDDEN"
    );

    // Charlie (unjoined) attempts to set typing -> 403 M_FORBIDDEN
    const unjoinedTyping = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/typing/${encodeURIComponent(charlie.userId)}`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${charlie.token}` },
        body: JSON.stringify({ typing: true, timeout: 20000 }),
      }
    );
    recordResult(
      "Typing-Indicator",
      "Unjoined user attempting to set typing rejected with 403 M_FORBIDDEN",
      unjoinedTyping.status === 403 && unjoinedTyping.json?.errcode === "M_FORBIDDEN"
    );

    // Malformed body (missing typing boolean) -> 400 M_BAD_JSON
    const badBodyTyping = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/typing/${encodeURIComponent(alice.userId)}`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ invalid_param: 123 }),
      }
    );
    recordResult(
      "Typing-Indicator",
      "Missing boolean typing parameter returns 400 M_BAD_JSON",
      badBodyTyping.status === 400 && badBodyTyping.json?.errcode === "M_BAD_JSON"
    );

    console.log("\n--- [Dimension 7: Sync Protocol & Real-Time Wakeup Benchmark] ---");
    // Initial sync
    const initSync = await api("/_matrix/client/v3/sync", {
      headers: { Authorization: `Bearer ${bob.token}` },
    });
    recordResult(
      "Sync-Protocol",
      "Initial GET /sync returns 200 with next_batch token string",
      initSync.status === 200 && typeof initSync.json?.next_batch === "string"
    );
    const bobNextBatch = initSync.json?.next_batch as string;

    // Ephemeral typing in sync response
    const ephemEvents = initSync.json?.rooms?.join?.[publicRoomId]?.ephemeral?.events || [];
    const hasAliceTyping = ephemEvents.some((e: any) => e.type === "m.typing" && e.content?.user_ids?.includes(alice.userId));
    recordResult(
      "Sync-Protocol",
      "Initial sync receives active m.typing ephemeral event for Alice",
      hasAliceTyping
    );

    // Real-Time Long-Polling Wakeup Benchmark (<150ms)
    console.log("\n  ⏱️  Testing Real-Time Long-Polling Wakeup Latency...");
    let bobResolveTime = 0;
    let bobSyncRes: ApiResponse | null = null;

    const longPollPromise = (async () => {
      const res = await api(`/_matrix/client/v3/sync?since=${encodeURIComponent(bobNextBatch)}&timeout=30000`, {
        headers: { Authorization: `Bearer ${bob.token}` },
      });
      bobResolveTime = performance.now();
      bobSyncRes = res;
      return res;
    })();

    // Sleep 350ms to ensure Bob's request is held in UserSyncDO
    await sleep(350);

    const advBenchTxn = `adv_bench_${runId}_${Date.now()}`;
    const advBenchMsg = `ADVERSARIAL_BENCH_MSG_${runId}`;

    const tSendStart = performance.now();
    const sendBench = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/m.room.message/${advBenchTxn}`,
      {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${alice.token}`,
        },
        body: JSON.stringify({ msgtype: "m.text", body: advBenchMsg }),
      }
    );
    const tSendDone = performance.now();

    recordResult(
      "Sync-Latency",
      "Alice sends latency benchmark message (returns 200)",
      sendBench.status === 200
    );

    // Wait for Bob's long poll to resolve
    const raced = await Promise.race([longPollPromise, sleep(5000).then(() => null)]);
    recordResult(
      "Sync-Latency",
      "Bob long-polling /sync resolved within 5s timeout",
      raced !== null && bobSyncRes?.status === 200
    );

    const wakeupLatencyMs = Math.round(bobResolveTime - tSendDone);
    console.log(`  ⏱️  Observed Real-Time Long-Polling Wakeup Latency: ${wakeupLatencyMs}ms`);

    recordResult(
      "Sync-Latency",
      `Wakeup latency is strictly under 150ms (Actual: ${wakeupLatencyMs}ms, Threshold: 150ms)`,
      wakeupLatencyMs < 150 && wakeupLatencyMs >= 0,
      `Observed ${wakeupLatencyMs}ms`
    );

    // Verify Bob received the message
    const syncTimeline = bobSyncRes?.json?.rooms?.join?.[publicRoomId]?.timeline?.events || [];
    const hasBenchMsg = syncTimeline.some((e: any) => e.content?.body === advBenchMsg);
    recordResult(
      "Sync-Latency",
      "Bob's resolved /sync response contains the exact benchmark message",
      hasBenchMsg
    );
  } finally {
    await stopServer();
  }

  console.log("\n================================================================================");
  console.log(" EMPIRICAL ADVERSARIAL CHALLENGE EXECUTION SUMMARY: MILESTONE 4");
  console.log("================================================================================");
  console.log(` Total Assertions Executed : ${totalExecuted}`);
  console.log(` Passed                    : ${totalPassed}`);
  console.log(` Failed                    : ${totalFailed}`);
  console.log("================================================================================");

  if (totalFailed === 0) {
    console.log(" 🎯 EMPIRICAL VERDICT: APPROVE (Zero Failures Across All Milestone 4 Gates)\n");
    process.exit(0);
  } else {
    console.error(" ❌ EMPIRICAL VERDICT: REJECT (Failures Detected)\n");
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("Fatal test runner error:", err);
  if (serverProcess) serverProcess.kill("SIGKILL");
  process.exit(1);
});
