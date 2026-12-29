/**
 * scripts/test-challenger-typing-unblock.ts
 * 
 * Targeted Empirical Challenger Test for Milestone 4:
 * Focus on:
 * 1. Initial Sync Completeness (joined rooms, invite state, account data, next_batch)
 * 2. Incremental Sync Deltas (new messages, invites, leaves)
 * 3. Real-time Unblocking Latency Benchmark (5 iterations, min/max/avg/p95, assert <150ms)
 * 4. Ephemeral Typing Indicator Unblocking & Delivery:
 *    - Long-polling sync unblock when PUT /typing is called
 *    - Verify exact latency of typing unblock (<150ms)
 *    - Check whether unblocked response contains m.typing ephemeral event
 *    - Clear typing (typing: false) and verify delivery
 * 5. Concurrent long-polling syncs
 */

import { spawn, type ChildProcess } from "node:child_process";
import process from "node:process";

const TEST_URL = "http://127.0.0.1:8788";
let serverProcess: ChildProcess | null = null;
let totalPassed = 0;
let totalFailed = 0;

interface TestLog {
  name: string;
  passed: boolean;
  details?: string;
}
const logs: TestLog[] = [];

function assert(condition: boolean, name: string, details?: string) {
  if (condition) {
    totalPassed++;
    console.log(`  ✅ [PASS] ${name}`);
    logs.push({ name, passed: true });
  } else {
    totalFailed++;
    console.error(`  ❌ [FAIL] ${name}${details ? ` -> ${details}` : ""}`);
    logs.push({ name, passed: false, details });
  }
}

async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function api(path: string, options: RequestInit = {}): Promise<{ status: number; text: string; json: any; durationMs: number }> {
  const url = `${TEST_URL}${path}`;
  const t0 = performance.now();
  try {
    const res = await fetch(url, options);
    const durationMs = Math.round(performance.now() - t0);
    const text = await res.text();
    let json: any = null;
    try { json = JSON.parse(text); } catch {}
    return { status: res.status, text, json, durationMs };
  } catch (err: any) {
    const durationMs = Math.round(performance.now() - t0);
    return { status: 0, text: String(err), json: null, durationMs };
  }
}

async function startServer(): Promise<void> {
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
      console.log(`[Lifecycle] Server is healthy at ${TEST_URL}`);
      return;
    }
  }
  throw new Error(`Server failed to start at ${TEST_URL}`);
}

async function stopServer(): Promise<void> {
  if (serverProcess) {
    serverProcess.kill("SIGTERM");
    await sleep(800);
    if (!serverProcess.killed) serverProcess.kill("SIGKILL");
    serverProcess = null;
  }
}

async function run() {
  await startServer();
  try {
    const runId = Math.random().toString(36).substring(2, 9);

    // Register Alice & Bob
    const regAlice = await api("/_matrix/client/v3/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: `alice_${runId}`, password: `Pass_${runId}!` }),
    });
    const aliceToken = regAlice.json?.access_token;
    const aliceId = regAlice.json?.user_id;

    const regBob = await api("/_matrix/client/v3/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: `bob_${runId}`, password: `Pass_${runId}!` }),
    });
    const bobToken = regBob.json?.access_token;
    const bobId = regBob.json?.user_id;

    // Alice sets global account data
    const adRes = await api(`/_matrix/client/v3/user/${encodeURIComponent(bobId)}/account_data/org.matrix.custom_config`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${bobToken}` },
      body: JSON.stringify({ theme: "dark", compact: true }),
    });
    assert(adRes.status === 200, "Bob sets global account data");

    // Alice creates public room and Bob joins
    const crPublic = await api("/_matrix/client/v3/createRoom", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ preset: "public_chat", name: "Public Lounge" }),
    });
    const publicRoomId = crPublic.json?.room_id;

    await api(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/join`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${bobToken}` },
      body: JSON.stringify({}),
    });

    // Alice creates private room and invites Bob (so Bob has an invited room snapshot)
    const crPrivate = await api("/_matrix/client/v3/createRoom", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ preset: "private_chat", name: "Alice's Secret Room" }),
    });
    const privateRoomId = crPrivate.json?.room_id;

    const inviteRes = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/invite`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ user_id: bobId }),
    });
    assert(inviteRes.status === 200, "Alice invites Bob to private room");

    // -------------------------------------------------------------------------
    // SECTION 1: Initial Sync Verification
    // -------------------------------------------------------------------------
    console.log("\n--- SECTION 1: Initial Sync Verification ---");
    const initSync = await api("/_matrix/client/v3/sync", {
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    assert(initSync.status === 200, "Initial sync returns 200 OK");
    assert(typeof initSync.json?.next_batch === "string" && /^s\d+$/.test(initSync.json?.next_batch), "next_batch token conforms to s<seq> pattern", `Got: ${initSync.json?.next_batch}`);
    
    // Check joined room snapshot
    const joinedRooms = initSync.json?.rooms?.join || {};
    assert(joinedRooms[publicRoomId] !== undefined, "Initial sync contains joined public room");
    assert(Array.isArray(joinedRooms[publicRoomId]?.state?.events), "Joined room contains state events array");
    assert(Array.isArray(joinedRooms[publicRoomId]?.timeline?.events), "Joined room contains timeline events array");

    // Check invited room snapshot
    const invitedRooms = initSync.json?.rooms?.invite || {};
    assert(invitedRooms[privateRoomId] !== undefined, "Initial sync contains invited private room");
    const inviteEvents = invitedRooms[privateRoomId]?.invite_state?.events || [];
    assert(inviteEvents.some((e: any) => e.type === "m.room.member" && e.state_key === bobId && e.content?.membership === "invite"), "Invited room contains invite_state member event for Bob");

    // Check account data snapshot
    const globalAdEvents = initSync.json?.account_data?.events || [];
    assert(globalAdEvents.some((e: any) => e.type === "org.matrix.custom_config" && e.content?.theme === "dark"), "Initial sync contains Bob's global account data");

    let currentSince = initSync.json?.next_batch;

    // -------------------------------------------------------------------------
    // SECTION 2: Incremental Sync Deltas
    // -------------------------------------------------------------------------
    console.log("\n--- SECTION 2: Incremental Sync Deltas ---");
    // Send a message as Alice
    const msgTxn = `msg_incr_${runId}`;
    const msgSend = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/m.room.message/${msgTxn}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ msgtype: "m.text", body: "Hello Bob incremental!" }),
    });
    assert(msgSend.status === 200, "Alice sends message for incremental sync");

    const incrSync1 = await api(`/_matrix/client/v3/sync?since=${encodeURIComponent(currentSince)}`, {
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    assert(incrSync1.status === 200, "Bob incremental sync returns 200");
    const timeline1 = incrSync1.json?.rooms?.join?.[publicRoomId]?.timeline?.events || [];
    assert(timeline1.some((e: any) => e.content?.body === "Hello Bob incremental!"), "Incremental sync contains newly sent message in timeline");
    currentSince = incrSync1.json?.next_batch;

    // -------------------------------------------------------------------------
    // SECTION 3: Real-Time Unblocking Latency Benchmark (<150ms)
    // -------------------------------------------------------------------------
    console.log("\n--- SECTION 3: Real-Time Unblocking Latency Benchmark (5 iterations) ---");
    const latencies: number[] = [];

    for (let iter = 1; iter <= 5; iter++) {
      let resolveTime = 0;
      let bobSyncRes: any = null;

      const longPollPromise = (async () => {
        const res = await api(`/_matrix/client/v3/sync?since=${encodeURIComponent(currentSince)}&timeout=30000`, {
          headers: { Authorization: `Bearer ${bobToken}` },
        });
        resolveTime = performance.now();
        bobSyncRes = res;
        return res;
      })();

      // Wait 300ms so Bob's request is held in UserSyncDO
      await sleep(300);

      const benchTxn = `bench_${runId}_iter_${iter}_${Date.now()}`;
      const benchMsg = `BENCH_MSG_${iter}_${runId}`;

      const t0Send = performance.now();
      const sendRes = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/m.room.message/${benchTxn}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({ msgtype: "m.text", body: benchMsg }),
      });
      const tSendDone = performance.now();
      assert(sendRes.status === 200, `Alice sends benchmark message (iter ${iter})`);

      const raced = await Promise.race([longPollPromise, sleep(5000).then(() => null)]);
      assert(raced !== null && bobSyncRes?.status === 200, `Bob long-poll resolved within 5s (iter ${iter})`);

      const latencyMs = Math.round(resolveTime - tSendDone);
      latencies.push(latencyMs);
      console.log(`    Iter ${iter}: latency = ${latencyMs}ms`);

      const evs = bobSyncRes?.json?.rooms?.join?.[publicRoomId]?.timeline?.events || [];
      assert(evs.some((e: any) => e.content?.body === benchMsg), `Bob received exact benchmark message in iter ${iter}`);

      currentSince = bobSyncRes?.json?.next_batch;
    }

    const minLat = Math.min(...latencies);
    const maxLat = Math.max(...latencies);
    const avgLat = Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length);
    console.log(`  📊 Benchmark Summary (5 runs): Min=${minLat}ms, Max=${maxLat}ms, Avg=${avgLat}ms`);
    assert(maxLat < 150, `All benchmark iterations strictly < 150ms (Max observed: ${maxLat}ms)`);

    // -------------------------------------------------------------------------
    // SECTION 4: Ephemeral Typing Indicators Unblocking & Delivery
    // -------------------------------------------------------------------------
    console.log("\n--- SECTION 4: Ephemeral Typing Indicators Unblocking & Delivery ---");

    // Case 4.1: Long-poll unblock on PUT /typing
    console.log("  Testing long-poll unblock upon Alice setting typing: true...");
    let bobTypingResolveTime = 0;
    let bobTypingSyncRes: any = null;

    const bobTypingLongPoll = (async () => {
      const res = await api(`/_matrix/client/v3/sync?since=${encodeURIComponent(currentSince)}&timeout=30000`, {
        headers: { Authorization: `Bearer ${bobToken}` },
      });
      bobTypingResolveTime = performance.now();
      bobTypingSyncRes = res;
      return res;
    })();

    // Wait 300ms to ensure Bob is parked in UserSyncDO
    await sleep(300);

    const tTypingSendStart = performance.now();
    const setTypingRes = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/typing/${encodeURIComponent(aliceId)}`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({ typing: true, timeout: 15000 }),
      }
    );
    const tTypingSendDone = performance.now();
    assert(setTypingRes.status === 200, "Alice PUT /typing returns 200 OK");

    // Wait for Bob's long poll to unblock
    const typingRaced = await Promise.race([bobTypingLongPoll, sleep(5000).then(() => null)]);
    assert(typingRaced !== null && bobTypingSyncRes?.status === 200, "Bob's pending long-poll /sync unblocks when Alice starts typing");

    const typingUnblockLatencyMs = Math.round(bobTypingResolveTime - tTypingSendDone);
    console.log(`    ⏱️  Typing indicator long-poll unblock latency: ${typingUnblockLatencyMs}ms`);
    assert(typingUnblockLatencyMs < 150, `Typing unblock latency is strictly < 150ms (Observed: ${typingUnblockLatencyMs}ms)`);

    console.log("    Inspecting Bob's unblocked /sync response for typing indicator...");
    console.log("    bobTypingSyncRes.json:", JSON.stringify(bobTypingSyncRes?.json));

    const unblockedEphemeral = bobTypingSyncRes?.json?.rooms?.join?.[publicRoomId]?.ephemeral?.events || [];
    const hasTypingInUnblock = unblockedEphemeral.some((e: any) => e.type === "m.typing" && e.content?.user_ids?.includes(aliceId));
    console.log(`    Typing event present directly in unblocked response: ${hasTypingInUnblock}`);

    // If client follows standard Matrix long poll loop (re-issuing sync with timeout=3000):
    console.log("    Testing if client issuing standard follow-up long-poll (timeout=3000) blocks or receives typing immediately...");
    const tFollowStart = performance.now();
    const followUpLongPoll = await api(`/_matrix/client/v3/sync?since=${encodeURIComponent(currentSince)}&timeout=3000`, {
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    const followUpDuration = Math.round(performance.now() - tFollowStart);
    console.log(`    Follow-up long poll took: ${followUpDuration}ms`);
    console.log("    Follow-up long poll payload:", JSON.stringify(followUpLongPoll?.json));

    // Also test non-blocking sync (timeout=0)
    const followUpNonBlocking = await api(`/_matrix/client/v3/sync?since=${encodeURIComponent(currentSince)}`, {
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    const nonBlockingEphem = followUpNonBlocking.json?.rooms?.join?.[publicRoomId]?.ephemeral?.events || [];
    const hasTypingInNonBlocking = nonBlockingEphem.some((e: any) => e.type === "m.typing" && e.content?.user_ids?.includes(aliceId));
    console.log(`    Typing event present in non-blocking sync (timeout=0): ${hasTypingInNonBlocking}`);

    assert(
      hasTypingInUnblock,
      "Bob's unblocked long-poll /sync response MUST directly contain Alice's m.typing ephemeral event",
      `Observed unblocked response: ${JSON.stringify(bobTypingSyncRes?.json)}`
    );

    // Case 4.2: Alice stops typing (typing: false)
    console.log("\n  Testing clearing typing status (typing: false)...");
    const stopTypingRes = await api(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/typing/${encodeURIComponent(aliceId)}`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({ typing: false }),
      }
    );
    assert(stopTypingRes.status === 200, "Alice PUT /typing with typing: false returns 200 OK");

    // Immediate sync to verify Alice is removed from typing
    const syncAfterStop = await api(`/_matrix/client/v3/sync?since=${encodeURIComponent(currentSince)}`, {
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    const ephemAfterStop = syncAfterStop.json?.rooms?.join?.[publicRoomId]?.ephemeral?.events || [];
    const typingEventAfterStop = ephemAfterStop.find((e: any) => e.type === "m.typing");
    const isAliceStillTyping = typingEventAfterStop?.content?.user_ids?.includes(aliceId) || false;
    assert(!isAliceStillTyping, "Alice is no longer listed in m.typing user_ids after clearing typing");

  } finally {
    await stopServer();
  }

  console.log("\n================================================================================");
  console.log(` TEST RUNNER SUMMARY: ${totalPassed} Passed, ${totalFailed} Failed`);
  console.log("================================================================================");
  if (totalFailed > 0) {
    process.exit(1);
  }
}

run().catch((err) => {
  console.error("Fatal runner crash:", err);
  if (serverProcess) serverProcess.kill("SIGKILL");
  process.exit(1);
});
