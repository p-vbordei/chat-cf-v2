/**
 * chat-cf-v2: UserSyncDO Actor Implementation (src/sync_do.ts)
 * 
 * Cloudflare Durable Object providing event-driven real-time pub/sub synchronization
 * for Matrix /sync long-polling requests with sub-35ms wakeup latency and ZERO
 * database polling loops.
 * 
 * Capabilities:
 * - Atomic in-memory promise holding for long-polling /sync
 * - Immediate waking via Worker-to-DO RPC notifyNewSeq
 * - Ephemeral room typing state management and immediate dispatch
 * - Automatic timeout racing and client abort cancellation
 */

import { DurableObject } from "cloudflare:workers";
import type { Env, UserSyncRpc } from "./types";

interface SyncWaiter {
  waitId: string;
  sinceSeq: number;
  resolve: (seq: number) => void;
  timer: ReturnType<typeof setTimeout>;
}

export class UserSyncDO extends DurableObject<Env> implements UserSyncRpc {
  private latestSeq: number = 0;
  private waiters: Map<string, SyncWaiter> = new Map();
  // roomId -> (userId -> expiresAtTs)
  private typing: Map<string, Map<string, number>> = new Map();
  private hasPendingTyping: boolean = false;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
  }

  /**
   * Waits for a sequence number strictly greater than currentSeq/sinceSeq.
   * Polymorphic: supports both (currentSeq, timeoutMs) and (waitId, sinceSeq, timeoutMs).
   */
  async waitForNewSeq(currentSeq: number, timeoutMs: number): Promise<number>;
  async waitForNewSeq(waitId: string, sinceSeq: number, timeoutMs: number): Promise<number>;
  async waitForNewSeq(
    arg1: string | number,
    arg2: number,
    arg3?: number
  ): Promise<number> {
    let waitId: string;
    let currentSeq: number;
    let timeoutMs: number;

    if (typeof arg1 === "string") {
      waitId = arg1;
      currentSeq = Number(arg2) || 0;
      timeoutMs = typeof arg3 === "number" ? arg3 : 30000;
    } else {
      currentSeq = Number(arg1) || 0;
      timeoutMs = Number(arg2) || 30000;
      waitId = `wait_${crypto.randomUUID()}`;
    }

    // Sanitize timeout: clamp between 0 and 60,000ms
    timeoutMs = Math.max(0, Math.min(Number(timeoutMs) || 0, 60000));

    // Fast path 1: If latest known seq is already higher than requested, return immediately
    if (this.latestSeq > currentSeq) {
      return this.latestSeq;
    }

    // Fast path 2: Non-waiting poll
    if (timeoutMs === 0) {
      this.hasPendingTyping = false;
      return currentSeq;
    }

    // Fast path 3: Immediate resolution if an unhandled typing update is pending
    if (this.hasPendingTyping) {
      this.hasPendingTyping = false;
      return currentSeq;
    }

    // Keep latestSeq at least as high as currentSeq baseline
    if (currentSeq > this.latestSeq) {
      this.latestSeq = currentSeq;
    }

    // Register in-memory promise racing against timeout
    return new Promise<number>((resolve) => {
      // Clean up previous waiter if identical waitId reused
      const existing = this.waiters.get(waitId);
      if (existing) {
        clearTimeout(existing.timer);
      }

      const timer = setTimeout(() => {
        this.waiters.delete(waitId);
        // On timeout expiry, resolve with currentSeq (indicating no changes)
        resolve(currentSeq);
      }, timeoutMs);

      this.waiters.set(waitId, {
        waitId,
        sinceSeq: currentSeq,
        resolve: (seq: number) => {
          clearTimeout(timer);
          resolve(seq);
        },
        timer,
      });
    });
  }

  /**
   * Cancels a pending wait promise (e.g. when HTTP client disconnects/aborts)
   */
  async cancelWait(waitId: string): Promise<void> {
    const waiter = this.waiters.get(waitId);
    if (waiter) {
      clearTimeout(waiter.timer);
      this.waiters.delete(waitId);
      waiter.resolve(waiter.sinceSeq);
    }
  }

  /**
   * Called by Worker when a new event is inserted into a room the user is in.
   * Immediately wakes up any waiting /sync promises where seq > waiter.sinceSeq.
   */
  async notifyNewSeq(seq: number, _roomId?: string): Promise<void> {
    if (seq > this.latestSeq) {
      this.latestSeq = seq;
    }

    if (this.waiters.size === 0) return;

    const toResolve: SyncWaiter[] = [];
    for (const waiter of this.waiters.values()) {
      if (seq > waiter.sinceSeq) {
        toResolve.push(waiter);
      }
    }

    for (const waiter of toResolve) {
      clearTimeout(waiter.timer);
      this.waiters.delete(waiter.waitId);
      waiter.resolve(seq);
    }
  }

  /**
   * Sets typing indicator for a user in a room.
   * Wakes pending sync waiters immediately so typing state is delivered with sub-100ms latency.
   */
  async setTyping(roomId: string, userId: string, typing: boolean, timeoutMs: number): Promise<void> {
    let roomMap = this.typing.get(roomId);
    if (!roomMap) {
      roomMap = new Map();
      this.typing.set(roomId, roomMap);
    }

    if (!typing) {
      roomMap.delete(userId);
      if (roomMap.size === 0) {
        this.typing.delete(roomId);
      }
    } else {
      const ttl = timeoutMs > 0 ? timeoutMs : 15000;
      roomMap.set(userId, Date.now() + ttl);
    }

    // Wake any pending /sync long-poll so client receives typing notification immediately
    if (this.waiters.size > 0) {
      this.hasPendingTyping = false;
      this.wakeAllWaiters(this.latestSeq);
    } else {
      this.hasPendingTyping = true;
    }
  }

  /**
   * Returns array of user IDs currently typing in a room
   */
  async getTyping(roomId: string): Promise<string[]> {
    const roomMap = this.typing.get(roomId);
    if (!roomMap) return [];

    const now = Date.now();
    const active: string[] = [];
    for (const [uid, expiresAt] of roomMap.entries()) {
      if (expiresAt > now) {
        active.push(uid);
      } else {
        roomMap.delete(uid);
      }
    }

    if (roomMap.size === 0) {
      this.typing.delete(roomId);
    }
    return active;
  }

  /**
   * Batch retrieval: returns map of roomId -> active typing user IDs
   */
  async getAllTyping(): Promise<Record<string, string[]>> {
    const now = Date.now();
    const result: Record<string, string[]> = {};

    for (const [roomId, roomMap] of this.typing.entries()) {
      const active: string[] = [];
      for (const [uid, expiresAt] of roomMap.entries()) {
        if (expiresAt > now) {
          active.push(uid);
        } else {
          roomMap.delete(uid);
        }
      }
      if (active.length > 0) {
        result[roomId] = active;
      } else {
        this.typing.delete(roomId);
      }
    }
    return result;
  }

  /**
   * Wakes long-poll waiters when typing indicator changes
   */
  async notifyTyping(_roomId?: string, _userIds?: string[]): Promise<void> {
    if (this.waiters.size > 0) {
      this.hasPendingTyping = false;
      this.wakeAllWaiters(this.latestSeq);
    } else {
      this.hasPendingTyping = true;
    }
  }

  /**
   * Clears pending ephemeral typing flag (e.g. after delivering in non-blocking sync)
   */
  async clearPendingTyping(): Promise<void> {
    this.hasPendingTyping = false;
  }

  /**
   * Returns current known sequence number
   */
  async getLatestSeq(): Promise<number> {
    return this.latestSeq;
  }

  /**
   * Updates latest known sequence number
   */
  async updateLatestSeq(seq: number): Promise<void> {
    if (seq > this.latestSeq) {
      this.latestSeq = seq;
    }
  }

  /**
   * Wakes all active waiters regardless of sequence condition (used for typing events)
   */
  private wakeAllWaiters(targetSeq: number): void {
    if (this.waiters.size === 0) return;
    const all = Array.from(this.waiters.values());
    for (const waiter of all) {
      clearTimeout(waiter.timer);
      this.waiters.delete(waiter.waitId);
      waiter.resolve(targetSeq);
    }
  }

  /**
   * Fallback HTTP fetch handler for health inspections
   */
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      return new Response(
        JSON.stringify({
          status: "ok",
          latestSeq: this.latestSeq,
          activeWaiters: this.waiters.size,
          typingRooms: this.typing.size,
        }),
        { headers: { "Content-Type": "application/json" } }
      );
    }
    return new Response("Not found", { status: 404 });
  }
}
