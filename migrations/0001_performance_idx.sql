-- ===========================================================================
-- chat-cf-v2: Milestone 1 Performance Indexes (0001_performance_idx.sql)
-- Covering and composite indexes for timeline, state, and membership queries
-- ===========================================================================

-- 1. Covering & composite index for room timeline pagination and sequence queries
-- Used by: listEventsSince, listMessages (dir=b/f), getRoomLatestSeq
CREATE INDEX IF NOT EXISTS idx_events_room_seq ON events (room_id, seq);

-- 2. Covering index on sequence number for global sync position
-- Used by: getLatestSeq (SELECT seq FROM events ORDER BY seq DESC LIMIT 1)
CREATE INDEX IF NOT EXISTS idx_events_seq ON events (seq);

-- 3. Covering index for user membership queries
-- Used by: getJoinedRoomIds, getInvitedRoomIds (eliminates full table scan on room_members)
CREATE INDEX IF NOT EXISTS idx_room_members_user_membership ON room_members (user_id, membership);

-- 4. Composite index for state event resolution and deduplication
-- Used by: getStateEvents, getSingleStateEvent, getMemberEvent
CREATE INDEX IF NOT EXISTS idx_events_state ON events (room_id, type, state_key, seq);

-- 5. Index for room alias resolution
-- Used by: getRoomAliases(roomId)
CREATE INDEX IF NOT EXISTS idx_room_aliases_room_id ON room_aliases (room_id);
