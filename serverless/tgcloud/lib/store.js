import { db as telegramDb, kv as telegramKv } from 'sdk';

const MAPPING_LIMIT = 20000;
const ACTIVE = 'data:active';
const MONTH = 30 * 24 * 3600;
const WEEK = 7 * 24 * 3600;

function positiveId(value) {
  if (!Number.isSafeInteger(value) || value < 1) throw new RangeError('Invalid Telegram identifier');
  return value;
}

function shortKey(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_.:/-]{1,112}$/.test(value)) {
    throw new RangeError('Invalid relay key');
  }
  return value;
}

function lifetime(seconds) {
  if (!Number.isInteger(seconds) || seconds < 0 || seconds > 2592000) throw new RangeError('Invalid TTL');
  return seconds === 0 ? {} : { ttl: seconds };
}

function timestamp(at = Math.floor(Date.now() / 1000)) {
  if (!Number.isSafeInteger(at) || at < 0) throw new RangeError('Invalid timestamp');
  return at;
}

// Construct one store per update. The receipt for a claim belongs to this
// invocation only, so a late failure cannot release a new worker's claim.
export function createStore({ db = telegramDb, kv = telegramKv } = {}) {
  const held = new Map();

  async function updateActive(peerId, updateId, at, onlyFor, pendingPeer) {
    if (peerId !== null) positiveId(peerId);
    if (onlyFor !== undefined) positiveId(onlyFor);
    const time = timestamp(at);
    let previous = await kv.get(ACTIVE, { consistent: true });
    for (let tries = 0; tries < 8; tries++) {
      const keep = onlyFor !== undefined && previous?.peerId !== onlyFor;
      if (keep && updateId === undefined) return false;
      const sequence = updateId ?? (onlyFor === undefined ? undefined : previous.updateId);
      if (!Number.isSafeInteger(sequence) || sequence < 0) throw new RangeError('Invalid update ID');
      // Telegram can choose a new update ID after a week without updates.
      const delta = time - (previous?.at ?? time);
      const stale = previous && updateId !== undefined &&
        (Math.abs(delta) >= WEEK ? delta < 0 : sequence <= previous.updateId);
      // A late review must respect explicit /chats and /clear. A different
      // automatically selected visitor, however, is no longer safe to infer.
      if (stale && (pendingPeer === undefined || (!previous.pending && !previous.automatic)
          || previous.peerId === pendingPeer)) return false;
      // Telegram KV rejects null even inside a value. Zero is not a private peer.
      // A delayed approval from the blocked peer must not replace a different
      // active peer. Preserve the target but advance its ordering fence.
      const target = keep ? previous?.peerId : peerId;
      const next = { peerId: target ?? 0, updateId: stale ? previous.updateId : sequence,
        at: stale ? previous.at : time };
      if (keep && previous?.automatic) {
        next.automatic = true;
        if (previous.ownerMessageId) next.ownerMessageId = previous.ownerMessageId;
      }
      if (keep && previous?.pending) next.pending = previous.pending;
      if (pendingPeer !== undefined) {
        // Preserve each outstanding update until it settles. With overlapping
        // sends the order seen by the owner is unknown, even for three or more.
        const pending = previous?.pending ?? [];
        if (pending.includes(sequence)) return false;
        next.pending = [...pending, sequence];
        if (!stale && !pending.length) next.pendingPeer = pendingPeer;
      }
      const result = await kv.compareAndSwap(ACTIVE, previous, next, { ttl: MONTH });
      if (result.ok) return pendingPeer === undefined ? !keep : next;
      previous = result.value;
    }
    throw new Error('Concurrent changes to active contact');
  }

  return {
    async legacyPeer(ownerMessageId) {
      // The previous one-handler pilot recorded a string peer ID for 30 days.
      const value = await kv.get('fwd:' + positiveId(ownerMessageId), {consistent:true});
      return typeof value === 'string' && /^[1-9]\d{0,15}$/.test(value) &&
        Number.isSafeInteger(Number(value)) ? Number(value) : null;
    },

    async retire(updateId) {
      const active = await kv.get(ACTIVE, {consistent:true});
      if (!active?.pending?.includes(updateId)) return;
      // finishActive re-reads the full reservation after a failed CAS. No
      // on-time ticket can be automatically reactivated by this cleanup.
      return this.finishActive({...active,pending:active.pending.filter(n=>n!==updateId).concat(updateId)}, null);
    },

    async get(key) {
      const value = await kv.get('data:' + shortKey(key), { consistent: true });
      return key === 'active' && value?.peerId === 0 ? { ...value, peerId: null } : value;
    },

    async set(key, value, ttlSeconds = 0) {
      if (key === 'active') return updateActive(value.peerId, value.updateId, value.at);
      await kv.set('data:' + shortKey(key), value, lifetime(ttlSeconds));
    },

    async remove(key) {
      return kv.delete('data:' + shortKey(key));
    },

    async setActiveIfNewer({ peerId, updateId, at }) {
      return updateActive(peerId, updateId, at);
    },

    // Before publishing a new message make direct replies unavailable. The
    // exact KV value also fences delayed completions against /chats and /clear.
    async reserveActive({ peerId, updateId, at }) {
      return await updateActive(null, updateId, at, undefined, positiveId(peerId)) || null;
    },

    async finishActive(ticket, ownerMessageId) {
      if (!ticket) return false;
      const id = ticket.pending.at(-1);
      let previous = ticket;
      for (let tries = 0; tries < 8; tries++) {
        if (!previous?.pending?.includes(id)) return false;
        const pending = previous.pending.filter(n => n !== id);
        const next = { peerId: 0, updateId: previous.updateId, at: previous.at };
        if (pending.length) next.pending = pending;
        // Only the original CAS, against the exact reservation, can activate.
        // Retries may retire our own pending ID but never re-enable direct sends.
        if (tries === 0 && ticket.pendingPeer && Number.isSafeInteger(ownerMessageId) && ownerMessageId > 0) {
          next.peerId = positiveId(ticket.pendingPeer);
          next.automatic = true;
          next.ownerMessageId = ownerMessageId;
        }
        const result = await kv.compareAndSwap(ACTIVE, previous, next, { ttl: MONTH });
        if (result.ok) return !!next.automatic;
        previous = result.value;
      }
      throw new Error('Concurrent changes during forward');
    },

    async clearActivePeer(peerId, updateId, at) {
      return updateActive(null, updateId, at, peerId);
    },

    async claimed(key) {
      return !!await kv.get('claim:' + shortKey(key), {consistent:true});
    },

    async claim(key, ttlSeconds = 0) {
      const slot = 'claim:' + shortKey(key);
      if (held.has(slot)) return false;
      const options = lifetime(ttlSeconds);
      const receipt = positiveId(await kv.incr('claim-serial'));
      let result = await kv.compareAndSwap(slot, null, receipt, options);
      if (!result.ok && result.value === 0) {
        result = await kv.compareAndSwap(slot, 0, receipt, options);
        if (!result.ok && result.value === null) {
          // A release marker expired between the two conditional writes.
          result = await kv.compareAndSwap(slot, null, receipt, options);
        }
      }
      if (result.ok) held.set(slot, receipt);
      return result.ok;
    },

    async release(key) {
      const slot = 'claim:' + shortKey(key);
      const receipt = held.get(slot);
      if (receipt === undefined) return false;
      // KV has no conditional delete. Zero is immediately reusable and expires
      // independently if nobody needs to retry.
      const result = await kv.compareAndSwap(slot, receipt, 0, { ttl: 1 });
      if (held.get(slot) === receipt) held.delete(slot);
      return result.ok;
    },

    async saveMapping(ownerMsgId, peerId, peerMsgId) {
      const result = await db.run(`
        INSERT INTO relay_mappings (owner_msg_id, peer_id, peer_msg_id)
        VALUES (:owner, :peer, :msg)
        ON CONFLICT(owner_msg_id) DO UPDATE SET peer_msg_id=excluded.peer_msg_id
        WHERE relay_mappings.peer_id=excluded.peer_id AND relay_mappings.peer_msg_id=excluded.peer_msg_id`,
      { ':owner': positiveId(ownerMsgId), ':peer': positiveId(peerId), ':msg': positiveId(peerMsgId) });
      if (!result.rowsAffected) throw new Error('Conflicting reply mapping');
      await db.run(`
        DELETE FROM relay_mappings WHERE owner_msg_id < (
          SELECT owner_msg_id FROM relay_mappings ORDER BY owner_msg_id DESC LIMIT 1 OFFSET :last
        )`, { ':last': MAPPING_LIMIT - 1 });
    },

    async getMapping(ownerMsgId) {
      const row = await db.get('SELECT peer_id, peer_msg_id FROM relay_mappings WHERE owner_msg_id=:owner',
        { ':owner': positiveId(ownerMsgId) });
      return row ? { peerId: row.peer_id, peerMsgId: row.peer_msg_id } : null;
    },
  };
}
