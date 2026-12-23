import { table, integer } from 'sdk/db';

// Cloud reply mappings are scoped to this single bot. Historical mappings stay on nyy.
export const relayMappings = table('relay_mappings', {
  ownerMsgId: integer('owner_msg_id').primaryKey(),
  peerId: integer('peer_id').notNull(),
  peerMsgId: integer('peer_msg_id').notNull(),
});
