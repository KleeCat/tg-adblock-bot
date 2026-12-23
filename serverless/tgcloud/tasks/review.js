import {context} from '../lib/runtime.js';
import {kv} from 'sdk';
export default async function(input) {
  const {cfg,sync,visitor}=await context();
  if(input.health===true) {
    if((await sync.call('status')).ok) await kv.set('cloud-queue',Date.now(),{ttl:180});
    return;
  }
  if(cfg.live) await visitor(input.peer.peerId).resume(input);
}
