import {api,kv,fetch,tasks} from 'sdk';
import {createStore} from './store.js';
import {connect, BOT, NAME, validId} from './bridge.js';
import {createIncoming} from './incoming.js';
import {createOwner} from './owner.js';
import {query,readCommand} from './query.js';

export async function context() {
  const cfg=await kv.get('production-v1',{consistent:true});
  const ownerId = cfg?.ownerId;
  const sync=connect(cfg, fetch, ownerId);
  const store=createStore();
  const enqueue=(name,job,delay) => tasks.enqueue(name,job,delay ? {delay} : {});
  const deps={api,store,sync,ownerId,botId:BOT,botName:NAME,enqueue};
  const visitor = id => createIncoming({...deps,visitorSync:connect(cfg,fetch,id)});
  return {cfg, deps, ownerId, sync, store, visitor, owner:createOwner(deps)};
}

export async function processUpdate(kind, data, ctx) {
  const seq=ctx?.update?.update_id;
  const actor=data?.from?.id;
  if (!Number.isSafeInteger(seq) || seq<0 || !validId(actor) || data.from.is_bot || actor===BOT) return;
  const callback=kind==='callback_query';
  const m=callback ? data.message : data;
  if(m?.chat?.type!=='private'||m.chat.id!==actor||!validId(m.message_id))return;
  const {cfg,deps,store,ownerId,owner,visitor}=await context();
  if (!cfg.live) {
    // Telegram may attach the webhook immediately on push, before the
    // separate SQL migration finishes. Buffer only in the explicit handover.
    const attempt=ctx?.attempt || 0;
    if (cfg.phase==='stage' && attempt<20 && Date.now()/1000<cfg.cutoverUntil) {
      await tasks.enqueue('handover',{kind,data,seq,attempt:attempt+1},{delay:4});
      return;
    }
    throw new Error('Production cutover not armed');
  }
  // A final long poll can commit a batch just before Telegram installs the webhook.
  if(cfg.cutoverUntil > Math.floor(Date.now()/1000) && seq < cfg.nextUpdate) return;
  if(callback && (actor!==ownerId || m.from?.id!==BOT))return;
  if(actor===ownerId && kind==='edited_message')return;
  if(!await store.claim('update:'+seq, 2*86400))return;
  if(actor===ownerId){
    const name=!callback && readCommand(m,NAME);
    if(name)return query(deps,{name,seq,mid:m.message_id});
    if(callback) await owner.callback(data,{updateId:seq});
    else await owner.message(data,{updateId:seq});
  } else await visitor(actor).receive(m,seq,kind==='edited_message');
}
