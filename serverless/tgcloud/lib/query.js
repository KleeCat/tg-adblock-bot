import {createOwner} from './owner.js';

// The fallback receives only a canonical read operation. Never replay arbitrary
// message bodies, command arguments, forwarding metadata or callback queries.
const queries = new Set(['status','start','chats','recent','setwelcome']);
export function readCommand(message, botName) {
  if (message.forward_origin || message.forward_from || message.forward_from_chat ||
      message.forward_date || message.via_bot || message.edit_date) return null;
  const m = /^\/(\w+)(?:@(\w+))?$/i.exec((message.text || '').trim());
  if (!m || (m[2] && m[2].toLowerCase() !== botName.toLowerCase())) return null;
  const name = m[1].toLowerCase();
  return queries.has(name) ? name : null;
}

export async function query(deps, job, fallback=false) {
  const {store,api,ownerId,enqueue}=deps;
  const {name,seq,mid}=job;
  if(!queries.has(name)||!Number.isSafeInteger(seq)||seq<0||!Number.isSafeInteger(mid)||mid<=0)return;
  const key='query:'+seq;
  if(fallback) {
    if(await store.claimed(key))return;
  } else {
    try { await enqueue('query',{name,seq,mid},4); } catch { /* first attempt remains available */ }
  }
  let delivered=false;
  const safeApi={async sendMessage(data) {
    if(data.chat_id!==ownerId || !await store.claim(key,172800))return;
    const receipt=await api.sendMessage(data);
    delivered=!!receipt?.message_id;
    return receipt;
  }};
  const message={chat:{type:'private',id:ownerId},from:{id:ownerId},message_id:mid,text:'/'+name};
  await createOwner({...deps,api:safeApi}).message(message,{updateId:seq});
  if(delivered) await store.set('owner-read-at',Math.floor(Date.now()/1000),86400);
}
