import { validId } from './bridge.js';

const DAY = 86400;
const clip = (text, n) => Array.from(String(text || '').replace(/[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g, ' ').trim()).slice(0,n).join('');
const button = (text,callback_data) => ({text,callback_data});
const inert = {link_preview_options:{is_disabled:true}};
function sender(msg) {
  const preview = clip(msg.text || msg.caption, 160);
  return {peerId:msg.from.id, name:clip([msg.from.first_name,msg.from.last_name].filter(Boolean).join(' '),80) || '访客',
    username:clip(msg.from.username,32),at:msg.edit_date || msg.date || Math.floor(Date.now()/1000),
    preview:/(?:password|secret|token|验证码|密码|密钥|\d{5}|[a-z0-9_-]{24})/i.test(preview)
      ? '[预览已隐藏]' : preview || '[媒体]'};
}

function card(job, result) {
  const {peerId,name,username,preview} = job.peer;
  const who = name + (username ? ' @'+username : '') + ' · '+peerId;
  const entry = result.entryId;
  const notice = result.action === 'alert';
  if (validId(entry) && result.action !== 'allow') {
    const actions = notice ? [button('🚫 拉黑','rly_ban:'+entry),button('✅ 正常加白','rly_allow:'+entry)] :
      [button('✅ 误拦加白并补发','rly_allow:'+entry),result.status === 'blocked'
        ? button('↩️ 取消拉黑','rly_reset:'+entry) : button('🚫 永久拉黑','rly_ban:'+entry)];
    const title = notice ? '🧐 可疑消息已转发，未切换直发对象' : result.action === 'block'
      ? (result.status === 'blocked' ? '🛡️ 已拦截并自动拉黑' : '🛡️ 已拦截广告') : '⏸ 审核未完成，消息已暂存';
    return {text:title+'\n'+who+'\n回收站 #'+entry+' · '+clip(result.reason,350)+'\n'+preview,
      reply_markup:{inline_keyboard:[actions]}};
  }
  const actions = result.status === 'trusted'
    ? [button('🚫 拉黑','rly_banp:'+peerId),button('↩️ 移出白名单','rly_resetp:'+peerId)]
    : [button('✅ 加白','rly_allowp:'+peerId),button('🚫 拉黑','rly_banp:'+peerId)];
  return {text:'💬 来自 '+who+(job.edited?'（已编辑）':'')+'\n回复本卡片或原转发消息即可回信。',
    reply_markup:{inline_keyboard:[actions]}};
}

export function createIncoming({api,store,ownerId,sync,visitorSync,enqueue}) {
  const tell = (text,extra={}) => api.sendMessage({chat_id:ownerId,disable_notification:true,...inert,text,...extra});
  async function receive(m, updateId, edited) {
    const peerId=m.from.id;
    const start = /^\/start(?:@\w+)?(?:\s+([\s\S]*))?$/i.exec((m.text||'').trim());
    if (start && !edited) {
      const state=await visitorSync.call('lookup',{peerId});
      if (!state.ok || state.action !== 'allow') return;
      const welcome=await visitorSync.call('welcome',{});
      if (welcome.ok && welcome.text) await api.sendMessage({chat_id:peerId,text:welcome.text,...inert});
      if (!start[1] || /^[A-Za-z0-9_-]{1,64}$/.test(start[1])) return;
    }
    const job={peer:sender(m),messageId:m.message_id,updateId,edited,attempt:0};
    // No complete chat histories or embedded owner messages on the bridge.
    const {reply_to_message, business_connection_id, ...message} = m;
    const payload={peerId,updateId,edited,message};
    const key='request:'+updateId;
    // Keep a short-lived recovery copy in this bot only until nyy acknowledges.
    try { await store.set(key,JSON.stringify(payload),300); } catch { /* oversized input still gets one attempt */ }
    let queued=false;
    try { await enqueue('review',job,2); queued=true; } catch { /* synchronous path still available */ }
    let result;
    try {
      result=await visitorSync.call('review',payload);
      await store.remove(key);
    } catch {
      if (!queued) await warn(job);
      return;
    }
    if (!result.pending) await settle(job,result);
    else if (!queued) await warn(job);
  }

  async function warn(job) {
    if (await store.claim('warn:'+job.updateId,DAY)) {
      await tell('⚠️ 未能确认访客消息处理结果，请先核对。\n'+job.peer.name+' · '+job.peer.peerId+' · 消息 '+job.messageId);
    }
  }

  async function resume(job) {
    const {peer,updateId,attempt}=job;
    if (!validId(peer?.peerId) || peer.peerId===ownerId || !Number.isSafeInteger(updateId) ||
        !Number.isInteger(attempt) || attempt<0 || attempt>14 || await store.claimed('done:'+updateId)) return;
    // Enqueue before I/O: a terminated worker cannot run finally or retry itself.
    let queued=false;
    if (attempt<14) {
      try { await enqueue('review',{...job,attempt:attempt+1},Math.min(6,attempt+2)); queued=true; }
      catch { /* last chance to retrieve the existing receipt */ }
    }
    if (await store.claimed('delivery:'+updateId)) {
      if (!queued) {
        await store.retire?.(updateId);
        await warn(job);
      }
      return;
    }
    let result;
    try {
      const key='request:'+updateId, recovery=await store.get(key);
      if (recovery) {
        const payload=JSON.parse(recovery);
        if (payload.peerId!==peer.peerId || payload.updateId!==updateId) throw new Error('Receipt mismatch');
        result=await visitorSync.call('review',payload);
        await store.remove(key);
      } else result=await visitorSync.call('result',{peerId:peer.peerId,updateId});
    } catch { result=null; }
    if (!result || result.pending) {
      if (!queued) await warn(job);
      return;
    }
    await settle(job,result);
  }

  async function save({data,attempt=0}) {
    let ok=false;
    try { ok=(await sync.call('save',data))?.ok===true; } catch { /* retry mapping only */ }
    if (!ok && attempt<4) await enqueue('record',{data,attempt:attempt+1},3*(attempt+1));
    else if(!ok) await tell('联系人同步未完成，请直接回复原转发消息。');
  }

  async function settle(job,r) {
    const {updateId,messageId,peer}=job;
    const {peerId}=peer;
    if (!await store.claim('delivery:'+updateId,2*DAY)) return;
    let ticket, cardId;
    try {
      if (!['allow','ignore','hold','block','alert'].includes(r?.action)
          || !['trusted','blocked','unknown'].includes(r.status)) {await warn(job);return;}
      if (r.action==='ignore') {
        if (r.status==='blocked') await store.clearActivePeer(peerId,updateId,Math.floor(Date.now()/1000));
        return;
      }
      const transfer = (r.action==='allow'||r.action==='alert') && r.status!=='blocked';
      const notice = r.action!=='allow' && r.leader!==false &&
        (!validId(r.entryId) || await store.claim('entry-notice:'+r.entryId,2*DAY));
      if (!transfer && !notice) return;
      if (!transfer && !validId(r.entryId)) {await warn(job);return;}
      ticket=await store.reserveActive({peerId,updateId,at:Math.floor(Date.now()/1000)});
      const mappings=[];
      async function map(id) {
        if (!validId(id)) throw new Error('Missing send confirmation');
        await store.saveMapping(id,peerId,messageId);
        mappings.push({ownerMessageId:id,peerMsgId:messageId});
      }
      if (transfer) {
        let sent;
        try { sent=await api.forwardMessage({chat_id:ownerId,from_chat_id:peerId,message_id:messageId}); }
        catch(e) {
          if(e?.code!==400)throw e;
          sent=await api.copyMessage({chat_id:ownerId,from_chat_id:peerId,message_id:messageId});
        }
        await map(sent.message_id);
      }
      if (notice || r.action==='allow') {
        const contents=card(job,r);
        const sent=await tell(contents.text,{reply_markup:contents.reply_markup});
        if(!validId(sent?.message_id))throw new Error('Missing card confirmation');
        if (validId(r.entryId)) await store.set('entry-card:'+r.entryId,{peerId,messageId:sent.message_id},30*DAY);
        if (transfer) await map(sent.message_id);
        if (r.action==='allow') cardId=sent.message_id;
      }
      if (mappings.length) {
        const data={...peer,mappings,recent:r.action==='allow'};
        try { await enqueue('record',{data,attempt:0},0); }
        catch { await save({data}); }
      }
    } catch { await warn(job); }
    finally {
      if(ticket)await store.finishActive(ticket,cardId);
      await store.claim('done:'+updateId,2*DAY);
    }
  }
  return {receive,resume,save};
}
