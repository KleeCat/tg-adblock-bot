import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createOwner} from '../tgcloud/lib/owner.js';

const ownerId=100, botId=101, peerId=201;
const chat={type:'private',id:ownerId};
const context=updateId=>({updateId});
const button=(callback_data,text='操作')=>({text,callback_data});
const dataOf=card=>card.reply_markup.inline_keyboard.flat().map(b=>b.callback_data);
const who=(id=peerId)=>({peerId:id,peerMsgId:42});
const active=(id=peerId)=>({peerId:id,updateId:2,at:1});
const policy=(status='unknown',revision=0)=>({ok:true,status,revision,action:status==='blocked'?'block':'allow'});

function setup(enqueue) {
  const calls=[], sent=[], edited=[], copied=[], forwarded=[], toasts=[];
  const kv=new Map(),claims=new Set(),legacy=new Map(),mapped=new Map(),peers=new Map();
  const entry={ok:true,peerId,name:'Guest',messageIds:[1,2],deleted:true,reason:'test'};
  let count=500, welcome='old';
  const api={
    async sendMessage(p){sent.push(p);return {message_id:++count};},
    async editMessageText(p){edited.push(p);return true;},
    async answerCallbackQuery(p){toasts.push(p.text);return true;},
    async copyMessage(p){copied.push(p);return {message_id:++count};},
    async forwardMessage(p){forwarded.push(p);return {message_id:++count};}
  };
  const store={
    async get(k){return structuredClone(kv.get(k));},
    async set(k,v){kv.set(k,structuredClone(v));},
    async remove(k){kv.delete(k);},
    async getMapping(mid){return mapped.get(mid);},
    async saveMapping(mid,peerId,peerMsgId){mapped.set(mid,{peerId,peerMsgId});},
    async claim(k){if(claims.has(k))return false;claims.add(k);return true;},
    async release(k){return claims.delete(k);},
    async clearActivePeer(id){if(kv.get('active')?.peerId===id)kv.delete('active');},
    async reserveActive(row){kv.delete('active');return row;},
    async finishActive(row,mid){if(mid)kv.set('active',{...row,automatic:true,ownerMessageId:mid});},
    async setActiveIfNewer(row){
      if(kv.get('active')?.updateId>=row.updateId)return false;
      kv.set('active',row);return true;
    },
  };
  const sync={
    async call(op,p){
      calls.push([op,p]);
      const s=peers.get(p.peerId) || policy();
      if(op==='status')return {ok:true,autoBan:true,coldLimit:6,keywords:2,ai:true,blocked:5,trusted:7,
        deleted:4,flagged:3,welcome};
      if(op==='welcome'){
        if(Object.hasOwn(p,'text')) welcome=p.text || 'default';
        return {ok:true,text:welcome};
      }
      if(op==='lookup')return s;
      if(op==='mapping')return legacy.get(p.ownerMessageId)||{};
      if(op==='chats')return {items:[{peerId,name:'A',preview:'hello',at:1}],more:p.page===0};
      if(op==='entry')return {...entry,revision:peers.get(peerId)?.revision || 0};
      if(op==='decide'){
        if(p.expectedRevision!==undefined && s.revision!==p.expectedRevision)return {ok:false};
        const status={allow:'trusted',reply:'trusted',reset:'unknown',ban:'blocked'}[p.decision];
        const next=policy(status,s.revision+1);
        peers.set(p.peerId,next);
        return next;
      }
      if(op==='save')return {ok:true};
      throw Error('unknown operation');
    },
  };
  const instance=()=>createOwner({api,sync,store,ownerId,botId,botName:'ExampleRelayBot',enqueue});
  const message=(text,seq=20,extra={})=>instance().message({chat,from:{id:ownerId},text,message_id:1000+seq,...extra},context(seq));
  const click=(b,seq=30,m={},q={})=>instance().callback({id:String(seq),data:b.callback_data,from:{id:ownerId},
    message:{chat,from:{id:botId},message_id:55,reply_markup:{inline_keyboard:[[b]]},...m},...q},context(seq));
  return {calls,sent,edited,copied,forwarded,toasts,kv,legacy,mapped,peers,entry,api,sync,store,message,click};
}

test('owner identity, command origins and private-chat checks',async()=>{
  const t=setup();
  for (const extra of [{from:{id:202}},{edit_date:1},{chat:{type:'group',id:ownerId}},
    {from:{id:ownerId,is_bot:true}},{forward_origin:{type:'user'}},{via_bot:{id:29}}]) {
    await t.message('/ban 201',10,extra);
  }
  await t.message('/allow@AnotherBot 201');
  await t.message('/ban 100');
  await t.message('/ban not-an-id');
  await t.message('/ban -20');
  await t.message('/ban 101');
  assert.deepEqual(t.calls,[]);
  assert.deepEqual(t.copied,[]);
});

test('status, welcome read, update, reset and clear',async()=>{
  const t=setup();
  await t.message('/start');
  assert.match(t.sent.at(-1).text,/白名单 7/);
  await t.message('/setwelcome',21);
  assert.match(t.sent.at(-1).text,/old/);
  await t.message('/setwelcome@ExampleRelayBot\nHello world',22);
  assert.deepEqual(t.calls.at(-1),['welcome',{text:'Hello world',updateId:22}]);
  await t.message('/setwelcome -',23);
  assert.deepEqual(t.calls.at(-1),['welcome',{text:'',updateId:23}]);
  await t.message('/status',24);
  assert.match(t.sent.at(-1).text,/default/);
  t.kv.set('active',active());
  await t.message('/clear',25);
  assert.equal(t.kv.get('active').peerId,null);
  await t.message('do not send',26);
  assert.equal(t.copied.length,0);
});

test('recent is a chats alias, old pagination, select and clear buttons',async()=>{
  const t=setup();
  await t.message('/recent');
  assert.deepEqual(dataOf(t.sent[0]),['rly_pick:201:0','rly_chats:0','rly_chats:1']);
  await t.click(button('rly_pick:201:0'));
  assert.equal(t.kv.get('active').peerId,peerId);
  await t.click(button('rly_chats:1'),31);
  assert.ok(dataOf(t.edited.at(-1)).includes('rly_chats:0'));
  await t.click(button('rly_clear:1'),32);
  assert.equal(t.kv.get('active').peerId,null);
  t.peers.set(peerId,policy('blocked'));
  await t.click(button('rly_pick:201'),33);
  assert.equal(t.kv.get('active').peerId,null);
});

test('legacy replies resolve exact original recipient, missing or foreign reply never falls through to active',async()=>{
  const t=setup();
  t.kv.set('active',active(202));
  t.legacy.set(40,who());
  const reply_to_message={message_id:40,from:{id:botId},chat};
  await t.message('yes',10,{reply_to_message});
  assert.deepEqual(t.copied,[{chat_id:peerId,from_chat_id:ownerId,message_id:1010}]);
  assert.deepEqual(t.calls.at(-1),['decide',{peerId,decision:'reply',updateId:10,expectedRevision:0}]);
  assert.equal(t.kv.get('active').peerId,peerId);
  await t.message('fail',11,{reply_to_message:{message_id:41}});
  await t.message('fail',12,{reply_to_message:{...reply_to_message,from:{id:1}}});
  await t.message('fail',13,{external_reply:{}});
  await t.message('fail',14,{quote:{}});
  assert.equal(t.copied.length,1);
});

test('explicit replies and direct sends fail closed when blocked or state unavailable',async()=>{
  const t=setup();
  t.mapped.set(40,who());
  t.kv.set('active',active());
  t.peers.set(peerId,policy('blocked'));
  await t.message('stop');
  assert.equal(t.kv.has('active'),false);
  await t.message('stop',21,{reply_to_message:{message_id:40}});
  t.sync.call=async()=>{throw Error('unavailable');};
  await t.message('stop',22,{reply_to_message:{message_id:40}});
  assert.deepEqual(t.copied,[]);
});

test('unseen sender cards and concurrent default target changes never redirect the reply',async()=>{
  const t=setup();
  t.kv.set('active',{...active(),automatic:true,ownerMessageId:1090});
  await t.message('wait');
  t.kv.set('active',{...active(),automatic:true});
  await t.message('wait',21);
  t.kv.set('active',active());
  t.sync.call=async()=>{t.kv.set('active',active(202));return policy();};
  await t.message('wait',22);
  assert.equal(t.copied.length,0);
});

test('reply does not overwrite a newer manual decision or whitelist after uncertain delivery',async()=>{
  const t=setup();
  t.kv.set('active',active());
  t.api.copyMessage=async()=>{t.peers.set(peerId,policy('blocked',4));return {message_id:2};};
  await t.message('send');
  assert.equal(t.peers.get(peerId).status,'blocked');
  assert.match(t.sent.at(-1).text,/加白未确认/);
  t.peers.set(peerId,policy());
  t.api.copyMessage=async()=>{throw Error('timeout');};
  await t.message('send',21);
  assert.equal(t.calls.filter(([op])=>op==='decide').length,1);
  assert.match(t.sent.at(-1).text,/未确认/);
});

test('shared ban and allow work with ID or mapped replies, header actions require matching card',async()=>{
  const t=setup();
  t.kv.set('active',active());
  t.mapped.set(55,who());
  await t.message('/ban',10,{reply_to_message:{message_id:55}});
  assert.equal(t.peers.get(peerId).status,'blocked');
  assert.equal(t.kv.has('active'),false);
  await t.message('/allow 201',11);
  assert.equal(t.peers.get(peerId).status,'trusted');
  await t.click(button('rly_banp:202'),12);
  assert.equal(t.peers.has(202),false);
  await t.click(button('rly_banp:201'),13);
  assert.equal(t.peers.get(peerId).status,'blocked');
  assert.ok(dataOf(t.edited.at(-1)).includes('rly_resetp:201'));
  await t.click(button('rly_resetp:201'),14);
  assert.equal(t.peers.get(peerId).status,'unknown');
});

test('callback requires the owner, this bot, the original private chat and the precise button',async()=>{
  const t=setup();
  const b=button('rly_allow:99','加白并补发');
  for(const extra of [{chat:{id:-1,type:'group'}},{from:{id:222}},{forward_origin:{}},
    {reply_markup:undefined},{reply_markup:{inline_keyboard:[[button('rly_ban:99')]]}}]){
    await t.click(b,10,extra);
  }
  await t.click(b,11,{},{from:{id:202}});
  assert.equal(t.calls.length,0);
  t.kv.set('entry-card:99',{messageId:55,peerId:333});
  await t.click(b,12);
  assert.equal(t.peers.size,0);
  assert.equal(t.forwarded.length,0);
});

test('legacy recycle cards require confirmation before restoring, tracked per message across invocations',async()=>{
  const t=setup();
  const b=button('rly_allow:99','加白并补发');
  await t.click(b);
  assert.equal(t.forwarded.length,0);
  assert.equal(t.peers.size,0);
  const confirm=t.edited.at(-1).reply_markup.inline_keyboard[0][0];
  assert.equal(confirm.callback_data,'rly_restore:99');
  await t.click(confirm,31,{message_id:66});
  assert.equal(t.forwarded.length,0);
  await t.click(confirm,32);
  assert.deepEqual(t.forwarded.map(x=>x.message_id),[1,2]);
  assert.equal(t.mapped.size,2);
  assert.equal(t.kv.get('active').peerId,peerId);
  await t.click(confirm,33);
  assert.equal(t.forwarded.length,2);
});

test('legacy confirmation expires on a newer moderation revision',async()=>{
  const t=setup();
  await t.click(button('rly_allow:99','加白并补发'));
  t.peers.set(peerId,policy('blocked',7));
  await t.click(button('rly_restore:99','确认加白并补发'),31);
  assert.equal(t.peers.get(peerId).status,'blocked');
  assert.equal(t.forwarded.length,0);
});

test('approved multi-message archives cap each click, retain uncertain attempts, retry explicit refusals only',async()=>{
  const t=setup();
  t.entry.messageIds=[1,1,2,3,4,5];
  t.kv.set('entry-card:99',{messageId:55,peerId});
  const b=button('rly_allow:99','加白并补发');
  const attempts=[];
  t.api.forwardMessage=async({message_id:id})=>{
    attempts.push(id);
    if(id===1)throw Error('unknown outcome');
    if(id===3 && attempts.length===3)throw {code:429};
    return {message_id:100+id};
  };
  await t.click(b);
  assert.deepEqual(attempts,[1,2,3]);
  assert.ok(dataOf(t.edited.at(-1)).includes('rly_allow:99'));
  for(let i=1;i<=4;i++)await t.click(b,30+i);
  assert.deepEqual(attempts,[1,2,3,3,4,5]);
  assert.equal(t.mapped.size,4);
});

test('suspicious (already delivered) entries cannot be resent and retain reset/ban controls',async()=>{
  const t=setup();
  t.entry.deleted=false;
  await t.click(button('rly_allow:99','正常加白'));
  assert.deepEqual(dataOf(t.edited.at(-1)),['rly_reset:99']);
  await t.click(button('rly_reset:99'),31);
  assert.deepEqual(dataOf(t.edited.at(-1)),['rly_allow:99','rly_ban:99']);
  await t.click(button('rly_ban:99'),32);
  assert.equal(t.peers.get(peerId).status,'blocked');
  assert.equal(t.forwarded.length,0);
});

test('successful allow rechecks archive for late members, rejects a stale decision', async()=>{
  for(const changed of [false,true]){
    const t=setup();
    t.kv.set('entry-card:99',{messageId:55,peerId});
    const call=t.sync.call;
    t.sync.call=async(op,p)=>{
      const result=await call(op,p);
      if(op==='decide'){
        t.entry.messageIds=[1,2,3];
        if(changed)t.peers.set(peerId,policy('blocked',2));
      }
      return result;
    };
    await t.click(button('rly_allow:99','加白并补发'));
    assert.deepEqual(t.forwarded.map(x=>x.message_id),changed?[]:[1,2,3]);
    if(changed)assert.match(t.edited.at(-1).text,/未补发/);
  }
});

test('uncertain sends do not cause duplicates or starve later items in a large archive', async()=>{
  const t=setup();
  t.kv.set('entry-card:99',{messageId:55,peerId});
  t.entry.messageIds=[1,2,3,4,5];
  const attempts=[];
  t.api.forwardMessage=async({message_id:id})=>{
    attempts.push(id);
    if(id<=3)throw Error('interrupted');
    return {message_id:700+id};
  };
  for(let i=1;i<=3;i++)await t.click(button('rly_allow:99','继续补发'),40+i);
  assert.deepEqual(attempts,[1,2,3,4,5]);
  assert.deepEqual([...t.mapped.values()].map(m=>m.peerMsgId),[4,5]);
});

test('two simultaneous recovery taps share a single archive lock',async()=>{
  const t=setup();
  t.kv.set('entry-card:99',{messageId:55,peerId});
  const b=button('rly_allow:99','加白并补发');
  await Promise.all([t.click(b,20),t.click(b,21)]);
  assert.deepEqual(t.forwarded.map(x=>x.message_id),[1,2]);
  assert.equal(t.calls.filter(([op])=>op==='decide').length,1);
  assert.equal(t.toasts.length,2);
});

test('an explicit no-restore decision never causes delivery',async()=>{
  const t=setup();
  await t.click(button('rly_allow:99','仅加白'));
  assert.equal(t.forwarded.length,0);
  assert.equal(t.peers.get(peerId).status,'trusted');
});

test('restore syncs to the durable mapping queue with a save-only fallback',async()=>{
  for (const refuse of [true,false]) {
    const jobs=[];
    const t=setup(async(...args)=>{jobs.push(args);if(refuse)throw Error('queue unavailable');});
    t.kv.set('entry-card:99',{messageId:55,peerId});
    await t.click(button('rly_allow:99','加白并补发'));
    assert.equal(t.forwarded.length,2);
    assert.equal(jobs[0][0],'record');
    assert.deepEqual(jobs[0][1].data.mappings.map(p=>p.peerMsgId),[1,2]);
    assert.equal(t.calls.some(([op])=>op==='save'),refuse);
  }
});

test('pilot fwd keys are used only after a confirmed miss on an authenticated old card', async()=>{
  const t=setup();
  const reply_to_message={message_id:15, chat, from:{id:botId}};
  const ids=[];
  t.store.legacyPeer=async mid=>{ids.push(mid);return peerId;};
  await t.message('yes',40,{reply_to_message});
  await t.message('no',41,{reply_to_message:{message_id:15}});
  t.legacy.set(15,{peerId:999});
  await t.message('no',42,{reply_to_message});
  t.legacy.set(15,who(202));
  await t.message('new',43,{reply_to_message});
  t.sync.call=async()=>{throw Error('timeout');};
  await t.message('no',44,{reply_to_message});
  assert.deepEqual(ids,[15]);
  assert.deepEqual(t.copied.map(m=>m.chat_id),[peerId,202]);
});
