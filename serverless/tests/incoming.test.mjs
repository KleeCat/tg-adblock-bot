import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {DatabaseSync} from 'node:sqlite';
import {createIncoming} from '../tgcloud/lib/incoming.js';

// Give every invocation a fresh store against the same KV and real SQLite.
// Only the Telegram network and nyy moderation responses are simulated.
const hook = registerHooks({
  resolve(specifier, context, next) {
    return specifier === 'sdk'
      ? {shortCircuit:true, url:'data:text/javascript,export const kv={}, db={};'}
      : next(specifier,context);
  },
});
const {createStore} = await import('../tgcloud/lib/store.js');
hook.deregister();

const ownerId = 123, a = 4000000000001, b = 4000000000002;
const allow = {status:'unknown',action:'allow',revision:0};
const pending = {pending:true};
const msg = (peer=a,id=7,text='hello') => ({
  message_id:id, text, date:1700000000 + id,
  from:{id:peer,is_bot:false,first_name:'Visitor',username:'guest'},
  chat:{type:'private',id:peer},
});
const buttons = card => card.reply_markup.inline_keyboard.flat().map(v=>v.callback_data);

function fixture(t) {
  const sql = new DatabaseSync(':memory:');
  t.after(()=>sql.close());
  sql.exec('CREATE TABLE relay_mappings(owner_msg_id INTEGER PRIMARY KEY, peer_id INTEGER NOT NULL, peer_msg_id INTEGER NOT NULL)');
  const db = {
    async run(q,args){ return {rowsAffected:sql.prepare(q).run(args).changes}; },
    async get(q,args){ return sql.prepare(q).get(args) ?? null; },
  };
  const data = new Map(), queue = [], sent = [], forwarded = [], copied = [], calls = [], saved = [];
  const kv = {
    async get(k){ return structuredClone(data.get(k) ?? null); },
    async set(k,v){ data.set(k,structuredClone(v)); },
    async delete(k){ data.delete(k); },
    async incr(k){const n=(data.get(k) ?? 0)+1; data.set(k,n); return n;},
    async compareAndSwap(k,expected,next) {
      const value=data.get(k) ?? null;
      if(JSON.stringify(value)!==JSON.stringify(expected))return {ok:false,value:structuredClone(value)};
      data.set(k,structuredClone(next));
      return {ok:true,value:next};
    },
  };
  let mid=100;
  const api={
    async sendMessage(p){const row={...p,message_id:++mid};sent.push(row);return row;},
    async forwardMessage(p){forwarded.push(p);return {message_id:++mid};},
    async copyMessage(p){copied.push(p);return {message_id:++mid};},
  };
  const options={
    lookup:()=>({...allow,ok:true}),welcome:()=>({ok:true,text:'welcome'}),
    review:()=>allow,result:()=>allow,save:()=>({ok:true}),
  };
  const visitorSync={async call(op,p){calls.push({op,p});return options[op](p);}};
  const sync={async call(op,p){assert.equal(op,'save');saved.push(p);return options.save(p);}};
  const store=()=>createStore({db,kv});
  const enqueue=async(name,job,delay)=>{
    if(options.rejectQueue)throw Error('queue down');
    queue.push({name,job:JSON.parse(JSON.stringify(job)),delay});
  };
  const relay=()=>createIncoming({api,store:store(),ownerId,sync,visitorSync,enqueue});
  async function drain() {
    let count=0;
    while(queue.length) {
      assert.ok(++count<80,'queue must terminate');
      const {name,job}=queue.shift();
      if(name==='review')await relay().resume(job);
      else {assert.equal(name,'record');await relay().save(job);}
    }
  }
  return {api,options,queue,sent,forwarded,copied,calls,saved,relay,drain,store:store(),
    receive:(message,updateId=1,edited=false)=>relay().receive(message,updateId,edited)};
}

test('welcome accepts a deep link, suppresses blocked starts, and submits a real question',async t=>{
  const f=fixture(t);
  await f.receive(msg(a,1,'/start'),1);
  await f.receive(msg(a,2,'/start@ExampleRelayBot abc_X-42'),2);
  f.options.lookup=()=>({ok:true,status:'blocked',action:'block',revision:1});
  await f.receive(msg(b,3,'/start'),3);
  assert.deepEqual(f.sent.map(p=>[p.chat_id,p.text]),[[a,'welcome'],[a,'welcome']]);
  assert.deepEqual(f.calls.map(c=>c.op),['lookup','welcome','lookup','welcome','lookup']);
  assert.equal(f.queue.length,0);
  f.options.lookup=()=>({...allow,ok:true});
  await f.receive(msg(a,4,'/start how does this work?'),4);
  await f.drain();
  assert.equal(f.sent[2].chat_id,a);
  assert.deepEqual(f.forwarded,[{chat_id:ownerId,from_chat_id:a,message_id:4}]);
});

test('forward and header both map to the peer and sync without leaking reply history',async t=>{
  const f=fixture(t);
  const photo=[{file_id:'small',width:90},{file_id:'large',width:640}];
  const input={...msg(a,12,'验证码 123456'),photo,entities:[{type:'bold',offset:0,length:3}],
    reply_to_message:{text:'private reply'},business_connection_id:'private connection'};
  await f.receive(input);
  await f.drain();
  assert.equal(f.calls.length,1);
  const body=f.calls[0].p.message;
  assert.deepEqual(body.photo,photo);
  assert.deepEqual(body.entities,input.entities);
  assert.ok(!('reply_to_message' in body) && !('business_connection_id' in body));
  assert.deepEqual(f.forwarded,[{chat_id:ownerId,from_chat_id:a,message_id:12}]);
  assert.deepEqual(buttons(f.sent[0]),['rly_allowp:'+a,'rly_banp:'+a]);
  for(const n of [101,102]) assert.deepEqual(await f.store.getMapping(n),{peerId:a,peerMsgId:12});
  const active=await f.store.get('active');
  assert.equal(active.peerId,a);
  assert.equal(active.ownerMessageId,102);
  assert.equal(f.saved.length,1);
  assert.equal(f.saved[0].recent,true);
  assert.doesNotMatch(JSON.stringify(f.saved),/123456|private reply|private connection/);
  assert.equal(await f.store.get('request:1'),null);
});

test('queued checks use the persisted receipt and concurrent workers deliver once',async t=>{
  const f=fixture(t);
  f.options.review=()=>pending;
  await f.receive(msg(),31);
  assert.equal(f.forwarded.length,0);
  const job=f.queue.shift().job;
  assert.ok(!('message' in job));
  await Promise.all([f.relay().resume(job),f.relay().resume(job)]);
  await f.drain();
  assert.equal(f.calls.filter(c=>c.op==='review').length,1);
  assert.equal(f.forwarded.length,1);
  assert.equal(f.saved.length,1);
  assert.equal(f.sent.length,1);
});

test('lost request acknowledgement reuses the same update id and payload before polling',async t=>{
  const f=fixture(t);
  let received=false;
  f.options.review=()=>{
    if(!received){received=true;throw Error('unconfirmed HTTP response');}
    return pending;
  };
  await f.receive(msg(),54);
  assert.equal(f.queue.length,1);
  assert.equal(f.forwarded.length,0);
  await f.drain();
  assert.deepEqual(f.calls.map(c=>c.op),['review','review','result']);
  assert.deepEqual(f.calls[0].p,f.calls[1].p);
  assert.equal(f.calls[1].p.updateId,54);
  assert.equal(await f.store.get('request:54'),null);
  assert.equal(f.forwarded.length,1);
});

test('no stale approval after a later ban or edit and only the current content is mapped',async t=>{
  const f=fixture(t);
  f.options.review=()=>pending;
  f.options.result=({peerId,updateId})=>peerId===b
    ? {action:'ignore',status:'blocked',revision:2}
    : updateId===30 ? {...allow,action:'ignore'} : allow;
  await f.receive(msg(a,10,'old text'),30);
  await f.receive({...msg(a,10,'new text'),edit_date:1700000200},31,true);
  await f.receive(msg(b,10,'other'),32);
  await f.drain();
  assert.deepEqual(f.forwarded,[{chat_id:ownerId,from_chat_id:a,message_id:10}]);
  assert.equal(f.calls[1].p.edited,true);
  assert.equal(f.saved.length,1);
  assert.equal(f.saved[0].preview,'new text');
  assert.equal(f.saved[0].at,1700000200);
  assert.equal((await f.store.get('active')).peerId,a);
});

test('interleaved visitors with matching local message IDs never share reply mappings',async t=>{
  const f=fixture(t);
  const {promise,resolve}=Promise.withResolvers();
  const ready=Promise.withResolvers();
  const send=f.api.forwardMessage;
  f.api.forwardMessage=async p=>{
    if(p.from_chat_id===a){ready.resolve();await promise;}
    return send(p);
  };
  const first=f.receive(msg(a,42),61);
  await ready.promise;
  await f.receive(msg(b,42),62);
  resolve();
  await first;
  await f.drain();
  assert.equal(f.forwarded.length,2);
  assert.equal((await f.store.get('active')).peerId,null);
  for(const [mid,id] of [[101,b],[102,b],[103,a],[104,a]])
    assert.deepEqual(await f.store.getMapping(mid),{peerId:id,peerMsgId:42});
});

test('only the batch leader posts a recovery card for blocked or held messages',async t=>{
  for (const kind of ['block','hold']) {
    const f=fixture(t);
    f.options.review=({updateId})=>({action:kind,entryId:44,leader:updateId===2,
      status:kind==='block'?'blocked':'unknown',revision:1,reason:'needs review'});
    await f.receive(msg(a,1),1);
    await f.receive(msg(a,2),2);
    await f.drain();
    assert.equal(f.sent.length,1);
    assert.equal(f.forwarded.length,0);
    assert.equal(f.saved.length,0);
    assert.deepEqual(buttons(f.sent[0]),['rly_allow:44',kind==='block'?'rly_reset:44':'rly_ban:44']);
    assert.deepEqual(await f.store.get('entry-card:44'),{peerId:a,messageId:101});
    assert.equal((await f.store.get('active'))?.peerId,null);
  }
});

test('suspicious batches deliver each message but do not grant implicit replies',async t=>{
  const f=fixture(t);
  f.options.review=({updateId})=>({...allow,action:'alert',entryId:45,leader:updateId===2});
  await f.receive(msg(a,1),1);
  await f.receive(msg(a,2),2);
  await f.drain();
  assert.equal(f.forwarded.length,2);
  assert.equal(f.sent.length,1);
  assert.deepEqual(buttons(f.sent[0]),['rly_ban:45','rly_allow:45']);
  assert.equal((await f.store.get('active'))?.peerId,null);
  assert.equal(f.saved.length,2);
  assert.ok(f.saved.every(row=>row.recent===false));
  assert.deepEqual(await f.store.getMapping(f.sent[0].message_id),{peerId:a,peerMsgId:2});
});

test('never resends a potentially successful forward on an ambiguous failure',async t=>{
  const f=fixture(t);
  let attempts=0;
  f.api.forwardMessage=async()=>{attempts++;throw Error('socket closed after send');};
  await f.receive(msg(),66);
  await f.drain();
  assert.equal(attempts,1);
  assert.equal(f.copied.length,0);
  assert.equal(f.saved.length,0);
  assert.equal(f.sent.length,1);
  assert.equal(f.sent[0].chat_id,ownerId);
  assert.equal((await f.store.get('active'))?.peerId,null);
});

test('retries synchronize the mapping only, without repeating the send',async t=>{
  const f=fixture(t);
  f.options.save=()=>({ok:f.saved.length>=3});
  await f.receive(msg());
  await f.drain();
  assert.equal(f.saved.length,3);
  assert.deepEqual(f.saved[0],f.saved[2]);
  assert.equal(f.forwarded.length,1);
  assert.equal(f.sent.length,1);
});

test('manually selected peer survives an older delayed verdict for someone else',async t=>{
  const f=fixture(t);
  f.options.review=()=>pending;
  await f.receive(msg(a,4),11);
  await f.store.setActiveIfNewer({peerId:b,updateId:12,at:Math.floor(Date.now()/1000)});
  await f.drain();
  assert.equal(f.forwarded.length,1);
  assert.equal((await f.store.get('active')).peerId,b);
  assert.deepEqual(await f.store.getMapping(102),{peerId:a,peerMsgId:4});
});

test('a blocked active peer is silently deselected, never forwarded',async t=>{
  const f=fixture(t);
  await f.store.setActiveIfNewer({peerId:a,updateId:2,at:Math.floor(Date.now()/1000)});
  f.options.review=()=>({status:'blocked',action:'ignore',revision:4});
  await f.receive(msg(a),3);
  await f.drain();
  assert.equal((await f.store.get('active'))?.peerId,null);
  assert.deepEqual([f.forwarded,f.copied,f.sent,f.saved],[[],[],[],[]]);
});

test('inconsistent or invalid verdicts cannot cause a send',async t=>{
  for(const verdict of [{action:'allow',status:'blocked'},{action:'hold',status:'unknown'},
    {action:'allow',status:'invalid'},{action:'not-an-action',status:'trusted'}]) {
    const f=fixture(t);
    f.options.review=()=>verdict;
    await f.receive(msg(a),71);
    await f.drain();
    assert.deepEqual([f.forwarded,f.copied,f.saved],[[],[],[]]);
    assert.equal((await f.store.getMapping(101)),null);
  }
});

test('unavailable review or queue never forwards an unchecked guest message',async t=>{
  for (const rejectQueue of [false,true]) {
    const f=fixture(t);
    f.options.rejectQueue=rejectQueue;
    f.options.review=()=>pending;
    f.options.result=()=>pending;
    await f.receive(msg(),70);
    await f.drain();
    assert.equal(f.forwarded.length,0);
    assert.equal(f.sent.length,1);
    assert.equal(f.sent[0].chat_id,ownerId);
    assert.ok(f.calls.length<=16);
  }
});
