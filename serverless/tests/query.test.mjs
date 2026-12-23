import assert from 'node:assert/strict';
import {test} from 'node:test';
import {readCommand,query} from '../tgcloud/lib/query.js';

test('fallback queue only contains canonical read commands',()=>{
  for (const text of ['/ban 2','/allow 3','/clear','/setwelcome new','/start xyz','/recent@other','/reply','hello']) {
    assert.equal(readCommand({text},'MyBot'),null);
  }
  for (const name of ['status','chats','start','recent','setwelcome']) {
    assert.equal(readCommand({text:'/'+name+'@MyBot'},'mybot'),name);
    assert.equal(readCommand({text:'/'+name,forward_origin:{}},'mybot'),null);
  }
});

test('only one read receipt, including when a delayed original resumes',async()=>{
  const jobs=[],sent=[],seen=new Set();
  let resume;
  const held=new Promise(resolve=>{resume=resolve;});
  let count=0;
  const deps={
    ownerId:11,botId:22,api:{async sendMessage(p){sent.push(p);return {message_id:101};}},
    store:{async claimed(k){return seen.has(k);}, async claim(k){if(seen.has(k))return false;seen.add(k);return true;},
           async get(){return null;},async set(){}},
    enqueue:async(name,input)=>{jobs.push(input);},
    sync:{async call(){if(++count===1)await held;return {ok:true,text:'hello'};}}
  };
  const original=query(deps,{name:'setwelcome',seq:4,mid:5});
  await new Promise(resolve=>setImmediate(resolve));
  await query(deps,jobs[0],true);
  resume();
  await original;
  await query(deps,jobs[0],true);
  assert.equal(sent.length,1);
  assert.equal(sent[0].chat_id,11);
  assert.equal(count,2);
  assert.deepEqual(jobs,[{name:'setwelcome',seq:4,mid:5}]);
});
