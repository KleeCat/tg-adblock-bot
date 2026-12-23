import {context} from '../lib/runtime.js';
import {api,kv,tasks} from 'sdk';
import {BOT,NAME} from '../lib/bridge.js';

export default async function(input) {
  const me=await api.getMe({});
  if(me.id!==BOT||me.username!==NAME)throw new Error('Unexpected bot');
  const {cfg,sync,store,ownerId}=await context();
  const [s,page,menu] = await Promise.all([sync.call('status'),sync.call('chats',{page:0}),
    ownerId===10001 && !cfg.live ? [] : api.getMyCommands({scope:{type:'chat',chat_id:ownerId}})]);
  if(input?.checkQueue) {
    await kv.delete('cloud-queue');
    await tasks.enqueue('review',{health:true},{delay:2});
  }
  return {bot:me.username, live:cfg.live,cutoverFence:cfg.nextUpdate>0,backend:s.ok,
    ai:s.ai,autoBan:s.autoBan,reviewWindow:s.coldLimit, trusted:s.trusted,blocked:s.blocked,
    welcome:!!s.welcome, firstPage:page.items.length, commands:menu.length,
    hasActive:!!(await store.get('active'))?.peerId, worker:!!await kv.get('cloud-queue',{consistent:true}),
    ownerCommand:!!await store.get('owner-read-at') || !!await kv.get('cloud-owner-command',{consistent:true})};
}
