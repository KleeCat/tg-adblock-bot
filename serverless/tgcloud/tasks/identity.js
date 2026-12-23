import {api, kv} from 'sdk';
import {BOT, NAME} from '../lib/bridge.js';

export default async function() {
  const bot = await api.getMe({});
  if (bot.id !== BOT || bot.username !== NAME) throw new Error('Wrong relay binding');
  const cfg = await kv.get('production-v1',{consistent:true});
  return {id:bot.id, name:bot.username, configured:cfg?.botId===bot.id,
    ownerCommand:!!await kv.get('data:owner-read-at',{consistent:true}) || !!await kv.get('cloud-owner-command',{consistent:true})};
}
