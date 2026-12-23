// Only the production relay may use this endpoint. No bot or model credentials in Telegram KV.
import {BOT, NAME, URL} from './target.js';
export {BOT, NAME};
export const validId = n => Number.isSafeInteger(n) && n > 0 && n < 2 ** 52;
export function connect(config, fetch, actorId) {
  if (config?.botId !== BOT || !validId(config.ownerId) || config.ownerId === BOT ||
      !validId(actorId) || actorId === BOT || !/^[a-zA-Z0-9_-]{64}$/.test(config.key)) {
    throw new Error('Invalid production binding');
  }
  return {async call(op, payload = {}) {
    const res = await fetch(URL, {method:'POST',
      headers:{'Content-Type':'application/json',Authorization:'Bearer ' + config.key},
      body: JSON.stringify({botId:BOT,actorId,op,payload})});
    if (res.status !== 200) throw new Error('Sync unavailable');
    const data = await res.json();
    if (!data || typeof data !== 'object' || data.error) throw new Error('Invalid response');
    return data;
  }};
}
