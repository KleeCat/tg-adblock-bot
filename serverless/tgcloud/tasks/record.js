import {context} from '../lib/runtime.js';
export default async function(input) {
  const {cfg,visitor}=await context();
  if(cfg.live) await visitor(input.data.peerId).save(input);
}
