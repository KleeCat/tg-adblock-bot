import {context} from '../lib/runtime.js';
import {query} from '../lib/query.js';
export default async function (job) {
  const {cfg,deps}=await context();
  if(cfg.live) await query(deps,job,true);
}
