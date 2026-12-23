import {processUpdate} from '../lib/runtime.js';
export default async function(data,ctx) {
  await processUpdate('callback_query',data,ctx);
}
