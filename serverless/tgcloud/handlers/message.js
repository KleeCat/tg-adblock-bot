import {processUpdate} from '../lib/runtime.js';
export default async function(data,ctx) {
  await processUpdate('message',data,ctx);
}
