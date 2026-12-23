import {processUpdate} from '../lib/runtime.js';
export default async function(data,ctx) {
  await processUpdate('edited_message',data,ctx);
}
