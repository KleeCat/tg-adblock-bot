import {processUpdate} from '../lib/runtime.js';
export default async function({kind,data,seq,attempt}) {
  await processUpdate(kind,data,{update:{update_id:seq},attempt});
}
