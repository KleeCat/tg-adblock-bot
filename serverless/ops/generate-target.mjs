import {readFileSync,writeFileSync} from 'node:fs';
const src=new URL('../../relay-cloud.json',import.meta.url);
const dst=new URL('../tgcloud/lib/target.js',import.meta.url);
const {id,username,endpoint,directory}=JSON.parse(readFileSync(src,'utf8'));
const u=new URL(endpoint);
if (!Number.isSafeInteger(id) || id<=0 || !/^[a-zA-Z0-9_]+bot$/i.test(username) ||
    u.protocol!=='https:' || u.username || u.password || u.search || u.hash ||
    u.pathname!=='/v1/relay' || u.port || !/^\/opt\/[\w-]+$/.test(directory)) {
  throw new Error('Check the private relay target');
}
writeFileSync(dst, 'export const BOT = '+id+';\nexport const NAME = '+JSON.stringify(username)+
   ';\nexport const URL = '+JSON.stringify(u.href)+';\n', {mode:0o600});
