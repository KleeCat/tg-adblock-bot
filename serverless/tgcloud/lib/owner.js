// Only Telegram performs sends. The policy bridge resolves legacy mappings,
// shares decisions and mirrors new reply mappings for a possible rollback.
const positive = n => Number.isSafeInteger(n) && n > 0 && n < 2 ** 52;
const sequence = n => Number.isSafeInteger(n) && n >= 0;
const now = () => Math.floor(Date.now() / 1000);
const clip = (s, n) => Array.from(String(s || '').replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, ' ').trim()).slice(0, n).join('');
const button = (text, callback_data) => ({text, callback_data});
const inert = {link_preview_options:{is_disabled:true}};
const failed = '操作未确认，请先核对最新状态。';
const labels = {allow:'已加入共享白名单', ban:'已加入共享黑名单', reset:'已恢复默认审核'};
const expected = {allow:'trusted', reply:'trusted', ban:'blocked', reset:'unknown'};
const content = ['text','photo','video','audio','animation','voice','video_note','sticker','document',
  'contact','location','venue','poll','dice','game','checklist','paid_media'];
const rejected = e => [400,403,429].includes(e?.code ?? e?.error_code);
const blocked = r => r.status === 'blocked' || r.action === 'block';

function actionButtons(id, status) {
  const rows = [];
  if (status !== 'trusted') rows.push(button('✅ 加白', 'rly_allowp:' + id));
  if (status !== 'blocked') rows.push(button('🚫 拉黑', 'rly_banp:' + id));
  if (status !== 'unknown') rows.push(button('↩️ 恢复默认', 'rly_resetp:' + id));
  return [rows];
}

export function createOwner({api, store, sync, ownerId, botId, botName = '', enqueue}) {
  if (!positive(ownerId) || !positive(botId) || ownerId === botId) throw new Error('Invalid owner binding');
  const peer = id => positive(id) && id !== ownerId && id !== botId;
  const privateOwner = chat => chat?.type === 'private' && chat.id === ownerId;
  const tell = (text, rows) => api.sendMessage({chat_id:ownerId, text, ...inert,
    ...(rows ? {reply_markup:{inline_keyboard:rows}} : {})});
  const call = async (op, data = {}) => {
    try { return await sync.call(op, data); } catch { return null; }
  };
  const remember = (peerId, updateId) => store.setActiveIfNewer({peerId, updateId, at:now()});

  async function edit(mid, text, rows) {
    try {
      await api.editMessageText({chat_id:ownerId, message_id:mid, text, ...inert,
        reply_markup:{inline_keyboard:rows}});
    } catch (e) {
      if (!/message is not modified/i.test(String(e?.description || e?.message))) throw e;
    }
  }

  async function lookup(peerId) {
    const r = peer(peerId) && await call('lookup', {peerId});
    return r && r.ok !== false && !r.conflict && ['allow','alert','block'].includes(r.action) &&
      ['unknown','trusted','blocked'].includes(r.status) && sequence(r.revision) ? r : null;
  }

  async function mapping(reply) {
    const mid = reply?.message_id;
    if (!positive(mid) || (reply.chat && !privateOwner(reply.chat)) ||
        (reply.from && reply.from.id !== botId)) return null;
    const row = await store.getMapping(mid) || await call('mapping', {ownerMessageId:mid});
    // The pilot stored only fwd:<ownerMessageId> → peer. Never treat an
    // unavailable nyy, an invalid mapping, or an unrelated card as a miss.
    if (row && typeof row === 'object' && !Array.isArray(row) && !Object.keys(row).length &&
        reply.from?.id === botId && privateOwner(reply.chat)) {
      const pilot = await store.legacyPeer?.(mid);
      return peer(pilot) ? pilot : null;
    }
    return peer(row?.peerId) && positive(row.peerMsgId) ? row.peerId : null;
  }

  async function decide(peerId, decision, updateId, revision) {
    if (!peer(peerId)) return null;
    const r = await call('decide', {peerId, decision, updateId,
      ...(revision === undefined ? {} : {expectedRevision:revision})});
    if (r?.ok !== true || r.conflict || r.action === 'hold' || r.status !== expected[decision]) return null;
    if (decision === 'ban') await store.clearActivePeer(peerId, updateId, now());
    return r;
  }

  async function active() {
    const current = await store.get('active');
    if (!peer(current?.peerId) || current.pending?.length) return null;
    const policy = await lookup(current.peerId);
    if (policy && blocked(policy)) await store.clearActivePeer(current.peerId, undefined, now());
    return policy && !blocked(policy) ? current.peerId : null;
  }

  async function status() {
    const [s, target] = await Promise.all([call('status'), active()]);
    const lines = ['📮 双向传话与广告拦截状态 · Telegram Serverless', '当前直发对象 ' + (target || '无')];
    if (s?.ok === true) {
      lines.push('共享名单 · 白名单 ' + s.trusted + ' · 黑名单 ' + s.blocked,
        '累计拦截 ' + s.deleted + ' · 可疑提醒 ' + s.flagged,
        'AI 审核' + (s.ai ? '已开启' : '未配置') + ' · 自动拉黑' + (s.autoBan ? '已开启' : '已关闭'),
        '陌生人审核前 ' + s.coldLimit + ' 条 · 自定义放行词 ' + s.keywords + ' 个',
        '当前欢迎语 ' + clip(s.welcome, 200));
    } else lines.push('暂时无法确认共享名单，未核实前暂停发送。');
    lines.push('', '回复具体转发消息或发件人卡片可回信并加白。',
      '/chats 选择联系人 · /clear 取消直发',
      '/ban 或 /allow 回复消息或指定数字 ID',
      '/setwelcome 设置欢迎语 · /setwelcome - 恢复默认');
    return tell(lines.join('\n'));
  }

  async function chats(page, mid) {
    const [s, target] = await Promise.all([call('chats', {page}), active()]);
    if (!Array.isArray(s?.items)) return false;
    const lines = ['💬 最近聊天对象 · 第 ' + (page + 1) + ' 页', '当前直发对象 ' + (target || '无')];
    const rows = [];
    for (const item of s.items.slice(0, 8)) {
      if (!peer(item.peerId)) continue;
      const name = clip(item.name || item.username, 30) || '访客';
      const label = (target === item.peerId ? '🎯 ' : '') + name;
      const preview = clip(item.preview, 80) || '历史消息';
      const elapsed = Math.floor(Math.max(0, now() - item.at) / 60);
      const ago = elapsed >= 1440 ? Math.floor(elapsed / 1440) + '天前' :
        elapsed >= 60 ? Math.floor(elapsed / 60) + '小时前' : elapsed ? elapsed + '分钟前' : '刚刚';
      lines.push('', label + ' · ' + item.peerId + (item.status === 'trusted' ? ' ✅' : '') + ' · ' + ago, preview);
      rows.push([button(clip(label, 14) + ' · ' + clip(preview, 18), 'rly_pick:' + item.peerId + ':' + page)]);
    }
    if (!rows.length) lines.push('暂无聊天记录。');
    const nav = [];
    if (page) nav.push(button('上一页','rly_chats:' + (page - 1)));
    nav.push(button('刷新','rly_chats:' + page));
    if (s.more) nav.push(button('下一页','rly_chats:' + (page + 1)));
    if (target) nav.push(button('取消直发','rly_clear:' + page));
    rows.push(nav);
    const text = lines.join('\n');
    if (mid) await edit(mid, text, rows);
    else await tell(text, rows);
    return true;
  }

  async function reply(m, updateId) {
    const explicit = !!m.reply_to_message;
    const selection = explicit ? null : await store.get('active');
    const peerId = explicit ? await mapping(m.reply_to_message) : selection?.peerId;
    if (!peer(peerId)) return tell(explicit ? '找不到这条消息的联系人，请用 /chats 重新选择。' :
      '没有默认直发对象，请用 /chats 选择或回复具体转发消息。');
    const state = await lookup(peerId);
    if (!state) return tell('无法核对共享名单，本次没有发送。');
    if (blocked(state)) {
      await store.clearActivePeer(peerId, updateId, now());
      return tell('联系人已被拉黑，本次没有发送。请先用 /allow 加白。');
    }
    if (selection) {
      // A review can finish after the owner sent this message. update_id alone
      // does not tell whether the sender card was visible to the owner.
      const current = await store.get('active');
      if (current?.peerId !== peerId || current.updateId !== selection.updateId ||
          current.pending?.length || !sequence(current.updateId) || current.updateId >= updateId ||
          (current.automatic && (!positive(current.ownerMessageId) || m.message_id <= current.ownerMessageId))) {
        return tell('直发对象已变化，本次没有发送。请回复具体转发消息。');
      }
    }
    let sent;
    try {
      sent = await api.copyMessage({chat_id:peerId, from_chat_id:ownerId, message_id:m.message_id});
    } catch (e) {
      if (rejected(e)) return tell('回复发送失败，请检查对方是否已屏蔽机器人。');
    }
    if (!positive(sent?.message_id)) return tell('未确认回复是否送达，重发前请先核对。');
    if (!await decide(peerId, 'reply', updateId, state.revision)) {
      return tell('回复已送达，加白未确认，请核对最新名单。');
    }
    if (explicit) {
      const previous = await store.get('active');
      if (!await remember(peerId, updateId)) return tell('回复已送达。直发对象已有更新，请用 /status 查看。');
      if (peer(previous?.peerId) && previous.peerId !== peerId) await tell('🎯 默认直发对象已切换为 ' + peerId);
    }
  }

  async function message(m, {updateId,edited} = {}) {
    if (!sequence(updateId) || !privateOwner(m?.chat) || m.from?.id !== ownerId || m.from.is_bot ||
        !positive(m.message_id) || edited || m.edit_date || !content.some(k => m[k] != null)) return;
    const text = (m.text || '').trim();
    if (text.startsWith('/')) {
      if (m.forward_origin || m.forward_from || m.forward_from_chat || m.forward_date || m.via_bot) {
        return tell('未执行转发或代发的命令。');
      }
      const parts = /^\/([a-z0-9_]+)(?:@(\w+))?(?:\s+([\s\S]+))?$/i.exec(text);
      if (parts?.[2] && parts[2].toLowerCase() !== botName.toLowerCase()) return;
      const cmd = parts?.[1].toLowerCase();
      const arg = (parts?.[3] || '').trim();
      if (cmd === 'start' || cmd === 'status') return status();
      if (cmd === 'chats' || cmd === 'recent') {
        if (!await chats(0)) return tell('暂时无法加载最近联系人。');
        return;
      }
      if (cmd === 'clear') return tell(await remember(null, updateId) ? '已取消默认直发对象。' : '已有更新，请核对 /status。');
      if (cmd === 'setwelcome') {
        const s = await call('welcome', arg ? {text:arg === '-' ? '' : Array.from(arg).slice(0, 1000).join(''), updateId} : {});
        if (!s?.ok || typeof s.text !== 'string') return tell(failed);
        return tell((arg === '-' ? '已恢复默认欢迎语' : arg ? '已更新欢迎语' : '当前欢迎语') + '\n' +
          s.text + '\n\n/setwelcome 新欢迎语 · /setwelcome - 恢复默认');
      }
      if (cmd === 'ban' || cmd === 'allow') {
        const id = arg ? (/^\d+$/.test(arg) ? Number(arg) : null) : await mapping(m.reply_to_message);
        if (!peer(id)) return tell('请回复转发消息，或使用 /' + cmd + ' 数字ID。');
        return tell(await decide(id, cmd, updateId) ? id + ' ' + labels[cmd] + '。' : failed);
      }
      if (!m.reply_to_message) return tell('未识别指令，请发送 /status 查看帮助。');
    }
    if (m.external_reply || m.reply_to_story || (m.quote && !m.reply_to_message)) {
      return tell('请回复本聊天里的具体转发消息。');
    }
    return reply(m, updateId);
  }

  // Limit each click to a small batch. A successful or ambiguous forward must
  // never be repeated, including after a worker restart or a stale button tap.
  async function restore(entry, entryId, updateId) {
    const {peerId} = entry;
    const ids = [...new Set(entry.messageIds.filter(positive))];
    const key = 'restored:' + entryId + ':' + peerId;
    const prior = await store.get(key) || {};
    const remaining = ids.filter(id => !prior[id]);
    if (!remaining.length) return {
      text:ids.some(id => prior[id] === 'unknown') ? '部分结果未确认，请核对，未知项不会重发。' : '没有待补发的消息。',
      retry:false
    };
    const ticket = await store.reserveActive({peerId,updateId,at:now()});
    const mapped = [];
    let retry = remaining.length > 3;
    let uncertain = false, last;
    try {
      for (const peerMsgId of remaining.slice(0, 3)) {
        const claim = key + ':' + peerMsgId;
        if (!await store.claim(claim)) {
          prior[peerMsgId] = 'unknown';
          uncertain = true;
          continue;
        }
        let sent;
        try {
          sent = await api.forwardMessage({chat_id:ownerId, from_chat_id:peerId, message_id:peerMsgId});
        } catch (e) {
          if (rejected(e)) {
            await store.release(claim);
            retry = true;
            break;
          }
        }
        if (!positive(sent?.message_id)) {
          prior[peerMsgId] = 'unknown';
          uncertain = true;
          continue;
        }
        last = sent.message_id;
        prior[peerMsgId] = last;
        await store.saveMapping(last, peerId, peerMsgId);
        mapped.push({ownerMessageId:last,peerMsgId});
      }
      if (uncertain || mapped.length) await store.set(key, prior);
      if (mapped.length) {
        const data = {peerId,mappings:mapped,at:now(),preview:'[补发消息]'};
        let queued = false;
        if (enqueue) {
          try { await enqueue('record',{data,attempt:0},0); queued = true; }
          catch { /* Fall back only to saving the mapping, never to sending a copy. */ }
        }
        if (!queued && !(await call('save',data))?.ok) uncertain = true;
      }
    } finally {
      if (ticket) await store.finishActive(ticket, uncertain ? undefined : last);
    }
    return {text:'本次补发 ' + mapped.length + ' 条。' + (uncertain ? '部分结果未确认，请核对，未知项不会重发。' : ''),retry};
  }

  async function archiveAction(m, data, choice, entryId, updateId) {
    if (!positive(entryId)) return failed;
    const lock = 'manage-entry:' + entryId;
    if (!await store.claim(lock, 30)) return '正在处理这条记录。';
    try {
      const [entry, binding] = await Promise.all([call('entry',{entryId}), store.get('entry-card:' + entryId)]);
      if (!entry?.ok || !peer(entry.peerId) || !sequence(entry.revision) ||
          (binding && (binding.messageId !== m.message_id || binding.peerId !== entry.peerId))) {
        return '找不到本号的记录或卡片已失效。';
      }
      const canRestore = entry.deleted === true && Array.isArray(entry.messageIds) &&
        entry.messageIds.some(positive);
      if (choice === 'restore') {
        const confirm = await store.get('confirm:' + entryId);
        if (!canRestore || confirm?.messageId !== m.message_id || confirm.peerId !== entry.peerId ||
            confirm.revision !== entry.revision || confirm.updateId >= updateId) {
          return '确认已过期或名单有变化，请刷新记录后再试。';
        }
        await store.remove('confirm:' + entryId);
        choice = 'allow';
      } else if (choice === 'allow' && !binding && canRestore && data.text.includes('补发')) {
        // Old mappings can be pruned. A legacy allow button alone does not
        // establish which messages had already reached the owner.
        await store.set('confirm:' + entryId, {messageId:m.message_id, peerId:entry.peerId,
          revision:entry.revision, updateId}, 300);
        await edit(m.message_id, '📦 历史记录 #' + entryId + ' · ' + entry.peerId +
          '\n历史补发记录可能不完整。请先核对，5 分钟内确认加白并补发。', [
          [button('确认加白并补发','rly_restore:' + entryId), button('仅加白','rly_allow:' + entryId)],
          [button('重新核对补发','rly_check:' + entryId), button('拉黑','rly_ban:' + entryId)]]);
        return '请核对历史补发记录后确认。';
      }
      const decision = await decide(entry.peerId, choice, updateId, entry.revision);
      if (!decision) return failed;
      const rows = [], buttons = [];
      let note = '';
      if (choice === 'allow' && entry.deleted === true && Array.isArray(entry.messageIds)) {
        // A plain "allow" button on a suspicious / previously reset card
        // authorizes only a decision. Only an explicit restore button resends.
        if (data.text.includes('补发')) {
          // A later part of the same burst can have been added while the
          // whitelist change was in flight. Re-read only after it commits.
          const fresh = await call('entry', {entryId});
          if (fresh?.ok && fresh.peerId === entry.peerId && fresh.revision === decision.revision &&
              fresh.deleted === true && Array.isArray(fresh.messageIds)) {
            const result = await restore(fresh, entryId, updateId);
            note = result.text;
            if (result.retry) buttons.push(button('继续补发','rly_allow:' + entryId));
          } else {
            note = '未确认记录最新状态，未补发。';
            buttons.push(button('核对并补发','rly_allow:' + entryId));
          }
        } else if (entry.messageIds.length) buttons.push(button('补发原消息','rly_allow:' + entryId));
      } else if (choice === 'allow' && entry.deleted === false) {
        if (await remember(entry.peerId, updateId)) note = '默认直发对象已切换为 ' + entry.peerId + '。';
      }
      if (choice === 'reset') {
        buttons.push(button(entry.deleted ? '加白并补发' : '加白','rly_allow:' + entryId),
          button('拉黑','rly_ban:' + entryId));
      } else buttons.push(button(choice === 'ban' ? '撤销拉黑' : '撤销加白','rly_reset:' + entryId));
      rows.push(buttons);
      const text = '📦 双向记录 #' + entryId + ' · ' + clip(entry.name, 40) + ' · ' + entry.peerId +
        '\n' + clip(entry.reason, 240) + '\n' + labels[choice] + '。' + note;
      await edit(m.message_id, text, rows);
      return labels[choice] + '。' + note;
    } finally {
      await store.release(lock);
    }
  }

  async function handle(q, updateId) {
    const m = q.message, data = q.data;
    if (!sequence(updateId) || q.from?.id !== ownerId || q.from.is_bot || !privateOwner(m?.chat) ||
        m.from?.id !== botId || !positive(m.message_id) || typeof data !== 'string' || m.forward_origin) return failed;
    const pressed = m.reply_markup?.inline_keyboard?.flat().find(b => b.callback_data === data);
    if (!pressed) return '按钮已失效。';
    const nav = /^rly_(chats|clear):(\d{1,6})$/.exec(data);
    const pick = /^rly_pick:(\d{1,16})(?::(\d{1,6}))?$/.exec(data);
    const personal = /^rly_(allow|ban|reset)p:(\d{1,16})$/.exec(data);
    const archived = /^rly_(allow|ban|reset|restore|check):(\d{1,16})$/.exec(data);
    if (nav || pick) {
      let toast = '已刷新';
      if (pick) {
        const id = Number(pick[1]), s = await lookup(id);
        if (!s || blocked(s)) return '联系人不可用。';
        toast = await remember(id,updateId) ? '已切换直发对象 ' + id : '已有更新，请刷新。';
      } else if (nav[1] === 'clear') {
        toast = await remember(null,updateId) ? '已取消直发。' : '已有更新，请刷新。';
      }
      const page = Number((nav || pick)[2] || 0);
      return await chats(page, m.message_id) ? toast : '请用 /status 核对当前直发对象。';
    }
    if (personal) {
      const id = Number(personal[2]), choice = personal[1];
      if (!peer(id) || await mapping(m) !== id) return '联系人卡片已失效。';
      const r = await decide(id, choice, updateId);
      if (!r) return failed;
      await edit(m.message_id, '💬 来自 ' + id + ' · ' + labels[choice], actionButtons(id,r.status));
      return labels[choice];
    }
    if (archived) return archiveAction(m, pressed, archived[1] === 'check' ? 'allow' : archived[1],
      Number(archived[2]), updateId);
    return '按钮已失效。';
  }

  async function callback(q, {updateId} = {}) {
    if (!q?.id) return;
    let toast = failed;
    try { toast = await handle(q,updateId); }
    catch { /* A timed-out edit cannot safely repeat a decision or a forward. */ }
    try { await api.answerCallbackQuery({callback_query_id:q.id,text:clip(toast,160)}); }
    catch { /* The callback may have expired after an accepted operation. */ }
  }
  return {message,callback};
}
