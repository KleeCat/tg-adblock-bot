"""Multi-layer Telegram Business private-chat ad & scam detector."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import io
import ipaddress
import json
import re
import socket
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

PURE_GREETING_RE = re.compile(
    r"^[\s\u200b-\u200f]*(你好|您好|哈喽|嗨|在吗|在不在|在嘛|忙吗|有人吗|hi|hello|hey|👋|🤝|\?|？|。|\.)[\s!！?？~～.。]*$",
    re.IGNORECASE,
)

URL_OR_HANDLE_RE = re.compile(
    r"(https?://|t\.me/|telegram\.me/|@[A-Za-z0-9_]{4,}|vx[:：\s]|威信|薇信|\+v[:：\s])",
    re.IGNORECASE,
)

HARD_BLACK_TERMS = (
    "跑分", "承兑", "洗米", "车队收u", "下发u", "卡接回u", "白资", "黑资",
    "社工库", "免费查档", "开盒", "猎魔", "轰炸机",
    "代开会员", "低价飞机会员", "克隆会员",
    "同城约炮", "同城修车", "外围上门", "楼凤", "裸聊", "看片群", "幼女", "萝莉资源",
    "日结兼职", "抖音点赞日结", "刷单返利", "博彩", "百家乐", "包赢计划", "狗推",
    "强拉协议", "群发拉人", "tg群发", "飞机群发", "银行卡四件套", "黑卡cvv",
)

PROFILE_REDIRECT_RE = re.compile(
    r"(看我?简介|点我?头像|看置顶|简介有惊喜|主?页有福利|看个?人签?名"
    r"|看主?页|点主?页|进主?页|主?页进群|主?页有|主?页挂|主?页频道|主?页交流群|主?页万人"
    r"|万人交流群|福利群|资源群|看片频道|吃瓜群|双向客服|双向联系)",
    re.IGNORECASE,
)

# Unmistakable commercial/spam phrases in Telegram display names -> 0-LLM instant delete
NAME_INSTANT_AD_TERMS = (
    "万人交流群", "主页进群", "看主页", "点主页", "进主页", "主页有福利", "主页福利",
    "看简介", "点头像", "简介有惊喜", "简介进群",
    "自动发卡", "发卡网", "自动发货", "24小时发卡", "24h发卡", "24小时自动发货",
    "全球接码", "短信接码", "实名接码", "云接码",
    "出售老号", "飞机老号", "协议号", "成品号", "直登号", "白号批发", "账号批发", "实名号",
    "代开telegram", "代开tg", "代充会员", "低价代充", "低价代开", "官方直充", "官key", "开会员", "充会员",
    "源头直供", "源头产品", "源头ai", "api批发", "中转api",
    "诚招代理", "招收代理", "诚招合伙", "高薪诚聘",
    "收u出u", "出u收u", "高价收u", "低价出u", "usdt承兑", "跑分车队",
    "精准引流", "私域引流", "群发软件", "拉人软件", "强制拉人", "全自动拉人", "代发广告", "广告投放",
    "刷粉涨粉", "真人刷粉", "买量推广", "海外推广",
    "高防cdn", "低价机场", "便宜机场", "便宜节点", "高速节点",
    "兼职日结", "一单一结", "在家赚钱", "免费领u", "空投领币",
    "同城空降", "全国空降", "高端外围", "品茶约妹", "萝莉看片", "成人福利", "在线发牌", "棋牌代理", "体育包赔",
)

# Strong commercial/ad cues in display names (2+ hits, or 1+ hit paired with link/redirect/soft cue -> 0-LLM delete)
NAME_STRONG_AD_TERMS = (
    "广告", "引流", "推广", "群发", "拉人", "强拉", "代理",
    "批发", "源头", "直供", "低价", "特价", "折扣", "秒发", "直充", "现货",
    "出售", "出号", "收号", "卖号", "买号", "租号", "售号", "号商", "老号", "白号", "账号",
    "会员", "卡密", "发卡", "出卡", "收卡", "卡商", "u商", "币商",
    "代充", "代开", "代购", "代付", "接码", "实名", "搬砖", "换汇", "套现", "返佣", "返利", "贷款", "下款", "办证",
    "交流群", "通知群", "中转群", "公群", "专群", "担保", "供需", "频道", "主页",
    "小店", "商城", "商店", "机场", "梯子", "节点", "流量卡", "礼品卡",
    "吃瓜", "看片", "外围", "空降", "茶艺", "约妹",
    "兼职", "刷单", "刷粉", "涨粉", "菠菜", "棋牌",
)

# Softer business/promo hints: never blind-delete alone, but disable clean-greeting skip & force LLM review
NAME_SOFT_AD_TERMS = (
    "客服", "双向", "商务", "合作", "工作室", "福利", "资源", "高防", "专线", "接单", "招聘", "招人",
)

_NAME_U_TRADE_RE = re.compile(r"(?:收|出|换)u(?![a-z])", re.IGNORECASE)
_NAME_ASCII_STRONG_AD_RE = re.compile(
    r"\b(usdt|trx|shop|store|wholesale|reseller|promo|discount|cheap|vpn|cvv|otp)\b",
    re.IGNORECASE,
)
_NAME_ASCII_SOFT_AD_RE = re.compile(
    r"\b(vip|api|key|cdn|sms|market)\b",
    re.IGNORECASE,
)
_SPACED_CJK_NAME_RE = re.compile(r"(?:[\u4e00-\u9fff][\s\u200b-\u200f]+){2,}[\u4e00-\u9fff]")
_PROMO_SEP_RE = re.compile(r"[/|｜【】🔥💎👇💰⚡🔞✅]")

# Built-in streaming media whitelist terms (always allowed for clean non-link inquiries)
DEFAULT_STREAMING_CN_TERMS = (
    "油管", "奈飞", "网飞", "迪士尼", "声破天", "声田", "流媒体", "巴哈姆特", "动画疯",
)
_DEFAULT_STREAMING_ASCII_RE = re.compile(
    r"(?<![a-z0-9])(youtube|ytb|netflix|spotify|disney\+|disneyplus|hbo|apple\s*tv\+?|apple\s*music|tidal|crunchyroll|prime\s*video)(?![a-z0-9])",
    re.IGNORECASE,
)
DEFAULT_STREAMING_DISPLAY_LABELS = (
    "油管", "YouTube", "YTB", "奈飞", "Netflix", "Spotify", "Disney+", "迪士尼", "HBO", "Apple TV", "Apple Music", "流媒体",
)
_SHORT_ICEBREAKER_RE = re.compile(
    r"^[\s\u200b-\u200f]*(你好[呀啊吗嘛]?|您好[呀啊]?|哈喽[呀啊]?|嗨[呀啊]?|在吗|在不在|在嘛|在呢吗|忙吗|有人吗"
    r"|大佬|老哥|老板|兄弟|哥们|朋友|早|早安|上午好|中午好|下午好|晚上好"
    r"|hi|hello|hey|yo|👋|🤝|🙏|😊|😁|\?|？|。|\.)[\s!！?？~～.。👋🤝🙏😊]*$",
    re.IGNORECASE,
)
_AT_HANDLE_RE = re.compile(r"@([a-z0-9_]{4,})", re.IGNORECASE)
_BIO_NON_BOT_CONTACT_RE = re.compile(
    r"(https?://|t\.me/|telegram\.me/|vx[:：\s]|威信|薇信|\+v[:：\s])",
    re.IGNORECASE,
)
_BIO_COMMERCIAL_BOT_RE = re.compile(
    r"(shop|store|faka|card|pay|usdt|trx|vip|key|api|cdn|sms|vpn|proxy|porn|sex|bet|casino|promo|buy|sell|trade|mall|kefu)",
    re.IGNORECASE,
)

SYSTEM_PROMPT = """你是 Telegram 个人账号「聊天自动化（Business Mode）」的私聊反垃圾与诈骗识别专家。
你只审查「号主尚未回复过的陌生人冷启动私聊消息」。请结合发送者昵称、用户名、个人简介(bio)、隐藏实体(超链接/转发来源/按钮)、历史前几句上下文以及图片内容，精准判断这是否属于垃圾广告或诈骗引流。

必须判定为 "spam"（高置信度 >= 0.85）的典型场景：
1. 灰产/黑产/金融引流：跑分、洗钱/洗米、U商拉客、承兑车队、高仿假U、盗U授权链接、代开低价会员（指陌生人主动向号主兜售推销）、轰炸/查档/社工库、群发拉人。
2. 色情/博彩/违禁引流：招嫖/修车/茶艺/外围、色情看片频道/机器人引流、裸聊敲诈、网络赌博/百家乐/体育盘/带单返水。
3. 昵称/简介挂广告的引流号（仅限空壳打招呼或主动推销）：当陌生人发送者的昵称（sender_name）或个人简介（sender_bio）明确挂着商业卖货/代充/官Key/发卡/招代理/群发/引流/福利群/广告频道/灰产/色情/博彩/加密币承兑（如 UPAY USDT + 链接）或空格拆字营销，且对方发来的只是空壳打招呼（“你好/在吗/hi/表情/贴纸/空消息”）或向号主推销拉客时，必须直接以高置信度（>= 0.90）判定为 "spam"（category 填 "profile_bio_spam" 或 "promo_ad"）。注意：若对方正文是在向号主求购/询价/谈具体业务，不属于此条，请按下方 "ham" 规则放行。
4. 诈骗与钓鱼：伪装 Telegram 官方安全中心/冻结通知骗点击链接或验证码、网赚刷单日结兼职、虚假空投领币海报/二维码图片、谐音字/拆字/异体字/Emoji拼字推广、从营销频道直接转发的广告软文。
5. 核对清单/自定义表情拼字/联系人名片/投票/文件引流（高频绕过手段）：陌生人冷启动发送或转发核对清单（checklist）、联系人名片（contact）、投票（poll）、地点卡片（venue）或文件，若清单标题/任务项、名片昵称/电话备注/vCard、投票标题选项、文件名或引用内容里包含商品批发零售、实卡/SIM/eSIM、官Key/低价账号/代开/灰产/色情/博彩、交流群、主页引流或 @xxx_bot 购买入口，或者使用大量自定义表情（custom_emoji_count 较高，用于在 Telegram 中拼字/红色高亮文字绕过纯文本过滤，文本里常表现为占位 emoji），一律以高置信度（>= 0.92）判定为 "spam"（category 填 "promo_ad"），绝不能因看不到拼字内容而当成空消息放行。
6. 图片/贴纸/动图/视频封面的视觉广告：当陌生人发送的图片（photo）、贴纸（sticker）、GIF动图或视频缩略图（animation/video/video_note）、图片文件画面本身包含推广海报或广告文字（例如线上娱乐场、博彩、彩金/注册送U、充值返水、色情约炮、发卡代充、招商引流、二维码领福利等）时，即使附带文字伪装熟人寒暄（如「董事长怎么换号了」）或单独发图不说话，也必须直接以高置信度（>= 0.92）判定为 "spam"（按内容填 "porn_gambling" / "promo_ad" / "black_market" / "scam_phishing"），绝不能因文字看似寒暄而降级为 "suspicious"。

判定为 "suspicious"（置信度 0.55 - 0.81）的场景：
- 典型的疑似杀猪盘莫名搭讪（如毫无根据地认错人：“李总最近忙啥呢？”“你是林姐推荐的设计师吗？”“可以认识一下交个朋友吗”），尚无外链但也无真实业务上下文。

必须判定为 "ham"（正常消息，绝不误伤）的场景：
1. **向号主求购/询价/咨询的真实买家或同行（重点防误杀）**：请严格区分「向号主买/问/求」与「向号主卖/推销/拉客」。只要对方是在向号主询问或求购具体服务/流媒体/节点/家宽/AI订阅（例如「你好，需要一个香港节点」「你有 20x gemini 的码吗」「YTB 美区年付」「请问油管/YouTube/奈飞/Netflix/Spotify 还有位置吗」「大佬家宽落地怎么上车」），且正文不含外链、频道推广、发卡网、招代理或群发推销话术，必须判定为 "ham"！即使发送者昵称带有行业词（如「Ai订阅定制账户 小程」），只要正文是在向号主询货或求购，也必须以正文意图为准判为 "ham"。
2. **个人双向联系机器人不是广告引流**：Telegram 普通用户的个人简介（sender_bio）里只挂一个个人双向联系 bot（如「快速联系我 @xxx4ward_bot」「双向联系 @xxx_bot」「contact @xxxbot」）属于防私聊/防双向的常见正常设置，绝不能仅凭简介里挂着联系 bot 就判为 "profile_bio_spam" 或 "spam"。
3. **常规正常沟通与号主放行词**：真实人类找号主谈具体事务（技术开发、开源项目、服务器/网络运维、正常朋友打招呼、熟人转介绍且说得出具体事项、正常发送 GitHub/文档链接或代码报错截图、正常对账沟通），或命中 `owner_whitelist_keywords` 的正常业务咨询，必须判为 "ham"。
4. **普通日常表情包/贴纸/动图不误杀**：如果贴纸（sticker）或动图（animation）画面只是常规情绪表达、萌宠、动漫、日常打招呼表情包（画面无商业推广文字、无网址/二维码/博彩诱导、贴纸包名称无营销引流字样），且发送者昵称与简介干净、附带内容无推广诈骗意图，必须判定为 "ham"。

只输出严格符合要求的 JSON：
{"verdict": "spam" | "suspicious" | "ham", "confidence": 0.0~1.0, "category": "black_market" | "porn_gambling" | "scam_phishing" | "promo_ad" | "profile_bio_spam" | "pig_butchering_bait" | "normal", "reason_zh": "25字以内的中文判定依据"}"""

VERDICT_SCHEMA = {
    "type": "json_schema",
    "json_schema": {
        "name": "tg_spam_verdict",
        "strict": True,
        "schema": {
            "type": "object",
            "properties": {
                "verdict": {"type": "string", "enum": ["spam", "suspicious", "ham"]},
                "confidence": {"type": "number"},
                "category": {
                    "type": "string",
                    "enum": [
                        "black_market",
                        "porn_gambling",
                        "scam_phishing",
                        "promo_ad",
                        "profile_bio_spam",
                        "pig_butchering_bait",
                        "normal",
                    ],
                },
                "reason_zh": {"type": "string"},
            },
            "required": ["verdict", "confidence", "category", "reason_zh"],
            "additionalProperties": False,
        },
    },
}


@dataclass
class Verdict:
    verdict: str  # 'spam' | 'suspicious' | 'ham'
    confidence: float
    category: str
    reason_zh: str
    used_llm: bool = False


_KNOWN_MSG_KEYS = frozenset(
    {
        "message_id",
        "message_thread_id",
        "business_connection_id",
        "from",
        "sender_chat",
        "sender_boost_count",
        "sender_business_bot",
        "date",
        "edit_date",
        "chat",
        "forward_origin",
        "forward_from",
        "forward_from_chat",
        "forward_from_message_id",
        "forward_signature",
        "forward_sender_name",
        "forward_date",
        "is_topic_message",
        "is_automatic_forward",
        "reply_to_message",
        "external_reply",
        "reply_to_story",
        "quote",
        "via_bot",
        "has_protected_content",
        "is_from_offline",
        "media_group_id",
        "author_signature",
        "text",
        "entities",
        "link_preview_options",
        "effect_id",
        "caption",
        "caption_entities",
        "show_caption_above_media",
        "has_media_spoiler",
        "reply_markup",
        "new_chat_members",
        "left_chat_member",
        "new_chat_title",
        "checklist",
        "checklist_tasks_added",
        "checklist_tasks_done",
        "sticker",
        "video",
        "animation",
        "document",
        "audio",
        "voice",
        "video_note",
        "photo",
        "contact",
        "poll",
        "venue",
        "location",
        "story",
        "paid_media",
        "game",
        "invoice",
        "giveaway",
        "giveaway_winners",
        "dice",
    }
)


def _pick_photo_from_list(photos: Any) -> str | None:
    if not isinstance(photos, list) or not photos:
        return None
    # Choose largest photo <= 1000px / <= 500KB, or fallback to second-largest
    candidates = [
        p
        for p in photos
        if isinstance(p, dict) and int(p.get("file_size") or 0) <= 500_000 and int(p.get("width") or 0) <= 1000
    ]
    chosen = candidates[-1] if candidates else photos[min(1, len(photos) - 1)]
    if isinstance(chosen, dict) and isinstance(chosen.get("file_id"), str) and chosen["file_id"].strip():
        return chosen["file_id"]
    return None


def _pick_thumbnail_file_id(media_obj: Any) -> str | None:
    if not isinstance(media_obj, dict):
        return None
    for key in ("thumbnail", "thumb"):
        thumb = media_obj.get(key)
        if isinstance(thumb, dict):
            fid = thumb.get("file_id")
            if isinstance(fid, str) and fid.strip():
                return fid
    return None


def _pick_visual_file_id(msg: dict[str, Any]) -> str | None:
    photo_fid = _pick_photo_from_list(msg.get("photo"))
    if photo_fid:
        return photo_fid

    sticker = msg.get("sticker")
    if isinstance(sticker, dict):
        # Never download raw .tgs / .webm blobs for animated/video stickers; use their raster thumbnail
        if sticker.get("is_animated") or sticker.get("is_video"):
            return _pick_thumbnail_file_id(sticker)
        fid = sticker.get("file_id")
        if isinstance(fid, str) and fid.strip() and int(sticker.get("file_size") or 0) <= 500_000:
            return fid
        return _pick_thumbnail_file_id(sticker)

    for mk in ("animation", "video", "video_note"):
        fid = _pick_thumbnail_file_id(msg.get(mk))
        if fid:
            return fid

    doc = msg.get("document")
    if isinstance(doc, dict):
        mime = str(doc.get("mime_type") or "").lower().strip()
        fid = doc.get("file_id")
        if (
            mime in ("image/jpeg", "image/png", "image/webp", "image/gif")
            and isinstance(fid, str)
            and fid.strip()
            and int(doc.get("file_size") or 0) <= 500_000
        ):
            return fid
        thumb_fid = _pick_thumbnail_file_id(doc)
        if thumb_fid:
            return thumb_fid

    paid_media = msg.get("paid_media")
    if isinstance(paid_media, dict):
        for pm in (paid_media.get("paid_media") or [])[:4]:
            if not isinstance(pm, dict):
                continue
            pm_photo_fid = _pick_photo_from_list(pm.get("photo"))
            if pm_photo_fid:
                return pm_photo_fid
            pm_video_fid = _pick_thumbnail_file_id(pm.get("video"))
            if pm_video_fid:
                return pm_video_fid

    return None


def extract_signals(msg: dict[str, Any], peer_profile: dict[str, Any] | None = None) -> dict[str, Any]:
    text = str(msg.get("text") or msg.get("caption") or "").strip()

    hidden_urls: list[str] = []
    entity_types: list[str] = []
    custom_emoji_count = 0

    def _consume_entities(ents: Any) -> None:
        nonlocal custom_emoji_count
        if not isinstance(ents, list):
            return
        for ent in ents:
            if not isinstance(ent, dict):
                continue
            etype = str(ent.get("type") or "")
            if etype:
                entity_types.append(etype)
            if etype == "text_link" and ent.get("url"):
                hidden_urls.append(str(ent["url"]))
            elif etype == "custom_emoji":
                custom_emoji_count += 1

    _consume_entities(msg.get("entities"))
    _consume_entities(msg.get("caption_entities"))

    fwd = msg.get("forward_origin")
    forward_info = None
    if isinstance(fwd, dict):
        ftype = fwd.get("type")
        if ftype == "channel" and isinstance(fwd.get("chat"), dict):
            ch = fwd["chat"]
            forward_info = f"channel:{ch.get('title', '')}(@{ch.get('username', '')})"
        elif ftype == "chat" and isinstance(fwd.get("sender_chat"), dict):
            ch = fwd["sender_chat"]
            forward_info = f"chat:{ch.get('title', '')}(@{ch.get('username', '')})"
        elif ftype == "user" and isinstance(fwd.get("sender_user"), dict):
            su = fwd["sender_user"]
            su_name = f"{str(su.get('first_name') or '').strip()} {str(su.get('last_name') or '').strip()}".strip()
            su_un = str(su.get("username") or "").strip()
            desc = f"{su_name} (@{su_un})".strip() if su_un else su_name
            forward_info = f"user:{desc}" if desc else "user"
        elif ftype == "hidden_user":
            sun = str(fwd.get("sender_user_name") or "").strip()
            forward_info = f"hidden_user:{sun}" if sun else "hidden_user"
        else:
            forward_info = str(ftype or "forwarded")
    elif msg.get("forward_from_chat") or msg.get("forward_from"):
        forward_info = "legacy_forward"

    via_bot = None
    if isinstance(msg.get("via_bot"), dict):
        via_bot = msg["via_bot"].get("username") or msg["via_bot"].get("first_name")

    inline_buttons: list[str] = []
    rm = msg.get("reply_markup")
    if isinstance(rm, dict) and isinstance(rm.get("inline_keyboard"), list):
        for row in rm["inline_keyboard"]:
            if isinstance(row, list):
                for btn in row:
                    if isinstance(btn, dict):
                        label = str(btn.get("text") or "")
                        burl = str(btn.get("url") or "")
                        inline_buttons.append(f"{label}->{burl}" if burl else label)

    media_kind = "text"
    if isinstance(msg.get("photo"), list) and msg["photo"]:
        media_kind = "photo"
    else:
        for k in (
            "checklist",
            "checklist_tasks_added",
            "sticker",
            "video",
            "animation",
            "document",
            "audio",
            "voice",
            "video_note",
            "contact",
            "poll",
            "venue",
            "location",
            "story",
            "paid_media",
            "game",
            "invoice",
            "giveaway",
            "dice",
        ):
            if k in msg:
                media_kind = k
                break
    photo_file_id = _pick_visual_file_id(msg)

    contact_info: dict[str, Any] | None = None
    checklist_info: dict[str, Any] | None = None
    sticker_info: dict[str, Any] | None = None
    extra_parts: list[str] = []

    st = msg.get("sticker")
    if isinstance(st, dict):
        st_set = str(st.get("set_name") or "").strip()[:120]
        st_emoji = str(st.get("emoji") or "").strip()[:16]
        sticker_info = {
            "set_name": st_set,
            "emoji": st_emoji,
            "is_animated": bool(st.get("is_animated")),
            "is_video": bool(st.get("is_video")),
        }
        if st_set:
            extra_parts.append(f"贴纸包: {st_set}")

    cl = msg.get("checklist")
    if isinstance(cl, dict):
        cl_emoji_before = custom_emoji_count
        cl_title = str(cl.get("title") or "").strip()
        _consume_entities(cl.get("title_entities"))
        cl_tasks: list[str] = []
        for item in (cl.get("tasks") or [])[:30]:
            if not isinstance(item, dict):
                continue
            t_text = str(item.get("text") or "").strip()
            _consume_entities(item.get("text_entities"))
            if t_text:
                cl_tasks.append(t_text)
        cl_emoji_count = custom_emoji_count - cl_emoji_before
        checklist_info = {
            "title": cl_title[:160],
            "task_count": len(cl_tasks),
            "tasks": [t[:160] for t in cl_tasks[:15]],
            "custom_emoji_count": cl_emoji_count,
        }
        cl_segs: list[str] = []
        if cl_title:
            cl_segs.append(f"标题: {cl_title[:120]}")
        if cl_tasks:
            cl_segs.append(f"任务: {' | '.join(t[:100] for t in cl_tasks[:10])}")
        if cl_emoji_count > 0:
            cl_segs.append(f"含{cl_emoji_count}个自定义表情")
        extra_parts.append(f"核对清单: {' ; '.join(cl_segs)}" if cl_segs else "核对清单(空)")

    cta = msg.get("checklist_tasks_added")
    if isinstance(cta, dict):
        cta_tasks: list[str] = []
        for item in (cta.get("tasks") or [])[:20]:
            if not isinstance(item, dict):
                continue
            t_text = str(item.get("text") or "").strip()
            _consume_entities(item.get("text_entities"))
            if t_text:
                cta_tasks.append(t_text)
        if cta_tasks:
            extra_parts.append(f"新增清单任务: {' | '.join(t[:100] for t in cta_tasks[:10])}")
        else:
            extra_parts.append("新增清单任务(空)")

    contact = msg.get("contact")
    if isinstance(contact, dict):
        c_first = str(contact.get("first_name") or "").strip()
        c_last = str(contact.get("last_name") or "").strip()
        c_name = f"{c_first} {c_last}".strip()
        c_phone = str(contact.get("phone_number") or "").strip()
        c_vcard = str(contact.get("vcard") or "").strip()[:300]
        contact_info = {
            "name": c_name,
            "phone_number": c_phone,
            "user_id": contact.get("user_id"),
            "vcard": c_vcard,
        }
        c_summary = " ".join(x for x in (c_name, c_phone) if x)
        if c_summary:
            extra_parts.append(f"共享联系人名片: {c_summary}")
        if c_vcard:
            extra_parts.append(f"名片vCard: {c_vcard}")

    poll = msg.get("poll")
    if isinstance(poll, dict):
        q = str(poll.get("question") or "").strip()
        _consume_entities(poll.get("question_entities"))
        opts: list[str] = []
        for o in (poll.get("options") or [])[:10]:
            if not isinstance(o, dict):
                continue
            _consume_entities(o.get("text_entities"))
            ot = str(o.get("text") or "").strip()
            if ot:
                opts.append(ot)
        if q or opts:
            extra_parts.append(f"投票: {q} | 选项: {', '.join(opts[:6])}")

    venue = msg.get("venue")
    if isinstance(venue, dict):
        vt = str(venue.get("title") or "").strip()
        va = str(venue.get("address") or "").strip()
        if vt or va:
            extra_parts.append(f"地点卡片: {vt} {va}".strip())

    game = msg.get("game")
    if isinstance(game, dict):
        gt = str(game.get("title") or "").strip()
        gd = str(game.get("description") or "").strip()
        gx = str(game.get("text") or "").strip()
        _consume_entities(game.get("text_entities"))
        g_parts = [p[:120] for p in (gt, gd, gx) if p]
        if g_parts:
            extra_parts.append(f"游戏卡片: {' | '.join(g_parts)}")

    invoice = msg.get("invoice")
    if isinstance(invoice, dict):
        it = str(invoice.get("title") or "").strip()
        idsc = str(invoice.get("description") or "").strip()
        i_parts = [p[:120] for p in (it, idsc) if p]
        if i_parts:
            extra_parts.append(f"账单卡片: {' | '.join(i_parts)}")

    paid_media = msg.get("paid_media")
    if isinstance(paid_media, dict):
        stars = int(paid_media.get("star_count") or 0)
        pm_texts: list[str] = []
        for pm in (paid_media.get("paid_media") or [])[:6]:
            if isinstance(pm, dict):
                for fk in ("title", "caption", "text"):
                    val = str(pm.get(fk) or "").strip()
                    if val:
                        pm_texts.append(val[:100])
        pm_summary = f"付费媒体(star_count={stars})"
        if pm_texts:
            pm_summary += f": {' | '.join(pm_texts)}"
        extra_parts.append(pm_summary)

    for mk in ("document", "video", "audio", "animation"):
        mobj = msg.get(mk)
        if isinstance(mobj, dict) and mobj.get("file_name"):
            extra_parts.append(f"文件名({mk}): {str(mobj['file_name'])[:120]}")

    quote = msg.get("quote")
    if isinstance(quote, dict):
        _consume_entities(quote.get("entities"))
        if quote.get("text"):
            extra_parts.append(f"引用内容: {str(quote['text']).strip()[:200]}")

    ext_reply = msg.get("external_reply")
    if isinstance(ext_reply, dict):
        echat = ext_reply.get("chat")
        if isinstance(echat, dict) and (echat.get("title") or echat.get("username")):
            extra_parts.append(f"外部引用来源: {echat.get('title', '')}(@{echat.get('username', '')})")
        elpo = ext_reply.get("link_preview_options")
        if isinstance(elpo, dict) and elpo.get("url"):
            hidden_urls.append(str(elpo["url"]))

    lpo = msg.get("link_preview_options")
    if isinstance(lpo, dict) and lpo.get("url"):
        hidden_urls.append(str(lpo["url"]))

    story = msg.get("story")
    if isinstance(story, dict):
        schat = story.get("chat")
        if isinstance(schat, dict) and (schat.get("title") or schat.get("username")):
            extra_parts.append(f"转发动态来源: {schat.get('title', '')}(@{schat.get('username', '')})")

    if media_kind == "text" and not text and not extra_parts:
        for k, v in msg.items():
            if k in _KNOWN_MSG_KEYS or not isinstance(v, (dict, list)):
                continue
            media_kind = f"unknown:{k}"
            collected: list[str] = []
            unknown_str_keys = {"text", "title", "caption", "question", "description", "url", "username"}

            def _walk_unknown(node: Any, depth: int = 0) -> None:
                if depth > 4 or len(collected) >= 8:
                    return
                if isinstance(node, dict):
                    for fk, fv in node.items():
                        if isinstance(fv, list) and (fk == "entities" or fk.endswith("_entities")):
                            _consume_entities(fv)
                        elif fk in unknown_str_keys and isinstance(fv, str):
                            s = fv.strip()
                            if s and len(collected) < 8:
                                collected.append(s[:120])
                        elif isinstance(fv, (dict, list)):
                            _walk_unknown(fv, depth + 1)
                elif isinstance(node, list):
                    for item in node[:20]:
                        if isinstance(item, (dict, list)):
                            _walk_unknown(item, depth + 1)

            _walk_unknown(v)
            if collected:
                extra_parts.append(f"未知载荷({k}): {' | '.join(collected)}")
            else:
                extra_parts.append(f"未知载荷({k})")
            break

    extra_text = "\n".join(extra_parts).strip()

    sender = msg.get("from") or msg.get("chat") or {}
    first = str(sender.get("first_name") or "")
    last = str(sender.get("last_name") or "")
    full_name = f"{first} {last}".strip() or str((peer_profile or {}).get("full_name") or "Unknown")
    username = sender.get("username") or (peer_profile or {}).get("username")
    bio = str((peer_profile or {}).get("bio") or "").strip()

    return {
        "text": text,
        "extra_text": extra_text,
        "sticker_info": sticker_info,
        "contact_info": contact_info,
        "checklist_info": checklist_info,
        "hidden_urls": list(dict.fromkeys(hidden_urls))[:8],
        "entity_types": sorted(set(entity_types)),
        "custom_emoji_count": custom_emoji_count,
        "forward_info": forward_info,
        "via_bot": via_bot,
        "inline_buttons": inline_buttons[:8],
        "media_kind": media_kind,
        "photo_file_id": photo_file_id,
        "sender_name": full_name,
        "sender_username": username,
        "sender_bio": bio,
        "is_premium": bool(sender.get("is_premium")),
    }


def build_snippet(signals: dict[str, Any]) -> str:
    parts = []
    if signals["media_kind"] != "text":
        parts.append(f"[{signals['media_kind']}]")
    if signals["forward_info"]:
        parts.append(f"[转发:{signals['forward_info']}]")
    if signals["via_bot"]:
        parts.append(f"[via @{signals['via_bot']}]")
    if signals["text"]:
        parts.append(signals["text"])
    if signals.get("extra_text"):
        parts.append(signals["extra_text"])
    if signals["hidden_urls"]:
        parts.append(f"(隐藏链接: {', '.join(signals['hidden_urls'])})")
    if signals["inline_buttons"]:
        parts.append(f"(按钮: {', '.join(signals['inline_buttons'])})")
    return " ".join(parts).strip() or f"[{signals['media_kind']}]"


def _normalize_profile_text(raw: str) -> tuple[str, str]:
    nfkc = unicodedata.normalize("NFKC", raw or "").lower()
    compact = re.sub(r"[\s\u200b-\u200f\ufeff·•・._|/\\-]+", "", nfkc)
    return nfkc, compact


def _extract_profile_ad_signals(raw: str) -> tuple[list[str], list[str], list[str]]:
    nfkc, compact = _normalize_profile_text(raw)
    instant_hits = [t for t in HARD_BLACK_TERMS if t in compact]
    for t in NAME_INSTANT_AD_TERMS:
        if t in compact and t not in instant_hits:
            instant_hits.append(t)

    strong_hits: list[str] = [t for t in NAME_STRONG_AD_TERMS if t in compact]
    for m in _NAME_U_TRADE_RE.finditer(compact):
        tok = m.group(0)
        if tok not in strong_hits:
            strong_hits.append(tok)
    for m in _NAME_ASCII_STRONG_AD_RE.finditer(nfkc):
        tok = m.group(1).lower()
        if tok not in strong_hits:
            strong_hits.append(tok)

    soft_hits: list[str] = [t for t in NAME_SOFT_AD_TERMS if t in compact]
    for m in _NAME_ASCII_SOFT_AD_RE.finditer(nfkc):
        tok = m.group(1).lower()
        if tok not in soft_hits:
            soft_hits.append(tok)

    return instant_hits, strong_hits, soft_hits


def match_whitelist_keywords(
    text: str,
    extra_keywords: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    if not text or not text.strip():
        return []
    nfkc = unicodedata.normalize("NFKC", text).lower()
    hits: list[str] = []
    for term in DEFAULT_STREAMING_CN_TERMS:
        if term in nfkc and term not in hits:
            hits.append(term)
    for m in _DEFAULT_STREAMING_ASCII_RE.finditer(nfkc):
        tok = m.group(1)
        if tok not in hits:
            hits.append(tok)
    if extra_keywords:
        for raw_kw in extra_keywords:
            kw = unicodedata.normalize("NFKC", str(raw_kw or "")).strip()
            if not kw:
                continue
            kw_low = kw.lower()
            is_short_ascii = kw_low.isascii() and len(kw_low) <= 4 and kw_low.isalnum()
            if is_short_ascii:
                if re.search(rf"(?<![a-z0-9]){re.escape(kw_low)}(?![a-z0-9])", nfkc):
                    if kw not in hits:
                        hits.append(kw)
            elif kw_low in nfkc:
                if kw not in hits:
                    hits.append(kw)
    return hits


def _is_greeting_or_icebreaker(signals: dict[str, Any]) -> bool:
    text = str(signals.get("text") or "").strip()
    extra_text = str(signals.get("extra_text") or "").strip()
    media = str(signals.get("media_kind") or "text")
    if media == "sticker" and not text:
        return True
    if not text and not extra_text:
        return True
    if text and (PURE_GREETING_RE.match(text) or _SHORT_ICEBREAKER_RE.match(text)):
        return True
    return False


def fast_rule_check(
    signals: dict[str, Any],
    prior_context: list[str],
    *,
    whitelist_keywords: list[str] | tuple[str, ...] | None = None,
) -> Verdict | None:
    text = signals["text"]
    extra_text = str(signals.get("extra_text") or "")
    bio = signals["sender_bio"]
    name = signals["sender_name"]
    name_nfkc, name_compact = _normalize_profile_text(name)
    bio_nfkc, bio_compact = _normalize_profile_text(bio)
    text_nfkc = unicodedata.normalize("NFKC", text or "").lower()
    extra_text_nfkc = unicodedata.normalize("NFKC", extra_text or "").lower()
    combined_lower = f"{name_nfkc}\n{bio_nfkc}\n{text_nfkc}\n{extra_text_nfkc}"
    msg_has_link_or_handle = bool(
        signals["hidden_urls"]
        or signals["inline_buttons"]
        or URL_OR_HANDLE_RE.search(text_nfkc)
        or URL_OR_HANDLE_RE.search(extra_text_nfkc)
        or PROFILE_REDIRECT_RE.search(text_nfkc)
        or PROFILE_REDIRECT_RE.search(extra_text_nfkc)
    )

    # 1. Stranger sending inline-button ad card via @PostBot / third-party inline bot
    if signals["via_bot"] and signals["inline_buttons"]:
        return Verdict(
            verdict="spam",
            confidence=0.97,
            category="promo_ad",
            reason_zh=f"陌生人通过 @{signals['via_bot']} 发送带按钮营销卡片",
            used_llm=False,
        )

    # 2. Explicit black-market terms + link/handle/redirect (or hard-black term in sender name)
    name_hard_black = [t for t in HARD_BLACK_TERMS if t in name_compact]
    if name_hard_black:
        return Verdict(
            verdict="spam",
            confidence=0.96,
            category="profile_bio_spam",
            reason_zh=f"陌生人昵称命中高危灰产/违禁特征（{'/'.join(name_hard_black[:2])}）",
            used_llm=False,
        )

    matched_terms = [t for t in HARD_BLACK_TERMS if t in combined_lower]
    has_link = bool(
        signals["hidden_urls"]
        or signals["inline_buttons"]
        or URL_OR_HANDLE_RE.search(combined_lower)
        or PROFILE_REDIRECT_RE.search(combined_lower)
    )
    if len(matched_terms) >= 2 or (len(matched_terms) >= 1 and has_link):
        return Verdict(
            verdict="spam",
            confidence=0.96,
            category="black_market",
            reason_zh=f"命中高危灰产/违禁引流特征（{'/'.join(matched_terms[:2])}）",
            used_llm=False,
        )

    # 1.5. Checklist / custom_emoji tile-letter ad bypasses
    if signals["media_kind"] in ("checklist", "checklist_tasks_added"):
        if signals["custom_emoji_count"] >= 10:
            return Verdict(
                verdict="spam",
                confidence=0.95,
                category="promo_ad",
                reason_zh=f"陌生人发送含大量自定义表情拼字的核对清单广告（{signals['custom_emoji_count']}个自定义表情）",
                used_llm=False,
            )
        if bool(signals["forward_info"]) and msg_has_link_or_handle:
            return Verdict(
                verdict="spam",
                confidence=0.95,
                category="promo_ad",
                reason_zh="陌生人转发带外链或引流账号的核对清单广告",
                used_llm=False,
            )

    if signals["custom_emoji_count"] >= 15 and (bool(signals["forward_info"]) or msg_has_link_or_handle):
        return Verdict(
            verdict="spam",
            confidence=0.94,
            category="promo_ad",
            reason_zh=f"陌生人冷启动使用大量自定义表情拼字并附带转发/引流信息（{signals['custom_emoji_count']}个）",
            used_llm=False,
        )

    # 2.5. Built-in streaming media + owner custom whitelist keywords:
    # Clean inquiry hitting whitelist keywords with no external link/forward/contact/button -> instant 0-LLM pass!
    text_has_promo_payload = bool(
        signals["hidden_urls"]
        or signals["inline_buttons"]
        or signals["forward_info"]
        or signals.get("contact_info")
        or signals.get("checklist_info")
        or signals["media_kind"]
        in ("checklist", "checklist_tasks_added", "poll", "contact", "venue", "game", "invoice", "paid_media")
        or signals["via_bot"]
        or URL_OR_HANDLE_RE.search(text_nfkc)
        or PROFILE_REDIRECT_RE.search(text_nfkc)
    )
    kw_hits = match_whitelist_keywords(text, whitelist_keywords)
    if kw_hits and not text_has_promo_payload and not matched_terms:
        return Verdict(
            verdict="ham",
            confidence=0.15,
            category="normal",
            reason_zh=f"命中白名单放行词（{'/'.join(kw_hits[:2])}）且无外链推销特征，直接放行",
            used_llm=False,
        )

    # 3. Stranger whose display name itself carries unmistakable ad/promo content:
    # Kill immediately at 0-LLM when greeting/icebreaking or sending promo payload;
    # substantive clean inquiries still go to Layer 2 LLM so real buyers aren't mis-deleted.
    name_instant, name_strong, name_soft = _extract_profile_ad_signals(name)
    name_has_redirect = bool(
        URL_OR_HANDLE_RE.search(name_nfkc)
        or PROFILE_REDIRECT_RE.search(name_nfkc)
        or PROFILE_REDIRECT_RE.search(name_compact)
    )
    greeting_or_promo = _is_greeting_or_icebreaker(signals) or text_has_promo_payload
    if greeting_or_promo and name_instant:
        return Verdict(
            verdict="spam",
            confidence=0.95,
            category="profile_bio_spam",
            reason_zh=f"陌生人昵称含明确广告引流特征（{'/'.join(name_instant[:2])}）",
            used_llm=False,
        )
    if greeting_or_promo and (
        len(name_strong) >= 2 or (len(name_strong) >= 1 and (name_has_redirect or bool(name_soft)))
    ):
        tags = (name_strong + name_soft)[:2]
        return Verdict(
            verdict="spam",
            confidence=0.93,
            category="profile_bio_spam",
            reason_zh=f"陌生人昵称含组合广告推广特征（{'/'.join(tags)}）",
            used_llm=False,
        )

    # 4. Pure short greeting with completely clean profile & no prior suspicious context -> defer without wasting LLM
    bio_instant, bio_strong, bio_soft = _extract_profile_ad_signals(bio)
    profile_nfkc = f"{name_nfkc} {bio_nfkc}"
    profile_compact = f"{name_compact} {bio_compact}"
    name_suspicious_style = bool(_SPACED_CJK_NAME_RE.search(name)) or (
        len(name.strip()) >= 14 and bool(_PROMO_SEP_RE.search(name))
    )
    profile_clean = (
        not URL_OR_HANDLE_RE.search(profile_nfkc)
        and not PROFILE_REDIRECT_RE.search(profile_nfkc)
        and not PROFILE_REDIRECT_RE.search(profile_compact)
        and not matched_terms
        and not name_instant
        and not name_strong
        and not name_soft
        and not bio_instant
        and not bio_strong
        and not bio_soft
        and not name_suspicious_style
    )
    no_special_entities = (
        signals["media_kind"] == "text"
        and not signals.get("photo_file_id")
        and not signals.get("extra_text")
        and not signals["hidden_urls"]
        and not signals["forward_info"]
        and not signals["via_bot"]
        and not signals["inline_buttons"]
    )
    if (
        not prior_context
        and profile_clean
        and no_special_entities
        and signals["media_kind"] == "text"
        and bool(PURE_GREETING_RE.match(text))
    ):
        return Verdict(
            verdict="ham",
            confidence=0.1,
            category="normal",
            reason_zh="纯打招呼且资料干净，暂存冷启动窗口观察后续消息",
            used_llm=False,
        )

    return None


def _is_personal_contact_bot_bio(bio: str) -> bool:
    """Return True when bio only contains personal forwarding/contact bot handle(s) without promo cues."""
    if not bio or not bio.strip():
        return False
    bio_nfkc, _ = _normalize_profile_text(bio)
    if _BIO_NON_BOT_CONTACT_RE.search(bio_nfkc):
        return False
    handles = _AT_HANDLE_RE.findall(bio_nfkc)
    if not (1 <= len(handles) <= 2):
        return False
    if any(not h.lower().endswith("bot") or _BIO_COMMERCIAL_BOT_RE.search(h) for h in handles):
        return False
    bio_instant, bio_strong, bio_soft = _extract_profile_ad_signals(bio)
    if bio_instant or bio_strong or not all(t == "双向" for t in bio_soft):
        return False
    if PROFILE_REDIRECT_RE.search(bio_nfkc.replace("双向联系", "")):
        return False
    return True


def apply_post_llm_guardrails(
    verdict: Verdict,
    signals: dict[str, Any],
    *,
    suspicious_confidence: float = 0.55,
) -> Verdict:
    """Downgrade profile_bio_spam blind-delete to alert-only when bio only has a personal contact bot."""
    if not verdict.used_llm or verdict.verdict != "spam" or verdict.category != "profile_bio_spam":
        return verdict

    if not _is_personal_contact_bot_bio(str(signals.get("sender_bio") or "")):
        return verdict

    name = str(signals.get("sender_name") or "")
    name_nfkc, name_compact = _normalize_profile_text(name)
    name_instant, name_strong, name_soft = _extract_profile_ad_signals(name)
    if (
        name_instant
        or name_strong
        or name_soft
        or URL_OR_HANDLE_RE.search(name_nfkc)
        or PROFILE_REDIRECT_RE.search(name_nfkc)
        or PROFILE_REDIRECT_RE.search(name_compact)
        or _SPACED_CJK_NAME_RE.search(name)
    ):
        return verdict

    text = str(signals.get("text") or "").strip()
    extra_text = str(signals.get("extra_text") or "")
    if (
        signals.get("media_kind") != "text"
        or not text
        or _is_greeting_or_icebreaker(signals)
        or signals.get("photo_file_id")
        or int(signals.get("custom_emoji_count") or 0) >= 10
        or signals.get("hidden_urls")
        or signals.get("inline_buttons")
        or signals.get("forward_info")
        or signals.get("contact_info")
        or signals.get("checklist_info")
        or signals.get("via_bot")
    ):
        return verdict

    text_nfkc = unicodedata.normalize("NFKC", text).lower()
    extra_text_nfkc = unicodedata.normalize("NFKC", extra_text).lower()
    if (
        URL_OR_HANDLE_RE.search(text_nfkc)
        or URL_OR_HANDLE_RE.search(extra_text_nfkc)
        or PROFILE_REDIRECT_RE.search(text_nfkc)
        or PROFILE_REDIRECT_RE.search(extra_text_nfkc)
        or any(t in text_nfkc or t in extra_text_nfkc for t in HARD_BLACK_TERMS)
    ):
        return verdict

    downgraded_conf = min(verdict.confidence, max(float(suspicious_confidence), 0.70))
    base_reason = verdict.reason_zh.strip()[:66]
    return Verdict(
        verdict="suspicious",
        confidence=downgraded_conf,
        category=verdict.category,
        reason_zh=f"{base_reason}（仅个人联系bot+纯文本，降级仅提醒）",
        used_llm=True,
    )


_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)

VALID_REASONING_EFFORTS = ("", "none", "minimal", "low", "medium", "high", "xhigh")

_NON_CHAT_MODEL_HINTS = (
    "embedding",
    "embed",
    "whisper",
    "tts",
    "dall-e",
    "moderation",
    "rerank",
    "babbage",
    "davinci",
    "transcribe",
    "speech",
    "imagen",
    "veo",
    "sora",
    "flux",
    "midjourney",
)


def normalize_reasoning_effort(raw: str | None) -> str | None:
    if raw is None:
        return ""
    val = str(raw).strip().lower()
    if val in ("", "default", "auto", "off_param", "默认", "自动"):
        return ""
    if val in ("none", "off", "0", "关闭"):
        return "none"
    if val in ("minimal", "min", "极低"):
        return "minimal"
    if val in ("low", "低"):
        return "low"
    if val in ("medium", "med", "mid", "中"):
        return "medium"
    if val in ("high", "高"):
        return "high"
    if val in ("xhigh", "max", "极高"):
        return "xhigh"
    return None


def mask_api_key(api_key: str) -> str:
    k = api_key.strip()
    if len(k) <= 8:
        return "*" * max(4, len(k))
    if len(k) <= 14:
        return f"{k[:2]}***{k[-2:]}"
    return f"{k[:5]}***{k[-4:]}"


def _is_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return (
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


def validate_base_url(raw_url: str, *, resolve_dns: bool = True) -> tuple[bool, str]:
    url = raw_url.strip()
    if not url:
        return False, "接口地址不能为空"
    if any(ch.isspace() for ch in url):
        return False, "接口地址不能包含空白字符"
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return False, "接口地址格式无效"
    if parsed.scheme.lower() != "https":
        return False, "出于安全考虑，自定义 Base URL 仅支持 https:// 地址"
    if parsed.username or parsed.password:
        return False, "接口地址不允许包含账号密码"
    if parsed.query or parsed.fragment:
        return False, "接口地址不应包含查询参数或锚点"
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "接口地址缺少有效域名"
    if host in ("localhost",) or host.endswith((".localhost", ".local", ".internal", ".home.arpa")):
        return False, "禁止填写本机或内网域名"
    try:
        port = parsed.port
    except ValueError:
        return False, "接口地址端口号无效"

    ip_literal = None
    try:
        ip_literal = ipaddress.ip_address(host)
    except ValueError:
        pass

    if ip_literal is not None:
        if not _is_public_ip(ip_literal):
            return False, "禁止填写内网、回环或保留 IP 地址"
    elif resolve_dns:
        try:
            infos = socket.getaddrinfo(host, port or 443, type=socket.SOCK_STREAM)
        except OSError:
            return False, "域名无法解析，请检查 Base URL 是否拼写正确"
        if not infos:
            return False, "域名未返回可用 IP 地址"
        for info in infos:
            addr_str = str(info[4][0])
            try:
                resolved_ip = ipaddress.ip_address(addr_str)
            except ValueError:
                return False, "域名解析到无效地址"
            if not _is_public_ip(resolved_ip):
                return False, "该域名解析到内网或保留地址，已拒绝"

    path = parsed.path.rstrip("/")
    if path.endswith("/chat/completions"):
        path = path[: -len("/chat/completions")].rstrip("/")
    netloc = parsed.netloc
    normalized = f"https://{netloc}{path}"
    return True, normalized


class LLMResponseParseError(ValueError):
    """Raised when an LLM HTTP 200 response cannot be parsed into a valid Verdict."""

    def __init__(self, reason: str, message: str = "") -> None:
        self.reason = reason
        super().__init__(message or reason)


def _parse_json_object(raw_content: Any) -> dict[str, Any]:
    if isinstance(raw_content, list):
        parts = [str(item.get("text") or "") for item in raw_content if isinstance(item, dict)]
        text = "\n".join(parts).strip()
    else:
        text = str(raw_content or "").strip()
    if not text:
        raise LLMResponseParseError("empty_content", "empty response content")
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    cleaned = _CODE_FENCE_RE.sub("", text).strip()
    try:
        obj = json.loads(cleaned)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        try:
            obj = json.loads(cleaned[start : end + 1])
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
    raise LLMResponseParseError("invalid_json", "response is not a valid JSON object")


def _describe_http_error(code: int, raw_body: str = "") -> str:
    if code == 401:
        return "API Key 无效或未授权 (HTTP 401)"
    if code == 402:
        return "账号余额不足 (HTTP 402)"
    if code == 403:
        return "无权限访问该接口或模型 (HTTP 403)"
    if code == 404:
        return "接口路径或模型不存在 (HTTP 404)，请确认 Base URL 通常以 /v1 结尾"
    if code == 429:
        return "接口触发限流或余额不足 (HTTP 429)"
    snippet = ""
    try:
        parsed = json.loads(raw_body)
        err = parsed.get("error")
        if isinstance(err, dict) and err.get("message"):
            snippet = str(err["message"])[:220]
    except Exception:
        pass
    return f"HTTP {code}" + (f"：{snippet}" if snippet else "")


def _detect_image_mime(raw: bytes | None) -> str | None:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 12:
        return None
    buf = bytes(raw[:16])
    if buf.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if buf.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if buf[:4] == b"RIFF" and buf[8:12] == b"WEBP":
        return "image/webp"
    if buf[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    return None


def _prepare_image_for_llm(raw: bytes | None) -> tuple[bytes, str] | None:
    mime = _detect_image_mime(raw)
    if not mime or not raw:
        return None
    raw_bytes = bytes(raw)
    if mime in ("image/jpeg", "image/png"):
        return raw_bytes, mime
    try:
        from PIL import Image  # type: ignore[import-not-found]
    except ImportError:
        return raw_bytes, mime

    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            has_alpha = img.mode in ("RGBA", "LA", "PA") or (
                img.mode == "P" and "transparency" in img.info
            )
            converted = img.convert("RGBA" if has_alpha else "RGB")
            if max(converted.size) > 512:
                converted.thumbnail((512, 512))
            out = io.BytesIO()
            if has_alpha:
                converted.save(out, format="PNG", optimize=True)
                return out.getvalue(), "image/png"
            converted.save(out, format="JPEG", quality=85)
            return out.getvalue(), "image/jpeg"
    except Exception:
        return raw_bytes, mime


class OpenAIClassifier:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str = "gpt-6.2-sol",
        reasoning_effort: str = "",
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key.strip()
        self.model = model.strip() or "gpt-6.2-sol"
        norm_eff = normalize_reasoning_effort(reasoning_effort)
        self.reasoning_effort = norm_eff if norm_eff is not None else ""

    def _is_reasoning_model(self) -> bool:
        tail = self.model.split("/")[-1].lower()
        return tail.startswith(("gpt-5", "gpt-6", "o1", "o3", "o4"))

    def _request_json(
        self,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        timeout: float = 18.0,
    ) -> Any:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "User-Agent": "tg-business-adblock/1.0",
        }
        data: bytes | None = None
        method = "GET"
        if body is not None:
            headers["Content-Type"] = "application/json; charset=utf-8"
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            method = "POST"
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _post_chat_completions(self, body: dict[str, Any], timeout: float = 18.0) -> dict[str, Any]:
        return self._request_json("/chat/completions", body=body, timeout=timeout)

    def list_models(self, timeout: float = 10.0) -> tuple[bool, list[str], str]:
        try:
            resp = self._request_json("/models", body=None, timeout=timeout)
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:500]
            except Exception:
                pass
            return False, [], _describe_http_error(exc.code, err_body)
        except urllib.error.URLError as exc:
            return False, [], f"网络无法连接：{str(exc.reason)[:80]}"
        except TimeoutError:
            return False, [], "拉取模型列表超时"
        except Exception as exc:
            return False, [], f"模型列表解析异常：{type(exc).__name__}"

        raw_items: list[Any] = []
        if isinstance(resp, dict):
            if isinstance(resp.get("data"), list):
                raw_items = resp["data"]
            elif isinstance(resp.get("models"), list):
                raw_items = resp["models"]
        elif isinstance(resp, list):
            raw_items = resp

        seen: set[str] = set()
        models: list[str] = []
        for item in raw_items:
            mid = ""
            if isinstance(item, dict):
                mid = str(item.get("id") or item.get("name") or "").strip()
            elif isinstance(item, str):
                mid = item.strip()
            if not mid or mid in seen:
                continue
            low = mid.lower()
            if any(h in low for h in _NON_CHAT_MODEL_HINTS):
                continue
            seen.add(mid)
            models.append(mid)

        def _sort_key(m: str) -> tuple[int, str]:
            ml = m.lower()
            if m == self.model:
                return (0, ml)
            for idx, pfx in enumerate(("gpt-6", "gpt-5", "gpt-4", "o4", "o3", "o1", "gemini", "claude", "deepseek", "qwen")):
                if pfx in ml:
                    return (idx + 1, ml)
            return (99, ml)

        models.sort(key=_sort_key)
        if not models:
            return False, [], "该接口未返回可用聊天模型，请手动输入模型名"
        return True, models, f"共拉取 {len(models)} 个可用模型"

    def _probe_max_tokens(self) -> int:
        if self.reasoning_effort in ("high", "xhigh"):
            return 512
        if self.reasoning_effort == "medium":
            return 256
        if self.reasoning_effort == "low":
            return 128
        return 32 if self._is_reasoning_model() else 16

    def _classify_max_tokens(self) -> int:
        if self.reasoning_effort in ("high", "xhigh"):
            return 4096
        if self.reasoning_effort == "medium":
            return 2048
        if self.reasoning_effort == "low":
            return 1536
        return 512

    def _classify_timeout(self) -> float:
        if self.reasoning_effort in ("high", "xhigh"):
            return 35.0
        if self.reasoning_effort == "medium":
            return 25.0
        return 18.0

    def probe(self, timeout: float | None = None) -> tuple[bool, str]:
        started = time.monotonic()
        eff_timeout = timeout if timeout is not None else (25.0 if self.reasoning_effort in ("high", "xhigh") else 14.0)
        token_keys = ("max_completion_tokens", "max_tokens") if self._is_reasoning_model() else ("max_tokens", "max_completion_tokens")
        probe_budget = self._probe_max_tokens()
        last_err = "未知错误"
        for idx, tk in enumerate(token_keys):
            body: dict[str, Any] = {
                "model": self.model,
                "messages": [{"role": "user", "content": "Reply with OK"}],
                tk: probe_budget,
            }
            if self.reasoning_effort:
                body["reasoning_effort"] = self.reasoning_effort
            if not self._is_reasoning_model() and not self.reasoning_effort:
                body["temperature"] = 0.0
            try:
                resp_json = self._post_chat_completions(body, timeout=eff_timeout)
                choices = resp_json.get("choices")
                if not isinstance(choices, list) or not choices:
                    return False, "接口返回缺少 choices 字段，可能不是标准 OpenAI Chat Completions 端点"
                elapsed_ms = int((time.monotonic() - started) * 1000)
                return True, f"连通正常（{elapsed_ms} ms）"
            except urllib.error.HTTPError as exc:
                err_body = ""
                try:
                    err_body = exc.read().decode("utf-8", errors="replace")[:500]
                except Exception:
                    pass
                last_err = _describe_http_error(exc.code, err_body)
                if exc.code == 400 and idx == 0:
                    continue
                return False, last_err
            except urllib.error.URLError as exc:
                return False, f"网络无法连接：{str(exc.reason)[:80]}"
            except TimeoutError:
                return False, "接口请求超时，请检查 Base URL、模型速度或适当调低思考强度"
            except Exception as exc:
                return False, f"返回解析异常：{type(exc).__name__}"
        return False, last_err

    def classify(
        self,
        signals: dict[str, Any],
        prior_context: list[str],
        image_jpeg_bytes: bytes | None = None,
    ) -> Verdict:
        context_payload = {
            "sender_name": signals["sender_name"],
            "sender_username": signals["sender_username"],
            "sender_bio": signals["sender_bio"],
            "is_premium": signals["is_premium"],
            "media_kind": signals["media_kind"],
            "sticker_info": signals.get("sticker_info"),
            "contact_card": signals.get("contact_info"),
            "checklist": signals.get("checklist_info"),
            "extra_payload_text": signals.get("extra_text") or "",
            "forward_info": signals["forward_info"],
            "via_bot": signals["via_bot"],
            "hidden_urls": signals["hidden_urls"],
            "inline_buttons": signals["inline_buttons"],
            "custom_emoji_count": signals["custom_emoji_count"],
            "prior_cold_start_messages": prior_context[:-1][-4:],
            "current_message_text": signals["text"],
        }
        owner_kws = signals.get("owner_whitelist_keywords")
        if owner_kws:
            context_payload["owner_whitelist_keywords"] = list(owner_kws)[:50]
        user_text = "请审查以下陌生人私聊消息数据并输出 JSON 判定：\n" + json.dumps(
            context_payload, ensure_ascii=False, indent=2
        )

        prepared_img = _prepare_image_for_llm(image_jpeg_bytes)
        if prepared_img is not None:
            img_bytes, img_mime = prepared_img
            b64 = base64.b64encode(img_bytes).decode("ascii")
            user_content_with_img: Any = [
                {"type": "text", "text": user_text},
                {
                    "type": "image_url",
                    "image_url": {"url": f"data:{img_mime};base64,{b64}", "detail": "low"},
                },
            ]
        else:
            user_content_with_img = user_text

        is_reasoning = self._is_reasoning_model()
        token_key = "max_completion_tokens" if is_reasoning else "max_tokens"
        max_budget = self._classify_max_tokens()
        req_timeout = self._classify_timeout()
        has_img = prepared_img is not None
        has_effort = bool(self.reasoning_effort)
        attempts: list[tuple[dict[str, Any] | None, bool, bool]] = [
            (VERDICT_SCHEMA, has_effort, has_img),
            ({"type": "json_object"}, has_effort, has_img),
            (None, has_effort, has_img),
        ]
        if has_effort:
            attempts.append(({"type": "json_object"}, False, has_img))
            attempts.append((None, False, has_img))
        if has_img:
            attempts.append(({"type": "json_object"}, False, False))
            attempts.append((None, False, False))

        idx = 0
        parse_retries = 0
        max_parse_retries = 2
        last_parse_err: LLMResponseParseError | None = None
        while idx < len(attempts):
            fmt, send_effort, use_image = attempts[idx]
            body: dict[str, Any] = {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_content_with_img if use_image else user_text},
                ],
                token_key: max_budget,
            }
            if fmt is not None:
                body["response_format"] = fmt
            if send_effort and self.reasoning_effort:
                body["reasoning_effort"] = self.reasoning_effort
            if not is_reasoning and not send_effort:
                body["temperature"] = 0.0

            try:
                try:
                    resp_json = self._post_chat_completions(body, timeout=req_timeout)
                except json.JSONDecodeError as exc:
                    raise LLMResponseParseError("invalid_http_json", "non-JSON HTTP 200 body") from exc

                if not isinstance(resp_json, dict):
                    raise LLMResponseParseError("missing_choices", "missing choices/message in response")
                choices = resp_json.get("choices")
                if not isinstance(choices, list) or not choices:
                    raise LLMResponseParseError("missing_choices", "missing choices/message in response")
                msg = choices[0].get("message") if isinstance(choices[0], dict) else None
                if not isinstance(msg, dict):
                    raise LLMResponseParseError("missing_choices", "missing choices/message in response")

                parsed = _parse_json_object(msg.get("content"))
                verdict = str(parsed.get("verdict") or "ham")
                if verdict not in ("spam", "suspicious", "ham"):
                    verdict = "ham"
                try:
                    raw_conf = float(parsed.get("confidence", 0.0))
                except (TypeError, ValueError) as exc:
                    raise LLMResponseParseError("invalid_confidence", "non-numeric confidence") from exc
                conf = max(0.0, min(1.0, raw_conf))
                cat = str(parsed.get("category") or "normal")
                reason = str(parsed.get("reason_zh") or "模型判定").strip()[:100]
                return Verdict(
                    verdict=verdict,
                    confidence=conf,
                    category=cat,
                    reason_zh=reason,
                    used_llm=True,
                )
            except urllib.error.HTTPError as exc:
                if exc.code == 400 and idx < len(attempts) - 1:
                    idx += 1
                    continue
                raise
            except LLMResponseParseError as exc:
                last_parse_err = exc
                if parse_retries < max_parse_retries:
                    parse_retries += 1
                    if send_effort:
                        next_idx = next((j for j in range(idx + 1, len(attempts)) if attempts[j][1] is False), None)
                        idx = next_idx if next_idx is not None else idx + 1
                    elif idx + 1 < len(attempts):
                        idx += 1
                    continue
                raise last_parse_err

        if last_parse_err is not None:
            raise last_parse_err
        return Verdict("ham", 0.0, "normal", "分类回退放行", used_llm=True)
