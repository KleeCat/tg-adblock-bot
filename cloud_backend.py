"""Private synchronization adapter inside the original Store-owning process."""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import socketserver
import stat
import time

LOG = logging.getLogger("tg-adblock")
MAX_REQUEST = 384 * 1024


def dispatch(obj, bot, owner, review, sync):
    if type(obj) is not dict or type(obj.get("botId")) is not int or obj["botId"] != bot:
        raise PermissionError()
    op = obj.get("op")
    data = obj.get("payload")
    if type(data) is not dict or type(op) is not str:
        raise ValueError()
    actor = obj.get("actorId")
    if type(actor) is not int or not 0 < actor < 2**52 or actor == bot:
        raise PermissionError()
    if op in ("review", "result"):
        if actor == owner or actor != data.get("peerId"):
            raise PermissionError()
        return (review.submit if op == "review" else review.result)(data)
    if actor != owner and not (op == "lookup" and data.get("peerId") == actor or op == "welcome" and not data):
        raise PermissionError()
    if op == "fence" and not data:
        relay = sync.service
        saved = relay.adblock.store.get_kv(relay._offset_kv_key())
        return {"ok": True, "nextUpdate": int(saved or 0)}
    if op not in ("status", "decide", "entry", "lookup", "save", "mapping", "welcome", "chats"):
        raise ValueError()
    return sync.handle(op, data)


def serve(service, bot, stopping, base, group):
    from cloud_sync import CloudSync
    from cloud_review import CloudReview

    class Request(socketserver.StreamRequestHandler):
        timeout = 2.0

        def handle(self):
            try:
                raw = self.rfile.readline(MAX_REQUEST + 1)
                if len(raw) > MAX_REQUEST or not raw.endswith(b"\n"):
                    raise ValueError()
                response = dispatch(json.loads(raw), bot, service.owner_user_id, review, sync)
                body = json.dumps(response, allow_nan=False, ensure_ascii=False)
            except (ValueError, PermissionError, TypeError, UnicodeError, RecursionError):
                body = '{"error":"invalid"}'
            except Exception as e:
                LOG.warning("Cloud sync failed (%s)", type(e).__name__)
                body = '{"error":"unavailable"}'
            self.wfile.write(body.encode() + b"\n")

    class Server(socketserver.UnixStreamServer):
        request_queue_size = 24

        def handle_error(self, request, client_address):
            LOG.warning("Cloud bridge disconnected")

    directory = base / "run"
    data = base / "state"
    for path in (base, directory, data):
        if path.resolve() != path or not path.is_dir() or path.stat().st_uid or path.stat().st_mode & 0o022:
            raise ValueError("untrusted directory")
    sock = directory / "sync.sock"
    if sock.exists() or sock.is_symlink():
        if not stat.S_ISSOCK(sock.lstat().st_mode) or sock.lstat().st_uid:
            raise ValueError("unexpected socket path")
        sock.unlink()
    sync = CloudSync(service, data / "sync.sqlite")
    try:
        review = CloudReview(service, data / "reviews.sqlite")
        try:
            with Server(str(sock), Request) as server:
                os.chown(sock, -1, group)
                os.chmod(sock, 0o660)
                server.timeout = .3
                LOG.info("Cloud policy adapter ready for bot %d; Telegram polling disabled", bot)
                while not stopping():
                    server.handle_request()
        finally:
            review.close()
    finally:
        sync.close()


def run_backend(service, bot, stopping):
    # Never fall back to the polling bootstrap on errors: that path removes the webhook.
    while not stopping():
        try:
            config = json.loads(Path(__file__).with_name("relay-cloud.json").read_text(encoding="utf8"))
            me = service.relay_tg.get_me()
            if (me.get("id") != bot or bot != config["id"] or me.get("username") != config["username"]
                    or int(os.environ["RELAY_SERVERLESS_OWNER_ID"]) != service.owner_user_id):
                raise PermissionError()
            service.bot_info = me
            service.adblock.register_relay_bot(service.owner_user_id, me["username"])
            serve(service, bot, stopping, Path(config["directory"]), int(os.environ["RELAY_SERVERLESS_GID"]))
        except Exception as e:
            LOG.error("Cloud relay unavailable (%s); retrying without polling", type(e).__name__)
            for _ in range(25):
                if stopping():
                    return
                time.sleep(.2)
