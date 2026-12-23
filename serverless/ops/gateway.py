"""Isolated HTTPS adapter. It holds no bot token, model keys or database handles."""
import asyncio
import json
import logging
import os
from pathlib import Path
import secrets
import ssl
from aiohttp import web, ClientSession, ClientTimeout

logging.basicConfig(level=logging.CRITICAL)
MAX_BYTES = 384 * 1024
SOCKET = str(Path(__file__).resolve().parents[1] / "run" / "sync.sock")


def build(secret):
    if len(secret) != 64:
        raise RuntimeError("Invalid credential")
    auth = ("Bearer " + secret).encode()
    gate = asyncio.Semaphore(12)

    async def dispatch(req):
        if not secrets.compare_digest(req.headers.get("Authorization", "").encode(), auth):
            raise web.HTTPNotFound()
        if req.content_type != "application/json" or req.headers.get("Content-Encoding"):
            raise web.HTTPBadRequest()
        if gate.locked():
            raise web.HTTPServiceUnavailable()
        async with gate:
            try:
                async with asyncio.timeout(4):
                    obj = await req.json()
                    raw = json.dumps(obj, ensure_ascii=False, allow_nan=False).encode() + b"\n"
                    if len(raw) > MAX_BYTES or not isinstance(obj, dict):
                        raise ValueError()
                async with asyncio.timeout(1.2):
                    reader, writer = await asyncio.open_unix_connection(SOCKET, limit=MAX_BYTES)
                    try:
                        writer.write(raw)
                        await writer.drain()
                        result = json.loads(await reader.readline())
                    finally:
                        writer.close()
            except (ValueError, TypeError, UnicodeError, RecursionError):
                raise web.HTTPBadRequest()
            except (TimeoutError, OSError):
                raise web.HTTPServiceUnavailable()
            if result.get("error"):
                raise web.HTTPServiceUnavailable()
            return web.json_response(result, headers={"Cache-Control":"no-store"})

    async def lab(req):
        # Serverless fetch accepts the standard HTTPS port only. Keep the
        # invitation-only lab on its own TLS listener and separate credential.
        authorization = req.headers.get("Authorization", "")
        if (len(authorization) != 71 or not authorization.startswith("Bearer ")
                or req.content_type != "application/json" or req.headers.get("Content-Encoding")):
            raise web.HTTPNotFound()
        try:
            async with asyncio.timeout(7):
                body = await req.read()
            async with ClientSession(timeout=ClientTimeout(total=4), trust_env=False) as session:
                async with session.post("https://127.0.0.1/relay-lab/v1", data=body,
                        headers={"Authorization":authorization,"Content-Type":"application/json"},
                        server_hostname=os.environ["LISTEN_IP"], allow_redirects=False) as r:
                    if r.status != 200:
                        return web.Response(status=r.status)
                    return web.Response(body=await r.read(),content_type="application/json",
                                        headers={"Cache-Control":"no-store"})
        except Exception:
            raise web.HTTPServiceUnavailable()

    app = web.Application(client_max_size=1152*1024, handler_args={
        "auto_decompress":False, "max_field_size":2048, "max_line_size":2048, "keepalive_timeout":6})
    app.router.add_post("/v1/relay", dispatch)
    app.router.add_post("/relay-lab/v1", lab)
    return app


if __name__ == "__main__":
    creds = Path(os.environ["CREDENTIALS_DIRECTORY"])
    ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
    ssl_context.load_cert_chain(creds / "chain", creds / "key")
    web.run_app(build((creds / "bridge").read_text().strip()), host=os.environ["LISTEN_IP"], port=443,
                ssl_context=ssl_context, print=None, access_log=None, shutdown_timeout=5)
