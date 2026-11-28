"""Minimal ASGI test client (httpx is not available in this environment)."""
import asyncio
import json
import uuid
from urllib.parse import urlsplit


class Resp:
    def __init__(self, status, headers, body):
        self.status, self.headers, self.body = status, headers, body

    def json(self):
        return json.loads(self.body)


def multipart(fields: dict, filename: str, content: bytes):
    b = uuid.uuid4().hex
    out = b""
    for k, v in fields.items():
        out += f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
    out += (f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            f'Content-Type: application/octet-stream\r\n\r\n').encode() + content + f"\r\n--{b}--\r\n".encode()
    return out, f"multipart/form-data; boundary={b}"


class Client:
    def __init__(self, app, token=None):
        self.app, self.token = app, token

    def request(self, method, url, json_body=None, raw=None, ctype=None, headers=None):
        u = urlsplit(url)
        h = [(b"host", b"testserver")]
        if self.token:
            h.append((b"authorization", f"Bearer {self.token}".encode()))
        body = raw if raw is not None else (json.dumps(json_body).encode() if json_body is not None else b"")
        if json_body is not None:
            h.append((b"content-type", b"application/json"))
        if ctype:
            h.append((b"content-type", ctype.encode()))
        for k, v in (headers or {}).items():
            h.append((k.lower().encode(), v.encode()))
        h.append((b"content-length", str(len(body)).encode()))
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": u.path, "raw_path": u.path.encode(),
                 "query_string": u.query.encode(), "headers": h, "scheme": "http", "server": ("testserver", 80),
                 "client": ("127.0.0.1", 5000), "root_path": ""}
        sent, resp = [False], {"body": b""}

        async def receive():
            if not sent[0]:
                sent[0] = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(m):
            if m["type"] == "http.response.start":
                resp["status"], resp["headers"] = m["status"], {k.decode(): v.decode() for k, v in m["headers"]}
            elif m["type"] == "http.response.body":
                resp["body"] += m.get("body", b"")
        asyncio.run(self.app(scope, receive, send))
        return Resp(resp["status"], resp["headers"], resp["body"])

    get = lambda self, url, **k: self.request("GET", url, **k)
    post = lambda self, url, json_body=None, **k: self.request("POST", url, json_body=json_body, **k)
