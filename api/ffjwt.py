"""Free Fire OB56 JWT / access-token API - Vercel Python serverless function.

Endpoints (all handled by this file via rewrites in vercel.json):
  GET  /api/token?uid=<guest uid>&password=<guest password>
  GET  /token?uid=...&password=...
  GET  /api/public/token?uid=...&password=...   (lovable-style path)
  POST /api/token   (JSON {"uid": "...", "password": "..."} or form-encoded)

Response (compatible with the bot's remote_token parser):
  {
    "status": "success",
    "uid": "...", "open_id": "...",
    "access_token": "...", "token_access": "...",
    "token": "<OB56 JWT>",
    "account_id": 123, "region": "PK", "server": "https://...",
    "nickname": "...", "expires_in": 28799, "platform": 4
  }

Error response:
  {"status": "error", "message": "..."}   with HTTP 4xx/5xx

Flow: ver.php (live version/config) -> Garena guest token:grant ->
MajorLogin (OB56 PK capture payload, AES-128-CBC + obfuscated GGRE blob)
-> optional GetLoginData for nickname.

Tuned for OB56 PK accounts; other regions normally work too (IND accounts
may still get a token but the JWT is built with the PK profile).
"""

import base64
import hashlib
import json
import os
import random
import ssl
import string
import struct
import time
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

import requests
import urllib3
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ---------------------------------------------------------------------------
# Constants (OB56 PK)
# ---------------------------------------------------------------------------
VERSION_URL = os.environ.get("FF_VERSION_URL", "https://version.ggwhitehawk.com").rstrip("/")
VERSION_QUERY = (
    "version=1.135.3&lang=en&device=android&channel=android&appstore=googleplay"
    "&region=PK&release_version=OB56&whitelist_version=1.9.0&whitelist_sp_version=1.0.0"
    "&device_name=OnePlus%20NE2210"
    "&device_CPU=x86-64%20SSE3%20SSE4.1%20SSE4.2%20AVX%20AVX2"
    "&device_GPU=Adreno%20%28TM%29%20750&device_mem=5944"
)

AES_KEY = bytes([52, 62, 33, 63, 68, 77, 70, 42, 52, 85, 43, 58, 84, 36, 46, 52])
AES_IV = bytes([116, 114, 117, 49, 42, 101, 78, 33, 116, 73, 67, 47, 98, 127, 107, 126])

CLIENT_ID = 100067
CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"

PK_FIELD_102 = bytes.fromhex(
    "17511740550e0d0849035a4d5950125d423a0d565d50087e035e200c555f3b5a5263"
)
PK_DEFAULT_106 = (
    "https://dl.bs.freefiremobile.com/live/ABHotUpdates/|"
    "https://core-bs.freefiremobile.com/live/ABHotUpdates/|"
    "e5ea19d4def411e51c9cf6d13cfbda5c"
)
PK_DEFAULT_107 = "1.35c96d653ab5d652"

# Obfuscated GGRE blob sent in MajorLogin field 108 (captured from the OB56 PK client).
GGRE_ML = bytes.fromhex(
    "4747524501010100640200009ca1d1960d7803061e5862f5f5c4ba045384c2a6e1d72cba12e8"
    "a288eca404e953c70cfba027acc8cd250e458ffc7d060df8134e1cc4e8ee783c427697429af4"
    "310c0824e370f559d45d607c962725f0f62b2441c5a829d2839070d35531e5b9951455c91ee1"
    "fd872c902a58396f5d630b13fcf671a400ba88b2a2497c0aad5194a66cda3ac016c9e3002aa5"
    "ac372f6480c67d2511bf244f5554f5a968ea6f903d1a9e23603158858f5e53074de3398c2ba4"
    "6a8fb8d52d007180f156dca0c489ccf83525f619904ebd1d98979c9488a944ab716dfa26d5fc"
    "7e0d94d40a353e6d8acf40175eb2a1e4ef01561cf02556ce685b82a1234bb7484f3b2325d610"
    "af634e24ce23bb8c192f431b5fdd21b48c0696f40403c3fd50ac8bc64eff148f437f64351ed4"
    "e0796f2d841e5c2abe9dee8653962fd07030625d2208fc8f407511088063e38805adfa06d1ee"
    "ec715c5766c21231290726d8c0796554074f7c250d05022040cbf48bc4cc1b3fccb56b13d312"
    "375a67378da56654fd6a4788991a90c66e80d8ac4f35a9385276d4172d04d2db0f073e1f0270"
    "13875fe8f5d31a31ac9ade0731ba352f44bfafcc799f48f5f3fe58fc80684149b5c8aa1e3553"
    "55875d24319ac71dcce5a7289d62b615a1f6398fd1b1736c5dab785873a3fe3dedb5491e8dfc"
    "ee4eeed06671672dffa1662476612544d33342451b067aac18ad115d4d13487286eb3d43f197"
    "66a2d086594eea235cba85ab5390949f44456e30800b7b8c60bab3f563ea0e10bf26b7637b8e"
    "2767b79b49d59fadb2db235c8bcf1f37a7bd47286fdc917f45a84a8aea428d4debe7b837a408"
    "33862030730dc8ebdd47e34e9e9f269099f3c885174f9b740ec764a2b74ae4d67058505d6168"
    "a849185bac0610209e9afe2adcb0a55a455b"
)

_VER_CACHE = {"at": 0.0, "data": None}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def generate_datadome():
    length = random.randint(150, 200)
    chars = string.ascii_letters + string.digits + "~_-.!*'()"
    return "".join(random.choices(chars, k=length))


def _varint(n):
    if n < 0:
        n &= 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            break
    return bytes(out)


def encode_protobuf(data):
    """Minimal protobuf encoder supporting int / bool / float / str / bytes / dict."""
    if not isinstance(data, dict):
        return b""
    out = bytearray()
    for k, v in data.items():
        f = int(k)
        items = v if isinstance(v, list) else [v]
        for item in items:
            if isinstance(item, bool):
                item = int(item)
            if isinstance(item, int):
                out += _varint((f << 3) | 0) + _varint(item)
            elif isinstance(item, float):
                out += _varint((f << 3) | 5) + struct.pack("<f", item)
            elif isinstance(item, str):
                bb = item.encode("utf-8")
                out += _varint((f << 3) | 2) + _varint(len(bb)) + bb
            elif isinstance(item, (bytes, bytearray)):
                out += _varint((f << 3) | 2) + _varint(len(item)) + bytes(item)
            elif isinstance(item, dict):
                sub = encode_protobuf(item)
                out += _varint((f << 3) | 2) + _varint(len(sub)) + sub
    return bytes(out)


def decode_protobuf(data):
    """Minimal protobuf decoder: varint -> int, 64-bit -> float/int, 32-bit -> float/int, LEN -> bytes."""
    result = {}
    pos = 0
    n = len(data)
    try:
        while pos < n:
            tag = 0
            shift = 0
            while True:
                b = data[pos]
                pos += 1
                tag |= (b & 0x7F) << shift
                shift += 7
                if not (b & 0x80) or shift >= 70:
                    break
            if b & 0x80:
                break
            field_num = tag >> 3
            wire = tag & 0x07
            if field_num == 0:
                break
            if wire == 0:
                val = 0
                shift = 0
                while True:
                    b = data[pos]
                    pos += 1
                    val |= (b & 0x7F) << shift
                    shift += 7
                    if not (b & 0x80) or shift >= 70:
                        break
                value = val
            elif wire == 1:
                if pos + 8 > n:
                    break
                raw8 = data[pos:pos + 8]
                pos += 8
                f = struct.unpack("<d", raw8)[0]
                value = struct.unpack("<Q", raw8)[0] if (f != f or abs(f) == float("inf")) else f
            elif wire == 2:
                ln = 0
                shift = 0
                while True:
                    b = data[pos]
                    pos += 1
                    ln |= (b & 0x7F) << shift
                    shift += 7
                    if not (b & 0x80) or shift >= 70:
                        break
                if pos + ln > n:
                    break
                value = bytes(data[pos:pos + ln])
                pos += ln
            elif wire == 5:
                if pos + 4 > n:
                    break
                raw4 = data[pos:pos + 4]
                pos += 4
                f = struct.unpack("<f", raw4)[0]
                value = struct.unpack("<I", raw4)[0] if (f != f or abs(f) == float("inf")) else f
            else:
                break
            if field_num in result:
                if isinstance(result[field_num], list):
                    result[field_num].append(value)
                else:
                    result[field_num] = [result[field_num], value]
            else:
                result[field_num] = value
    except Exception:
        pass
    return result


def _text(val):
    if isinstance(val, (bytes, bytearray)):
        try:
            return bytes(val).decode("utf-8", "replace")
        except Exception:
            return ""
    if isinstance(val, str):
        return val
    return ""


def encrypt_aes(data):
    padded = bytearray(pad(data, 16))
    # OB56 wire quirk: first AES block has bytes 10..15 XOR-masked before CBC.
    for idx, mask in zip(range(10, 16), (0, 1, 0, 2, 1, 0)):
        padded[idx] ^= mask
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(bytes(padded))


# ---------------------------------------------------------------------------
# Garena calls
# ---------------------------------------------------------------------------
def fetch_version_config():
    """Live ver.php config, cached in-process for 5 minutes."""
    now = time.time()
    if _VER_CACHE["data"] and now - _VER_CACHE["at"] < 300:
        return _VER_CACHE["data"]
    headers = {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "*/*",
        "X-GA-SV": str(int(time.time())),
        "X-Unity-Version": "2018.4.12f1",
    }
    cfg = None
    try:
        r = requests.get(
            f"{VERSION_URL}/live/ver.php?{VERSION_QUERY}",
            headers=headers,
            timeout=8,
            verify=False,
        )
        if r.status_code == 200:
            j = r.json()
            gop_raw = str(j.get("gop_url") or "")
            gop_urls = [u.strip() for u in gop_raw.split(";") if u.strip()]
            cdn_url = j.get("cdn_url") or ""
            ab_url = j.get("abhotupdate_cdn_url") or ""
            gamevar_md5 = hashlib.md5((j.get("gamevar") or "").encode("utf-8")).hexdigest()
            field_106 = f"{cdn_url}|{ab_url}|{gamevar_md5}"
            login_url = j.get("server_url") or os.environ.get("FF_LOGIN_URL") or ""
            if login_url and not login_url.endswith("/"):
                login_url += "/"
            cfg = {
                "game_version": j.get("remote_version") or os.environ.get("FF_GAME_VERSION") or "1.135.4",
                "release_version": j.get("latest_release_version") or os.environ.get("FF_RELEASE_VERSION") or "OB56",
                "login_url": login_url,
                "gop_url": (gop_urls[0] if gop_urls else os.environ.get("FF_GOP_URL")
                            or "https://100067.connect.garena.com"),
                "field_106": field_106 or PK_DEFAULT_106,
                "vercfg_sign": j.get("vercfg_sign") or PK_DEFAULT_107,
            }
    except Exception:
        cfg = None
    if not cfg:
        # Last-resort defaults (env-overridable).  login_url must be set via
        # FF_LOGIN_URL if ver.php is unreachable.
        cfg = {
            "game_version": os.environ.get("FF_GAME_VERSION") or "1.135.4",
            "release_version": os.environ.get("FF_RELEASE_VERSION") or "OB56",
            "login_url": os.environ.get("FF_LOGIN_URL") or "",
            "gop_url": os.environ.get("FF_GOP_URL") or "https://100067.connect.garena.com",
            "field_106": PK_DEFAULT_106,
            "vercfg_sign": PK_DEFAULT_107,
        }
    if cfg.get("login_url"):
        _VER_CACHE.update({"at": now, "data": cfg})
    return cfg


def token_grant(uid, password, gop_url, game_version):
    url = gop_url.rstrip("/") + "/api/v2/oauth/guest/token:grant"
    data = {
        "uid": int(uid),
        "password": str(password),
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "client_type": 2,
        "response_type": "token",
    }
    headers = {
        "User-Agent": f"GarenaMSDK/4.0.42(SM-E135F ;Android 14;en;GB;app {game_version} 2019118332;)",
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "application/json",
        "Cookie": f"datadome={generate_datadome()}",
    }
    r = requests.post(url, headers=headers, json=data, timeout=15, verify=False)
    try:
        j = r.json()
    except Exception:
        return None, f"http_{r.status_code} bad_json"
    if r.status_code != 200:
        msg = (j.get("message") or j.get("msg") or "") if isinstance(j, dict) else ""
        return None, f"http_{r.status_code}" + (f" {str(msg)[:120]}" if msg else "")
    if j.get("code") != 0:
        msg = j.get("message") or j.get("msg") or ""
        return None, f"code_{j.get('code')}" + (f" ({str(msg)[:120]})" if msg else "")
    d = j.get("data") or {}
    at = d.get("access_token")
    oid = d.get("open_id")
    if not at or not oid:
        return None, "grant: missing access_token/open_id"
    return (at, oid, d.get("platform") or 4), None


def build_pk_login_payload(open_id, access_token, platform=4, version="1.135.4",
                           lang_code="en", device_id=None, is_login_data=False,
                           field_106=None, vercfg_sign=None):
    plat = 4 if platform is None else platform
    payload = {
        "3": str(datetime.now())[:-7],
        "4": "free fire",
        "5": 1,
        "7": str(version or "1.135.4"),
        "8": "Android OS 14 / API-34 (UQ1A.240205.11101510/ucsm.20261110.151005)",
        "9": "Handheld",
        "10": "Verizon",
        "11": "WIFI",
        "12": 1600,
        "13": 900,
        "14": "240",
        "15": "x86-64 SSE3 SSE4.1 SSE4.2 AVX AVX2 | 2865 | 6",
        "16": 5944,
        "17": "Adreno (TM) 750",
        "18": "OpenGL ES 3.1 v1",
        "19": device_id or f"Google|{uuid.uuid4()}",
        "20": "39.32.136.249",
        "21": lang_code,
        "22": str(open_id),
        "23": str(plat),
        "24": "Handheld",
        "25": "OnePlus NE2210",
        "26": "PK",
        "29": str(access_token),
        "30": 1,
        "41": "Verizon",
        "42": "WIFI",
        "57": "7428b253defc164018c604a1ebbfebdf",
        "60": 50503,
        "61": 48064,
        "62": 2519,
        "63": 67,
        "64": 23128,
        "65": 25131,
        "66": 50301,
        "67": 50503,
        "73": 3,
        "74": "/data/app/~~LunlOBNjz2z3PZSHxmfOFA==/com.dts.freefireth-1UVGaCv3v3o4h4DqHuxqAA==/lib/arm",
        "76": 1,
        "77": "2005116b63d621a3d42d55a46afff998|/data/app/~~LunlOBNjz2z3PZSHxmfOFA==/com.dts.freefireth-1UVGaCv3v3o4h4DqHuxqAA==/base.apk",
        "78": 3,
        "79": 1,
        "81": "32",
        "83": ("2019121489" if str(version or "").startswith(("1.135.8", "1.135.9")) else "2019121488"),
        "85": 3,
        "86": "OpenGLES2",
        "87": 8191,
        "88": int(plat),
    }
    if is_login_data:
        payload["90"] = "Saidu Sharif"
        payload["91"] = "KP"
    payload.update({
        "92": 4870,
        "93": "android",
        "94": "KqsHT288I2FJdFkMvadRL/hwUTm4a5AkGRdz+ddvAqaIwM2YkrwfkF2orsh8QHsOtJxiZEkl7iFRk9t2xq23Hqaw0ts=",
        "95": 21111207,
        "96": '{"cur_rate":null,"support_etc2":false}',
        "97": 1,
        "98": 1,
        "99": "0" if is_login_data else str(plat),
        "100": str(plat),
        "102": PK_FIELD_102,
        "108": GGRE_ML,
    })
    if is_login_data:
        payload["103"] = 1
    payload.update({
        "104": 51285,
        "105": 1,
        "106": field_106 or PK_DEFAULT_106,
        "107": vercfg_sign or PK_DEFAULT_107,
    })
    return payload


def major_login(payload, login_url, release_version):
    url = login_url.rstrip("/") + "/MajorLogin"
    headers = {
        "Accept": "*/*",
        "Authorization": "Bearer ",
        "Content-Type": "application/x-www-form-urlencoded",
        "ReleaseVersion": str(release_version),
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "X-Unity-Version": "2018.4.12f1",
    }
    r = requests.post(url, headers=headers, data=payload, timeout=10, verify=False)
    if r.status_code != 200:
        return None, f"MajorLogin http_{r.status_code}"
    content = r.content
    decoded = decode_protobuf(content[64:] if len(content) > 64 else content)
    if 1 in decoded and 8 in decoded:
        return {
            "account_id": decoded.get(1),
            "region": _text(decoded.get(2)),
            "jwt": _text(decoded.get(8)),
            "server_url": _text(decoded.get(10)),
            "timestamp": decoded.get(21),
            "key": decoded.get(22),
            "iv": decoded.get(23),
        }, None
    f13 = decoded.get(13)
    if isinstance(f13, (bytes, bytearray)):
        f13 = decode_protobuf(bytes(f13))
    msg = ""
    if isinstance(f13, dict):
        raw_msg = f13.get(4) if 4 in f13 else f13.get(3)
        msg = _text(raw_msg)
    if "protection bypass" in msg.lower():
        return None, "banned: Protection Bypass"
    return None, "MajorLogin rejected" + (f": {msg[:160]}" if msg else "")


def get_nickname(login_payload, jwt, server_url, release_version):
    try:
        url = server_url.rstrip("/") + "/GetLoginData"
        headers = {
            "Accept": "*/*",
            "Authorization": f"Bearer {jwt}",
            "Content-Type": "application/x-www-form-urlencoded",
            "ReleaseVersion": str(release_version),
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "X-GA": "v1 1",
            "X-GA-SV": str(int(time.time())),
            "X-Unity-Version": "2018.4.12f1",
        }
        r = requests.post(url, headers=headers, data=login_payload, timeout=8, verify=False)
        if r.status_code != 200:
            return None
        decoded = decode_protobuf(r.content)
        nick = _text(decoded.get(4))
        return nick or None
    except Exception:
        return None


def jwt_claims(token):
    try:
        part = str(token).split(".")[1]
        part += "=" * (-len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(part).decode("utf-8", "replace"))
    except Exception:
        return {}


def generate_token(uid, password):
    """Returns (response_dict, http_status)."""
    uid = str(uid or "").strip()
    password = str(password or "").strip()
    if not uid or not password:
        return {"status": "error", "message": "uid and password are required"}, 400
    if not uid.isdigit():
        return {"status": "error", "message": "uid must be a numeric guest UID"}, 400

    cfg = fetch_version_config()
    try:
        grant, err = token_grant(uid, password, cfg["gop_url"], cfg["game_version"])
    except Exception as e:
        return {"status": "error", "message": f"token grant error: {type(e).__name__}: {str(e)[:120]}"}, 502
    if not grant:
        status = 429 if str(err).startswith("http_429") else 401
        return {"status": "error", "message": str(err or "token grant failed")}, status
    access_token, open_id, platform = grant

    if not cfg.get("login_url"):
        return {"status": "error", "message": "version config unavailable (no login_url); set FF_LOGIN_URL env var"}, 502

    device_id = f"Google|{uuid.uuid4()}"
    version = cfg["game_version"]
    release_version = cfg["release_version"]
    field_106 = cfg["field_106"]
    vercfg_sign = cfg["vercfg_sign"]

    major = build_pk_login_payload(
        open_id, access_token, platform=platform, version=version,
        lang_code="en", device_id=device_id, is_login_data=False,
        field_106=field_106, vercfg_sign=vercfg_sign,
    )
    login_data = build_pk_login_payload(
        open_id, access_token, platform=platform, version=version,
        lang_code="en", device_id=device_id, is_login_data=True,
        field_106=field_106, vercfg_sign=vercfg_sign,
    )
    try:
        res, err = major_login(encrypt_aes(encode_protobuf(major)), cfg["login_url"], release_version)
    except Exception as e:
        return {"status": "error", "message": f"MajorLogin error: {type(e).__name__}: {str(e)[:120]}"}, 502
    if not res:
        status = 403 if "banned" in str(err).lower() else 502
        body = {"status": "error", "message": str(err or "MajorLogin failed")}
        # A banned / rejected MajorLogin still usually means the guest grant
        # itself was fine; expose the access token for clients that only need it.
        if str(err).lower().startswith("banned"):
            body.update({"access_token": access_token, "open_id": open_id})
        return body, status

    jwt = res["jwt"]
    claims = jwt_claims(jwt)
    exp = claims.get("exp")
    server_url = res.get("server_url") or ""
    nickname = None
    if server_url:
        nickname = get_nickname(
            encrypt_aes(encode_protobuf(login_data)), jwt, server_url, release_version
        )
    region = res.get("region") or claims.get("noti_region") or claims.get("lock_region") or ""
    result = {
        "status": "success",
        "uid": uid,
        "open_id": open_id,
        "access_token": access_token,
        "token_access": access_token,
        "token": jwt,
        "account_id": res.get("account_id"),
        "region": region,
        "server": server_url,
        "nickname": nickname,
        "expires_in": int(exp - time.time()) if exp else None,
        "platform": int(platform or 4),
        "release_version": release_version,
        "client_version": version,
    }
    return result, 200


# ---------------------------------------------------------------------------
# Vercel HTTP handler
# ---------------------------------------------------------------------------
ALLOWED_PATHS = {
    "/", "/api", "/token", "/shadman", "/api/token", "/api/public/token",
    "/health", "/api/health",
}


class handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep Vercel logs clean
        pass

    def _send(self, status, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def do_OPTIONS(self):
        self._send(200, {"ok": True})

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        params = parse_qs(parsed.query)
        uid = (params.get("uid") or params.get("UID") or [""])[0].strip()
        password = (params.get("password") or params.get("pass") or params.get("pw") or [""])[0]
        if not uid and not password:
            if path in ALLOWED_PATHS:
                self._send(200, {
                    "status": "ok",
                    "service": "ff-ob56-jwt-api",
                    "usage": "GET /api/token?uid=<guest_uid>&password=<guest_password>",
                    "release_version": os.environ.get("FF_RELEASE_VERSION") or "OB56",
                })
                return
            self._send(404, {"status": "error", "message": "not found; use /api/token?uid=...&password=..."})
            return
        if path not in ALLOWED_PATHS and not path.startswith("/api/"):
            self._send(404, {"status": "error", "message": "not found; use /api/token?uid=...&password=..."})
            return
        result, status = generate_token(uid, password)
        self._send(status, result)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b""
        uid = ""
        password = ""
        ctype = (self.headers.get("Content-Type") or "").lower()
        if "application/json" in ctype:
            try:
                j = json.loads(raw.decode("utf-8", "replace") or "{}")
                if isinstance(j, dict):
                    uid = str(j.get("uid") or j.get("UID") or "").strip()
                    password = str(j.get("password") or j.get("pass") or j.get("pw") or "")
            except Exception:
                pass
        else:
            try:
                form = parse_qs(raw.decode("utf-8", "replace"))
                uid = (form.get("uid") or [""])[0].strip()
                password = (form.get("password") or form.get("pass") or form.get("pw") or [""])[0]
            except Exception:
                pass
        q = parse_qs(parsed.query)
        if not uid:
            uid = (q.get("uid") or [""])[0].strip()
        if not password:
            password = (q.get("password") or q.get("pass") or q.get("pw") or [""])[0]
        if path not in ALLOWED_PATHS and not path.startswith("/api/"):
            self._send(404, {"status": "error", "message": "not found; use /api/token"})
            return
        result, status = generate_token(uid, password)
        self._send(status, result)
