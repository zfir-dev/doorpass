"""Compact signed QR payloads: DP1.<base64url(json claims)>.<base64url(HMAC-SHA256)>.

No Odoo dependency, so the format is easy to test and to mirror in the scanner app.
"""
import base64
import hashlib
import hmac
import json

PREFIX = 'DP1.'


def b64u_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def b64u_decode(text):
    text = str(text or '')
    try:
        return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
    except (ValueError, TypeError):
        return None


def _mac(secret, message):
    return hmac.new(secret.encode('utf-8'), message.encode('ascii'), hashlib.sha256).digest()


def sign(claims, secret):
    """Return the QR payload for a claim set (e = event id, t = token, n = name, r = tier)."""
    body = b64u_encode(json.dumps(claims, separators=(',', ':'), ensure_ascii=False).encode('utf-8'))
    return PREFIX + body + '.' + b64u_encode(_mac(secret, PREFIX + body))


def verify(payload, secret):
    """Return the claims when the payload is authentic, otherwise None."""
    payload = str(payload or '').strip()
    if not secret or not payload.startswith(PREFIX):
        return None
    parts = payload[len(PREFIX):].split('.')
    if len(parts) != 2 or not parts[0]:
        return None
    signature = b64u_decode(parts[1])
    if not signature or len(signature) != 32:
        return None
    if not hmac.compare_digest(signature, _mac(secret, PREFIX + parts[0])):
        return None
    raw = b64u_decode(parts[0])
    try:
        claims = json.loads(raw.decode('utf-8')) if raw else None
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(claims, dict) or not isinstance(claims.get('t'), str):
        return None
    return claims


def is_payload(code):
    return str(code or '').strip().startswith(PREFIX)
