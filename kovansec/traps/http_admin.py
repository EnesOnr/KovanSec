"""Ders 3A: Sahte Kurumsal Web Admin / VPN Paneli (HTTP Medium-Interaction Tuzagi).

Neden hazir bir web framework yerine ham TCP uzerinden HTTP yazdik?
Cunku bir ag guvenligi ogrencisinin HTTP'nin aslinda TCP uzerinde akan
duz metin (Request Line + Headers + Body) oldugunu birebir gormesi altin degerindedir!

Yakalanan saldirgan verileri:
  - HTTP metodu ve yolu (orn. GET /.env, GET /wp-login.php, POST /login)
  - User-Agent (orn. Nikto, sqlmap, curl, tarayici)
  - Formdan gonderilen kullanici adi ve sifre (Credential Harvesting)
"""

from __future__ import annotations

import asyncio
from urllib.parse import parse_qs

from kovansec.models import AttackEvent, TrapConfig

HTTP_TIMEOUT = 5.0
MAX_HTTP_BYTES = 8192

# Eski Apache ve PHP surumu taklit eden yanit basliklari (tarayicilarin dikkatini ceker)
FAKE_SERVER_HEADERS = (
    "Server: Apache/2.4.41 (Ubuntu)\r\n"
    "X-Powered-By: PHP/7.4.3\r\n"
    "Connection: close\r\n"
)

# Tarayicida acildiginda gercekci gorunen sahte kurumsal giris sayfasi
LOGIN_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>KovanCorp SSL-VPN Admin Portal</title>
  <style>
    body { font-family: Arial, sans-serif; background: #0f172a; color: #e2e8f0;
           display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
    .card { background: #1e293b; padding: 32px; border-radius: 10px; width: 340px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.4); border: 1px solid #334155; }
    h2 { margin-top: 0; color: #38bdf8; font-size: 20px; }
    .sub { font-size: 12px; color: #94a3b8; margin-bottom: 18px; }
    label { display: block; font-size: 13px; margin-bottom: 6px; }
    input { width: 100%; padding: 10px; margin-bottom: 14px; border-radius: 6px;
            border: 1px solid #475569; background: #0f172a; color: #f8fafc; box-sizing: border-box; }
    button { width: 100%; padding: 10px; background: #0284c7; color: white; border: none;
             border-radius: 6px; font-weight: bold; cursor: pointer; }
    .err { background: #7f1d1d; color: #fecaca; padding: 10px; border-radius: 6px;
           font-size: 12px; margin-bottom: 14px; }
  </style>
</head>
<body>
  <div class="card">
    <h2>KovanCorp VPN &amp; Admin</h2>
    <div class="sub">Authorized Personnel Only &bull; Gateway v4.2</div>
    {error_box}
    <form method="POST" action="/login">
      <label>Username</label>
      <input type="text" name="username" placeholder="admin" required />
      <label>Password</label>
      <input type="password" name="password" placeholder="••••••••" required />
      <button type="submit">Sign In</button>
    </form>
  </div>
</body>
</html>
"""

SENSITIVE_PATHS = ("/.env", "/.git", "/wp-login.php", "/phpmyadmin", "/config", "/backup")


def _parse_http_request(raw: bytes) -> dict[str, str]:
    """Ham HTTP istegini metod, yol, basliklar ve govde (body) olarak ayristirir."""
    text = raw.decode("utf-8", errors="replace")
    # HTTP'de basliklar ile govde bos bir satirla (\r\n\r\n) ayrilir.
    head, _, body = text.partition("\r\n\r\n")
    lines = head.split("\r\n")

    method, path = "UNKNOWN", "/"
    if lines and lines[0]:
        parts = lines[0].split(" ")
        if len(parts) >= 2:
            method, path = parts[0], parts[1]

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    return {
        "method": method,
        "path": path,
        "user_agent": headers.get("user-agent", ""),
        "host": headers.get("host", ""),
        "body": body.strip(),
    }


def _build_http_response(status: str, body_html: str) -> bytes:
    """Standart HTTP/1.1 yanit paketi olusturur."""
    body_bytes = body_html.encode("utf-8")
    response_head = (
        f"HTTP/1.1 {status}\r\n"
        f"{FAKE_SERVER_HEADERS}"
        f"Content-Type: text/html; charset=utf-8\r\n"
        f"Content-Length: {len(body_bytes)}\r\n"
        "\r\n"
    )
    return response_head.encode("utf-8") + body_bytes


async def handle_http_admin(
    trap: TrapConfig,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> AttackEvent | None:
    """Sahte HTTP Admin Paneli baglantisini isler ve olay dondurur."""
    peer = writer.get_extra_info("peername") or ("unknown", 0)
    attacker_ip, attacker_src_port = peer[0], peer[1]
    raw_request = b""

    try:
        raw_request = await asyncio.wait_for(
            reader.read(MAX_HTTP_BYTES),
            timeout=HTTP_TIMEOUT,
        )

        parsed = _parse_http_request(raw_request) if raw_request else {
            "method": "EMPTY",
            "path": "",
            "user_agent": "",
            "host": "",
            "body": "",
        }

        method = parsed["method"]
        path = parsed["path"]

        # Alert Tuning / Gurultu Filtresi: Tarayicilarin otomatik attigi /favicon.ico
        # istegi saldiri degildir; 204 No Content donup SOC panelini kirletmiyoruz.
        if path.lower() == "/favicon.ico":
            writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return None

        details: dict[str, str] = {
            "method": method,
            "path": path,
            "user_agent": parsed["user_agent"],
        }

        # Durum 1: Saldirgan POST /login ile kullanici adi & sifre denedi!
        if method == "POST" and parsed["body"]:
            form = parse_qs(parsed["body"])
            username = form.get("username", [""])[0]
            password = form.get("password", [""])[0]
            details["username"] = username
            details["password"] = password

            error_html = '<div class="err">Invalid credentials. Attempt logged.</div>'
            resp = _build_http_response(
                "401 Unauthorized",
                LOGIN_HTML_TEMPLATE.replace("{error_box}", error_html),
            )
            payload_summary = f"POST {path} | user={username!r} pass={password!r}"
            severity = "high"
            mitre = "T1110 - Brute Force (Web Login)"

        # Durum 2: Saldirgan /.env, /.git, /wp-login.php gibi gizli dosya ariyor!
        elif any(path.lower().startswith(s) for s in SENSITIVE_PATHS):
            resp = _build_http_response(
                "403 Forbidden",
                "<h1>403 Forbidden</h1><p>Access to this resource is denied.</p>",
            )
            payload_summary = f"{method} {path} (Sensitive Path Probe)"
            severity = "high"
            mitre = "T1595.003 - Wordlist Scanning / Sensitive File Discovery"

        # Durum 3: Normal ziyaret veya tarayici istegi -> Sahte giris ekranini sun
        else:
            resp = _build_http_response(
                "200 OK",
                LOGIN_HTML_TEMPLATE.replace("{error_box}", ""),
            )
            payload_summary = f"{method} {path}" if raw_request else ""
            severity = "medium"
            mitre = "T1595 - Active Scanning (Web)"

        if raw_request:
            writer.write(resp)
            await writer.drain()

    except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError, OSError):
        details = {}
        payload_summary = ""
        severity = "low"
        mitre = "T1046 - Network Service Discovery"
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass

    return AttackEvent(
        trap_name=trap.name,
        attacker_ip=attacker_ip,
        attacker_src_port=attacker_src_port,
        target_port=trap.port,
        bytes_received=len(raw_request),
        payload=payload_summary,
        severity=severity,
        mitre_technique=mitre,
        details=details,
    )
