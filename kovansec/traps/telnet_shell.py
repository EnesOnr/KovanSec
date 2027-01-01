"""Ders 3B: Etkilesimli Sahte Telnet / Router Kabugu (Medium-Interaction Tuzagi).

Medium-Interaction felsefesi:
  Saldirganin sifresini reddedip kapiyi yuzune kapatirsan SADECE sifre denemesini gorursun.
  Ama onu SAHTE bir kabuga (sandboxed fake shell) iceri alirsan, iceri girdikten sonra
  hangi kesif komutlarini calistirdigini ve hangi zararli yazilimi (malware URL) indirmeye
  calistigini birebir yakalarsin!

GUVENLIK KURALI: Burada HICBIR komut gercek isletim sisteminde calistirilmaz
(os.system / subprocess ASLA kullanilmaz). Tum ciktilar tamamen sahte metinlerdir.
"""

from __future__ import annotations

import asyncio

from kovansec.models import AttackEvent, TrapConfig

STEP_TIMEOUT = 10.0
MAX_LINE_BYTES = 512
MAX_COMMANDS_PER_SESSION = 10

FAKE_PASSWD_FILE = (
    "root:x:0:0:root:/root:/bin/sh\r\n"
    "admin:x:1000:1000:KovanCorp Admin:/home/admin:/bin/sh\r\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\r\n"
)


def _strip_telnet_iac(data: bytes) -> str:
    """Gercek Telnet istemcilerinin gonderdigi IAC (0xFF) kontrol baytlarini temizler."""
    cleaned = bytearray()
    i = 0
    while i < len(data):
        if data[i] == 0xFF and i + 2 < len(data):
            i += 3  # 3 baytlik Telnet kontrol dizisini atla
        else:
            cleaned.append(data[i])
            i += 1
    return cleaned.decode("utf-8", errors="replace").strip()


def _emulate_shell_command(cmd: str) -> tuple[str, bool]:
    """Saldirganin yazdigi komuta tamamen SAHTE ve guvenli bir cikti uretir.

    Donus: (sahte_cikti, oturum_kapatilsin_mi)
    """
    cmd_clean = cmd.strip()
    lower = cmd_clean.lower()

    if not cmd_clean:
        return "", False
    if lower in ("exit", "quit", "logout"):
        return "logout\r\n", True
    if lower == "whoami":
        return "root\r\n", False
    if lower == "id":
        return "uid=0(root) gid=0(root) groups=0(root)\r\n", False
    if lower == "pwd":
        return "/root\r\n", False
    if lower.startswith("uname"):
        return "Linux kovan-gw01 4.19.0-14-amd64 #1 SMP Debian x86_64 GNU/Linux\r\n", False
    if lower.startswith("ls"):
        return "backup_2026.sql  router.conf  vpn_keys.tar.gz\r\n", False
    if "cat /etc/passwd" in lower:
        return FAKE_PASSWD_FILE, False
    if lower.startswith(("wget ", "curl ")):
        # Malware indirme girisimi -> Gercekten hicbir yere baglanmaz, sahte cikti doner!
        return "Connecting... HTTP request sent, awaiting response... 200 OK\r\nSaved.\r\n", False
    if lower == "help":
        return "Built-in commands: ls, pwd, id, whoami, uname, cat, wget, exit\r\n", False

    binary = cmd_clean.split()[0]
    return f"sh: {binary}: not found\r\n", False


async def _read_line(reader: asyncio.StreamReader) -> tuple[str, int]:
    """Tek satir girdi okur ve (temiz_metin, okunan_bayt) dondurur."""
    raw = await asyncio.wait_for(reader.read(MAX_LINE_BYTES), timeout=STEP_TIMEOUT)
    if not raw:
        return "", 0
    return _strip_telnet_iac(raw), len(raw)


async def handle_telnet_shell(
    trap: TrapConfig,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> AttackEvent:
    """Etkilesimli sahte Telnet girisi ve komut satiri oturumunu yonetir."""
    peer = writer.get_extra_info("peername") or ("unknown", 0)
    attacker_ip, attacker_src_port = peer[0], peer[1]

    total_bytes = 0
    username = ""
    password = ""
    commands: list[str] = []

    try:
        # 1) Banner + login istemi
        writer.write(b"\r\nKovanCorp EdgeRouter OS v4.2 (ttyS0)\r\nlogin: ")
        await writer.drain()

        username, n = await _read_line(reader)
        total_bytes += n

        if username:
            # 2) Sifre istemi
            writer.write(b"Password: ")
            await writer.drain()

            password, n = await _read_line(reader)
            total_bytes += n

            # 3) Saldirgani SAHTE kabuga iceri al -> Post-exploitation davranisini izle!
            writer.write(
                b"\r\nWelcome to KovanCorp EdgeRouter OS v4.2!\r\n"
                b"Last login: Thu Dec 31 19:42:10 from 10.0.0.5\r\n"
            )
            await writer.drain()

            for _ in range(MAX_COMMANDS_PER_SESSION):
                writer.write(b"root@kovan-gw01:~# ")
                await writer.drain()

                cmd, n = await _read_line(reader)
                total_bytes += n
                if n == 0:
                    break  # Saldirgan baglantiyi kapatti

                if cmd:
                    commands.append(cmd)
                output, should_exit = _emulate_shell_command(cmd)
                if output:
                    writer.write(output.encode("utf-8"))
                    await writer.drain()
                if should_exit:
                    break

    except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError, OSError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass

    # Yakalanan eyleme gore ciddiyet (severity) ve MITRE ATT&CK siniflandirmasi
    if any(c.lower().startswith(("wget ", "curl ")) for c in commands):
        severity = "critical"
        mitre = "T1105 - Ingress Tool Transfer (Malware Download Attempt)"
    elif commands:
        severity = "high"
        mitre = "T1059.004 - Unix Shell / Post-Exploitation Commands"
    elif username:
        severity = "high"
        mitre = "T1110 - Brute Force (Telnet)"
    else:
        severity = "medium"
        mitre = "T1046 - Network Service Discovery"

    payload_parts = []
    if username:
        payload_parts.append(f"user={username!r}")
    if password:
        payload_parts.append(f"pass={password!r}")
    if commands:
        payload_parts.append(f"cmds={commands}")

    return AttackEvent(
        trap_name=trap.name,
        attacker_ip=attacker_ip,
        attacker_src_port=attacker_src_port,
        target_port=trap.port,
        bytes_received=total_bytes,
        payload=" | ".join(payload_parts),
        severity=severity,
        mitre_technique=mitre,
        details={
            "username": username,
            "password": password,
            "commands": commands,
        },
    )
