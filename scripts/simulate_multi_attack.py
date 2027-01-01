"""Ders 2 Test Scripti: Eszamanli Coklu-Port Saldiri Simulasyonu.

Ders 1'deki 'blocking' sorununun cozuldugunu canli kanitlar:
  - Saldirgan 1 (Slowloris gibi) 2222'ye baglanip 2.5 saniye HIC VERI GONDERMEDEN bekler.
  - AYNI ANDA Saldirgan 2 (SSH), Saldirgan 3 (FTP) ve Saldirgan 4 (Telnet) saldirir.
  - Async motor sayesinde 2, 3 ve 4'uncu saldirganlar Saldirgan 1'i HIC BEKLEMEDEN
    milisaniyeler icinde yakalanir!
"""

from __future__ import annotations

import asyncio
import time

HOST = "127.0.0.1"


async def slow_silent_attacker() -> None:
    """SSH portuna baglanip 2.5 saniye susan yavas saldirgan."""
    start = time.perf_counter()
    reader, writer = await asyncio.open_connection(HOST, 2222)
    banner = (await reader.read(1024)).decode(errors="replace").strip()
    print(f"[Yavas Saldirgan - 2222] Banner aldim ({banner!r}), simdi 2.5 sn susuyorum...")
    await asyncio.sleep(2.5)
    writer.close()
    await writer.wait_closed()
    elapsed = time.perf_counter() - start
    print(f"[Yavas Saldirgan - 2222] {elapsed:.2f} sn sonra kapattim.")


async def fast_attacker(label: str, port: int, payload: bytes) -> None:
    """Belirtilen porta baglanir, banner okur ve hemen payload gonderir."""
    start = time.perf_counter()
    reader, writer = await asyncio.open_connection(HOST, port)
    banner = (await reader.read(1024)).decode(errors="replace").strip()
    writer.write(payload)
    await writer.drain()
    writer.close()
    await writer.wait_closed()
    elapsed = (time.perf_counter() - start) * 1000
    print(f"[{label} - {port}] {elapsed:.1f} ms'de bitti! Banner={banner!r}")


async def run_all_attacks() -> None:
    # asyncio.gather -> 4 saldirgani AYNI ANDA atesler!
    await asyncio.gather(
        slow_silent_attacker(),
        fast_attacker("SSH Bot", 2222, b"SSH-2.0-Paramiko_2.11.0\r\n"),
        fast_attacker("FTP Brute", 2121, b"USER admin\r\n"),
        fast_attacker("Telnet Mirai", 2323, b"root\r\n"),
    )


if __name__ == "__main__":
    asyncio.run(run_all_attacks())
