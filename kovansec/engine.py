"""Ders 2 & 3: asyncio Tabanli Coklu-Port KovanSec Sensor Motoru.

Motor artik hem Low-Interaction (banner) hem de Medium-Interaction
(sahte HTTP Admin Paneli ve etkilesimli Telnet kabugu) tuzaklarini tek catida yonetir.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

from kovansec.models import AttackEvent, TrapConfig
from kovansec.traps.http_admin import handle_http_admin
from kovansec.traps.telnet_shell import handle_telnet_shell

CLIENT_TIMEOUT_SECONDS = 4.0
MAX_PAYLOAD_BYTES = 4096
MAX_CONCURRENT_CONNECTIONS = 50

# KovanSec'in varsayilan 4 tuzak profili
DEFAULT_TRAPS: list[TrapConfig] = [
    TrapConfig(
        name="ssh_trap",
        port=2222,
        banner=b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n",
        description="Sahte OpenSSH sunucusu (Low-Interaction)",
        trap_type="banner",
    ),
    TrapConfig(
        name="ftp_trap",
        port=2121,
        banner=b"220 (vsFTPd 3.0.3) - KovanCorp File Server Ready\r\n",
        description="Sahte FTP dosya sunucusu (Low-Interaction)",
        trap_type="banner",
    ),
    TrapConfig(
        name="telnet_shell",
        port=2323,
        description="Etkilesimli Sahte Router Telnet Kabugu (Medium-Interaction)",
        trap_type="telnet_shell",
    ),
    TrapConfig(
        name="http_admin",
        port=8080,
        description="Sahte Kurumsal VPN / Admin Web Paneli (Medium-Interaction)",
        trap_type="http_admin",
    ),
]

EventCallback = Callable[[AttackEvent], Awaitable[None] | None]


class KovanSecEngine:
    """Birden fazla Low/Medium-Interaction tuzagi ayni anda yoneten motor."""

    def __init__(
        self,
        traps: list[TrapConfig] | None = None,
        on_event: EventCallback | None = None,
        check_blocked: Callable[[str], bool] | None = None,
        on_blocked_hit: Callable[[str], None] | None = None,
    ) -> None:
        self.traps = traps or DEFAULT_TRAPS
        self.on_event = on_event or self._default_print_event
        self.check_blocked = check_blocked
        self.on_blocked_hit = on_blocked_hit
        self.servers: list[asyncio.Server] = []
        self._conn_limiter = asyncio.Semaphore(MAX_CONCURRENT_CONNECTIONS)
        self.event_count = 0

    async def _default_print_event(self, event: AttackEvent) -> None:
        self.event_count += 1
        sev = event.severity.upper()
        print(
            f"[ALARM #{self.event_count} | {sev:<8}] {event.timestamp} | "
            f"{event.trap_name:<12} (:{event.target_port}) | "
            f"from {event.attacker_ip}:{event.attacker_src_port} | "
            f"{event.bytes_received}B\n"
            f"    MITRE   : {event.mitre_technique}\n"
            f"    PAYLOAD : {event.payload}"
        )

    async def _handle_banner_trap(
        self,
        trap: TrapConfig,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> AttackEvent:
        """Low-Interaction TCP banner tuzaklari (SSH, FTP vb.) icin isleyici."""
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        attacker_ip, attacker_src_port = peer[0], peer[1]
        raw_payload = b""

        try:
            writer.write(trap.banner)
            await writer.drain()
            raw_payload = await asyncio.wait_for(
                reader.read(MAX_PAYLOAD_BYTES),
                timeout=CLIENT_TIMEOUT_SECONDS,
            )
        except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError, OSError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

        decoded = raw_payload.decode("utf-8", errors="replace").strip()
        severity = "high" if decoded.upper().startswith(("USER ", "PASS ")) else "medium"
        mitre = (
            "T1110 - Brute Force (FTP)"
            if decoded.upper().startswith(("USER ", "PASS "))
            else "T1046 - Network Service Discovery"
        )

        return AttackEvent(
            trap_name=trap.name,
            attacker_ip=attacker_ip,
            attacker_src_port=attacker_src_port,
            target_port=trap.port,
            bytes_received=len(raw_payload),
            payload=decoded,
            severity=severity,
            mitre_technique=mitre,
        )

    async def _dispatch_client(
        self,
        trap: TrapConfig,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Tuzak tipine gore dogru isleyiciyi (handler) cagirir.

        Active Response: Kaynak IP kara listedeyse baglantiyi aninda keser!
        """
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        attacker_ip = str(peer[0])

        if self.check_blocked and self.check_blocked(attacker_ip):
            if self.on_blocked_hit:
                self.on_blocked_hit(attacker_ip)
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            print(f"[BLOCKED] Kara listedeki IP reddedildi -> {attacker_ip} (:{trap.port})")
            return

        async with self._conn_limiter:
            if trap.trap_type == "http_admin":
                event = await handle_http_admin(trap, reader, writer)
            elif trap.trap_type == "telnet_shell":
                event = await handle_telnet_shell(trap, reader, writer)
            else:
                event = await self._handle_banner_trap(trap, reader, writer)

        if event is None:
            return

        result = self.on_event(event)
        if asyncio.iscoroutine(result):
            await result

    async def start(self) -> None:
        """Tum tuzaklar icin TCP listener'lari baslatir."""
        print("=== KovanSec Async Motoru Baslatiliyor (v0.2 - Medium Interaction) ===")
        for trap in self.traps:
            async def client_cb(
                reader: asyncio.StreamReader,
                writer: asyncio.StreamWriter,
                t: TrapConfig = trap,
            ) -> None:
                await self._dispatch_client(t, reader, writer)

            server = await asyncio.start_server(
                client_cb,
                host=trap.host,
                port=trap.port,
                reuse_address=True,
            )
            self.servers.append(server)
            print(
                f"  [+] {trap.name:<13} aktif -> {trap.host}:{trap.port:<5} | {trap.description}"
            )

        print("\n[KovanSec] Tum tuzaklar dinlemede... (Durdurmak icin Ctrl+C)\n")

    async def stop(self) -> None:
        for server in self.servers:
            server.close()
            await server.wait_closed()
        self.servers.clear()
        print("\n[KovanSec] Tum tuzaklar guvenli sekilde kapatildi.")

    async def run_forever(self) -> None:
        await self.start()
        try:
            await asyncio.gather(*(s.serve_forever() for s in self.servers))
        except asyncio.CancelledError:
            pass
        finally:
            await self.stop()


if __name__ == "__main__":
    engine = KovanSecEngine()
    try:
        asyncio.run(engine.run_forever())
    except KeyboardInterrupt:
        pass
