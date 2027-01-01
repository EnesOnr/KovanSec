"""Ders 1: Temel TCP Banner Tuzagi (Low-Interaction Honeypot).

Bu modul, bir ag servisinin TCP soketi uzerinden nasil port actigini,
gelen baglantilari nasil kabul ettigini ve saldirganin 'banner grabbing'
sirasinda gonderdigi veriyi guvenli sekilde nasil yakaladigini gosterir.
"""

from __future__ import annotations

import socket
from datetime import datetime, timezone

# 1024 alti portlar (ornegin 22) 'privileged port' oldugu icin yonetici/root
# yetkisi ister. Guvenlik kurali: Honeypot asla root olarak calistirilmaz!
# Gelistirmede 2222 dinleriz; canlida ise firewall/iptables 22 -> 2222 yonlendirir.
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 2222

# Gercekci bir eski OpenSSH banner'i: Saldirganlarin ve botlarin ilgisini ceker.
FAKE_SSH_BANNER = b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n"

# Guvenlik limitleri: Honeypot'un kendisinin DoS (hizmet aksatma) yememesi icin.
CLIENT_TIMEOUT_SECONDS = 5.0
MAX_PAYLOAD_BYTES = 4096


def format_timestamp() -> str:
    """SOC ve SIEM sistemlerinde standart olarak UTC ISO-8601 zaman damgasi kullanilir."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def handle_connection(
    client_sock: socket.socket,
    client_addr: tuple[str, int],
    target_port: int,
    banner: bytes,
) -> dict:
    """Tek bir saldirgan baglantisini isler ve yakalanan olayi sozluk olarak dondurur."""
    attacker_ip, attacker_src_port = client_addr
    raw_payload = b""

    # 'with' blogu, hata olsa bile soketin kesinlikle kapatilmasini garanti eder
    # (aksi halde dosya tanimlayici / socket sizintisi olur).
    with client_sock:
        # Saldirgan baglanip hic veri gondermeden beklerse (Slowloris gibi)
        # tuzagimiz sonsuza kadar kilitlenmesin diye zaman asimi koyuyoruz.
        client_sock.settimeout(CLIENT_TIMEOUT_SECONDS)

        try:
            # 1. Adim: Sahte servis gibi ilk selami (banner) gonder.
            client_sock.sendall(banner)

            # 2. Adim: Saldirganin/tarayicinin gonderecegi ilk veriyi oku.
            # recv() tek seferde en fazla MAX_PAYLOAD_BYTES okur -> bellek tasmasini onler.
            raw_payload = client_sock.recv(MAX_PAYLOAD_BYTES)
        except socket.timeout:
            # Veri gondermeden bekledi (orn. sadece port acik mi diye bakan bir tarayici)
            pass
        except OSError:
            # Baglanti saldirgan tarafindan aniden kapatildi (TCP RST)
            pass

    decoded_payload = raw_payload.decode("utf-8", errors="replace").strip()

    event = {
        "timestamp": format_timestamp(),
        "trap": "tcp_ssh_banner",
        "attacker_ip": attacker_ip,
        "attacker_src_port": attacker_src_port,
        "target_port": target_port,
        "bytes_received": len(raw_payload),
        "payload": decoded_payload,
    }
    return event


def start_tcp_trap(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    banner: bytes = FAKE_SSH_BANNER,
    max_connections: int | None = None,
) -> None:
    """Belirtilen IP ve portta dinleyen temel TCP tuzagini baslatir."""
    # AF_INET     -> IPv4
    # SOCK_STREAM -> TCP (guvenilir, baglanti tabanli protokol)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_sock:
        # SO_REUSEADDR: Programi kapatip hemen tekrar actiginda isletim sisteminin
        # TIME_WAIT durumundaki portu kilitleyip 'Address already in use' vermesini onler.
        server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        # 1) BIND: Soketi IP ve port ciftine bagla.
        server_sock.bind((host, port))

        # 2) LISTEN: Isletim sistemine 'TCP 3-way handshake isteklerini kabul et' de.
        # backlog=16 -> Ayni anda sirada bekleyebilecek baglanti sayisi.
        server_sock.listen(16)

        print(f"[{format_timestamp()}] [KovanSec] TCP tuzagi aktif -> {host}:{port}")
        print("[KovanSec] Baglanti bekleniyor... (Durdurmak icin Ctrl+C)\n")

        handled = 0
        try:
            while True:
                # 3) ACCEPT: Yeni bir baglanti gelene kadar burada bekler (blocking!).
                # DİKKAT: Bu satir 'blocking' oldugu icin Ders 2'de neden asyncio'ya
                # gececegimizi tam buradan anlayacagiz.
                client_sock, client_addr = server_sock.accept()

                event = handle_connection(client_sock, client_addr, port, banner)
                handled += 1

                print(
                    f"[ALARM #{handled}] {event['timestamp']} | "
                    f"{event['attacker_ip']}:{event['attacker_src_port']} -> :{event['target_port']} | "
                    f"{event['bytes_received']} byte | payload={event['payload']!r}"
                )

                if max_connections is not None and handled >= max_connections:
                    break
        except KeyboardInterrupt:
            print("\n[KovanSec] Tuzak guvenli sekilde kapatildi.")


if __name__ == "__main__":
    start_tcp_trap()
