"""KovanSec Ders 1 Test Scripti: Saldirgan / Port Tarayici Simulasyonu.

Kendi localhost'umuzda calisan KovanSec tuzagina iki farkli gercekci
saldirgan davranisi uygular:
  1) Sadece port acik mi diye bakan TCP Connect Scan (nmap -sT benzeri)
  2) Servis versiyonu ogrenip kendi istemci banner'ini gonderen tarama (nmap -sV benzeri)
"""

from __future__ import annotations

import socket
import time

TARGET_HOST = "127.0.0.1"
TARGET_PORT = 2222


def tcp_connect_scan() -> None:
    """Senaryo 1: Sadece TCP 3-way handshake yapip baglantiyi kapatir."""
    print("\n--- [Saldirgan] Senaryo 1: TCP Connect Scan (nmap -sT benzeri) ---")
    with socket.create_connection((TARGET_HOST, TARGET_PORT), timeout=3) as sock:
        print(f"[Saldirgan] {TARGET_HOST}:{TARGET_PORT} ACIK! Hemen baglantiyi kapatiyorum.")


def banner_grab_and_probe() -> None:
    """Senaryo 2: Hedefin banner'ini okur ve sahte SSH istemci basligi gonderir."""
    print("\n--- [Saldirgan] Senaryo 2: Banner Grabbing + SSH Probe (nmap -sV benzeri) ---")
    with socket.create_connection((TARGET_HOST, TARGET_PORT), timeout=3) as sock:
        banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
        print(f"[Saldirgan] Hedeften alinan banner: {banner!r}")

        probe = b"SSH-2.0-libssh_0.8.1-scanner\r\n"
        sock.sendall(probe)
        print(f"[Saldirgan] Gonderilen probe: {probe.decode().strip()!r}")


if __name__ == "__main__":
    tcp_connect_scan()
    time.sleep(0.3)
    banner_grab_and_probe()
