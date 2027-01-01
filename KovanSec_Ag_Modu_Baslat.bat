@echo off
title KovanSec SIEM v2.1 - Yerel Ag (LAN) Lab Modu
cd /d "%~dp0"
echo ===================================================
echo   KovanSec Yerel Ag (LAN) Modu baslatiliyor (0.0.0.0)...
echo   Onceki acik KovanSec sureci varsa temizleniyor...
echo ===================================================
powershell -NoProfile -Command "$c = Get-NetTCPConnection -LocalPort 8888 -State Listen -ErrorAction SilentlyContinue; if ($c) { $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue; if ($p -and $p.ProcessName -like 'python*') { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 400 } }; $ip = (Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias 'Wi-Fi' -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress; if ($ip) { Write-Host ('  [LAN] Mac/diger cihazlardan baglanti adresi: http://' + $ip + ':8080') -ForegroundColor Yellow }"
echo.
python -m kovansec --host 0.0.0.0 --open-browser
if errorlevel 1 (
    echo.
    echo [HATA] KovanSec baslatilirken bir sorun olustu.
    pause
)
