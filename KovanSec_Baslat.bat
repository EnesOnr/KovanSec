@echo off
title KovanSec SIEM v2.0 - Security Operations Console
cd /d "%~dp0"
echo ===================================================
echo   KovanSec SIEM v2.0 baslatiliyor...
echo   Onceki acik KovanSec sureci varsa temizleniyor...
echo ===================================================
powershell -NoProfile -Command "$c = Get-NetTCPConnection -LocalPort 8888 -State Listen -ErrorAction SilentlyContinue; if ($c) { $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue; if ($p -and $p.ProcessName -like 'python*') { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 400 } }"
echo.
python -m kovansec --open-browser
if errorlevel 1 (
    echo.
    echo [HATA] KovanSec baslatilirken bir sorun olustu.
    pause
)
