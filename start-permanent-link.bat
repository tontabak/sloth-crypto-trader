@echo off
title SLOTH Crypto Trader - Permanent Public Link (Port 8793)
cd /d "%~dp0"

REM === ตั้งค่าลิงก์ถาวรของคุณที่นี่ (จาก ngrok.com -> Domains) ===
set NGROK_DOMAIN=YOUR-DOMAIN.ngrok-free.dev
REM ============================================================

echo Starting SLOTH Crypto Trader server on 127.0.0.1:8793...
start "SLOTH Crypto Server" /min python "%~dp0webapp\server.py"
timeout /t 2 /nobreak >nul

if "%NGROK_DOMAIN%"=="YOUR-DOMAIN.ngrok-free.dev" (
    echo [!] กรุณาแก้ไขไฟล์ start-permanent-link.bat แล้วใส่โดเมนถาวรจาก ngrok.com ก่อนใช้งาน
    echo [!] หรือรัน: ngrok config add-authtoken YOUR_TOKEN
    pause
    exit /b 1
)

echo Starting Permanent URL: https://%NGROK_DOMAIN%
"C:\Users\Admin\.gemini\antigravity\scratch\gold-trader\bin\ngrok.exe" http --url=%NGROK_DOMAIN% 8793
pause
