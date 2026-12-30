@echo off
title SLOTH Crypto Trader 24/7 (Port 8793)
cd /d "%~dp0"
echo Starting SLOTH Crypto Trader on http://127.0.0.1:8793/ ...
start "" http://127.0.0.1:8793/
start "SLOTH Crypto Public Tunnel" /min "C:\Users\Admin\.gemini\antigravity\scratch\gold-trader\bin\cloudflared.exe" tunnel --url http://127.0.0.1:8793 --no-autoupdate
:loop
python webapp\server.py
echo [WARNING] Server exited. Restarting in 3 seconds...
timeout /t 3 /nobreak >nul
goto loop
