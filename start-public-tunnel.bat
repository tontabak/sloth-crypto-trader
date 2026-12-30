@echo off
title SLOTH Crypto Trader - Public Tunnel (Port 8793)
cd /d "%~dp0"
echo Starting SLOTH Crypto Trader Public HTTPS Tunnel (Port 8793)...
echo Keep this window open while sharing with friends!
"C:\Users\Admin\.gemini\antigravity\scratch\gold-trader\bin\cloudflared.exe" tunnel --url http://127.0.0.1:8793
pause
