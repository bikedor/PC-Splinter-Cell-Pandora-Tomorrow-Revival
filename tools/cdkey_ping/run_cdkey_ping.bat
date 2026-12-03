@echo off
cd /d "%~dp0"
echo Testing CD key server at 192.168.1.113:7780 ...
echo.
python cdkey_ping.py . 192.168.1.113 7780
if errorlevel 9009 py cdkey_ping.py . 192.168.1.113 7780
echo.
pause
