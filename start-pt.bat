@echo off
cd /d "%~dp0"
rem Set this to the LAN IP of the PC running the server (ipconfig).
set SERVER_IP=192.168.1.113
set UBIGS_HOST=%SERVER_IP%
echo Close any other ubi-gs window first, or port 80 will be busy.
ubi-gs-pt.exe --host %SERVER_IP% --verbose --no-firewall-check
pause
