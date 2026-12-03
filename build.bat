@echo off
cd /d "%~dp0"
if exist "C:\Program Files\Go\bin\go.exe" set "PATH=C:\Program Files\Go\bin;%PATH%"
where go >nul 2>nul || (echo Go not found. Install it from https://go.dev/dl/ then run this again. & pause & exit /b 1)
go version
echo Building ubi-gs-pt.exe ... (first build downloads packages, can take a minute)
go build -ldflags="-s -w -X main.version=pt-revival" -o "ubi-gs-pt.exe" ./cmd/ubi-gs
if errorlevel 1 (echo. & echo BUILD FAILED & pause & exit /b 1)
echo Built: ubi-gs-pt.exe   Edit start-pt.bat with your LAN IP, then run it.
pause
