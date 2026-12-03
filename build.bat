@echo off
cd /d "%~dp0"
if exist "C:\Program Files\Go\bin\go.exe" set "PATH=C:\Program Files\Go\bin;%PATH%"
where go >nul 2>nul || (echo Go not found. Install it from https://go.dev/dl/ then run this again. & pause & exit /b 1)
tasklist /fi "imagename eq ubi-gs-pt.exe" 2>nul | find /i "ubi-gs-pt.exe" >nul && (echo ubi-gs-pt.exe is still running. Close the server window first, then run this again. & pause & exit /b 1)
go version
echo Building ubi-gs-pt.exe ... (first build downloads packages, can take a minute)
go build -ldflags="-s -w -X main.version=pt-revival" -o "ubi-gs-pt.exe" ./cmd/ubi-gs
if errorlevel 1 (echo. & echo BUILD FAILED & pause & exit /b 1)
echo.
echo Built: ubi-gs-pt.exe
if exist "start-pt.local.bat" (echo Start it with start-pt.local.bat) else (echo Edit start-pt.bat with your LAN IP, then run it.)
echo Logs for each run go in the logs folder.
pause
