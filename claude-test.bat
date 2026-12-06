@echo off
cd /d "%~dp0"
set "PATH=C:\Program Files\Go\bin;%PATH%"
echo === go test > claude-test-out.txt
go test ./... >> claude-test-out.txt 2>&1
echo === test exit %ERRORLEVEL% >> claude-test-out.txt
call build.bat < nul >> claude-test-out.txt 2>&1
echo === done >> claude-test-out.txt
