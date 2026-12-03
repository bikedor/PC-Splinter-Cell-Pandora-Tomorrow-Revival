@echo off
rem Drag shadowstrike_static_retail.exe onto this file to put back the copy saved before patching.
if "%~1"=="" (echo Drag shadowstrike_static_retail.exe onto this file. & pause & exit /b 1)
if not exist "%~1.orig" (echo No %~nx1.orig found next to it. & pause & exit /b 1)
copy /y "%~1.orig" "%~1"
echo Restored the original exe.
pause
