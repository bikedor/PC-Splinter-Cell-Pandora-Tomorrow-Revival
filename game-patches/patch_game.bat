@echo off
rem Drag shadowstrike_static_retail.exe (in the game's System folder) onto this file,
rem or run: patch_game.bat "C:\path\to\System\shadowstrike_static_retail.exe"
cd /d "%~dp0"
if "%~1"=="" (echo Drag shadowstrike_static_retail.exe onto this file. & pause & exit /b 1)
where python >nul 2>nul || (echo Python not found. Install it from https://www.python.org/downloads/ & pause & exit /b 1)
python patch_game.py "%~1"
pause
