@echo off
rem Reset a player's password by hand, for when they've forgotten it and can't log in to change it
rem themselves. Passwords are hashed, so there is no way to look up or show the old one - this only
rem sets a new one. Asks for the username, shows what's on file for it, asks for the new password twice
rem (hidden) and confirms before writing. Backs up ubigs.db first. Does not create a new account.
rem Safe to run while the server is running.
cd /d "%~dp0"
"%~dp0ubi-gs-pt.exe" reset-password
echo.
pause
