@echo off
title Minecraft SS Forensics - CMD Scanner
set "DOTNET_ROOT=%USERPROFILE%\.dotnet"
set "PATH=%USERPROFILE%\.dotnet;%PATH%"
echo ========================================================
echo  Launching Minecraft SS Forensics CMD Scanner
echo ========================================================
cd /d "%~dp0backend\src\MinecraftSsForensics.Scanner.App"
dotnet run -c Release -- %*
pause
