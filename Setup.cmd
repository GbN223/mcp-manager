@echo off
cd /d "%~dp0"
where node >nul 2>nul || (echo Can cai Node.js 22+ tai https://nodejs.org & pause & exit /b 1)
call npm install --omit=dev --no-audit --no-fund || (echo npm install that bai & pause & exit /b 1)
node dashboard.mjs setup %*
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop')+'\MCP Manager.lnk');$s.TargetPath='%~dp0Open MCP Manager.cmd';$s.WorkingDirectory='%~dp0';$s.WindowStyle=7;$s.Save()"
echo Da tao shortcut "MCP Manager" tren Desktop.
pause
