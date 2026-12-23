@echo off
cd /d "%~dp0"
call :node_ok || call :install_node
call :node_ok || (echo Can cai Node.js 22+ tai https://nodejs.org & pause & exit /b 1)
call npm install --omit=dev --no-audit --no-fund || (echo npm install that bai & pause & exit /b 1)
node dashboard.mjs setup %*
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop')+'\PeterGuard.lnk');$s.TargetPath='%~dp0Open PeterGuard.cmd';$s.WorkingDirectory='%~dp0';$s.WindowStyle=7;$s.Save()"
echo Da tao shortcut "PeterGuard" tren Desktop.
pause
exit /b 0

:node_ok
node -e "process.exit(Number(process.versions.node.split('.')[0])>=22?0:1)" >nul 2>nul
exit /b %errorlevel%

:install_node
echo Dang cai Node.js LTS bang winget...
winget install --id OpenJS.NodeJS.LTS -e --silent --accept-package-agreements --accept-source-agreements
set "PATH=%ProgramFiles%\nodejs;%PATH%"
exit /b 0
