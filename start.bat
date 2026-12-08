@echo off
chcp 65001 >nul
rem 백엔드(8420) + 프론트(3000)를 각각 새 창에서 켠다. 끄려면 stop.bat
cd /d "%~dp0"
set WORKBENCH_WEB_ORIGINS=http://localhost:3000
start "workbench-backend" cmd /k ".venv\Scripts\workbench.exe web --port 8420"
start "workbench-frontend" cmd /k "cd web && npm run dev -- --port 3000"
timeout /t 6 >nul
start http://localhost:3000
