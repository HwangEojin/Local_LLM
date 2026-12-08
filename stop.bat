@echo off
chcp 65001 >nul
rem 8420/3000 포트를 잡은 프로세스 트리를 종료한다.
for %%P in (8420 3000) do (
  for /f "tokens=5" %%I in ('netstat -ano ^| findstr /R /C:":%%P .*LISTENING"') do taskkill /PID %%I /T /F >nul 2>&1
)
echo 종료했습니다.
timeout /t 2 >nul
