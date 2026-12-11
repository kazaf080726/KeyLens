@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ============================================================
echo   KeyLens - 本地密钥解剖台
echo   仅本机运行 · 不联网 · 关闭此窗口即停止
echo ============================================================
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 app.py
) else (
  python app.py
)
if errorlevel 1 pause
