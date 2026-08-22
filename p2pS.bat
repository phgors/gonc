title p2p-S
@echo off
cd %~dp0

:check_file
if "%~1"=="" (
    echo Please drag and drop a PSK file onto this batch file
    echo You can run `gonc p2p .` to automatically generate a strong session key.
    pause
    exit /b
)

:loop
echo ________________________________
echo Running command at %TIME%

gonc.exe p2p "@%~1" --linkagent --progress

timeout /t 2 >nul
goto loop
