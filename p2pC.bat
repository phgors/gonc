title p2p-C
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

gonc.exe p2p "@%~1" --link 3888

timeout /t 10 >nul
goto loop