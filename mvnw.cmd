@echo off
setlocal enabledelayedexpansion

where mvn >nul 2>nul
if %errorlevel% equ 0 (
    call mvn %*
    exit /b !errorlevel!
)

set "M2_DISTS=%USERPROFILE%\.m2\wrapper\dists"
if exist "%M2_DISTS%" (
    for /r "%M2_DISTS%" %%F in (mvn.cmd) do (
        if exist "%%F" (
            call "%%F" %*
            exit /b !errorlevel!
        )
    )
)

echo [ERROR] Apache Maven was not found on PATH or in "%M2_DISTS%".
echo Please install Maven or add it to your PATH, or run from VS Code Java/Spring Boot extension.
exit /b 1
