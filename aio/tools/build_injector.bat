@echo off
@chcp 65001 >nul
setlocal enabledelayedexpansion

echo ================================================================================
echo  CMX2 All-in-One Mod Injector Build Script (32-bit x86 EXE)
echo ================================================================================

where cl.exe >nul 2>&1
if %ERRORLEVEL% equ 0 (
    echo [INFO] Found cl.exe in PATH.
    goto :BUILD
)

rem Locate a 32-bit MSVC build environment through vswhere, then common installs.
set "VCVARS="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "!VSWHERE!" (
    for /f "usebackq tokens=*" %%i in (`"!VSWHERE!" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
        if exist "%%i\VC\Auxiliary\Build\vcvars32.bat" (
            set "VCVARS=%%i\VC\Auxiliary\Build\vcvars32.bat"
        )
    )
)

if "%VCVARS%"=="" (
    echo [ERROR] MSVC x86 environment not found! Run this inside an x86 Native Tools Command Prompt
    echo         or install the Visual Studio C++ x86 build tools.
    exit /b 1
)

echo [INFO] Initializing MSVC x86 environment via:
echo        %VCVARS%
call "%VCVARS%" >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Failed to initialize MSVC x86 environment!
    exit /b 1
)

:BUILD
cd /d "%~dp0"
echo [INFO] Compiling injector.exe (x86, Release, C++17)...

set OPTS=/nologo /O2 /EHsc /std:c++17 /utf-8 /W4 /D_CRT_SECURE_NO_WARNINGS
set LINK_OPTS=/link /MACHINE:X86 /DYNAMICBASE /NXCOMPAT

cl %OPTS% injector.cpp /Fe:injector.exe %LINK_OPTS%
if %ERRORLEVEL% neq 0 (
    echo.
    echo [ERROR] Build failed! Check compiler errors above.
    exit /b %ERRORLEVEL%
)

del *.obj >nul 2>&1

echo.
echo ================================================================================
echo [SUCCESS] injector.exe built successfully!
echo Binary path: %~dp0injector.exe
echo ================================================================================

exit /b 0
