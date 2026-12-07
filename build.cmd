@echo off
setlocal
set CONFIG=%~1
if "%CONFIG%"=="" set CONFIG=Release

rem Find MSBuild: vswhere first (any VS 2022 install), then PATH.
set "MSBUILD="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
  for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * ^
      -requires Microsoft.Component.MSBuild -find MSBuild\**\Bin\MSBuild.exe`) do (
    if not defined MSBUILD set "MSBUILD=%%i"
  )
)
if not defined MSBUILD for /f "delims=" %%i in ('where msbuild 2^>nul') do (
  if not defined MSBUILD set "MSBUILD=%%i"
)

if not defined MSBUILD (
  echo MSBuild not found. Open nvsp.sln in Visual Studio 2022, or run build.cmd
  echo from a Developer Command Prompt.
  exit /b 1
)

"%MSBUILD%" "%~dp0nvsp.sln" /p:Configuration=%CONFIG% /p:Platform=x64 /m /v:minimal
if errorlevel 1 exit /b %ERRORLEVEL%

rem include\nvsp.hpp embeds nvsp.dll, so the header is regenerated from the
rem image that was just built. The generator is a project in the solution.
"%~dp0bin\x64\%CONFIG%\nvsp-embed.exe" "%~dp0."
if errorlevel 1 exit /b %ERRORLEVEL%

exit /b 0
