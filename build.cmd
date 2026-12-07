@echo off
setlocal
set CONFIG=%~1
if "%CONFIG%"=="" set CONFIG=Release

set MSBUILD=
if exist "E:\msv\2022\MSBuild\Current\Bin\amd64\MSBuild.exe" set MSBUILD=E:\msv\2022\MSBuild\Current\Bin\amd64\MSBuild.exe
if "%MSBUILD%"=="" for /f "delims=" %%i in ('where msbuild 2^>nul') do set MSBUILD=%%i

if "%MSBUILD%"=="" (
  echo MSBuild not found. Open nvidia-streamproof.sln in Visual Studio 2022 instead.
  exit /b 1
)

"%MSBUILD%" "%~dp0nvidia-streamproof.sln" /p:Configuration=%CONFIG% /p:Platform=x64 /m /v:minimal
exit /b %ERRORLEVEL%
