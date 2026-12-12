@echo off
rem Builds and runs the Async.Core runtime test and, on Windows, the DLL unload test (DllUnload).
rem Usage: run_tests.bat [Win32^|Win64^|Linux64]   (default Win64)
rem Linux64 runs the test through WSL (default distribution); without WSL it only builds.
rem Set RSVARS to the rsvars.bat of a different RAD Studio installation.
setlocal
set "TEST_PLATFORM=%~1"
if "%TEST_PLATFORM%"=="" set "TEST_PLATFORM=Win64"
if "%RSVARS%"=="" set "RSVARS=C:\Program Files (x86)\Embarcadero\Studio\37.0\bin\rsvars.bat"

call "%RSVARS%"
if errorlevel 1 exit /b 1
cd /d "%~dp0"

msbuild IAM4DAsyncCoreTest.dproj /t:Build /p:Config=Debug /p:Platform=%TEST_PLATFORM% /v:minimal /nologo
if errorlevel 1 (
  echo BUILD FAILED
  exit /b 1
)

set "TEST_BIN=%~dp0..\bin\Async\%TEST_PLATFORM%\Debug"
set TEST_FAILED=0
set "RUN_CHECKED=%~dp0..\run_checked.bat"
if /i "%TEST_PLATFORM%"=="Linux64" goto :linux

call "%RUN_CHECKED%" "%TEST_BIN%\IAM4DAsyncCoreTest.exe"
if errorlevel 1 set TEST_FAILED=1

rem DLL unload: with the pool of the host (TAsyncCore.ThreadPool) released before FreeLibrary the DLL
rem reports no leak; on TThreadPool.Default the RTL ends the pool threads with TerminateThread and the
rem report appears (proof that the test sees the leak)
echo.
echo DLL unload
msbuild DllUnload\IAM4DAsyncDll.dproj /t:Build /p:Config=Debug /p:Platform=%TEST_PLATFORM% /v:minimal /nologo
if errorlevel 1 (
  echo BUILD FAILED
  exit /b 1
)
msbuild DllUnload\IAM4DAsyncDllHost.dproj /t:Build /p:Config=Debug /p:Platform=%TEST_PLATFORM% /v:minimal /nologo
if errorlevel 1 (
  echo BUILD FAILED
  exit /b 1
)
rem A host that was ended from outside has a negative exit code: "if errorlevel 1" would miss it
call "%RUN_CHECKED%" "%TEST_BIN%\IAM4DAsyncDllHost.exe" pool
if not "%ERRORLEVEL%"=="0" set TEST_FAILED=1
set "DEFAULT_LOG=%TEMP%\iam4d_dllunload_%RANDOM%%RANDOM%.err"
"%TEST_BIN%\IAM4DAsyncDllHost.exe" default 2> "%DEFAULT_LOG%"
if not "%ERRORLEVEL%"=="0" set TEST_FAILED=1
findstr /c:"Unexpected Memory Leak" "%DEFAULT_LOG%" >nul
if errorlevel 1 (
  echo   FAIL default: no leak report from the DLL, the test cannot see the leak
  set TEST_FAILED=1
) else (
  echo   PASS default: the DLL reports the leak of TThreadPool.Default, as expected
)
del "%DEFAULT_LOG%" >nul 2>nul
rem A host that ends without FreeLibrary: the DLL must not wait for its timer thread at the exit
"%TEST_BIN%\IAM4DAsyncDllHost.exe" exittime
if not "%ERRORLEVEL%"=="0" set TEST_FAILED=1
rem Unloads that come as soon as the timer thread is created, and a load that fails: none may hang
"%TEST_BIN%\IAM4DAsyncDllHost.exe" unloadhang
if not "%ERRORLEVEL%"=="0" set TEST_FAILED=1
rem Exits with threads ended by the system inside Async.Core: the finalization gives up waiting for
rem its gate and must get to its end, even if they held a lock
"%TEST_BIN%\IAM4DAsyncDllHost.exe" gateexit
if not "%ERRORLEVEL%"=="0" set TEST_FAILED=1
goto :summary

:linux
where wsl.exe >nul 2>nul
if errorlevel 1 (
  echo WSL not available: Linux64 build succeeded, tests not run
  exit /b 0
)
pushd "%TEST_BIN%"
rem wsl.exe returns -1 when it cannot start the test: "if errorlevel 1" alone would miss it
wsl.exe -- ./IAM4DAsyncCoreTest
if errorlevel 1 (set TEST_FAILED=1) else if not errorlevel 0 set TEST_FAILED=1
popd

:summary
echo.
if "%TEST_FAILED%"=="1" (
  echo ASYNC TEST FAILED
) else (
  echo ASYNC TEST PASSED
)
exit /b %TEST_FAILED%
