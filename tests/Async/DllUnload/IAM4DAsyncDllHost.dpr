program IAM4DAsyncDllHost;

// Host of the DLL unload test. Argument "pool": the DLL runs its tasks on a pool released before
// FreeLibrary, so its leak report must stay empty. Argument "default": TThreadPool.Default, ended by
// the RTL with TerminateThread at the unload: the leak report of the DLL must appear (run_tests.bat
// checks both on the stderr of this process). Argument "nofree": as "pool", but the process ends
// without FreeLibrary. Argument "exittime": runs itself as "pool" and as "nofree" and compares the
// times: a host that never unloads the DLL must not wait for the timer thread at its exit, since the
// system has ended that thread already. Argument "unloadhang": runs itself as "unloadloop", which loads
// the DLL, starts its timer thread and unloads it at once, many times: no unload may hang. The DLL ends
// its timer thread with TerminateThread, and there are two ways to hang: a thread ended before it has
// started can never be freed (TThread.Destroy waits for its start), and a thread ended on its way out
// may hold the lock of the process heap, which stays locked for ever. Argument "gateexit": runs itself
// as "gatechild", which starts threads that never leave Async.Core and ends without FreeLibrary, so
// that the system ends them inside its gate: the finalization of Async.Core waits for the gate in
// vain, then stops the timers with the gate still held (maybe their lock too). Every exit must end
// within its time and get through the finalization of Async.Core (entering a lock held by a thread
// ended at the exit makes the system end the process there): the DLL reports how long it took, and at
// least one run must have waited for the gate.

{$APPTYPE CONSOLE}

uses
  Winapi.Windows,
  System.SysUtils;

type
  TRunAsyncWork = function(AUsePool: Boolean): Integer; stdcall;
  TStartPendingTimer = procedure; stdcall;
  TStartGateThreads = procedure(ACount: Integer); stdcall;
  TWatchThreadEnd = procedure(AEvent: THandle); stdcall;
  TBeforeUnload = procedure; stdcall;

const
  EXIT_TIME_RUNS = 3;
  // The wait this test looks for is 1000 ms
  EXIT_TIME_MARGIN_MS = 500;
  CHILD_WAIT_MS = 30000;
  // Per phase: unloads that come as soon as the timer thread is created
  UNLOAD_LOOP_CYCLES = 200;
  UNLOAD_LOOP_WAIT_MS = 60000;
  FAIL_LOAD_VARIABLE = 'IAM4D_ASYNC_DLL_FAIL_LOAD';
  // Exit code of "unloadloop": the timer thread was on its way out when the DLL ended it
  EXIT_THREAD_LEAVING = 2;
  // "gateexit": runs of the child, threads inside Async.Core in each, and how long they run first
  GATE_EXIT_RUNS = 5;
  GATE_THREADS = 8;
  GATE_THREADS_RUN_MS = 300;
  GATE_EXIT_WAIT_MS = 30000;
  // The gate of Async.Core waits 3000 ms for the threads inside
  GATE_WAITED_MS = 2900;
  FINAL_REPORT_VARIABLE = 'IAM4D_ASYNC_DLL_FINAL_REPORT';

type
  TChildEnd = (ceFailed, ceEnded, ceTimedOut);

function DllPath: string;
begin
  Result := ExtractFilePath(ParamStr(0)) + 'IAM4DAsyncDll.dll';
end;

// Runs this program with AMode and waits for its end; ceEnded = ended within AWaitMs, with AExitCode
function RunSelf(const AMode: string; AWaitMs: Cardinal; out AElapsedMs: Integer; out AExitCode: DWORD): TChildEnd;
var
  LCommand: string;
  LStartup: TStartupInfo;
  LProcess: TProcessInformation;
  LStart: UInt64;
begin
  Result := ceFailed;
  AElapsedMs := -1;
  AExitCode := 1;
  LCommand := '"' + ParamStr(0) + '" ' + AMode;
  UniqueString(LCommand);
  LStartup := Default(TStartupInfo);
  LStartup.cb := SizeOf(LStartup);
  LStart := GetTickCount64;
  // A console of its own, not shown: the lines of the child stay out of the output of the test
  if not CreateProcess(nil, PChar(LCommand), nil, nil, False, CREATE_NO_WINDOW, nil, nil, LStartup, LProcess) then
    Exit;
  try
    if WaitForSingleObject(LProcess.hProcess, AWaitMs) <> WAIT_OBJECT_0 then
    begin
      TerminateProcess(LProcess.hProcess, 1);
      Exit(ceTimedOut);
    end;
    if GetExitCodeProcess(LProcess.hProcess, AExitCode) then
    begin
      AElapsedMs := Integer(GetTickCount64 - LStart);
      Result := ceEnded;
    end;
  finally
    CloseHandle(LProcess.hThread);
    CloseHandle(LProcess.hProcess);
  end;
end;

// Duration in ms of this program run with AMode, the shortest of EXIT_TIME_RUNS; -1 when a run fails
function ShortestRun(const AMode: string): Integer;
var
  LRun, LElapsed: Integer;
  LCode: DWORD;
begin
  Result := -1;
  for LRun := 1 to EXIT_TIME_RUNS do
  begin
    if (RunSelf(AMode, CHILD_WAIT_MS, LElapsed, LCode) <> ceEnded) or (LCode <> 0) then
      Exit(-1);
    if (Result < 0) or (LElapsed < Result) then
      Result := LElapsed;
  end;
end;

// Loads the DLL, starts its timer thread and unloads it at once, UNLOAD_LOOP_CYCLES times.
// AThreadLeaves: event set by the DLL when one of its threads leaves its thread function
function UnloadCycles(AThreadLeaves: THandle): Boolean;
var
  LLibrary: HMODULE;
  LStart: TStartPendingTimer;
  LWatch: TWatchThreadEnd;
  LCycle: Integer;
begin
  Result := False;
  for LCycle := 1 to UNLOAD_LOOP_CYCLES do
  begin
    LLibrary := LoadLibrary(PChar(DllPath));
    if LLibrary = 0 then
      Exit;
    @LStart := GetProcAddress(LLibrary, 'StartPendingTimer');
    @LWatch := GetProcAddress(LLibrary, 'WatchThreadEnd');
    if not Assigned(LStart) or not Assigned(LWatch) then
      Exit;
    LWatch(AThreadLeaves);
    LStart;
    if not FreeLibrary(LLibrary) then
      Exit;
  end;
  Result := True;
end;

// The child of "unloadhang": the exit code says whether every phase ended as expected
procedure UnloadLoop;
var
  LProcessMask, LSystemMask, LOneProcessor: DWORD_PTR;
  LThreadLeaves: THandle;
begin
  // A load that starts a timer and fails: the timer thread, created with the loader lock held, has not
  // started when the DLL ends it
  SetEnvironmentVariable(FAIL_LOAD_VARIABLE, '1');
  if LoadLibrary(PChar(DllPath)) <> 0 then
    Exit;
  SetEnvironmentVariable(FAIL_LOAD_VARIABLE, nil);

  // An unload that comes at once
  LThreadLeaves := CreateEvent(nil, True, False, nil);
  if (LThreadLeaves = 0) or not UnloadCycles(LThreadLeaves) then
    Exit;

  // One processor, and the main thread after every other: the timer thread always runs up to its next
  // wait before the unload goes on and ends it. That wait must not be on its way out
  if not GetProcessAffinityMask(GetCurrentProcess, LProcessMask, LSystemMask) or (LProcessMask = 0) then
    Exit;
  LOneProcessor := 1;
  while LProcessMask and LOneProcessor = 0 do
    LOneProcessor := LOneProcessor shl 1;
  if not SetProcessAffinityMask(GetCurrentProcess, LOneProcessor) or
    not SetThreadPriority(GetCurrentThread, THREAD_PRIORITY_LOWEST) then
    Exit;
  if not UnloadCycles(LThreadLeaves) then
    Exit;

  if WaitForSingleObject(LThreadLeaves, 0) = WAIT_OBJECT_0 then
    ExitCode := EXIT_THREAD_LEAVING
  else
    ExitCode := 0;
end;

// The child of "gateexit": the threads are inside Async.Core when the process ends
procedure GateChild;
var
  LLibrary: HMODULE;
  LStartTimer: TStartPendingTimer;
  LStartThreads: TStartGateThreads;
begin
  LLibrary := LoadLibrary(PChar(DllPath));
  if LLibrary = 0 then
    Exit;
  @LStartTimer := GetProcAddress(LLibrary, 'StartPendingTimer');
  @LStartThreads := GetProcAddress(LLibrary, 'StartGateThreads');
  if not Assigned(LStartTimer) or not Assigned(LStartThreads) then
    Exit;
  // A timer pending, and the timer thread
  LStartTimer;
  LStartThreads(GATE_THREADS);
  Sleep(GATE_THREADS_RUN_MS);
  ExitCode := 0;
end;

// The finalization time of Async.Core reported by the DLL, in ms; -1 if none
function ReadFinalReport(const APath: string): Integer;
var
  LFile: TextFile;
  LLine: string;
begin
  Result := -1;
  if not FileExists(APath) then
    Exit;
  AssignFile(LFile, APath);
  Reset(LFile);
  try
    Readln(LFile, LLine);
  finally
    CloseFile(LFile);
  end;
  Result := StrToIntDef(Trim(LLine), -1);
end;

procedure CheckGateExit;
var
  LRun, LElapsed, LFinal, LWaited: Integer;
  LCode: DWORD;
  LReport, LTimes: string;
begin
  LReport := IncludeTrailingPathDelimiter(GetEnvironmentVariable('TEMP')) +
    Format('iam4d_gateexit_%d.txt', [GetCurrentProcessId]);
  SetEnvironmentVariable(FINAL_REPORT_VARIABLE, PChar(LReport));
  LWaited := 0;
  LTimes := '';
  try
    for LRun := 1 to GATE_EXIT_RUNS do
    begin
      DeleteFile(LReport);
      case RunSelf('gatechild', GATE_EXIT_WAIT_MS, LElapsed, LCode) of
        ceEnded:
          if LCode <> 0 then
          begin
            Writeln('  FAIL gateexit: the child did not start its threads');
            Exit;
          end;
        ceTimedOut:
          begin
            Writeln(Format('  FAIL gateexit: an exit with threads inside Async.Core not done in %d s',
              [GATE_EXIT_WAIT_MS div 1000]));
            Exit;
          end;
      else
        Writeln('  FAIL gateexit: the run of the child failed');
        Exit;
      end;
      LFinal := ReadFinalReport(LReport);
      if LFinal < 0 then
      begin
        Writeln('  FAIL gateexit: the exit stopped inside the finalization of Async.Core (the system ends ' +
          'the process when it enters a lock held by a thread ended at the exit)');
        Exit;
      end;
      if LFinal >= GATE_WAITED_MS then
        Inc(LWaited);
      LTimes := LTimes + Format(' %d', [LFinal]);
    end;
  finally
    DeleteFile(LReport);
  end;
  if LWaited = 0 then
    Writeln(Format('  FAIL gateexit: no run ended a thread inside the gate (finalization ms:%s)', [LTimes]))
  else
  begin
    Writeln(Format('  PASS gateexit: %d exits with threads inside Async.Core get through its finalization; ' +
      '%d waited for its gate in vain (finalization ms:%s)', [GATE_EXIT_RUNS, LWaited, LTimes]));
    ExitCode := 0;
  end;
end;

procedure CheckUnloadHang;
var
  LElapsed: Integer;
  LCode: DWORD;
begin
  case RunSelf('unloadloop', UNLOAD_LOOP_WAIT_MS, LElapsed, LCode) of
    ceEnded:
      if LCode = 0 then
      begin
        Writeln(Format('  PASS unloadhang: a failed load and %d unloads with the timer thread created, ' +
          'none hangs (%d ms)', [2 * UNLOAD_LOOP_CYCLES, LElapsed]));
        ExitCode := 0;
      end
      else if LCode = EXIT_THREAD_LEAVING then
        Writeln('  FAIL unloadhang: the DLL ended its timer thread while the thread was on its way out: ' +
          'with the lock of the process heap held there, the unload never returns')
      else
        Writeln('  FAIL unloadhang: a phase of the run did not end as expected');
    ceTimedOut:
      Writeln(Format('  FAIL unloadhang: a failed load and %d unloads not done in %d s: one of them hangs, ' +
        'or each one waits for the timer thread', [2 * UNLOAD_LOOP_CYCLES, UNLOAD_LOOP_WAIT_MS div 1000]));
  else
    Writeln('  FAIL unloadhang: the run of the host failed');
  end;
end;

procedure CheckExitTime;
var
  LUnloaded, LNotUnloaded: Integer;
begin
  LUnloaded := ShortestRun('pool');
  LNotUnloaded := ShortestRun('nofree');
  if (LUnloaded < 0) or (LNotUnloaded < 0) then
  begin
    Writeln('  FAIL exittime: a run of the host failed');
    Exit;
  end;
  if LNotUnloaded - LUnloaded < EXIT_TIME_MARGIN_MS then
  begin
    Writeln(Format('  PASS exittime: no wait at the exit without FreeLibrary (%d ms, %d ms with it)',
      [LNotUnloaded, LUnloaded]));
    ExitCode := 0;
  end
  else
    Writeln(Format('  FAIL exittime: the exit without FreeLibrary takes %d ms, %d ms with it',
      [LNotUnloaded, LUnloaded]));
end;

var
  LMode: string;
  LUsePool: Boolean;
  LLibrary: HMODULE;
  LRun: TRunAsyncWork;
  LBeforeUnload: TBeforeUnload;
  LResult: Integer;

begin
  ExitCode := 1;
  LMode := LowerCase(ParamStr(1));
  if LMode = 'exittime' then
  begin
    CheckExitTime;
    Exit;
  end;
  if LMode = 'unloadhang' then
  begin
    CheckUnloadHang;
    Exit;
  end;
  if LMode = 'unloadloop' then
  begin
    UnloadLoop;
    Exit;
  end;
  if LMode = 'gateexit' then
  begin
    CheckGateExit;
    Exit;
  end;
  if LMode = 'gatechild' then
  begin
    GateChild;
    Exit;
  end;
  LUsePool := (LMode = 'pool') or (LMode = 'nofree');
  if not LUsePool and (LMode <> 'default') then
  begin
    Writeln('Usage: IAM4DAsyncDllHost pool|default|nofree|exittime|unloadhang|gateexit');
    Exit;
  end;

  LLibrary := LoadLibrary(PChar(DllPath));
  if LLibrary = 0 then
  begin
    Writeln('  FAIL IAM4DAsyncDll.dll not loaded: ', SysErrorMessage(GetLastError));
    Exit;
  end;
  @LRun := GetProcAddress(LLibrary, 'RunAsyncWork');
  @LBeforeUnload := GetProcAddress(LLibrary, 'BeforeUnload');
  if not Assigned(LRun) or not Assigned(LBeforeUnload) then
  begin
    Writeln('  FAIL exports of IAM4DAsyncDll.dll not found');
    Exit;
  end;

  LResult := LRun(LUsePool);
  if LResult = 42 then
    Writeln('  PASS ', LMode, ': tasks, continuation and Delay ran in the DLL')
  else
  begin
    Writeln('  FAIL ', LMode, ': RunAsyncWork returned ', LResult);
    Exit;
  end;
  if LUsePool then
    LBeforeUnload;

  // The DLL stays loaded: its finalization runs at the exit of the process
  if LMode = 'nofree' then
  begin
    ExitCode := 0;
    Exit;
  end;

  if not FreeLibrary(LLibrary) then
  begin
    Writeln('  FAIL FreeLibrary: ', SysErrorMessage(GetLastError));
    Exit;
  end;
  Writeln('  PASS ', LMode, ': DLL unloaded');
  ExitCode := 0;
end.
