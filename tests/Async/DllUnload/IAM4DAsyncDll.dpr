library IAM4DAsyncDll;

// DLL of the unload test: runs Async.Core tasks, on the pool of the host when asked (UsePool),
// otherwise on TThreadPool.Default, which the RTL can only end with TerminateThread at DLL_PROCESS_DETACH.

uses
  AsyncDllLeakReportU in 'AsyncDllLeakReportU.pas',
  AsyncDllFinalTimeU in 'AsyncDllFinalTimeU.pas',
  Winapi.Windows,
  System.SysUtils,
  System.Threading,
  Async.Core,
  AsyncDllFinalStartU in 'AsyncDllFinalStartU.pas';

const
  PENDING_TIMER_MS = 3600000;
  // Set to 1 by the host: the load starts a timer and fails
  FAIL_LOAD_VARIABLE = 'IAM4D_ASYNC_DLL_FAIL_LOAD';

var
  GPool: TThreadPool;
  GThreadLeaves: THandle;

// 42 when a task, its continuation and a Delay have run; 0 otherwise
function RunAsyncWork(AUsePool: Boolean): Integer; stdcall;
begin
  try
    if AUsePool and not Assigned(GPool) then
    begin
      GPool := TThreadPool.Create;
      TAsyncCore.ThreadPool := GPool;
    end;
    Result := TAsyncCore.ContinueWith<Integer, Integer>(
      TAsyncCore.Run<Integer>(
        function(const AOp: IAsyncOperation): Integer
        begin
          Result := 21;
        end),
      function(const AValue: Integer): Integer
      begin
        Result := AValue * 2;
      end).WaitForResult(5000);
    // The timer thread too: it is not a pool thread, the finalization of Async.Core ends it
    TAsyncCore.Delay(10, TAsyncCallbackDispatchMode.dmInline).WaitForCompletion(5000);
    if TAsyncCore.PendingTimerCount <> 0 then
      Result := 0;
  except
    Result := 0;
  end;
end;

// The timer thread alone: a Delay that never fires, so no pool thread exists
procedure StartPendingTimer; stdcall;
begin
  TAsyncCore.Delay(PENDING_TIMER_MS);
end;

procedure ThreadLeaves(ExitCode: Integer);
begin
  SetEvent(GThreadLeaves);
end;

// AEvent is set when a thread of the DLL leaves its thread function. On its way out a thread takes
// locks of the process: the DLL must never end one there
procedure WatchThreadEnd(AEvent: THandle); stdcall;
begin
  GThreadLeaves := AEvent;
  SystemThreadEndProc := ThreadLeaves;
end;

function GateThread(AParameter: Pointer): Integer;
begin
  // Inside the gate of Async.Core most of the time, and inside the lock of its timers, with no heap:
  // a thread the system ends here keeps the gate (and maybe that lock) for ever
  while True do
    TAsyncCore.PendingTimerCount;
end;

// Threads that never leave Async.Core, for a host that ends without FreeLibrary: the system ends them
// at its exit, some inside the gate. Their leftovers (thread records, globals of Async.Core left
// allocated) are expected: no leak report
procedure StartGateThreads(ACount: Integer); stdcall;
var
  I: Integer;
  LThreadId: TThreadID;
begin
  ReportMemoryLeaksOnShutdown := False;
  for I := 1 to ACount do
    CloseHandle(BeginThread(nil, 0, GateThread, nil, 0, LThreadId));
end;

// What a host calls before FreeLibrary: every operation has ended, the pool is released
procedure BeforeUnload; stdcall;
begin
  TAsyncCore.ThreadPool := nil;
  FreeAndNil(GPool);
end;

exports
  RunAsyncWork,
  StartPendingTimer,
  StartGateThreads,
  WatchThreadEnd,
  BeforeUnload;

begin
  IsMultiThread := True;
  ReportMemoryLeaksOnShutdown := True;
  // The loader lock is held: the timer thread cannot start, and the finalization that follows the
  // failed load finds it so
  if GetEnvironmentVariable(FAIL_LOAD_VARIABLE) = '1' then
  begin
    ReportMemoryLeaksOnShutdown := False;
    StartPendingTimer;
    ExitCode := 1;
  end;
end.
