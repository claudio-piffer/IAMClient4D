unit AsyncDllFinalTimeU;

// Second in the uses of the DLL, so finalized after Async.Core: when the host sets
// IAM4D_ASYNC_DLL_FINAL_REPORT to a file name, the time the finalization of Async.Core took (from the
// finalization of AsyncDllFinalStartU, the unit right after it in the uses) is written there, in ms.
// Only the Windows API: at the exit of the process other threads may have been ended holding locks.

interface

var
  // GetTickCount64 when the finalization of Async.Core is about to start; 0 = not reached
  GAsyncFinalStart: UInt64 = 0;

implementation

uses
  Winapi.Windows;

const
  REPORT_VARIABLE = 'IAM4D_ASYNC_DLL_FINAL_REPORT';

procedure WriteReport;
var
  LPath: array[0..MAX_PATH] of Char;
  LFile: THandle;
  LText: ShortString; // no heap
  LWritten: DWORD;
begin
  if (GAsyncFinalStart = 0) or (GetEnvironmentVariable(REPORT_VARIABLE, LPath, Length(LPath)) = 0) then
    Exit;
  LFile := CreateFile(LPath, GENERIC_WRITE, 0, nil, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
  if LFile = INVALID_HANDLE_VALUE then
    Exit;
  try
    Str(GetTickCount64 - GAsyncFinalStart, LText);
    WriteFile(LFile, LText[1], Length(LText), LWritten, nil);
  finally
    CloseHandle(LFile);
  end;
end;

initialization

finalization
  WriteReport;

end.
