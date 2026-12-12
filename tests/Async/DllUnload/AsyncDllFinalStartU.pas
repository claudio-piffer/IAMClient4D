unit AsyncDllFinalStartU;

// Right after Async.Core in the uses of the DLL, so finalized just before it: marks the start of the
// finalization of Async.Core for AsyncDllFinalTimeU.

interface

implementation

uses
  Winapi.Windows,
  AsyncDllFinalTimeU;

initialization

finalization
  GAsyncFinalStart := GetTickCount64;

end.
