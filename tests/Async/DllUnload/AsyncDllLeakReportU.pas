unit AsyncDllLeakReportU;

// First in the uses of the DLL, so finalized last: the leak report of the DLL goes to the stderr of
// the host (getmem.inc writes to the console when IsConsole) instead of an invisible message box.

interface

implementation

initialization

finalization
  if ReportMemoryLeaksOnShutdown then
    IsConsole := True;

end.
