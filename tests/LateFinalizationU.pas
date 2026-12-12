unit LateFinalizationU;

// First in the uses of a test program, so finalized after the units under test: runs what the program
// handed over once those units are finalized, as a thread that outlives them would. It uses none of
// them (only the RTL, System.Threading included: the default thread pool is still alive here).
// A failed check adds to the exit code of the program.

interface

uses
  System.SysUtils,
  System.Classes,
  System.SyncObjs,
  System.Threading;

type
  TLateFinalization = class
  public
    /// <summary>Runs ACheck on the main thread after the finalization of the units under test</summary>
    class procedure Run(const AName: string; const ACheck: TProc); static;

    /// <summary>
    ///   Starts ACount threads that call AWork in a loop from now until the units under test are
    ///   finalized, and for ALateMs more: an exception of AWork is a failed check.
    /// </summary>
    class procedure StartWorkers(const AName: string; ACount: Integer; const AWork: TProc;
      ALateMs: Integer = 100); static;

    class procedure Check(ACondition: Boolean; const AName: string); static;
  end;

implementation

type
  TLateCheck = record
    Name: string;
    Proc: TProc;
  end;

  TLateWorker = class(TThread)
  private
    FWork: TProc;
    FLoops: Int64;
    FError: string;
  protected
    procedure Execute; override;
  public
    constructor Create(const AWork: TProc);
  end;

  TLateWorkers = record
    Name: string;
    LateMs: Integer;
    Threads: TArray<TLateWorker>;
  end;

var
  GChecks: TArray<TLateCheck>;
  GWorkers: TArray<TLateWorkers>;
  GStop: Integer;
  GPassed, GFailed: Integer;

{ TLateWorker }

constructor TLateWorker.Create(const AWork: TProc);
begin
  FWork := AWork;
  inherited Create(False);
end;

procedure TLateWorker.Execute;
begin
  try
    while TInterlocked.CompareExchange(GStop, 0, 0) = 0 do
    begin
      FWork();
      Inc(FLoops);
    end;
  except
    on E: Exception do
      FError := E.ClassName + ': ' + E.Message;
  end;
end;

{ TLateFinalization }

class procedure TLateFinalization.Run(const AName: string; const ACheck: TProc);
var
  LCheck: TLateCheck;
begin
  LCheck.Name := AName;
  LCheck.Proc := ACheck;
  GChecks := GChecks + [LCheck];
end;

class procedure TLateFinalization.StartWorkers(const AName: string; ACount: Integer; const AWork: TProc;
  ALateMs: Integer);
var
  LWorkers: TLateWorkers;
  I: Integer;
begin
  LWorkers.Name := AName;
  LWorkers.LateMs := ALateMs;
  SetLength(LWorkers.Threads, ACount);
  for I := 0 to ACount - 1 do
    LWorkers.Threads[I] := TLateWorker.Create(AWork);
  GWorkers := GWorkers + [LWorkers];
end;

class procedure TLateFinalization.Check(ACondition: Boolean; const AName: string);
begin
  if ACondition then
  begin
    Inc(GPassed);
    Writeln('  PASS ', AName);
  end
  else
  begin
    Inc(GFailed);
    Writeln('  FAIL ', AName);
  end;
end;

procedure RunLate;
var
  LWorkers: TLateWorkers;
  LWorker: TLateWorker;
  LCheck: TLateCheck;
  LLateMs: Integer;
  LLoops: Int64;
  LErrors: string;
begin
  if (Length(GChecks) = 0) and (Length(GWorkers) = 0) then
    Exit;
  Writeln;
  Writeln('After the finalization of the units under test');

  // The workers were inside the units while they were finalized: now they call finalized units
  LLateMs := 0;
  for LWorkers in GWorkers do
    if LWorkers.LateMs > LLateMs then
      LLateMs := LWorkers.LateMs;
  TThread.Sleep(LLateMs);
  TInterlocked.Exchange(GStop, 1);
  for LWorkers in GWorkers do
  begin
    LLoops := 0;
    LErrors := '';
    for LWorker in LWorkers.Threads do
    begin
      LWorker.WaitFor;
      Inc(LLoops, LWorker.FLoops);
      if (LWorker.FError <> '') and (LErrors = '') then
        LErrors := LWorker.FError;
      LWorker.Free;
    end;
    if LErrors <> '' then
      TLateFinalization.Check(False, LWorkers.Name + ': ' + LErrors)
    else
      TLateFinalization.Check(LLoops > 0, Format('%s (%d threads, %d calls)',
        [LWorkers.Name, Length(LWorkers.Threads), LLoops]));
  end;
  GWorkers := nil;

  for LCheck in GChecks do
  begin
    Writeln(LCheck.Name);
    try
      LCheck.Proc();
    except
      on E: Exception do
        TLateFinalization.Check(False, 'unexpected ' + E.ClassName + ': ' + E.Message);
    end;
  end;
  GChecks := nil;

  Writeln;
  Writeln(Format('After the finalization: Passed: %d  Failed: %d', [GPassed, GFailed]));
  if GFailed > 0 then
    ExitCode := ExitCode + GFailed;
end;

initialization

finalization
  RunLate;

end.
