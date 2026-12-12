unit AllocFailureU;

// Makes the memory manager refuse allocations of one thread: reaches the paths of the units under
// test where an object or a thread cannot be created (EOutOfMemory). Only the RTL. Installed by its
// initialization over the memory manager in use, which serves every allocation; restored by its
// finalization.

interface

type
  TAllocFailure = class
  public
    /// <summary>
    ///   The next ACount GetMem/AllocMem of the calling thread of ASize bytes (any size if 0) return
    ///   nil, so the RTL raises EOutOfMemory. Disarmed by itself after ACount refusals
    /// </summary>
    class procedure Arm(ASize: NativeInt = 0; ACount: Integer = 1); static;

    /// <summary>Ends Arm on the calling thread; returns the allocations it refused</summary>
    class function Disarm: Integer; static;
  end;

implementation

uses
  System.SyncObjs;

var
  GOriginal: TMemoryManagerEx;
  // Threads with refusals left: the others skip the threadvar
  GArmed: Integer;

threadvar
  TFailSize: NativeInt;
  TFailLeft: Integer;
  TFailRefused: Integer;

function Refuse(ASize: NativeInt): Boolean;
begin
  Result := (TFailLeft > 0) and ((TFailSize = 0) or (TFailSize = ASize));
  if Result then
  begin
    Inc(TFailRefused);
    Dec(TFailLeft);
    if TFailLeft = 0 then
      TInterlocked.Decrement(GArmed);
  end;
end;

function TestGetMem(Size: NativeInt): Pointer;
begin
  if (GArmed > 0) and Refuse(Size) then
    Exit(nil);
  Result := GOriginal.GetMem(Size);
end;

function TestAllocMem(Size: NativeInt): Pointer;
begin
  if (GArmed > 0) and Refuse(Size) then
    Exit(nil);
  Result := GOriginal.AllocMem(Size);
end;

class procedure TAllocFailure.Arm(ASize: NativeInt; ACount: Integer);
begin
  Disarm;
  TFailRefused := 0;
  if ACount <= 0 then
    Exit;
  TFailSize := ASize;
  TFailLeft := ACount;
  TInterlocked.Increment(GArmed);
end;

class function TAllocFailure.Disarm: Integer;
begin
  if TFailLeft > 0 then
  begin
    TFailLeft := 0;
    TInterlocked.Decrement(GArmed);
  end;
  Result := TFailRefused;
end;

procedure Install;
var
  LTest: TMemoryManagerEx;
begin
  GetMemoryManager(GOriginal);
  LTest := GOriginal;
  LTest.GetMem := TestGetMem;
  LTest.AllocMem := TestAllocMem;
  SetMemoryManager(LTest);
end;

initialization
  Install;

finalization
  SetMemoryManager(GOriginal);

end.
