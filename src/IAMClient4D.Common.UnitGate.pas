{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.Common.UnitGate.pas
  Project    : IAMClient4D
  Author     : Claudio Piffer
  Copyright  : Copyright (c) 2018-2026 Claudio Piffer
  License    : Apache License, Version 2.0, January 2004
  Source URL : https://github.com/claudio-piffer/IAMClient4D

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
  ---------------------------------------------------------------------------
}

unit IAMClient4D.Common.UnitGate;

interface

type
  /// <summary>
  /// Gate of the global objects of a unit: a thread uses them only between a successful Enter and
  /// Leave; the finalization closes the gate and waits for the threads inside before freeing them.
  /// </summary>
  /// <remarks>
  /// <para>A global variable of this type starts closed (zeroed static memory): the initialization
  /// opens it. Static memory stays valid for a thread that outlives the unit, such as a pool task
  /// still running when the program ends.</para>
  /// <para>Inside the gate no user code runs and nothing waits for the network or for another
  /// thread: Close waits for the threads inside. References that may free objects are released
  /// after Leave. Enter may be nested, but a nested Enter fails once Close has started.</para>
  /// <para>Uses only the RTL: any unit may use it.</para>
  /// </remarks>
  TIAM4DUnitGate = record
  private const
    OPEN_FLAG = Integer($40000000);
  private
    // OPEN_FLAG while open, plus the threads inside (low bits)
    FState: Integer;
  public
    const
      // Default longest wait of Close for the threads inside
      DEFAULT_DRAIN_WAIT_MS = 3000;

    /// <summary>Opens the gate: called by the initialization, with no thread inside</summary>
    procedure Open;

    /// <summary>
    /// False when the gate is not open (before the initialization, from the finalization on): the
    /// caller takes its path without the globals. Every True is paired with one Leave
    /// </summary>
    function Enter: Boolean;

    procedure Leave;

    /// <summary>
    /// Closes the gate and waits for the threads inside, at most AMaxWaitMs. False if one of them does
    /// not leave (e.g. ended by the system inside the gate at the exit of the host of a DLL): the
    /// globals must then be left allocated.
    /// </summary>
    /// <remarks>
    /// The RTL finalizes the managed globals of the unit (interfaces, strings, anonymous methods,
    /// records holding them) after its finalization whatever Close returned, under a thread that may
    /// still be inside: on False pass each of them to Keep.
    /// </remarks>
    function Close(AMaxWaitMs: Cardinal = DEFAULT_DRAIN_WAIT_MS): Boolean;

    /// <summary>
    /// Takes one reference to AValue that is never released, so the RTL finalization of a managed
    /// global frees nothing a thread still inside the gate may use (it reads the value or nil). A
    /// leak on purpose, for the finalization after a Close that returned False.
    /// </summary>
    class procedure Keep<T>(const AValue: T); static;

    /// <summary>
    /// Opens again a gate closed with no thread inside, atomically: False when it is open or a thread
    /// is still inside (one that did not leave at Close keeps it closed).
    /// </summary>
    function Reopen: Boolean;

    /// <summary>True while open (diagnostics: the answer may change at once)</summary>
    function IsOpen: Boolean;
{$IFDEF IAM4D_TEST_HOOKS}
  public
    // Test hooks (IAM4D_TEST_HOOKS only): every Close returns False at once, as with a thread that
    // does not leave; KeptCount counts the calls of Keep
    class var TestCloseFails: Boolean;
    class var KeptCount: Integer;
{$ENDIF}
  end;

implementation

uses
  System.SyncObjs,
  System.Classes,
  System.Diagnostics;

{ TIAM4DUnitGate }

procedure TIAM4DUnitGate.Open;
begin
  TInterlocked.Exchange(FState, OPEN_FLAG);
end;

function TIAM4DUnitGate.Enter: Boolean;
var
  LValue: Integer;
begin
  repeat
    LValue := TInterlocked.CompareExchange(FState, 0, 0);
    if LValue and OPEN_FLAG = 0 then
      Exit(False);
  until TInterlocked.CompareExchange(FState, LValue + 1, LValue) = LValue;
  Result := True;
end;

procedure TIAM4DUnitGate.Leave;
begin
  TInterlocked.Decrement(FState);
end;

function TIAM4DUnitGate.Close(AMaxWaitMs: Cardinal): Boolean;
var
  LValue: Integer;
  LStopwatch: TStopwatch;
begin
  // Clears the flag once, whatever the threads inside do meanwhile
  repeat
    LValue := TInterlocked.CompareExchange(FState, 0, 0);
    if LValue and OPEN_FLAG = 0 then
      Break;
  until TInterlocked.CompareExchange(FState, LValue and not OPEN_FLAG, LValue) = LValue;

{$IFDEF IAM4D_TEST_HOOKS}
  if TestCloseFails then
    Exit(False);
{$ENDIF}
  LStopwatch := TStopwatch.StartNew;
  while TInterlocked.CompareExchange(FState, 0, 0) <> 0 do
  begin
    if LStopwatch.ElapsedMilliseconds >= AMaxWaitMs then
      Exit(False);
    TThread.Sleep(1);
  end;
  Result := True;
end;

class procedure TIAM4DUnitGate.Keep<T>(const AValue: T);
var
  LHolder: ^T;
begin
  // Never disposed: its reference lasts until the process ends
  New(LHolder);
  LHolder^ := AValue;
{$IFDEF IAM4D_TEST_HOOKS}
  TInterlocked.Increment(KeptCount);
{$ENDIF}
end;

function TIAM4DUnitGate.Reopen: Boolean;
begin
  Result := TInterlocked.CompareExchange(FState, OPEN_FLAG, 0) = 0;
end;

function TIAM4DUnitGate.IsOpen: Boolean;
begin
  Result := TInterlocked.CompareExchange(FState, 0, 0) and OPEN_FLAG <> 0;
end;

end.
