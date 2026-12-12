{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.Crypto.TaurusTLS.Common.pas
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

/// <summary>
/// OpenSSL runtime shared by the TaurusTLS crypto providers.
/// </summary>
/// <remarks>
/// Compiles as an empty stub unless IAM4D_TAURUSTLS is defined.
/// </remarks>
unit IAMClient4D.Crypto.TaurusTLS.Common;

{$I IAMClient4D.Config.inc}

{$IFDEF IAM4D_CRYPTO_TAURUSTLS}
interface

uses
  System.SysUtils,
  IAMClient4D.Exceptions;

const
  /// <summary>
  /// Minimum supported OpenSSL version (3.0.0).
  /// </summary>
  IAM4D_OPENSSL_MIN_VERSION = $30000000;

type
  /// <summary>
  /// Raised when OpenSSL cannot be loaded or is older than 3.0 (ErrorCode ecCryptoProviderUnavailable).
  /// </summary>
  EIAM4DOpenSSLException = class(EIAM4DException)
  public
    constructor Create(const AMessage: string); reintroduce;
  end;

  /// <summary>
  /// Called once the OpenSSL calls are closed and none is running. AFreeObjects True: OpenSSL still
  /// loaded, the objects are of this instance: free them. False: they are of an OpenSSL already
  /// unloaded (an unload that a call did not leave in time): drop them without calling OpenSSL
  /// </summary>
  TIAM4DOpenSSLUnloadHandler = procedure(AFreeObjects: Boolean);

  /// <summary>
  /// OpenSSL loading, version and error helpers.
  /// </summary>
  /// <remarks>
  /// <para>TaurusTLS loads libcrypto and libssl together: both must be deployed.
  /// Thread-safety: all members are thread-safe. After the class destructor (a thread that outlives
  /// the unit) an OpenSSL not loaded yet is never loaded: EnsureLoaded raises EIAM4DOpenSSLException.
  /// The first load runs inside the gate of the unit, also while it waits for another thread loading
  /// and inside LoadLibrary: a finalization at that moment (the unload of a DLL holds the loader lock
  /// that LoadLibrary waits for) waits 3 seconds for it, then leaves the lock of the unit and
  /// LibraryPath allocated.</para>
  /// <para>OpenSSL calls: the providers call OpenSSL only between EnterCalls and LeaveCalls. The calls
  /// close when TaurusTLS unloads OpenSSL (a lifecycle action, run before OPENSSL_cleanup: it waits
  /// for the calls running, at most 3 seconds) and open again when it loads OpenSSL again, also by
  /// EnsureLoaded; meanwhile every operation of the providers raises EIAM4DOpenSSLException. A call
  /// that did not end keeps them closed while it is inside; once it has left EnsureLoaded opens them.
  /// From the finalization of the unit they stay closed, and EnsureLoaded raises.</para>
  /// </remarks>
  TIAM4DOpenSSL = class sealed
  private
    class var FLock: TObject;
    class var FLoaded: Boolean;
    class var FLibraryPath: string;
    class var FUnloadHandler: TIAM4DOpenSSLUnloadHandler;
    class constructor Create;
    class destructor Destroy;
    class function DecodeVersion(AVersion: Cardinal): string; static;
    class procedure RaiseClosed; static;
  public
    /// <summary>
    /// Loads OpenSSL on first call and checks the version.
    /// </summary>
    /// <remarks>
    /// Once loaded, calls take no lock. After TaurusTLS unloaded OpenSSL it loads it again; with
    /// OpenSSL loaded and the calls closed (a call was inside at the load) it opens them once no call
    /// is inside.
    /// </remarks>
    /// <exception cref="EIAM4DOpenSSLException">Libraries not found or older than 3.0, OpenSSL calls
    /// that cannot open again, or the program ending</exception>
    class procedure EnsureLoaded; static;

    /// <summary>
    /// Starts OpenSSL calls of a provider: every EnterCalls that returns is paired with one LeaveCalls.
    /// </summary>
    /// <remarks>
    /// Between the two only OpenSSL and short locks: no wait for TaurusTLS (EnsureLoaded, Load), for
    /// the network or for user code; the unload waits for the calls inside. Nested calls are allowed.
    /// </remarks>
    /// <exception cref="EIAM4DOpenSSLException">Calls closed</exception>
    class procedure EnterCalls; static;

    /// <summary>As EnterCalls, False instead of the exception</summary>
    class function TryEnterCalls: Boolean; static;

    class procedure LeaveCalls; static;

    /// <summary>
    /// Closes the OpenSSL calls and waits for the ones running, at most 3 seconds: False if one does
    /// not end (its objects must then stay allocated). Called again, it waits again.
    /// </summary>
    class function CloseCalls: Boolean; static;

    /// <summary>
    /// Handler of the provider that keeps OpenSSL objects: run when TaurusTLS unloads OpenSSL, after
    /// CloseCalls returned True. When a call did not leave, the objects stay and the calls stay
    /// closed: the handler drops them (AFreeObjects False) before the calls open again, at a later
    /// load or, if that call was still inside at the load, at the first EnsureLoaded after it left;
    /// or at a later unload. Set once, at the initialization of the provider unit.
    /// </summary>
    class procedure SetUnloadHandler(AHandler: TIAM4DOpenSSLUnloadHandler); static;

    /// <summary>
    /// Version number in OPENSSL_VERSION_NUMBER format.
    /// </summary>
    class function VersionNumber: Cardinal; static;

    /// <summary>
    /// Version as "major.minor.patch".
    /// </summary>
    class function VersionText: string; static;

    /// <summary>
    /// Drains the calling thread's OpenSSL error queue into a message.
    /// </summary>
    class function LastErrorMessage: string; static;

    /// <summary>
    /// Folder of libcrypto/libssl. Empty: OPENSSL_LIBRARY_PATH or OS search path.
    /// </summary>
    /// <remarks>
    /// Effective only if set before OpenSSL is loaded.
    /// </remarks>
    class property LibraryPath: string read FLibraryPath write FLibraryPath;
  end;

implementation

uses
  System.SyncObjs,
  IdCTypes,
  TaurusTLSLoader,
  TaurusTLSHeaders_crypto,
  TaurusTLSHeaders_err,
  IAMClient4D.Common.UnitGate;

type
  // Lifecycle action of TaurusTLS: osaUnload runs before OPENSSL_cleanup, OpenSSL still callable,
  // under the lock of the TaurusTLS loader, in both link models
  TOpenSSLCallsAction = class
  private
    class procedure OpenCalls; static;
  public
    class procedure OnLoaderAction(AAction: TOpenSSLLoadAction);
    // Registered and removed at once by EnsureLoaded: osaLoad, under the lock of the loader, only
    // while OpenSSL is loaded; osaUnload (the removal, an unload meanwhile) does nothing
    class procedure OnReopenAction(AAction: TOpenSSLLoadAction);
  end;

var
  // Gate of FLock, open from the class constructor to the class destructor
  GGate: TIAM4DUnitGate;
  // Gate of the OpenSSL calls of the providers: open from the class constructor; closed while
  // OpenSSL is unloaded, for good from the class destructor
  GCallsGate: TIAM4DUnitGate;
  // 1 from the class destructor: the calls never open again
  GFinalized: Integer;
  // 1 after an unload that a call did not leave in time: the objects of the providers are of the
  // OpenSSL unloaded, the calls stay closed until the unload handler drops them. Written by the
  // lifecycle actions only, under the lock of the TaurusTLS loader
  GStaleObjects: Integer;

{ EIAM4DOpenSSLException }

constructor EIAM4DOpenSSLException.Create(const AMessage: string);
begin
  inherited Create(AMessage, ecCryptoProviderUnavailable);
end;

{ TOpenSSLCallsAction }

// Under the lock of the TaurusTLS loader, OpenSSL loaded, unit not finalized
class procedure TOpenSSLCallsAction.OpenCalls;
var
  LHandler: TIAM4DOpenSSLUnloadHandler;
begin
  // Objects of an OpenSSL unloaded: dropped before the calls open, once no call is inside (the
  // calls are closed, none can enter meanwhile); with one still inside the calls stay closed
  if TInterlocked.CompareExchange(GStaleObjects, 0, 0) <> 0 then
  begin
    if not GCallsGate.Close(0) then
      Exit;
    LHandler := TIAM4DOpenSSL.FUnloadHandler;
    if Assigned(LHandler) then
      LHandler(False);
    TInterlocked.Exchange(GStaleObjects, 0);
  end;
  // The calls closed by the unload open again, unless a call never left them
  if GCallsGate.Reopen and (TInterlocked.CompareExchange(GFinalized, 0, 0) <> 0) then
    // The class destructor started meanwhile: closed again
    GCallsGate.Close;
end;

class procedure TOpenSSLCallsAction.OnLoaderAction(AAction: TOpenSSLLoadAction);
var
  LHandler: TIAM4DOpenSSLUnloadHandler;
begin
  // From the class destructor on: nothing (a registration it could not remove), no second wait
  if TInterlocked.CompareExchange(GFinalized, 0, 0) <> 0 then
    Exit;
  LHandler := TIAM4DOpenSSL.FUnloadHandler;
  case AAction of
    osaLoad:
      // OpenSSL loaded again, also after the rollback of a failed load
      OpenCalls;
    osaUnload:
      // The objects of the providers are freed only once no call uses them, and only those of this
      // instance; a call that does not leave keeps them, of an OpenSSL soon unloaded
      if TIAM4DOpenSSL.CloseCalls then
      begin
        if Assigned(LHandler) then
          LHandler(TInterlocked.CompareExchange(GStaleObjects, 0, 0) = 0);
        TInterlocked.Exchange(GStaleObjects, 0);
      end
      else
        TInterlocked.Exchange(GStaleObjects, 1);
  end;
end;

class procedure TOpenSSLCallsAction.OnReopenAction(AAction: TOpenSSLLoadAction);
begin
  if (AAction = osaLoad) and (TInterlocked.CompareExchange(GFinalized, 0, 0) = 0) then
    OpenCalls;
end;

{ TIAM4DOpenSSL }

class constructor TIAM4DOpenSSL.Create;
begin
  FLock := TObject.Create;
  GCallsGate.Open;
  GGate.Open;
  Register_SSLLoaderAction(TOpenSSLCallsAction.OnLoaderAction);
end;

class destructor TIAM4DOpenSSL.Destroy;
begin
  TInterlocked.Exchange(GFinalized, 1);
  // A thread that comes later finds the gate closed; one that does not leave it keeps the lock and
  // LibraryPath (the RTL then releases only the variable)
  if GGate.Close then
  begin
    // Before TaurusTLSLoader (used by this unit): with runtime packages its finalization would run
    // the action after this unit is gone. Not with a thread left inside the gate: it may hold the
    // lock of the loader (LoadLibrary in a DLL unload); the action left then does nothing, but with
    // runtime packages its code may be gone when TaurusTLS calls it
    try
      UnRegister_SSLLoaderAction(TOpenSSLCallsAction.OnLoaderAction);
    except
      // TaurusTLS loading or unloading in another thread: the calls are closed below all the same
    end;
    FreeAndNil(FLock);
  end
  else
    TIAM4DUnitGate.Keep(FLibraryPath);
  CloseCalls;
end;

class procedure TIAM4DOpenSSL.RaiseClosed;
begin
  raise EIAM4DOpenSSLException.Create(
    'OpenSSL not available: unloaded by TaurusTLS, or the program is ending');
end;

class procedure TIAM4DOpenSSL.EnterCalls;
begin
  if not GCallsGate.Enter then
    RaiseClosed;
end;

class function TIAM4DOpenSSL.TryEnterCalls: Boolean;
begin
  Result := GCallsGate.Enter;
end;

class procedure TIAM4DOpenSSL.LeaveCalls;
begin
  GCallsGate.Leave;
end;

class function TIAM4DOpenSSL.CloseCalls: Boolean;
begin
  Result := GCallsGate.Close;
end;

class procedure TIAM4DOpenSSL.SetUnloadHandler(AHandler: TIAM4DOpenSSLUnloadHandler);
begin
  FUnloadHandler := AHandler;
end;

class function TIAM4DOpenSSL.DecodeVersion(AVersion: Cardinal): string;
begin
  // 3.x+ layout: MNN00PP0L
  Result := Format('%d.%d.%d',
    [AVersion shr 28, (AVersion shr 20) and $FF, (AVersion shr 4) and $FF]);
end;

class procedure TIAM4DOpenSSL.EnsureLoaded;
var
  LLoader: IOpenSSLLoader;
  LVersion: Cardinal;
begin
  // Double-checked: FLoaded is set once, after a barrier, and never cleared. Calls closed: OpenSSL
  // unloaded since, loaded again below
  if FLoaded then
  begin
    // Acquire: later reads see what the loading thread wrote before FLoaded
    MemoryBarrier;
    if GCallsGate.IsOpen then
      Exit;
  end;

  // Loading takes the lock inside the gate; the unit may be finalized under a thread that outlives it.
  // The wait for the lock and LoadLibrary run inside the gate (see the remarks of the class)
  if not GGate.Enter then
    raise EIAM4DOpenSSLException.Create('OpenSSL not loaded: the program is ending');
  try
    TMonitor.Enter(FLock);
  except
    GGate.Leave;
    raise;
  end;
  try
    if TInterlocked.CompareExchange(GFinalized, 0, 0) <> 0 then
      RaiseClosed;
    if FLoaded and GCallsGate.IsOpen then
      Exit;

    // nil in the static link model: libcrypto is already bound
    LLoader := GetOpenSSLLoader;
    if Assigned(LLoader) then
    begin
      if (FLibraryPath <> '') and not LLoader.IsLoaded then
        LLoader.OpenSSLPath := FLibraryPath;

      try
        if not LLoader.Load then
          raise EIAM4DOpenSSLException.Create(Format(
            'Unable to load OpenSSL libcrypto/libssl (path: "%s")', [LLoader.OpenSSLPath]));
      except
        on E: EIAM4DOpenSSLException do
          raise;
        on E: Exception do
          raise EIAM4DOpenSSLException.Create('Unable to load OpenSSL: ' + E.Message);
      end;
    end;

    // Calls still closed with OpenSSL loaded: a load found a call inside, which may have left since.
    // A repeated Load runs no lifecycle action: an action registered while OpenSSL is loaded runs
    // osaLoad at once, under the lock of the loader (serialized with load and unload); unloaded
    // meanwhile, it does not run
    if not GCallsGate.IsOpen then
      try
        Register_SSLLoaderAction(TOpenSSLCallsAction.OnReopenAction);
        UnRegister_SSLLoaderAction(TOpenSSLCallsAction.OnReopenAction);
      except
        on E: Exception do
          raise EIAM4DOpenSSLException.Create('Unable to open the OpenSSL calls: ' + E.Message);
      end;

    // An unload may come right after the load
    EnterCalls;
    try
      LVersion := Cardinal(OpenSSL_version_num());
    finally
      LeaveCalls;
    end;
    if LVersion < IAM4D_OPENSSL_MIN_VERSION then
      raise EIAM4DOpenSSLException.Create(Format(
        'OpenSSL %s is not supported: 3.0 or later required', [DecodeVersion(LVersion)]));

    // Release: the loaded state is visible to the fast path before FLoaded
    MemoryBarrier;
    FLoaded := True;
  finally
    TMonitor.Exit(FLock);
    GGate.Leave;
  end;
end;

class function TIAM4DOpenSSL.VersionNumber: Cardinal;
begin
  // Outside the calls: EnsureLoaded may wait for the loader
  EnsureLoaded;
  EnterCalls;
  try
    Result := Cardinal(OpenSSL_version_num());
  finally
    LeaveCalls;
  end;
end;

class function TIAM4DOpenSSL.VersionText: string;
begin
  Result := DecodeVersion(VersionNumber);
end;

class function TIAM4DOpenSSL.LastErrorMessage: string;
var
  LCode: TIdC_ULONG;
  LBuffer: array[0..255] of AnsiChar;
begin
  Result := '';
  // Nested in the calls of a provider; refused once they are closing
  if not TryEnterCalls then
    Exit('OpenSSL not available');
  try
    LCode := ERR_get_error();
    while LCode <> 0 do
    begin
      ERR_error_string_n(LCode, @LBuffer[0], Length(LBuffer));
      if Result <> '' then
        Result := Result + '; ';
      Result := Result + string(AnsiString(PAnsiChar(@LBuffer[0])));
      LCode := ERR_get_error();
    end;
  finally
    LeaveCalls;
  end;

  if Result = '' then
    Result := 'no OpenSSL error details';
end;

{$ELSE}
// Unit is empty when TaurusTLS is not the active provider (mutual exclusivity)
interface
implementation
{$ENDIF}

end.
