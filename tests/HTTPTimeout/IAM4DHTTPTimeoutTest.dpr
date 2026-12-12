program IAM4DHTTPTimeoutTest;

{ Runtime test of the HTTP timeouts of IAMClient4D.

  A slow HTTP server (Indy TIdTCPServer on 127.0.0.1, free port) delays the response headers,
  trickles or stalls the body, or does not read the request body, as the first path segment says.
  Every request of the library must end within the ResponseTimeout of its configuration with
  EIAM4DNetworkTimeoutException, without being retried; responses within the time stay as before.

  Usage : IAM4DHTTPTimeoutTest
          IAM4D_TEST_LEAK=1 leaks one object on purpose (the leak report must appear on stderr).
          Builds for Win32, Win64 and Linux64.
  Exit  : number of failed checks (0 = all passed, 98 = a test hung, 99 = startup error). }

{$APPTYPE CONSOLE}

uses
  {$IFDEF MSWINDOWS}
  Winapi.Windows,
  {$ELSE}
  Posix.Unistd,
  {$ENDIF}
  System.SysUtils,
  System.StrUtils,
  System.Classes,
  System.SyncObjs,
  System.JSON,
  System.Diagnostics,
  System.Generics.Collections,
  System.Net.URLClient,
  System.Net.HttpClient,
  IdContext,
  IdIOHandler,
  IdTCPServer,
  IdGlobal,
  Async.Core,
  IAMClient4D.Core,
  IAMClient4D.Common.Security,
  IAMClient4D.Exceptions,
  IAMClient4D.Config.Builder,
  IAMClient4D.Keycloak,
  IAMClient4D.Keycloak.Setup,
  IAMClient4D.Keycloak.HTTP,
  IAMClient4D.UserInfo,
  IAMClient4D.AuthorizedHTTP,
  IAMClient4D.Admin.Keycloak.Base,
  IAMClient4D.UserManagement.Core,
  IAMClient4D.UserManagement.Helpers,
  IAMClient4D.UserManagement.Keycloak,
  IAMClient4D.UserManagement.Keycloak.Async,
  IAMClient4D.IdentityProvider.Core,
  IAMClient4D.IdentityProvider.Keycloak,
  IAMClient4D.Security.Core,
  IAMClient4D.Security.JWT.JWKS;

const
  REALM = 'test';
  CLIENT_ID = 'iam4d-timeout';
  CLIENT_SECRET = 'secret';
  // Timeout of the library under test and delays of the slow server: wide margins, the machine may be busy
  TIMEOUT_MS = 1000;
  SLOW_MODE = 'hdr6000';
  // A request cut at TIMEOUT_MS must end within this time
  LIMIT_MS = 2500;
  // Trailing bytes of a trickled body, one per interval of the mode (drip200: 30 x 200 ms = 6 s)
  DRIP_BYTES = 30;
  // A test running longer is reported as hung (exit code 98)
  TEST_DEADLINE_MS = 90000;
  // Retry-After of the mode status<code>rad: an HTTP date instead of seconds
  RETRY_AFTER_DATE = 'Wed, 21 Oct 2099 07:28:00 GMT';

type
  TRecordedRequest = record
    Method: string;
    Path: string;
    ContentType: string;
    Body: string;
  end;

  /// <summary>
  /// HTTP server whose first path segment chooses the timing: ok, hdr&lt;ms&gt; (headers after ms),
  /// drip&lt;ms&gt; (the last DRIP_BYTES bytes of the body one every ms), stall&lt;ms&gt; (body ms after
  /// the headers), noread&lt;ms&gt; (request body not read, answer after ms), dyn (the mode in DynamicMode),
  /// status&lt;code&gt;[ra&lt;seconds&gt;|rad] (that status, with Retry-After in seconds or as a date),
  /// big&lt;bytes&gt;[s&lt;code&gt;] (a body of that size, with that status), pad&lt;bytes&gt; (the body
  /// of the path padded with spaces to that size), drop (connection closed without an answer).
  /// </summary>
  TSlowServer = class
  private
    FServer: TIdTCPServer;
    FLock: TCriticalSection;
    FStop: TEvent;
    FPort: Word;
    FRequests: TList<TRecordedRequest>;
    FDynamicMode: string;
    FTokenExpiresIn: Integer;
    FTokenSeq: Integer;
    procedure DoExecute(AContext: TIdContext);
    procedure Serve(AIO: TIdIOHandler);
    function Pause(AMs: Integer): Boolean;
    function ResponseBody(const AMethod, AMode, APath: string; out AStatus: Integer;
      out AExtraHeaders: string): string;
    procedure SetDynamicMode(const AValue: string);
    procedure SetTokenExpiresIn(AValue: Integer);
  public
    constructor Create;
    destructor Destroy; override;
    procedure Reset;
    function URL(const AMode: string; const APath: string = ''): string;
    /// <summary>Requests received whose path contains APathPart</summary>
    function RequestCount(const APathPart: string): Integer;
    /// <summary>Bodies of the requests received whose path contains APathPart, in order</summary>
    function RequestBodies(const APathPart: string): TArray<string>;
    function LastRequest: TRecordedRequest;
    property DynamicMode: string write SetDynamicMode;
    property TokenExpiresIn: Integer write SetTokenExpiresIn;
  end;

  /// <summary>How a measured call ended.</summary>
  TOutcome = record
    ElapsedMs: Int64;
    ErrorClass: string;
    ErrorMessage: string;
    ErrorCode: TIAM4DErrorCode;
    TimeoutMs: Integer;
    Endpoint: string;
    // EIAM4DJWKSUnavailableException
    RetryAfterSeconds: Integer;
    // EIAM4DResponseTooLargeException
    MaxBytes: Int64;
    function Describe: string;
  end;

var
  GPassed: Integer = 0;
  GFailed: Integer = 0;
  GServer: TSlowServer;
  GLeak: TObject;
  // Watchdog: tick count by which the running test must end (0: none)
  GDeadline: UInt64 = 0;
  GCurrentTest: string;
  GWatchdog: TThread;
  GWatchdogStop: TEvent;

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

procedure Check(const AName: string; ACondition: Boolean; const ADetail: string = '');
begin
  if ACondition then
  begin
    Inc(GPassed);
    Writeln('  PASS  ', AName);
  end
  else
  begin
    Inc(GFailed);
    if ADetail = '' then
      Writeln('  FAIL  ', AName)
    else
      Writeln('  FAIL  ', AName, ' (', ADetail, ')');
  end;
  // A hang shows the last check even when the output is redirected
  Flush(Output);
end;

procedure CheckEquals(const AName, AExpected, AActual: string);
begin
  Check(AName, AExpected = AActual, Format('expected "%s", got "%s"', [AExpected, AActual]));
end;

function TOutcome.Describe: string;
begin
  if ErrorClass = '' then
    Result := Format('no error after %d ms', [ElapsedMs])
  else
    Result := Format('%s after %d ms: %s', [ErrorClass, ElapsedMs, ErrorMessage]);
end;

function Measure(const AProc: TProc): TOutcome;
var
  LWatch: TStopwatch;
begin
  Result := Default(TOutcome);
  LWatch := TStopwatch.StartNew;
  try
    AProc();
  except
    on E: Exception do
    begin
      Result.ErrorClass := E.ClassName;
      Result.ErrorMessage := E.Message.Replace(#13, ' ').Replace(#10, ' ');
      if E is EIAM4DException then
        Result.ErrorCode := EIAM4DException(E).ErrorCode;
      if E is EIAM4DNetworkTimeoutException then
      begin
        Result.TimeoutMs := EIAM4DNetworkTimeoutException(E).TimeoutMs;
        Result.Endpoint := EIAM4DNetworkTimeoutException(E).Endpoint;
      end;
      if E is EIAM4DJWKSUnavailableException then
        Result.RetryAfterSeconds := EIAM4DJWKSUnavailableException(E).RetryAfterSeconds;
      if E is EIAM4DResponseTooLargeException then
      begin
        Result.Endpoint := EIAM4DResponseTooLargeException(E).Endpoint;
        Result.MaxBytes := EIAM4DResponseTooLargeException(E).MaxBytes;
      end;
    end;
  end;
  Result.ElapsedMs := LWatch.ElapsedMilliseconds;
end;

function PathOf(const AURL: string): string;
begin
  // http://127.0.0.1:port/... -> /...
  Result := AURL.Substring(AURL.IndexOf('/', Length('http://')));
end;

procedure CheckInTime(const AName: string; const AOutcome: TOutcome);
begin
  Check(Format('%s: ends within %d ms (%d ms)', [AName, LIMIT_MS, AOutcome.ElapsedMs]),
    AOutcome.ElapsedMs <= LIMIT_MS, AOutcome.Describe);
end;

procedure CheckSentOnce(const AName, AURL: string);
var
  LCount: Integer;
begin
  LCount := GServer.RequestCount(PathOf(AURL));
  Check(AName + ': not retried', LCount = 1, Format('%d requests', [LCount]));
end;

/// <summary>AURL without query and fragment, as EIAM4DNetworkTimeoutException reports it</summary>
function WithoutQuery(const AURL: string): string;
begin
  Result := AURL;
  if Result.IndexOfAny(['?', '#']) >= 0 then
    Result := Result.Substring(0, Result.IndexOfAny(['?', '#']));
end;

/// <summary>AOutcome is the deadline of a request to AURL: timeout exception, in time, sent once.</summary>
procedure CheckTimedOut(const AName, AURL: string; const AOutcome: TOutcome);
begin
  Check(AName + ': EIAM4DNetworkTimeoutException', AOutcome.ErrorClass = 'EIAM4DNetworkTimeoutException',
    AOutcome.Describe);
  CheckInTime(AName, AOutcome);
  if AOutcome.ErrorClass = 'EIAM4DNetworkTimeoutException' then
    Check(AName + ': TimeoutMs, Endpoint and ErrorCode',
      // Endpoint without the query: it may carry values that do not belong in a log
      (AOutcome.TimeoutMs = TIMEOUT_MS) and (AOutcome.Endpoint = WithoutQuery(AURL)) and
      (AOutcome.ErrorCode = ecNetworkTimeout) and not AOutcome.Endpoint.Contains('?'),
      Format('%d, %s, %d', [AOutcome.TimeoutMs, AOutcome.Endpoint, Ord(AOutcome.ErrorCode)]));
  CheckSentOnce(AName, AURL);
end;

/// <summary>The JWKS provider reports the timeout of a request to AURL as keys unavailable.</summary>
procedure CheckJWKSUnavailable(const AName, AURL: string; const AOutcome: TOutcome);
begin
  Check(AName + ': EIAM4DJWKSUnavailableException', AOutcome.ErrorClass = 'EIAM4DJWKSUnavailableException',
    AOutcome.Describe);
  CheckInTime(AName, AOutcome);
  Check(AName + ': caused by the timeout',
    AOutcome.ErrorMessage.Contains(Format('Network timeout after %d ms calling %s', [TIMEOUT_MS, AURL])),
    AOutcome.ErrorMessage);
  // A timeout is not asked again before the refresh interval (30 s), not after the 1 s backoff
  Check(AName + ': RetryAfterSeconds of the refresh interval', AOutcome.RetryAfterSeconds = 30,
    IntToStr(AOutcome.RetryAfterSeconds));
  CheckSentOnce(AName, AURL);
end;

procedure CheckNoError(const AName: string; const AOutcome: TOutcome);
begin
  Check(AName, AOutcome.ErrorClass = '', AOutcome.Describe);
end;

/// <summary>AOutcome is a connection to 127.0.0.1 that failed: the library exception, not THTTPClient's.</summary>
procedure CheckUnreachable(const AName: string; const AOutcome: TOutcome);
begin
  Check(AName + ': EIAM4DNetworkUnreachableException', AOutcome.ErrorClass = 'EIAM4DNetworkUnreachableException',
    AOutcome.Describe);
  Check(AName + ': ecNetworkUnreachable, host in the message',
    (AOutcome.ErrorCode = ecNetworkUnreachable) and AOutcome.ErrorMessage.Contains('127.0.0.1'), AOutcome.Describe);
end;

/// <summary>Checks the timeouts of AClient, then frees it.</summary>
procedure CheckClientTimeouts(const AName: string; AClient: THTTPClient; AConnectionMs, AResponseMs: Integer);
begin
  try
    Check(Format('%s: ConnectionTimeout %d', [AName, AConnectionMs]), AClient.ConnectionTimeout = AConnectionMs,
      IntToStr(AClient.ConnectionTimeout));
    Check(Format('%s: ResponseTimeout %d', [AName, AResponseMs]), AClient.ResponseTimeout = AResponseMs,
      IntToStr(AClient.ResponseTimeout));
    Check(Format('%s: SendTimeout %d', [AName, AResponseMs]), AClient.SendTimeout = AResponseMs,
      IntToStr(AClient.SendTimeout));
  finally
    AClient.Free;
  end;
end;

// ---------------------------------------------------------------------------
// TSlowServer
// ---------------------------------------------------------------------------

constructor TSlowServer.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FStop := TEvent.Create(nil, True, False, '');
  FRequests := TList<TRecordedRequest>.Create;
  FDynamicMode := 'ok';
  FTokenExpiresIn := 300;
  FServer := TIdTCPServer.Create(nil);
  with FServer.Bindings.Add do
  begin
    IP := '127.0.0.1';
    // Free port chosen by the system
    Port := 0;
  end;
  FServer.OnExecute := DoExecute;
  FServer.Active := True;
  FPort := FServer.Bindings[0].Port;
end;

destructor TSlowServer.Destroy;
begin
  // Wakes the connections still waiting: they end without answering
  FStop.SetEvent;
  if Assigned(FServer) then
    FServer.Active := False;
  FServer.Free;
  FRequests.Free;
  FStop.Free;
  FLock.Free;
  inherited;
end;

procedure TSlowServer.Reset;
begin
  FLock.Acquire;
  try
    FRequests.Clear;
    FDynamicMode := 'ok';
    FTokenExpiresIn := 300;
  finally
    FLock.Release;
  end;
end;

procedure TSlowServer.SetDynamicMode(const AValue: string);
begin
  FLock.Acquire;
  try
    FDynamicMode := AValue;
  finally
    FLock.Release;
  end;
end;

procedure TSlowServer.SetTokenExpiresIn(AValue: Integer);
begin
  FLock.Acquire;
  try
    FTokenExpiresIn := AValue;
  finally
    FLock.Release;
  end;
end;

function TSlowServer.URL(const AMode, APath: string): string;
begin
  Result := Format('http://127.0.0.1:%d/%s%s', [FPort, AMode, APath]);
end;

function TSlowServer.RequestCount(const APathPart: string): Integer;
var
  LRequest: TRecordedRequest;
begin
  Result := 0;
  FLock.Acquire;
  try
    for LRequest in FRequests do
      if LRequest.Path.Contains(APathPart) then
        Inc(Result);
  finally
    FLock.Release;
  end;
end;

function TSlowServer.RequestBodies(const APathPart: string): TArray<string>;
var
  LRequest: TRecordedRequest;
begin
  Result := nil;
  FLock.Acquire;
  try
    for LRequest in FRequests do
      if LRequest.Path.Contains(APathPart) then
        Result := Result + [LRequest.Body];
  finally
    FLock.Release;
  end;
end;

function TSlowServer.LastRequest: TRecordedRequest;
begin
  FLock.Acquire;
  try
    if FRequests.Count = 0 then
      Result := Default(TRecordedRequest)
    else
      Result := FRequests.Last;
  finally
    FLock.Release;
  end;
end;

function TSlowServer.Pause(AMs: Integer): Boolean;
begin
  // False: the server is stopping
  Result := FStop.WaitFor(AMs) = wrTimeout;
end;

function TSlowServer.ResponseBody(const AMethod, AMode, APath: string; out AStatus: Integer;
  out AExtraHeaders: string): string;
const
  DISCOVERY = '/.well-known/openid-configuration';
var
  LRealmPath, LPath: string;
begin
  AStatus := 200;
  AExtraHeaders := '';
  // Without the query
  LPath := APath;
  if LPath.Contains('?') then
    LPath := LPath.Substring(0, LPath.IndexOf('?'));
  if SameText(AMethod, 'GET') and LPath.Contains('/admin/realms/') and
    (LPath.EndsWith('/users/user-2') or (LPath.EndsWith('/users') and APath.Contains('username=anna'))) then
  begin
    // Required actions not in TIAM4DRequiredAction (Keycloak 24+ VERIFY_PROFILE, a custom one)
    Result := '{"id":"user-2","username":"anna","enabled":true,' +
      '"requiredActions":["UPDATE_PASSWORD","VERIFY_PROFILE","custom-action"]}';
    if LPath.EndsWith('/users') then
      Result := '[' + Result + ']';
  end
  else if SameText(AMethod, 'GET') and LPath.Contains('/admin/realms/') and LPath.EndsWith('/users') then
    Result := '[{"id":"user-1","username":"mario","enabled":true}]'
  else if SameText(AMethod, 'GET') and LPath.EndsWith('/identity-provider/instances') then
    Result := '[]'
  else if SameText(AMethod, 'POST') and LPath.EndsWith('/identity-provider/instances') then
  begin
    AStatus := 201;
    Result := '';
  end
  else if APath.EndsWith(DISCOVERY) then
  begin
    LRealmPath := APath.Substring(0, APath.Length - Length(DISCOVERY));
    Result := Format(
      '{"issuer":"%s","authorization_endpoint":"%s","token_endpoint":"%s","userinfo_endpoint":"%s",' +
      '"end_session_endpoint":"%s","jwks_uri":"%s"}',
      [URL(AMode, LRealmPath), URL('ok', LRealmPath + '/auth'), URL('dyn', LRealmPath + '/token'),
       URL('ok', LRealmPath + '/userinfo'), URL('ok', LRealmPath + '/logout'), URL('ok', LRealmPath + '/jwks')]);
  end
  else if APath.EndsWith('/token') then
  begin
    FLock.Acquire;
    try
      Inc(FTokenSeq);
      Result := Format('{"access_token":"at-%d","token_type":"Bearer","expires_in":%d}',
        [FTokenSeq, FTokenExpiresIn]);
    finally
      FLock.Release;
    end;
  end
  else if APath.EndsWith('/userinfo') then
    Result := '{"sub":"user-1"}'
  else if APath.EndsWith('/jwks') then
    Result := '{"keys":[]}'
  // One key, never verified here: cached by the JWKS provider, which keeps only usable keys.
  // n = 2048 bits all set (256 bytes of $FF): passes the structural check, not a real key
  else if APath.EndsWith('/jwks-kid-1') then
    Result := '{"keys":[{"kty":"RSA","kid":"kid-1","n":"' + StringOfChar('_', 340) + '_w","e":"AQAB"}]}'
  else if SameText(AMethod, 'POST') and APath.Contains('/admin/realms/') and APath.EndsWith('/users') then
  begin
    AStatus := 201;
    AExtraHeaders := 'Location: ' + URL(AMode, APath + '/new-user-id') + #13#10;
    Result := '';
  end
  else
    Result := '{"ok":true}';
end;

procedure TSlowServer.Serve(AIO: TIdIOHandler);
var
  LLine, LMethod, LPath, LMode, LRest, LContentType, LBody, LExtraHeaders, LHead, LTail: string;
  LSpec, LRetryAfter: string;
  LParts: TArray<string>;
  LLength, LStatus, LSlash, I: Integer;
  LRecorded: TRecordedRequest;
begin
  LParts := AIO.ReadLn.Split([' ']);
  if Length(LParts) < 2 then
    Exit;
  LMethod := LParts[0];
  LPath := LParts[1];
  LLength := 0;
  LContentType := '';
  repeat
    LLine := AIO.ReadLn;
    if LLine.StartsWith('Content-Length:', True) then
      LLength := StrToIntDef(LLine.Substring(Length('Content-Length:')).Trim, 0)
    else if LLine.StartsWith('Content-Type:', True) then
      LContentType := LLine.Substring(Length('Content-Type:')).Trim;
  until LLine = '';

  // /<mode><rest>
  LSlash := LPath.IndexOf('/', 1);
  if LSlash < 0 then
    LSlash := LPath.Length;
  LMode := LPath.Substring(1, LSlash - 1);
  LRest := LPath.Substring(LSlash);
  if LMode = 'dyn' then
  begin
    FLock.Acquire;
    try
      LMode := FDynamicMode;
    finally
      FLock.Release;
    end;
  end;

  LBody := '';
  if (LLength > 0) and not LMode.StartsWith('noread') then
    LBody := AIO.ReadString(LLength, IndyTextEncoding_UTF8);

  LRecorded.Method := LMethod;
  LRecorded.Path := LPath;
  LRecorded.ContentType := LContentType;
  LRecorded.Body := LBody.Substring(0, 4096);
  FLock.Acquire;
  try
    FRequests.Add(LRecorded);
  finally
    FLock.Release;
  end;

  // drop: the connection is closed without an answer
  if LMode = 'drop' then
    Exit;

  LBody := ResponseBody(LMethod, LMode, LRest, LStatus, LExtraHeaders);
  // status<code>: that HTTP status, at once; status<code>ra<value>: with Retry-After (d: an HTTP date)
  if LMode.StartsWith('status') then
  begin
    LSpec := LMode.Substring(6);
    if LSpec.Contains('ra') then
    begin
      LRetryAfter := LSpec.Substring(LSpec.IndexOf('ra') + 2);
      LSpec := LSpec.Substring(0, LSpec.IndexOf('ra'));
      if LRetryAfter = 'd' then
        LRetryAfter := RETRY_AFTER_DATE;
      LExtraHeaders := LExtraHeaders + 'Retry-After: ' + LRetryAfter + #13#10;
    end;
    LStatus := StrToInt(LSpec);
  end;
  // big<bytes>[s<status>]: a body of that size (JSON and trailing spaces), with that status
  if LMode.StartsWith('big') then
  begin
    LSpec := LMode.Substring(3);
    if LSpec.Contains('s') then
    begin
      LStatus := StrToInt(LSpec.Substring(LSpec.IndexOf('s') + 1));
      LSpec := LSpec.Substring(0, LSpec.IndexOf('s'));
    end;
    LBody := '{"ok":true}';
    LBody := LBody + StringOfChar(' ', StrToInt(LSpec) - LBody.Length);
  end;
  // pad<bytes>: the body of the path with trailing spaces (still valid JSON) up to that size
  if LMode.StartsWith('pad') then
    LBody := LBody + StringOfChar(' ', StrToInt(LMode.Substring(3)) - TEncoding.UTF8.GetByteCount(LBody));
  // Trailing JSON whitespace: the trickled body stays valid
  if LMode.StartsWith('drip') then
    LBody := LBody + StringOfChar(' ', DRIP_BYTES);
  LHead := Format('HTTP/1.1 %d %s'#13#10'Content-Type: application/json'#13#10'Content-Length: %d'#13#10 +
    'Connection: close'#13#10'%s'#13#10,
    [LStatus, IfThen(LStatus = 201, 'Created', 'OK'), TEncoding.UTF8.GetByteCount(LBody), LExtraHeaders]);

  if LMode.StartsWith('hdr') then
  begin
    if Pause(StrToInt(LMode.Substring(3))) then
      AIO.Write(LHead + LBody, IndyTextEncoding_UTF8);
  end
  else if LMode.StartsWith('noread') then
  begin
    if Pause(StrToInt(LMode.Substring(6))) then
      AIO.Write(LHead + LBody, IndyTextEncoding_UTF8);
  end
  else if LMode.StartsWith('stall') then
  begin
    AIO.Write(LHead, IndyTextEncoding_UTF8);
    if Pause(StrToInt(LMode.Substring(5))) then
      AIO.Write(LBody, IndyTextEncoding_UTF8);
  end
  else if LMode.StartsWith('drip') then
  begin
    LTail := LBody.Substring(LBody.Length - DRIP_BYTES);
    AIO.Write(LHead + LBody.Substring(0, LBody.Length - DRIP_BYTES), IndyTextEncoding_UTF8);
    for I := 0 to LTail.Length - 1 do
    begin
      if not Pause(StrToInt(LMode.Substring(4))) then
        Exit;
      AIO.Write(LTail.Substring(I, 1), IndyTextEncoding_UTF8);
    end;
  end
  else
    AIO.Write(LHead + LBody, IndyTextEncoding_UTF8);
end;

procedure TSlowServer.DoExecute(AContext: TIdContext);
begin
  try
    Serve(AContext.Connection.IOHandler);
  except
    // The client gave up (timeout): its connection is closed
  end;
  AContext.Connection.Disconnect;
end;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function HTTPConfig(AResponseMs: Integer = TIMEOUT_MS): TIAM4DHTTPClientConfig;
begin
  Result := TIAM4DHTTPClientConfig.Create(TIMEOUT_MS, AResponseMs, svmStrict);
end;

function ClientCredentialsConfig(const ABaseURL: string; AResponseMs: Integer): TIAM4DClientConfig;
begin
  Result := TIAM4DClientConfigBuilder.New
    .ForClientCredentials(ABaseURL, REALM, CLIENT_ID, CLIENT_SECRET)
    .WithConnectionTimeout(TIMEOUT_MS)
    .WithResponseTimeout(AResponseMs)
    .Config;
end;

function BuildClientCredentials(const ABaseURL: string; AResponseMs: Integer;
  ATokenExpiryBufferSeconds: Integer = 120): IIAM4DClient;
begin
  Result := TIAM4DClientConfigBuilder.New
    .ForClientCredentials(ABaseURL, REALM, CLIENT_ID, CLIENT_SECRET)
    .WithTokenExpiryBuffer(ATokenExpiryBufferSeconds)
    .WithConnectionTimeout(TIMEOUT_MS)
    .WithResponseTimeout(AResponseMs)
    .Build;
end;

function TokenURL: string;
begin
  // token_endpoint of the discovery document: timing chosen by DynamicMode
  Result := GServer.URL('dyn', '/realms/' + REALM + '/token');
end;

function DiscoveryURL(const AMode: string): string;
begin
  Result := GServer.URL(AMode, '/realms/' + REALM + '/.well-known/openid-configuration');
end;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

procedure TestClientConfiguration;
var
  LProvider: IKeycloakAuthProvider;
begin
  CheckClientTimeouts('factory, HTTP configuration',
    TIAM4DHTTPClientFactory.CreateHTTPClient(TIAM4DHTTPClientConfig.Create(1234, 5678)), 1234, 5678);
  CheckClientTimeouts('factory, client configuration',
    TIAM4DHTTPClientFactory.CreateHTTPClient(TIAM4DClientConfigBuilder.New
      .ForClientCredentials('http://127.0.0.1:1', REALM, CLIENT_ID, CLIENT_SECRET)
      .WithConnectionTimeout(2345)
      .WithResponseTimeout(6789)
      .Config), 2345, 6789);
  CheckClientTimeouts('factory, default configuration', TIAM4DHTTPClientFactory.CreateHTTPClient, 30000, 60000);
  LProvider := TTokenBasedAuthProvider.Create('token', TIAM4DHTTPClientConfig.Create(1234, 5678));
  CheckClientTimeouts('Admin API, static token', LProvider.CreateHTTPClient, 1234, 5678);
  LProvider := TTokenBasedAuthProvider.Create('token');
  CheckClientTimeouts('Admin API, static token, default configuration', LProvider.CreateHTTPClient, 30000, 60000);
end;

procedure TestBuilderTimeouts;
var
  LBuilder: IIAM4DClientConfigBuilder;
  LClient: IIAM4DClient;
  LProvider: IKeycloakAuthProvider;
begin
  GServer.Reset;
  LBuilder := TIAM4DClientConfigBuilder.New
    .ForClientCredentials(GServer.URL('ok'), REALM, CLIENT_ID, CLIENT_SECRET)
    .WithTokenExpiryBuffer(7)
    .WithConnectionTimeout(1234)
    .WithResponseTimeout(5678)
    .WithScopes(['scope-a'])
    .WithStrictSSL;
  Check('WithConnectionTimeout, WithResponseTimeout: configuration 1234/5678',
    (LBuilder.Config.ConnectionTimeout = 1234) and (LBuilder.Config.ResponseTimeout = 5678),
    Format('%d/%d', [LBuilder.Config.ConnectionTimeout, LBuilder.Config.ResponseTimeout]));
  Check('Client Credentials: the timeouts, WithScopes and WithStrictSSL keep the token expiry buffer',
    LBuilder.Config.TokenExpiryBufferSeconds = 7, IntToStr(LBuilder.Config.TokenExpiryBufferSeconds));
  LClient := LBuilder.Build;
  CheckClientTimeouts('Client Credentials client', LClient.CreateHTTPClient, 1234, 5678);
  LProvider := TClientBasedAuthProvider.Create(LClient);
  CheckClientTimeouts('Admin API through the client', LProvider.CreateHTTPClient, 1234, 5678);
  LProvider := nil;

  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GServer.URL('ok'), REALM, CLIENT_ID)
    .WithResponseTimeout(5678)
    .WithConnectionTimeout(1234)
    .Build;
  CheckClientTimeouts('Authorization Code client', LClient.CreateHTTPClient, 1234, 5678);
end;

// Each timeout method sets its value only; a value of 0 or less is refused and changes nothing.
// WithTimeouts (deprecated) still works and checks both values before setting either
procedure TestBuilderTimeoutMethods;
const
  REFUSED_TIMEOUTS: array[0..1] of Integer = (0, -1);
var
  LBuilder: IIAM4DClientConfigBuilder;
  LValue: Integer;
  LRaised: Boolean;
begin
  LBuilder := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode('https://kc.example.com', REALM, CLIENT_ID)
    .WithScopes(['scope-a'])
    .WithTokenExpiryBuffer(9)
    .WithAllowSelfSignedSSL
    .WithIdentityProvider('idp');
  Check('defaults 30000/60000', (LBuilder.Config.ConnectionTimeout = 30000) and
    (LBuilder.Config.ResponseTimeout = 60000),
    Format('%d/%d', [LBuilder.Config.ConnectionTimeout, LBuilder.Config.ResponseTimeout]));
  LBuilder.WithConnectionTimeout(1111);
  Check('WithConnectionTimeout: connection set, response kept', (LBuilder.Config.ConnectionTimeout = 1111) and
    (LBuilder.Config.ResponseTimeout = 60000),
    Format('%d/%d', [LBuilder.Config.ConnectionTimeout, LBuilder.Config.ResponseTimeout]));
  LBuilder.WithResponseTimeout(2222);
  Check('WithResponseTimeout: response set, connection kept', (LBuilder.Config.ConnectionTimeout = 1111) and
    (LBuilder.Config.ResponseTimeout = 2222),
    Format('%d/%d', [LBuilder.Config.ConnectionTimeout, LBuilder.Config.ResponseTimeout]));
  Check('the timeout methods keep the other settings', (Length(LBuilder.Config.Scopes) = 1) and
    (LBuilder.Config.TokenExpiryBufferSeconds = 9) and
    (LBuilder.Config.SSLValidationMode = svmAllowSelfSigned) and (LBuilder.Config.IdpHint = 'idp') and
    (LBuilder.Config.GrantType = gtAuthorizationCode));

  for LValue in REFUSED_TIMEOUTS do
  begin
    LRaised := False;
    try
      LBuilder.WithConnectionTimeout(LValue);
    except
      on EArgumentOutOfRangeException do
        LRaised := True;
    end;
    Check(Format('WithConnectionTimeout(%d): EArgumentOutOfRangeException', [LValue]), LRaised);
    LRaised := False;
    try
      LBuilder.WithResponseTimeout(LValue);
    except
      on EArgumentOutOfRangeException do
        LRaised := True;
    end;
    Check(Format('WithResponseTimeout(%d): EArgumentOutOfRangeException', [LValue]), LRaised);
    Check(Format('refused %d: timeouts unchanged', [LValue]), (LBuilder.Config.ConnectionTimeout = 1111) and
      (LBuilder.Config.ResponseTimeout = 2222),
      Format('%d/%d', [LBuilder.Config.ConnectionTimeout, LBuilder.Config.ResponseTimeout]));
  end;

  {$WARN SYMBOL_DEPRECATED OFF} // WithTimeouts is deprecated: still checked here
  LBuilder.WithTimeouts(3333, 4444);
  Check('WithTimeouts (deprecated): connection and response set', (LBuilder.Config.ConnectionTimeout = 3333) and
    (LBuilder.Config.ResponseTimeout = 4444),
    Format('%d/%d', [LBuilder.Config.ConnectionTimeout, LBuilder.Config.ResponseTimeout]));
  LRaised := False;
  try
    LBuilder.WithTimeouts(5555, 0);
  except
    on EArgumentOutOfRangeException do
      LRaised := True;
  end;
  {$WARN SYMBOL_DEPRECATED DEFAULT}
  Check('WithTimeouts (deprecated) with a response of 0: EArgumentOutOfRangeException', LRaised);
  Check('WithTimeouts (deprecated) refused: neither timeout changed', (LBuilder.Config.ConnectionTimeout = 3333) and
    (LBuilder.Config.ResponseTimeout = 4444),
    Format('%d/%d', [LBuilder.Config.ConnectionTimeout, LBuilder.Config.ResponseTimeout]));

  LRaised := False;
  try
    TIAM4DClientConfigBuilder.New.WithConnectionTimeout(1000);
  except
    on EArgumentException do
      LRaised := True;
  end;
  Check('WithConnectionTimeout before For...: EArgumentException', LRaised);
end;

procedure TestGetWithRetry;
const
  MODES: array[0..2] of string = (SLOW_MODE, 'drip200', 'stall6000');
  NAMES: array[0..2] of string = ('headers after 6 s', 'body trickling, a byte every 200 ms',
    'body 6 s after the headers');
var
  I: Integer;
  LClient: THTTPClient;
  LURL: string;
  LOutcome: TOutcome;
  LResponse: IHTTPResponse;
begin
  LClient := TIAM4DHTTPClientFactory.CreateHTTPClient(HTTPConfig);
  try
    for I := Low(MODES) to High(MODES) do
    begin
      GServer.Reset;
      LURL := GServer.URL(MODES[I], '/data');
      LOutcome := Measure(
        procedure
        begin
          TIAM4DHTTPClientFactory.GetWithRetry(LClient, LURL, nil, 3);
        end);
      CheckTimedOut(NAMES[I], LURL, LOutcome);
    end;

    GServer.Reset;
    LResponse := TIAM4DHTTPClientFactory.GetWithRetry(LClient, GServer.URL('ok', '/data'), nil, 3);
    Check('same client after a timeout: 200', LResponse.StatusCode = 200, IntToStr(LResponse.StatusCode));
  finally
    LClient.Free;
  end;

  // Slow responses within the time are not cut
  LClient := TIAM4DHTTPClientFactory.CreateHTTPClient(HTTPConfig(5000));
  try
    GServer.Reset;
    LOutcome := Measure(
      procedure
      begin
        LResponse := TIAM4DHTTPClientFactory.GetWithRetry(LClient, GServer.URL('drip50', '/data'), nil, 3);
      end);
    CheckNoError('timeout 5 s, body trickling for 1.5 s: no error', LOutcome);
    if LOutcome.ErrorClass = '' then
      CheckEquals('timeout 5 s, body trickling for 1.5 s: whole body', '{"ok":true}' + StringOfChar(' ', DRIP_BYTES),
        LResponse.ContentAsString);
    GServer.Reset;
    LOutcome := Measure(
      procedure
      begin
        TIAM4DHTTPClientFactory.GetWithRetry(LClient, GServer.URL('hdr1500', '/data'), nil, 3);
      end);
    CheckNoError('timeout 5 s, headers after 1.5 s: no error', LOutcome);
  finally
    LClient.Free;
  end;

  // No deadline
  LClient := TIAM4DHTTPClientFactory.CreateHTTPClient(HTTPConfig(-1));
  try
    GServer.Reset;
    LOutcome := Measure(
      procedure
      begin
        TIAM4DHTTPClientFactory.GetWithRetry(LClient, GServer.URL('hdr1500', '/data'), nil, 3);
      end);
    CheckNoError('ResponseTimeout -1 (none), headers after 1.5 s: no error', LOutcome);
  finally
    LClient.Free;
  end;
end;

/// <summary>Form POST to AMode with AMaxRetries: no exception, AStatus returned, AAttempts requests</summary>
function CheckPost(AClient: THTTPClient; const AName, AMode: string; AMaxRetries, AStatus, AAttempts: Integer;
  out AResponse: IHTTPResponse): TOutcome;
var
  LForm: TStringList;
  LURL: string;
  LResponse: IHTTPResponse;
  LSent: Integer;
begin
  GServer.Reset;
  LURL := GServer.URL(AMode, '/form');
  LForm := TStringList.Create;
  try
    LForm.Values['a'] := 'b';
    Result := Measure(
      procedure
      begin
        LResponse := TIAM4DHTTPClientFactory.PostFormUrlEncodedWithRetry(AClient, LURL, LForm, nil, AMaxRetries);
      end);
  finally
    LForm.Free;
  end;
  AResponse := LResponse;
  CheckNoError(Format('PostFormUrlEncodedWithRetry, %s: no exception', [AName]), Result);
  if Result.ErrorClass = '' then
    Check(Format('PostFormUrlEncodedWithRetry, %s: status %d', [AName, AStatus]),
      LResponse.StatusCode = AStatus, IntToStr(LResponse.StatusCode));
  LSent := GServer.RequestCount(PathOf(LURL));
  Check(Format('PostFormUrlEncodedWithRetry, %s: %d of %d attempts', [AName, AAttempts, AMaxRetries]),
    LSent = AAttempts, IntToStr(LSent));
end;

procedure TestNetworkErrors;
var
  LClient: THTTPClient;
  LURL: string;
  LOutcome: TOutcome;
  LResponse: IHTTPResponse;
  LForm: TStringList;
  LCount: Integer;
begin
  // Nobody listens on port 1: connection refused. A long ResponseTimeout: not a timeout
  LURL := 'http://127.0.0.1:1/data';
  LClient := TIAM4DHTTPClientFactory.CreateHTTPClient(HTTPConfig(20000));
  try
    LOutcome := Measure(
      procedure
      begin
        TIAM4DHTTPClientFactory.Execute(LClient, sHTTPMethodGet, LURL);
      end);
    CheckUnreachable('Execute, connection refused', LOutcome);
    LOutcome := Measure(
      procedure
      begin
        TIAM4DHTTPClientFactory.GetWithRetry(LClient, LURL, nil, 2);
      end);
    CheckUnreachable('GetWithRetry, connection refused', LOutcome);
  finally
    LClient.Free;
  end;

  // A retryable status on every attempt: the last response reaches the caller, no exception
  LClient := TIAM4DHTTPClientFactory.CreateHTTPClient(HTTPConfig);
  try
    GServer.Reset;
    LURL := GServer.URL('status503', '/data');
    LOutcome := Measure(
      procedure
      begin
        LResponse := TIAM4DHTTPClientFactory.GetWithRetry(LClient, LURL, nil, 3);
      end);
    CheckNoError('GetWithRetry, 503 every time: no exception', LOutcome);
    if LOutcome.ErrorClass = '' then
      Check('GetWithRetry, 503 every time: status 503', LResponse.StatusCode = 503, IntToStr(LResponse.StatusCode));
    LCount := GServer.RequestCount(PathOf(LURL));
    Check('GetWithRetry, 503 every time: 3 attempts', LCount = 3, IntToStr(LCount));

    // A network error of a GET is retried
    GServer.Reset;
    LURL := GServer.URL('drop', '/data');
    LOutcome := Measure(
      procedure
      begin
        TIAM4DHTTPClientFactory.GetWithRetry(LClient, LURL, nil, 2);
      end);
    CheckUnreachable('GetWithRetry, connection closed without an answer', LOutcome);
    LCount := GServer.RequestCount(PathOf(LURL));
    Check('GetWithRetry, connection closed without an answer: 2 attempts', LCount = 2, IntToStr(LCount));

    // A POST is sent again only after 429 or 503 (the server did not process it)
    LForm := TStringList.Create;
    try
      LForm.Values['a'] := 'b';
      CheckPost(LClient, '429 every time', 'status429', 2, 429, 2, LResponse);
      CheckPost(LClient, '503 every time', 'status503', 2, 503, 2, LResponse);
      CheckPost(LClient, '500', 'status500', 3, 500, 1, LResponse);
      CheckPost(LClient, '502', 'status502', 3, 502, 1, LResponse);

      // Retry-After of 1 s with a ResponseTimeout of 1 s: the wait does not fit, the response returns
      LOutcome := CheckPost(LClient, '503 with Retry-After: 1, ResponseTimeout 1 s', 'status503ra1', 2, 503, 1,
        LResponse);
      Check(Format('PostFormUrlEncodedWithRetry, Retry-After past the ResponseTimeout: returned at once (%d ms)',
        [LOutcome.ElapsedMs]), LOutcome.ElapsedMs < 1000);
      LOutcome := CheckPost(LClient,
        Format('429 with Retry-After: %d (over the limit)', [IAM4D_POST_RETRY_AFTER_MAX_SECONDS + 1]),
        Format('status429ra%d', [IAM4D_POST_RETRY_AFTER_MAX_SECONDS + 1]), 3, 429, 1, LResponse);
      Check(Format('PostFormUrlEncodedWithRetry, Retry-After over the limit: returned at once (%d ms)',
        [LOutcome.ElapsedMs]), LOutcome.ElapsedMs < 1000);
      LOutcome := CheckPost(LClient, '503 with Retry-After as a date', 'status503rad', 3, 503, 1, LResponse);
      if LOutcome.ErrorClass = '' then
        CheckEquals('PostFormUrlEncodedWithRetry, 503 with Retry-After as a date: header for the caller',
          RETRY_AFTER_DATE, LResponse.HeaderValue['Retry-After']);

      // A network error is not retried: the request may have been processed
      GServer.Reset;
      LURL := GServer.URL('drop', '/form');
      LOutcome := Measure(
        procedure
        begin
          TIAM4DHTTPClientFactory.PostFormUrlEncodedWithRetry(LClient, LURL, LForm, nil, 3);
        end);
      CheckUnreachable('PostFormUrlEncodedWithRetry, connection closed without an answer', LOutcome);
      LCount := GServer.RequestCount(PathOf(LURL));
      Check('PostFormUrlEncodedWithRetry, connection closed without an answer: 1 attempt', LCount = 1,
        IntToStr(LCount));
    finally
      LForm.Free;
    end;
  finally
    LClient.Free;
  end;
end;

/// <summary>GET of AMode with AMaxRetries: no exception, AStatus returned, AAttempts requests</summary>
function CheckGet(AClient: THTTPClient; const AName, AMode: string; AMaxRetries, AStatus, AAttempts: Integer;
  out AResponse: IHTTPResponse; AMaxRetryAfterSeconds: Integer = IAM4D_POST_RETRY_AFTER_MAX_SECONDS): TOutcome;
var
  LURL: string;
  LResponse: IHTTPResponse;
  LSent: Integer;
begin
  GServer.Reset;
  LURL := GServer.URL(AMode, '/data');
  Result := Measure(
    procedure
    begin
      LResponse := TIAM4DHTTPClientFactory.GetWithRetry(AClient, LURL, nil, AMaxRetries, 0, AMaxRetryAfterSeconds);
    end);
  AResponse := LResponse;
  CheckNoError(Format('GetWithRetry, %s: no exception', [AName]), Result);
  if Result.ErrorClass = '' then
    Check(Format('GetWithRetry, %s: status %d', [AName, AStatus]),
      LResponse.StatusCode = AStatus, IntToStr(LResponse.StatusCode));
  LSent := GServer.RequestCount(PathOf(LURL));
  Check(Format('GetWithRetry, %s: %d of %d attempts', [AName, AAttempts, AMaxRetries]),
    LSent = AAttempts, IntToStr(LSent));
end;

procedure TestRetryAfter;
const
  // Not delay-seconds, all taken by TryStrToInt
  NOT_SECONDS: array[0..2] of string = ('0x1', '$1', '+1');
var
  LClient: THTTPClient;
  LOutcome: TOutcome;
  LResponse: IHTTPResponse;
  LSeconds: Integer;
  LValue: string;
begin
  // The parser
  Check('TryParseRetryAfter: "30"', TIAM4DHTTPClientFactory.TryParseRetryAfter('30', LSeconds) and (LSeconds = 30));
  Check('TryParseRetryAfter: spaces around', TIAM4DHTTPClientFactory.TryParseRetryAfter(' 7 ', LSeconds) and
    (LSeconds = 7));
  Check('TryParseRetryAfter: "0"', TIAM4DHTTPClientFactory.TryParseRetryAfter('0', LSeconds) and (LSeconds = 0));
  Check('TryParseRetryAfter: past MaxInt is MaxInt',
    TIAM4DHTTPClientFactory.TryParseRetryAfter('99999999999999999999', LSeconds) and (LSeconds = MaxInt));
  for LValue in TArray<string>.Create('', '-5', '+5', '$1E', '0x1E', '1E', '1.5', '1 2', RETRY_AFTER_DATE) do
    Check(Format('TryParseRetryAfter: "%s" refused', [LValue]),
      not TIAM4DHTTPClientFactory.TryParseRetryAfter(LValue, LSeconds) and (LSeconds = 0), IntToStr(LSeconds));

  // A ResponseTimeout that leaves room for the wait
  LClient := TIAM4DHTTPClientFactory.CreateHTTPClient(HTTPConfig(5000));
  try
    LOutcome := CheckPost(LClient, '503 with Retry-After: 1', 'status503ra1', 2, 503, 2, LResponse);
    Check(Format('PostFormUrlEncodedWithRetry, 503 with Retry-After: 1: waits 1 s (%d ms)', [LOutcome.ElapsedMs]),
      (LOutcome.ElapsedMs >= 1000) and (LOutcome.ElapsedMs <= LIMIT_MS));
    for LValue in NOT_SECONDS do
    begin
      // Read as 1 s they would give a second attempt
      LOutcome := CheckPost(LClient, Format('503 with Retry-After: %s', [LValue]), 'status503ra' + LValue, 2, 503,
        1, LResponse);
      Check(Format('PostFormUrlEncodedWithRetry, Retry-After %s is not seconds: returned at once (%d ms)',
        [LValue, LOutcome.ElapsedMs]), LOutcome.ElapsedMs < 1000);
    end;

    // GET: the same wait
    LOutcome := CheckGet(LClient, '503 with Retry-After: 1', 'status503ra1', 2, 503, 2, LResponse);
    Check(Format('GetWithRetry, 503 with Retry-After: 1: waits 1 s (%d ms)', [LOutcome.ElapsedMs]),
      (LOutcome.ElapsedMs >= 1000) and (LOutcome.ElapsedMs <= LIMIT_MS));
    LOutcome := CheckGet(LClient, Format('429 with Retry-After: %d (over the limit)',
      [IAM4D_POST_RETRY_AFTER_MAX_SECONDS + 1]), Format('status429ra%d', [IAM4D_POST_RETRY_AFTER_MAX_SECONDS + 1]),
      3, 429, 1, LResponse);
    Check(Format('GetWithRetry, Retry-After over the limit: returned at once (%d ms)', [LOutcome.ElapsedMs]),
      LOutcome.ElapsedMs < 1000);
    LOutcome := CheckGet(LClient, '503 with Retry-After as a date', 'status503rad', 3, 503, 1, LResponse);
    if LOutcome.ErrorClass = '' then
      CheckEquals('GetWithRetry, 503 with Retry-After as a date: header for the caller', RETRY_AFTER_DATE,
        LResponse.HeaderValue['Retry-After']);
    LOutcome := CheckGet(LClient, '503 with Retry-After: 0x1', 'status503ra0x1', 3, 503, 1, LResponse);
    Check(Format('GetWithRetry, Retry-After 0x1 is not seconds: returned at once (%d ms)', [LOutcome.ElapsedMs]),
      LOutcome.ElapsedMs < 1000);
    // Retry-After 0: the backoff
    CheckGet(LClient, '500 with Retry-After: 0', 'status500ra0', 3, 500, 3, LResponse);

    // AMaxRetryAfterSeconds 0 (JWKS provider): a Retry-After is never waited for, the backoff stays
    LOutcome := CheckGet(LClient, 'AMaxRetryAfterSeconds 0, 503 with Retry-After: 1', 'status503ra1', 3, 503, 1,
      LResponse, 0);
    Check(Format('GetWithRetry, AMaxRetryAfterSeconds 0: returned at once (%d ms)', [LOutcome.ElapsedMs]),
      LOutcome.ElapsedMs < 1000);
    if LOutcome.ErrorClass = '' then
      CheckEquals('GetWithRetry, AMaxRetryAfterSeconds 0: header for the caller', '1',
        LResponse.HeaderValue['Retry-After']);
    CheckGet(LClient, 'AMaxRetryAfterSeconds 0, 500 with Retry-After: 0', 'status500ra0', 3, 500, 3, LResponse, 0);
    CheckGet(LClient, 'AMaxRetryAfterSeconds 0, 503 without Retry-After', 'status503', 3, 503, 3, LResponse, 0);
    // AMaxRetryAfterSeconds 1: a Retry-After of 1 is waited for, 2 is not
    LOutcome := CheckGet(LClient, 'AMaxRetryAfterSeconds 1, 503 with Retry-After: 1', 'status503ra1', 2, 503, 2,
      LResponse, 1);
    Check(Format('GetWithRetry, AMaxRetryAfterSeconds 1, Retry-After: 1: waits 1 s (%d ms)', [LOutcome.ElapsedMs]),
      (LOutcome.ElapsedMs >= 1000) and (LOutcome.ElapsedMs <= LIMIT_MS));
    CheckGet(LClient, 'AMaxRetryAfterSeconds 1, 503 with Retry-After: 2', 'status503ra2', 2, 503, 1, LResponse, 1);
    // AMaxRetryAfterSeconds MaxInt: a Retry-After past MaxInt is not turned into a short wait (overflow)
    LOutcome := CheckGet(LClient, 'AMaxRetryAfterSeconds MaxInt, 503 with Retry-After past MaxInt',
      'status503ra99999999999', 3, 503, 1, LResponse, MaxInt);
    Check(Format('GetWithRetry, AMaxRetryAfterSeconds MaxInt: returned at once (%d ms)', [LOutcome.ElapsedMs]),
      LOutcome.ElapsedMs < 1000);
    // A negative limit is 0: Retry-After 0 keeps the backoff
    CheckGet(LClient, 'AMaxRetryAfterSeconds -1, 500 with Retry-After: 0', 'status500ra0', 3, 500, 3, LResponse, -1);
  finally
    LClient.Free;
  end;

  // ResponseTimeout of 1 s: a wait of 1 s does not fit in what is left
  LClient := TIAM4DHTTPClientFactory.CreateHTTPClient(HTTPConfig);
  try
    LOutcome := CheckGet(LClient, '503 with Retry-After: 1, ResponseTimeout 1 s', 'status503ra1', 3, 503, 1,
      LResponse);
    Check(Format('GetWithRetry, Retry-After past the ResponseTimeout: returned at once (%d ms)',
      [LOutcome.ElapsedMs]), LOutcome.ElapsedMs < 1000);
  finally
    LClient.Free;
  end;
end;

/// <summary>AOutcome is a body over ALimit: EIAM4DResponseTooLargeException in time, AURL sent once</summary>
procedure CheckTooLarge(const AName, AURL: string; ALimit: Int64; const AOutcome: TOutcome);
begin
  Check(AName + ': EIAM4DResponseTooLargeException', AOutcome.ErrorClass = 'EIAM4DResponseTooLargeException',
    AOutcome.Describe);
  Check(AName + ': ecResponseTooLarge, endpoint and limit in the message', (AOutcome.ErrorCode = ecResponseTooLarge) and
    AOutcome.ErrorMessage.Contains(WithoutQuery(AURL)) and AOutcome.ErrorMessage.Contains(IntToStr(ALimit)),
    AOutcome.Describe);
  if AOutcome.ErrorClass = 'EIAM4DResponseTooLargeException' then
    Check(AName + ': Endpoint and MaxBytes', (AOutcome.Endpoint = WithoutQuery(AURL)) and
      (AOutcome.MaxBytes = ALimit), Format('%s, %d', [AOutcome.Endpoint, AOutcome.MaxBytes]));
  CheckInTime(AName, AOutcome);
  CheckSentOnce(AName, AURL);
end;

type
  /// <summary>OnReceiveData of a client: calls and most bytes read seen</summary>
  TReceiveCounter = class
  public
    Calls: Integer;
    MaxRead: Int64;
    procedure Receive(const Sender: TObject; AContentLength, AReadCount: Int64; var AAbort: Boolean);
  end;

procedure TReceiveCounter.Receive(const Sender: TObject; AContentLength, AReadCount: Int64; var AAbort: Boolean);
begin
  Inc(Calls);
  if AReadCount > MaxRead then
    MaxRead := AReadCount;
end;

procedure TestResponseLimit;
const
  LIMIT = IAM4D_METADATA_MAX_RESPONSE_BYTES;
  BIG = 'big2097152';
var
  LClient: THTTPClient;
  LURL, LIssuer, LTarget: string;
  LOutcome: TOutcome;
  LResponse: IHTTPResponse;
  LProviderObj: TIAM4DJWKSProvider;
  LProvider: IIAM4DJWKSProvider;
  LCounter: TReceiveCounter;
begin
  LClient := TIAM4DHTTPClientFactory.CreateHTTPClient(HTTPConfig(5000));
  try
    // Every status, the error responses too
    for LTarget in TArray<string>.Create(GServer.URL(BIG, '/data?x=1'), GServer.URL(BIG + 's500', '/data'),
      GServer.URL(BIG + 's404', '/data')) do
    begin
      LURL := LTarget;
      GServer.Reset;
      LOutcome := Measure(
        procedure
        begin
          TIAM4DHTTPClientFactory.Execute(LClient, sHTTPMethodGet, LURL, nil, nil, LIMIT);
        end);
      CheckTooLarge('Execute, 2 MiB over a limit of 1 MiB, ' + PathOf(LURL), LURL, LIMIT, LOutcome);
      Check('Execute, body over the limit: endpoint without the query', not LOutcome.ErrorMessage.Contains('?x=1'),
        LOutcome.ErrorMessage);
    end;

    // GetWithRetry does not retry it, also on a retryable status
    GServer.Reset;
    LURL := GServer.URL(BIG + 's503', '/data');
    LOutcome := Measure(
      procedure
      begin
        TIAM4DHTTPClientFactory.GetWithRetry(LClient, LURL, nil, 3, LIMIT);
      end);
    CheckTooLarge('GetWithRetry, 503 of 2 MiB', LURL, LIMIT, LOutcome);

    // At the limit: whole body, headers and status through the response
    GServer.Reset;
    LOutcome := Measure(
      procedure
      begin
        LResponse := TIAM4DHTTPClientFactory.GetWithRetry(LClient, GServer.URL('big1048576s201', '/data'), nil, 3,
          LIMIT);
      end);
    CheckNoError('GetWithRetry, body of exactly 1 MiB: no error', LOutcome);
    if LOutcome.ErrorClass = '' then
    begin
      Check('body of exactly 1 MiB: status, header and whole body', (LResponse.StatusCode = 201) and
        (LResponse.HeaderValue['Content-Type'] = 'application/json') and
        (Length(LResponse.ContentAsString) = LIMIT) and LResponse.ContentAsString.StartsWith('{"ok":true}'),
        Format('%d, %s, %d', [LResponse.StatusCode, LResponse.HeaderValue['Content-Type'],
        Length(LResponse.ContentAsString)]));
      LResponse := nil;
    end;

    // Without a limit, as before
    GServer.Reset;
    LOutcome := Measure(
      procedure
      begin
        LResponse := TIAM4DHTTPClientFactory.Execute(LClient, sHTTPMethodGet, GServer.URL(BIG, '/data'));
      end);
    CheckNoError('Execute without a limit, 2 MiB: no error', LOutcome);
    if LOutcome.ErrorClass = '' then
      Check('Execute without a limit: whole body', Length(LResponse.ContentAsString) = 2097152,
        IntToStr(Length(LResponse.ContentAsString)));
    LResponse := nil;

    // The same client after a stopped download
    GServer.Reset;
    LResponse := TIAM4DHTTPClientFactory.GetWithRetry(LClient, GServer.URL('ok', '/data'), nil, 3, LIMIT);
    Check('same client after a body over the limit: 200', LResponse.StatusCode = 200, IntToStr(LResponse.StatusCode));
    LResponse := nil;

    // OnReceiveData of the client still called; a 2xx body of a longer Content-Length stopped at its first chunk
    LCounter := TReceiveCounter.Create;
    try
      LClient.OnReceiveData := LCounter.Receive;
      GServer.Reset;
      LResponse := TIAM4DHTTPClientFactory.Execute(LClient, sHTTPMethodGet, GServer.URL('ok', '/data'), nil, nil,
        LIMIT);
      Check('limit with OnReceiveData of the client: 200, handler called', (LResponse.StatusCode = 200) and
        (LCounter.Calls > 0), Format('%d, %d calls', [LResponse.StatusCode, LCounter.Calls]));
      LResponse := nil;
      LCounter.Calls := 0;
      GServer.Reset;
      LURL := GServer.URL(BIG, '/data');
      LOutcome := Measure(
        procedure
        begin
          TIAM4DHTTPClientFactory.Execute(LClient, sHTTPMethodGet, LURL, nil, nil, LIMIT);
        end);
      CheckTooLarge('Execute, OnReceiveData of the client, 2 MiB', LURL, LIMIT, LOutcome);
      Check('Content-Length over the limit: stopped at the first chunk, handler called',
        (LCounter.Calls > 0) and (LCounter.MaxRead < LIMIT), Format('%d calls, %d bytes', [LCounter.Calls,
        LCounter.MaxRead]));
    finally
      LClient.OnReceiveData := nil;
      LCounter.Free;
    end;
  finally
    LClient.Free;
  end;

  // JWKS provider: discovery answering 500 with 2 MiB, JWKS of 2 MiB
  GServer.Reset;
  LProvider := TIAM4DJWKSProvider.Create(HTTPConfig(5000));
  LIssuer := GServer.URL(BIG + 's500', '/realms/' + REALM);
  LOutcome := Measure(
    procedure
    begin
      LProvider.GetPublicKey(LIssuer, 'kid-1').Free;
    end);
  Check('JWKS provider, discovery 500 of 2 MiB: EIAM4DJWKSUnavailableException',
    (LOutcome.ErrorClass = 'EIAM4DJWKSUnavailableException') and LOutcome.ErrorMessage.Contains('larger than'),
    LOutcome.Describe);
  CheckSentOnce('JWKS provider, discovery 500 of 2 MiB', DiscoveryURL(BIG + 's500'));

  GServer.Reset;
  LProviderObj := TIAM4DJWKSProvider.Create(HTTPConfig(5000));
  LProvider := LProviderObj;
  LIssuer := GServer.URL('ok', '/realms/' + REALM);
  LURL := GServer.URL(BIG, '/jwks');
  LProviderObj.SetJWKSUri(LIssuer, LURL);
  LOutcome := Measure(
    procedure
    begin
      LProvider.GetPublicKey(LIssuer, 'kid-1').Free;
    end);
  Check('JWKS provider, JWKS of 2 MiB: EIAM4DJWKSUnavailableException',
    (LOutcome.ErrorClass = 'EIAM4DJWKSUnavailableException') and LOutcome.ErrorMessage.Contains('larger than'),
    LOutcome.Describe);
  CheckSentOnce('JWKS provider, JWKS of 2 MiB', LURL);
  LProvider := nil;

  // Keycloak client: a discovery document over the limit is a failed discovery
  GServer.Reset;
  LOutcome := Measure(
    procedure
    begin
      BuildClientCredentials(GServer.URL(BIG), 5000);
    end);
  Check('Keycloak client, discovery of 2 MiB: EIAM4DDiscoveryFailedException',
    (LOutcome.ErrorClass = 'EIAM4DDiscoveryFailedException') and LOutcome.ErrorMessage.Contains('larger than'),
    LOutcome.Describe);
  CheckSentOnce('Keycloak client, discovery of 2 MiB', DiscoveryURL(BIG));
end;

procedure TestProtocolResponseLimit;
const
  LIMIT = IAM4D_PROTOCOL_MAX_RESPONSE_BYTES;
  BIG = 'big2097152';
var
  LClient: IIAM4DClient;
  LHTTP: TIAM4DKeycloakHTTP;
  LSetup: TIAM4DKeycloakSetup;
  LUserInfo: IIAM4DUserInfoClient;
  LClaims: TJSONObject;
  LURL, LMode, LSubject: string;
  LOutcome: TOutcome;
begin
  // Token endpoint, success and error status
  GServer.Reset;
  LClient := BuildClientCredentials(GServer.URL('ok'), 5000);
  for LMode in TArray<string>.Create(BIG, BIG + 's400') do
  begin
    GServer.Reset;
    GServer.DynamicMode := LMode;
    LOutcome := Measure(
      procedure
      begin
        LClient.AuthenticateClient;
      end);
    CheckTooLarge('AuthenticateClient, token response ' + LMode, TokenURL, LIMIT, LOutcome);
  end;
  GServer.Reset;
  LOutcome := Measure(
    procedure
    begin
      LClient.AuthenticateClient;
    end);
  CheckNoError('same client after a token response over the limit: new token', LOutcome);
  LClient := nil;

  // UserInfo, revocation and end session of the Keycloak client
  // A validator as the client's: the HTTP clients read its mode
  LHTTP := TIAM4DKeycloakHTTP.Create(TIAM4DSSLCertificateValidator.Create);
  try
    LSetup := Default(TIAM4DKeycloakSetup);
    LSetup.Config := ClientCredentialsConfig(GServer.URL('ok'), 5000);
    LSetup.Generation := 1;
    LHTTP.DiscardHTTPClients(LSetup.Config, LSetup.Generation);

    // A 503 is not retried either
    for LMode in TArray<string>.Create(BIG, BIG + 's503') do
    begin
      GServer.Reset;
      LURL := GServer.URL(LMode, '/userinfo');
      LSetup.Endpoints.UserInfoEndpoint := LURL;
      LOutcome := Measure(
        procedure
        begin
          LHTTP.FetchUserInfo(LSetup, 'at-1').Free;
        end);
      CheckTooLarge('FetchUserInfo, ' + LMode, LURL, LIMIT, LOutcome);
    end;
    GServer.Reset;
    LSetup.Endpoints.UserInfoEndpoint := GServer.URL('ok', '/userinfo');
    LClaims := LHTTP.FetchUserInfo(LSetup, 'at-1');
    try
      CheckEquals('FetchUserInfo within the limit: sub', 'user-1', LClaims.GetValue<string>('sub', ''));
    finally
      LClaims.Free;
    end;

    GServer.Reset;
    LURL := GServer.URL(BIG, '/revoke');
    LSetup.Endpoints.RevocationEndpoint := LURL;
    LOutcome := Measure(
      procedure
      begin
        LHTTP.RevokeToken(LSetup, 'rt-1', 'refresh_token');
      end);
    CheckTooLarge('RevokeToken, 2 MiB', LURL, LIMIT, LOutcome);

    // An invalid_grant answer is read after the limit
    GServer.Reset;
    LURL := GServer.URL(BIG + 's400', '/logout');
    LSetup.Endpoints.EndSessionEndpoint := LURL;
    LOutcome := Measure(
      procedure
      begin
        LHTTP.LogoutWithRefreshToken(LSetup, 'rt-1');
      end);
    CheckTooLarge('LogoutWithRefreshToken, 400 of 2 MiB', LURL, LIMIT, LOutcome);
  finally
    LHTTP.Free;
  end;

  // TIAM4DUserInfoClient (DMVC user provider)
  GServer.Reset;
  LURL := GServer.URL('dyn', '/userinfo');
  LUserInfo := TIAM4DUserInfoClient.Create('', HTTPConfig(5000), nil, LURL);
  GServer.DynamicMode := BIG;
  LOutcome := Measure(
    procedure
    begin
      LUserInfo.FetchClaims('at-1', 'user-1').Free;
    end);
  CheckTooLarge('TIAM4DUserInfoClient.FetchClaims, 2 MiB', LURL, LIMIT, LOutcome);
  GServer.DynamicMode := 'ok';
  LClaims := LUserInfo.FetchClaims('at-1', 'user-1');
  try
    LSubject := LClaims.GetValue<string>('sub', '');
  finally
    LClaims.Free;
  end;
  CheckEquals('TIAM4DUserInfoClient after a response over the limit: sub', 'user-1', LSubject);
end;

procedure TestPostForm;
var
  LClient: THTTPClient;
  LForm: TStringList;
  LURL: string;
  LOutcome: TOutcome;
  LResponse: IHTTPResponse;
  LBodies: TArray<string>;
begin
  LClient := TIAM4DHTTPClientFactory.CreateHTTPClient(HTTPConfig);
  LForm := TStringList.Create;
  try
    // 1 MB that the server does not read: sending blocks
    LForm.AddPair('data', StringOfChar('x', 1024 * 1024));
    GServer.Reset;
    LURL := GServer.URL('noread6000', '/form');
    LOutcome := Measure(
      procedure
      begin
        TIAM4DHTTPClientFactory.PostFormUrlEncodedWithRetry(LClient, LURL, LForm, nil, 3);
      end);
    CheckTimedOut('request body not read by the server', LURL, LOutcome);

    // Body and Content-Type as THTTPClient.Post(URL, TStrings) sends them
    LForm.Clear;
    LForm.AddPair('a', '1');
    LForm.AddPair('b', 'x y&z');
    GServer.Reset;
    LResponse := TIAM4DHTTPClientFactory.PostFormUrlEncodedWithRetry(LClient, GServer.URL('ok', '/form'), LForm, nil, 3);
    Check('form: 200', LResponse.StatusCode = 200, IntToStr(LResponse.StatusCode));
    CheckEquals('form: Content-Type', 'application/x-www-form-urlencoded; charset=' + TEncoding.UTF8.MIMEName,
      GServer.LastRequest.ContentType);
    CheckEquals('form: body', 'a=1&b=x+y%26z', GServer.LastRequest.Body);

    // Encoded once: every attempt sends the whole body again
    GServer.Reset;
    LResponse := TIAM4DHTTPClientFactory.PostFormUrlEncodedWithRetry(LClient, GServer.URL('status503', '/form'),
      LForm, nil, 3);
    Check('form, 503 every time: 503', LResponse.StatusCode = 503, IntToStr(LResponse.StatusCode));
    LBodies := GServer.RequestBodies('/form');
    Check('form, 503 every time: 3 attempts, the same body each time', (Length(LBodies) = 3) and
      (LBodies[0] = 'a=1&b=x+y%26z') and (LBodies[1] = LBodies[0]) and (LBodies[2] = LBodies[0]),
      string.Join(' | ', LBodies));
    CheckEquals('form: left as it was', 'a=1|b=x y&z', string.Join('|', LForm.ToStringArray));
  finally
    LForm.Free;
    LClient.Free;
  end;
end;

/// <summary>The bytes THTTPClient.Post(URL, AForm) sends</summary>
function RTLFormBody(AClient: THTTPClient; AForm: TStrings): TBytes;
var
  LSource: TStream;
  LHeaders: TNetHeaders;
begin
  AClient.CreateFormFromStrings(AForm, nil, nil, LSource, LHeaders);
  try
    SetLength(Result, LSource.Size);
    LSource.Position := 0;
    if Length(Result) > 0 then
      LSource.ReadBuffer(Result[0], Length(Result));
  finally
    LSource.Free;
  end;
end;

procedure CheckFormBody(AClient: THTTPClient; const AName: string; AForm: TStrings);
var
  LExpected: TBytes;
  LActual: TBytes;
begin
  LExpected := RTLFormBody(AClient, AForm);
  LActual := TIAM4DHTTPClientFactory.EncodeFormBody(AForm);
  Check('EncodeFormBody, ' + AName + ': bytes of THTTPClient.Post',
    (Length(LActual) = Length(LExpected)) and
    ((Length(LActual) = 0) or CompareMem(@LActual[0], @LExpected[0], Length(LActual))),
    Format('%d bytes, expected %d: %s', [Length(LActual), Length(LExpected),
      TEncoding.ASCII.GetString(Copy(LActual, 0, 200))]));
end;

type
  /// <summary>Three lines, each read longer than the last: a TStrings whose Get is not stable</summary>
  TGrowingStrings = class(TStrings)
  private
    FReads: Integer;
  protected
    function Get(Index: Integer): string; override;
    function GetCount: Integer; override;
  public
    procedure Clear; override;
    procedure Delete(Index: Integer); override;
    procedure Insert(Index: Integer; const S: string); override;
    property Reads: Integer read FReads;
  end;

function TGrowingStrings.Get(Index: Integer): string;
begin
  Inc(FReads);
  Result := 'k=' + StringOfChar('x', FReads * 1000);
end;

function TGrowingStrings.GetCount: Integer;
begin
  Result := 3;
end;

procedure TGrowingStrings.Clear;
begin
end;

procedure TGrowingStrings.Delete(Index: Integer);
begin
end;

procedure TGrowingStrings.Insert(Index: Integer; const S: string);
begin
end;

procedure TestEncodeFormBody;
var
  LClient: THTTPClient;
  LForm: TStringList;
  LGrowing: TGrowingStrings;
  LChunk: string;
  LBlock: Integer;
  LIndex: Integer;
  LBody: TBytes;
begin
  LClient := THTTPClient.Create;
  LForm := TStringList.Create;
  try
    CheckFormBody(LClient, 'empty form', LForm);
    LForm.Add('no separator');
    CheckFormBody(LClient, 'a line without "="', LForm);
    LForm.Add('=');
    LForm.Add('k=');
    LForm.Add('=v');
    LForm.Add('a=b=c');
    LForm.Add('no separator either');
    LForm.Add('username=mario.rossi@example.com');
    LForm.Add('password=p@ss w0rd!$&''()*+,;=%~"<>[]^`{|}\/?#:'#$00E8);
    CheckFormBody(LClient, 'empty names and values, "=" in a value, reserved characters', LForm);

    // Every UTF-16 code unit (#0, controls, lone surrogates), in names and values
    LForm.Clear;
    for LBlock := 0 to 255 do
    begin
      SetLength(LChunk, 256);
      for LIndex := 0 to 255 do
        LChunk[LIndex + Low(string)] := Char(LBlock * 256 + LIndex);
      LForm.Add(LChunk.Replace('=', '') + '=' + LChunk);
    end;
    CheckFormBody(LClient, 'every UTF-16 code unit', LForm);

    // Surrogate pairs, and halves at the edges of names and values
    LForm.Clear;
    LForm.Add('emoji='#$D83D#$DE00'x'#$D83D#$DE00);
    LForm.Add(#$DC00'name'#$D800'='#$DE00'value'#$D83D);
    LForm.Add(#$D83D#$DE00'='#$D83D);
    CheckFormBody(LClient, 'surrogate pairs and halves', LForm);

    // Lines read once: the body is the lines as first read, within the buffer measured for them
    LGrowing := TGrowingStrings.Create;
    try
      LBody := TIAM4DHTTPClientFactory.EncodeFormBody(LGrowing);
      Check('EncodeFormBody, TStrings whose Get changes: each line read once', LGrowing.Reads = 3,
        IntToStr(LGrowing.Reads));
      CheckEquals('EncodeFormBody, TStrings whose Get changes: the lines as first read',
        'k=' + StringOfChar('x', 1000) + '&k=' + StringOfChar('x', 2000) + '&k=' + StringOfChar('x', 3000),
        TEncoding.ASCII.GetString(LBody));
    finally
      LGrowing.Free;
    end;
  finally
    LForm.Free;
    LClient.Free;
  end;
end;

procedure TestKeycloakDiscovery;
var
  LClient: IIAM4DClient;
  LOutcome: TOutcome;
begin
  GServer.Reset;
  LClient := TIAM4DKeycloakClient.Create;
  LOutcome := Measure(
    procedure
    begin
      LClient.ConfigureAsync(ClientCredentialsConfig(GServer.URL(SLOW_MODE), TIMEOUT_MS)).Run
        .WaitForCompletion(30000, True);
    end);
  CheckTimedOut('ConfigureAsync, discovery headers after 6 s', DiscoveryURL(SLOW_MODE), LOutcome);
  LClient := nil;

  GServer.Reset;
  LOutcome := Measure(
    procedure
    begin
      BuildClientCredentials(GServer.URL(SLOW_MODE), TIMEOUT_MS);
    end);
  CheckTimedOut('Build, discovery headers after 6 s', DiscoveryURL(SLOW_MODE), LOutcome);
end;

procedure TestKeycloakToken;
var
  LClient: IIAM4DClient;
  LToken: string;
  LOutcome: TOutcome;
begin
  GServer.Reset;
  LClient := BuildClientCredentials(GServer.URL('ok'), TIMEOUT_MS);
  LToken := LClient.AuthenticateClient;
  Check('token request: access token', LToken.StartsWith('at-'), LToken);
  CheckEquals('token request: Content-Type', 'application/x-www-form-urlencoded', GServer.LastRequest.ContentType);
  Check('token request: client_credentials grant', GServer.LastRequest.Body.Contains('grant_type=client_credentials'),
    GServer.LastRequest.Body);

  GServer.Reset;
  GServer.DynamicMode := 'drip200';
  LOutcome := Measure(
    procedure
    begin
      LClient.AuthenticateClient;
    end);
  CheckTimedOut('AuthenticateClient, token response trickling', TokenURL, LOutcome);

  GServer.DynamicMode := 'ok';
  LOutcome := Measure(
    procedure
    begin
      LToken := LClient.AuthenticateClient;
    end);
  CheckNoError('same client after a timeout: new token', LOutcome);
end;

procedure TestKeycloakRenewal;
var
  LClient: IIAM4DClient;
  LToken: string;
  LOutcome: TOutcome;
begin
  GServer.Reset;
  GServer.TokenExpiresIn := 2;
  LClient := BuildClientCredentials(GServer.URL('ok'), TIMEOUT_MS, 0);
  LToken := LClient.AuthenticateClient;
  CheckEquals('token valid for 2 s, no expiry buffer: GetAccessToken reuses it', LToken, LClient.GetAccessToken);
  Sleep(2500);

  GServer.Reset;
  GServer.DynamicMode := SLOW_MODE;
  LOutcome := Measure(
    procedure
    begin
      LClient.GetAccessToken;
    end);
  CheckTimedOut('GetAccessToken renews the expired token, headers after 6 s', TokenURL, LOutcome);
end;

procedure TestKeycloakReconfigure;
var
  LClient: IIAM4DClient;
  LOutcome: TOutcome;
begin
  GServer.Reset;
  LClient := TIAM4DKeycloakClient.Create;
  LClient.ConfigureAsync(ClientCredentialsConfig(GServer.URL('ok'), 30000)).Run.WaitForCompletion(30000, True);
  // The HTTP client of the first configuration is kept for the following requests
  LClient.AuthenticateClient;
  LClient.ConfigureAsync(ClientCredentialsConfig(GServer.URL('ok'), TIMEOUT_MS)).Run.WaitForCompletion(30000, True);

  GServer.Reset;
  GServer.DynamicMode := 'drip200';
  LOutcome := Measure(
    procedure
    begin
      LClient.AuthenticateClient;
    end);
  CheckTimedOut('ConfigureAsync with a shorter timeout, token response trickling', TokenURL, LOutcome);
end;

procedure TestJWKS;
var
  LProviderObj: TIAM4DJWKSProvider;
  LProvider: IIAM4DJWKSProvider;
  LIssuer, LURL: string;
  LOutcome: TOutcome;
begin
  GServer.Reset;
  LProvider := TIAM4DJWKSProvider.Create(HTTPConfig);
  LIssuer := GServer.URL(SLOW_MODE, '/realms/' + REALM);
  LOutcome := Measure(
    procedure
    begin
      LProvider.GetPublicKey(LIssuer, 'kid-1').Free;
    end);
  CheckJWKSUnavailable('discovery headers after 6 s', DiscoveryURL(SLOW_MODE), LOutcome);

  GServer.Reset;
  LProviderObj := TIAM4DJWKSProvider.Create(HTTPConfig);
  LProvider := LProviderObj;
  LIssuer := GServer.URL('ok', '/realms/' + REALM);
  LURL := GServer.URL('drip200', '/jwks');
  LProviderObj.SetJWKSUri(LIssuer, LURL);
  LOutcome := Measure(
    procedure
    begin
      LProvider.GetPublicKey(LIssuer, 'kid-1').Free;
    end);
  CheckJWKSUnavailable('JWKS trickling', LURL, LOutcome);

  // A Retry-After is not waited for: the refresh fails at once (a ResponseTimeout that would leave room for it)
  GServer.Reset;
  LProvider := TIAM4DJWKSProvider.Create(HTTPConfig(5000));
  LIssuer := GServer.URL('status429ra2', '/realms/' + REALM);
  LOutcome := Measure(
    procedure
    begin
      LProvider.GetPublicKey(LIssuer, 'kid-1').Free;
    end);
  Check('JWKS provider, discovery 429 with Retry-After: 2: EIAM4DJWKSUnavailableException at once',
    (LOutcome.ErrorClass = 'EIAM4DJWKSUnavailableException') and (LOutcome.ElapsedMs < 1000), LOutcome.Describe);
  // The Retry-After of the server over the first backoff (1 s): the next attempt after 2 s
  Check('JWKS provider, discovery 429 with Retry-After: 2: RetryAfterSeconds 2', LOutcome.RetryAfterSeconds = 2,
    IntToStr(LOutcome.RetryAfterSeconds));
  CheckSentOnce('JWKS provider, discovery 429 with Retry-After: 2', DiscoveryURL('status429ra2'));

  GServer.Reset;
  LProviderObj := TIAM4DJWKSProvider.Create(HTTPConfig(5000));
  LProvider := LProviderObj;
  LIssuer := GServer.URL('ok', '/realms/' + REALM);
  LURL := GServer.URL('status503ra2', '/jwks');
  LProviderObj.SetJWKSUri(LIssuer, LURL);
  LOutcome := Measure(
    procedure
    begin
      LProvider.GetPublicKey(LIssuer, 'kid-1').Free;
    end);
  Check('JWKS provider, JWKS 503 with Retry-After: 2: EIAM4DJWKSUnavailableException at once',
    (LOutcome.ErrorClass = 'EIAM4DJWKSUnavailableException') and (LOutcome.ElapsedMs < 1000), LOutcome.Describe);
  Check('JWKS provider, JWKS 503 with Retry-After: 2: RetryAfterSeconds 2', LOutcome.RetryAfterSeconds = 2,
    IntToStr(LOutcome.RetryAfterSeconds));
  CheckSentOnce('JWKS provider, JWKS 503 with Retry-After: 2', LURL);
end;

/// <summary>GetPublicKey of kid-1, measured</summary>
function FetchKey(const AProvider: IIAM4DJWKSProvider; const AIssuer: string): TOutcome;
var
  LProvider: IIAM4DJWKSProvider;
  LIssuer: string;
begin
  LProvider := AProvider;
  LIssuer := AIssuer;
  Result := Measure(
    procedure
    begin
      LProvider.GetPublicKey(LIssuer, 'kid-1').Free;
    end);
end;

/// <summary>Requests to AURL once they reach AExpected, or after 5 seconds</summary>
function WaitForRequests(const AURL: string; AExpected: Integer): Integer;
var
  I: Integer;
begin
  // The loop runs at least once: Result is always assigned
  for I := 1 to 500 do
  begin
    Result := GServer.RequestCount(PathOf(AURL));
    if Result >= AExpected then
      Exit;
    Sleep(10);
  end;
end;

/// <summary>AOutcome is EIAM4DJWKSUnavailableException with ARetryAfter, at once</summary>
procedure CheckJWKSRetryAfter(const AName: string; const AOutcome: TOutcome; ARetryAfter: Integer);
begin
  Check(Format('%s: EIAM4DJWKSUnavailableException at once, RetryAfterSeconds %d', [AName, ARetryAfter]),
    (AOutcome.ErrorClass = 'EIAM4DJWKSUnavailableException') and (AOutcome.ElapsedMs < 1000) and
    (AOutcome.RetryAfterSeconds = ARetryAfter),
    Format('%s, RetryAfterSeconds %d', [AOutcome.Describe, AOutcome.RetryAfterSeconds]));
end;

/// <summary>
/// The JWKS provider after a failed refresh: the next one after 1, 2, 4... seconds, the Retry-After
/// of the server as the least, the refresh interval as the most; the request never waits
/// </summary>
procedure TestJWKSBackoff;
var
  LProviderObj: TIAM4DJWKSProvider;
  LProvider: IIAM4DJWKSProvider;
  LIssuer, LURL: string;
  LOutcome: TOutcome;
  LCount: Integer;

  procedure NewProvider(AMinRefreshSeconds: Integer);
  begin
    GServer.Reset;
    LProviderObj := TIAM4DJWKSProvider.Create(HTTPConfig(5000));
    LProvider := LProviderObj;
    LProviderObj.SetMinRefreshIntervalSeconds(AMinRefreshSeconds);
    LProviderObj.SetJWKSUri(LIssuer, LURL);
  end;

begin
  LIssuer := GServer.URL('ok', '/realms/' + REALM);
  // The mode of the JWKS endpoint is set by the test (DynamicMode)
  LURL := GServer.URL('dyn', '/jwks-kid-1');

  // Retry-After: 1, then the endpoint back: the key after about 1 s, not after the 30 s interval
  NewProvider(30);
  GServer.DynamicMode := 'status503ra1';
  CheckJWKSRetryAfter('JWKS 503 with Retry-After: 1', FetchKey(LProvider, LIssuer), 1);
  CheckSentOnce('JWKS 503 with Retry-After: 1', LURL);
  CheckJWKSRetryAfter('JWKS 503 with Retry-After: 1, before the next attempt', FetchKey(LProvider, LIssuer), 1);
  CheckSentOnce('JWKS 503 with Retry-After: 1, before the next attempt', LURL);
  GServer.DynamicMode := 'ok';
  Sleep(1100);
  CheckNoError('JWKS back 1 s after a 503 with Retry-After: 1: key fetched', FetchKey(LProvider, LIssuer));
  LCount := GServer.RequestCount(PathOf(LURL));
  Check('JWKS back after the backoff: one more request', LCount = 2, Format('%d requests', [LCount]));

  // No Retry-After: 1, 2, 4 seconds (GetWithRetry sends 3 requests per refresh)
  NewProvider(30);
  GServer.DynamicMode := 'status503';
  CheckJWKSRetryAfter('JWKS 503, first failure', FetchKey(LProvider, LIssuer), 1);
  Sleep(1100);
  CheckJWKSRetryAfter('JWKS 503, second failure', FetchKey(LProvider, LIssuer), 2);
  Sleep(2100);
  CheckJWKSRetryAfter('JWKS 503, third failure', FetchKey(LProvider, LIssuer), 4);
  LOutcome := FetchKey(LProvider, LIssuer);
  Check('JWKS 503, before the fourth attempt: the seconds left',
    (LOutcome.ErrorClass = 'EIAM4DJWKSUnavailableException') and (LOutcome.RetryAfterSeconds >= 1) and
    (LOutcome.RetryAfterSeconds <= 4), Format('%s, RetryAfterSeconds %d', [LOutcome.Describe, LOutcome.RetryAfterSeconds]));
  LCount := GServer.RequestCount(PathOf(LURL));
  Check('JWKS 503: three refreshes of three requests', LCount = 9, Format('%d requests', [LCount]));

  // The Retry-After of the server over the backoff
  NewProvider(30);
  GServer.DynamicMode := 'status503ra5';
  CheckJWKSRetryAfter('JWKS 503 with Retry-After: 5', FetchKey(LProvider, LIssuer), 5);

  // The refresh interval bounds the backoff and the Retry-After of the server
  NewProvider(2);
  GServer.DynamicMode := 'status503ra10';
  CheckJWKSRetryAfter('interval 2 s, JWKS 503 with Retry-After: 10', FetchKey(LProvider, LIssuer), 2);
  NewProvider(2);
  GServer.DynamicMode := 'status503';
  CheckJWKSRetryAfter('interval 2 s, JWKS 503, first failure', FetchKey(LProvider, LIssuer), 1);
  Sleep(1100);
  CheckJWKSRetryAfter('interval 2 s, JWKS 503, second failure', FetchKey(LProvider, LIssuer), 2);
  Sleep(2100);
  CheckJWKSRetryAfter('interval 2 s, JWKS 503, third failure (not 4)', FetchKey(LProvider, LIssuer), 2);

  // Background refresh of an expired key: the same backoff. Interval 3 s: the refresh of the expired
  // key comes after it; the failure is tried again after 1 s, not 3
  NewProvider(3);
  LProvider.SetCacheTTL(1);
  CheckNoError('background refresh: key cached', FetchKey(LProvider, LIssuer));
  Sleep(3200);
  GServer.DynamicMode := 'status503ra1';
  LOutcome := FetchKey(LProvider, LIssuer);
  Check('background refresh: expired key served at once', (LOutcome.ErrorClass = '') and (LOutcome.ElapsedMs < 1000),
    LOutcome.Describe);
  LCount := WaitForRequests(LURL, 2);
  Check('background refresh: one failed request', LCount = 2, Format('%d requests', [LCount]));
  // Its failure recorded
  Sleep(200);
  CheckNoError('background refresh: expired key served after the failure', FetchKey(LProvider, LIssuer));
  LCount := GServer.RequestCount(PathOf(LURL));
  Check('background refresh: no request before the 1 s backoff', LCount = 2, Format('%d requests', [LCount]));
  GServer.DynamicMode := 'ok';
  Sleep(1100);
  CheckNoError('background refresh: expired key served after the backoff', FetchKey(LProvider, LIssuer));
  LCount := WaitForRequests(LURL, 3);
  Check('background refresh: tried again after the backoff, not after the interval', LCount = 3,
    Format('%d requests', [LCount]));
  // Its end, before the provider is released
  Sleep(300);
end;

type
  /// <summary>Admin API client that tells the timeouts of the HTTP client an operation runs on</summary>
  TAdminPoolProbe = class(TIAM4DKeycloakAdminBase)
  public
    function OperationTimeouts: string;
  end;

function TAdminPoolProbe.OperationTimeouts: string;
begin
  Result := ExecuteWithAuth<string>(
    function(AClient: THTTPClient): string
    begin
      Result := Format('%d/%d', [AClient.ConnectionTimeout, AClient.ResponseTimeout]);
    end);
end;

/// <summary>
/// Admin API through a client configured again: its operations run on HTTP clients of the new
/// configuration, not on the idle ones of the previous
/// </summary>
procedure TestAdminPoolAfterConfigure;
var
  LClient: IIAM4DClient;
  LProbe: TAdminPoolProbe;
begin
  GServer.Reset;
  LClient := BuildClientCredentials(GServer.URL('ok'), 5678);
  LProbe := TAdminPoolProbe.Create(LClient, GServer.URL('ok'), REALM);
  try
    CheckEquals('Admin API through the client: timeouts of its configuration',
      Format('%d/%d', [TIMEOUT_MS, 5678]), LProbe.OperationTimeouts);
    (LClient as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New
      .ForClientCredentials(GServer.URL('ok'), REALM, CLIENT_ID, CLIENT_SECRET)
      .WithConnectionTimeout(2222)
      .WithResponseTimeout(3333)
      .Config);
    CheckEquals('Admin API through the client configured again: timeouts of the new configuration',
      '2222/3333', LProbe.OperationTimeouts);
  finally
    LProbe.Free;
  end;
end;

procedure TestAdminAPI;
var
  LUsers: IIAM4DUserManager;
  LID: string;
  LOutcome: TOutcome;
begin
  GServer.Reset;
  LUsers := TIAM4DKeycloakUserManager.Create('token', GServer.URL(SLOW_MODE), REALM, HTTPConfig);
  LOutcome := Measure(
    procedure
    begin
      LUsers.CreateUser(TIAM4DUser.Create('mario', 'mario@example.com'));
    end);
  CheckTimedOut('CreateUser, headers after 6 s', GServer.URL(SLOW_MODE, '/admin/realms/' + REALM + '/users'),
    LOutcome);

  GServer.Reset;
  LUsers := TIAM4DKeycloakUserManager.Create('token', GServer.URL('ok'), REALM, HTTPConfig);
  LID := LUsers.CreateUser(TIAM4DUser.Create('mario', 'mario@example.com'));
  CheckEquals('CreateUser: ID from Location', 'new-user-id', LID);
  CheckEquals('CreateUser: method', 'POST', GServer.LastRequest.Method);
  CheckEquals('CreateUser: Content-Type', 'application/json', GServer.LastRequest.ContentType);
  Check('CreateUser: user in the body', GServer.LastRequest.Body.Contains('"username":"mario"'),
    GServer.LastRequest.Body);
end;

procedure TestUserManager;
var
  LUsers: IIAM4DUserManager;
  LUsersAsync: IIAM4DUserManagerAsync;
  LUser: TIAM4DUser;
  LOutcome: TOutcome;
begin
  GServer.Reset;
  LUsers := TIAM4DKeycloakUserManager.Create('token', GServer.URL('drip200'), REALM, HTTPConfig);
  LOutcome := Measure(
    procedure
    begin
      LUsers.GetUserByUsername('mario');
    end);
  CheckTimedOut('GetUserByUsername (GET), body trickling',
    GServer.URL('drip200', '/admin/realms/' + REALM + '/users?username=mario&exact=true'), LOutcome);

  // The async manager hands the same exception to the operation
  GServer.Reset;
  LUsersAsync := TIAM4DKeycloakUserManagerAsync.Create(LUsers);
  LOutcome := Measure(
    procedure
    begin
      LUsersAsync.GetUserByUsernameAsync('mario').Run.WaitForCompletion(30000, True);
    end);
  CheckTimedOut('GetUserByUsernameAsync, body trickling',
    GServer.URL('drip200', '/admin/realms/' + REALM + '/users?username=mario&exact=true'), LOutcome);
  LUsersAsync := nil;

  GServer.Reset;
  LUsers := TIAM4DKeycloakUserManager.Create('token', GServer.URL(SLOW_MODE), REALM, HTTPConfig);
  LOutcome := Measure(
    procedure
    begin
      LUsers.DeleteUser('user-1');
    end);
  CheckTimedOut('DeleteUser (DELETE), headers after 6 s',
    GServer.URL(SLOW_MODE, '/admin/realms/' + REALM + '/users/user-1'), LOutcome);

  GServer.Reset;
  LOutcome := Measure(
    procedure
    begin
      LUsers.SendVerifyEmail('user-1');
    end);
  CheckTimedOut('SendVerifyEmail (PUT), headers after 6 s',
    GServer.URL(SLOW_MODE, '/admin/realms/' + REALM + '/users/user-1/send-verify-email'), LOutcome);

  // Requests as before on a normal server
  GServer.Reset;
  LUsers := TIAM4DKeycloakUserManager.Create('token', GServer.URL('ok'), REALM, HTTPConfig);
  LUser := LUsers.GetUserByUsername('mario');
  CheckEquals('GetUserByUsername: user', 'mario', LUser.Username);
  CheckEquals('GetUserByUsername: request', 'GET /ok/admin/realms/' + REALM + '/users?username=mario&exact=true',
    GServer.LastRequest.Method + ' ' + GServer.LastRequest.Path);
  LUsers.SendVerifyEmail('user-1');
  CheckEquals('SendVerifyEmail: request', 'PUT /ok/admin/realms/' + REALM + '/users/user-1/send-verify-email',
    GServer.LastRequest.Method + ' ' + GServer.LastRequest.Path);
  CheckEquals('SendVerifyEmail: empty body', '', GServer.LastRequest.Body);
  LUsers.DeleteUser('user-1');
  CheckEquals('DeleteUser: request', 'DELETE /ok/admin/realms/' + REALM + '/users/user-1',
    GServer.LastRequest.Method + ' ' + GServer.LastRequest.Path);
end;

procedure TestUnknownRequiredActions;
const
  OTHERS = '"VERIFY_PROFILE","custom-action"';
var
  LUsers: IIAM4DUserManager;
  LTry: TIAM4DUserTryResult;
  LUser: TIAM4DUser;
  LActions: TArray<TIAM4DRequiredAction>;
  LJSON: TJSONObject;
  LBody: string;
begin
  GServer.Reset;
  LUsers := TIAM4DKeycloakUserManager.Create('token', GServer.URL('ok'), REALM, HTTPConfig);
  // Reading a user with actions not in TIAM4DRequiredAction does not fail
  LTry := LUsers.TryGetUserByUsername('anna');
  Check('unknown required actions: user read', LTry.Found);
  LUser := LTry.User;
  Check('unknown required actions: known ones in RequiredActions',
    (Length(LUser.RequiredActions) = 1) and LUser.HasRequiredAction(raUpdatePassword));
  CheckEquals('unknown required actions: the others as Keycloak names them', 'VERIFY_PROFILE,custom-action',
    string.Join(',', LUser.OtherRequiredActions));
  LActions := LUsers.GetUserRequiredActions('user-2');
  Check('GetUserRequiredActions: the known ones, no exception',
    (Length(LActions) = 1) and (LActions[0] = raUpdatePassword));

  // The PUT replaces the whole list: the unknown actions stay
  LUsers.RemoveUserRequiredActions('user-2', [raUpdatePassword]);
  CheckEquals('RemoveUserRequiredActions: request', 'PUT /ok/admin/realms/' + REALM + '/users/user-2',
    GServer.LastRequest.Method + ' ' + GServer.LastRequest.Path);
  LBody := GServer.LastRequest.Body;
  Check('RemoveUserRequiredActions: unknown actions kept', LBody.Contains('"requiredActions":[' + OTHERS + ']'),
    LBody);

  // LUpdateJSON owns the array: no double free (EInvalidPointer)
  LUsers.SetUserRequiredActions('user-2', [raVerifyEmail]);
  CheckEquals('SetUserRequiredActions: body', '{"requiredActions":["VERIFY_EMAIL"]}', GServer.LastRequest.Body);

  LUsers.UpdateUser(LUser);
  LBody := GServer.LastRequest.Body;
  Check('UpdateUser: unknown actions sent back',
    LBody.Contains('"requiredActions":["UPDATE_PASSWORD",' + OTHERS + ']'), LBody);

  // TIAM4DUserHelper (FromJSON / ToJSON) as well
  LJSON := TJSONObject.ParseJSONValue('{"id":"user-2","username":"anna","requiredActions":[' + OTHERS + ']}')
    as TJSONObject;
  try
    LUser := TIAM4DUser.FromJSON(LJSON);
  finally
    LJSON.Free;
  end;
  Check('FromJSON: unknown actions in OtherRequiredActions',
    (Length(LUser.RequiredActions) = 0) and (string.Join(',', LUser.OtherRequiredActions) = 'VERIFY_PROFILE,custom-action'));
  LJSON := LUser.ToJSON;
  try
    Check('ToJSON: unknown actions sent', LJSON.ToJSON.Contains('"requiredActions":[' + OTHERS + ']'), LJSON.ToJSON);
  finally
    LJSON.Free;
  end;
end;

procedure TestIdentityProviderManager;
var
  LIdPs: IIAM4DIdentityProviderManager;
  LOutcome: TOutcome;
begin
  GServer.Reset;
  LIdPs := TIAM4DKeycloakIdentityProviderManager.Create('token', GServer.URL('drip200'), REALM, HTTPConfig);
  LOutcome := Measure(
    procedure
    begin
      LIdPs.GetIdentityProviders('', 0, 10);
    end);
  CheckTimedOut('GetIdentityProviders (GET), body trickling',
    GServer.URL('drip200', '/admin/realms/' + REALM + '/identity-provider/instances?first=0&max=10'), LOutcome);

  GServer.Reset;
  LIdPs := TIAM4DKeycloakIdentityProviderManager.Create('token', GServer.URL(SLOW_MODE), REALM, HTTPConfig);
  LOutcome := Measure(
    procedure
    begin
      LIdPs.DeleteIdentityProvider('entra');
    end);
  CheckTimedOut('DeleteIdentityProvider (DELETE), headers after 6 s',
    GServer.URL(SLOW_MODE, '/admin/realms/' + REALM + '/identity-provider/instances/entra'), LOutcome);

  GServer.Reset;
  LOutcome := Measure(
    procedure
    begin
      LIdPs.CreateIdentityProvider(TIAM4DIdentityProvider.Create('entra', IAM4D_IDP_PROVIDER_OIDC));
    end);
  CheckTimedOut('CreateIdentityProvider (POST with JSON), headers after 6 s',
    GServer.URL(SLOW_MODE, '/admin/realms/' + REALM + '/identity-provider/instances'), LOutcome);

  // Requests as before on a normal server
  GServer.Reset;
  LIdPs := TIAM4DKeycloakIdentityProviderManager.Create('token', GServer.URL('ok'), REALM, HTTPConfig);
  Check('GetIdentityProviders: empty list', Length(LIdPs.GetIdentityProviders('', 0, 10)) = 0);
  CheckEquals('GetIdentityProviders: request', 'GET /ok/admin/realms/' + REALM +
    '/identity-provider/instances?first=0&max=10', GServer.LastRequest.Method + ' ' + GServer.LastRequest.Path);
  LIdPs.CreateIdentityProvider(TIAM4DIdentityProvider.Create('entra', IAM4D_IDP_PROVIDER_OIDC));
  CheckEquals('CreateIdentityProvider: Content-Type', 'application/json', GServer.LastRequest.ContentType);
  Check('CreateIdentityProvider: provider in the body', GServer.LastRequest.Body.Contains('"alias":"entra"'),
    GServer.LastRequest.Body);
  LIdPs.DeleteIdentityProvider('entra');
  CheckEquals('DeleteIdentityProvider: request', 'DELETE /ok/admin/realms/' + REALM + '/identity-provider/instances/entra',
    GServer.LastRequest.Method + ' ' + GServer.LastRequest.Path);
end;

/// <summary>
/// Admin API: a body over IAM4D_ADMIN_MAX_RESPONSE_BYTES, whatever the status, raises
/// EIAM4DResponseTooLargeException and is sent once; a body at the limit is read
/// </summary>
procedure TestAdminResponseLimit;
const
  LIMIT = IAM4D_ADMIN_MAX_RESPONSE_BYTES;
var
  LOver, LAtLimit, LURL: string;
  LUsers: IIAM4DUserManager;
  LUsersAsync: IIAM4DUserManagerAsync;
  LIdPs: IIAM4DIdentityProviderManager;
  LUser: TIAM4DUser;
  LOutcome: TOutcome;
begin
  LOver := 'big' + IntToStr(LIMIT + 1);
  LAtLimit := 'pad' + IntToStr(LIMIT);

  // User manager: a request of its own (GET), also through the async manager
  GServer.Reset;
  LUsers := TIAM4DKeycloakUserManager.Create('token', GServer.URL(LOver), REALM, HTTPConfig(5000));
  LURL := GServer.URL(LOver, '/admin/realms/' + REALM + '/users?username=mario&exact=true');
  LOutcome := Measure(
    procedure
    begin
      LUsers.GetUserByUsername('mario');
    end);
  CheckTooLarge('GetUserByUsername (GET), limit + 1 byte', LURL, LIMIT, LOutcome);

  GServer.Reset;
  LUsersAsync := TIAM4DKeycloakUserManagerAsync.Create(LUsers);
  LOutcome := Measure(
    procedure
    begin
      LUsersAsync.GetUserByUsernameAsync('mario').Run.WaitForCompletion(30000, True);
    end);
  CheckTooLarge('GetUserByUsernameAsync, limit + 1 byte', LURL, LIMIT, LOutcome);
  LUsersAsync := nil;

  // SendJSONRequest (POST with JSON)
  GServer.Reset;
  LURL := GServer.URL(LOver, '/admin/realms/' + REALM + '/users');
  LOutcome := Measure(
    procedure
    begin
      LUsers.CreateUser(TIAM4DUser.Create('mario', 'mario@example.com'));
    end);
  CheckTooLarge('CreateUser (SendJSONRequest), limit + 1 byte', LURL, LIMIT, LOutcome);

  // An error status: the limit, not EIAM4DHTTPServerErrorException; a 503 is not sent again
  GServer.Reset;
  LUsers := TIAM4DKeycloakUserManager.Create('token', GServer.URL(LOver + 's503'), REALM, HTTPConfig(5000));
  LURL := GServer.URL(LOver + 's503', '/admin/realms/' + REALM + '/users/user-1');
  LOutcome := Measure(
    procedure
    begin
      LUsers.DeleteUser('user-1');
    end);
  CheckTooLarge('DeleteUser (DELETE), 503 of limit + 1 byte', LURL, LIMIT, LOutcome);

  // At the limit: read and parsed (more than the 1 MiB of the protocol endpoints)
  GServer.Reset;
  LUsers := TIAM4DKeycloakUserManager.Create('token', GServer.URL(LAtLimit), REALM, HTTPConfig(5000));
  LOutcome := Measure(
    procedure
    begin
      LUser := LUsers.GetUserByUsername('mario');
    end);
  CheckNoError('GetUserByUsername, body of exactly the limit: no error', LOutcome);
  if LOutcome.ErrorClass = '' then
    CheckEquals('GetUserByUsername, body of exactly the limit: user', 'mario', LUser.Username);

  // Identity provider manager: GET, DELETE with 500, JSON POST with 400 (not sent again without
  // hideOnLoginPage: that needs the body)
  GServer.Reset;
  LIdPs := TIAM4DKeycloakIdentityProviderManager.Create('token', GServer.URL(LOver), REALM, HTTPConfig(5000));
  LURL := GServer.URL(LOver, '/admin/realms/' + REALM + '/identity-provider/instances?first=0&max=10');
  LOutcome := Measure(
    procedure
    begin
      LIdPs.GetIdentityProviders('', 0, 10);
    end);
  CheckTooLarge('GetIdentityProviders (GET), limit + 1 byte', LURL, LIMIT, LOutcome);

  GServer.Reset;
  LIdPs := TIAM4DKeycloakIdentityProviderManager.Create('token', GServer.URL(LOver + 's500'), REALM,
    HTTPConfig(5000));
  LURL := GServer.URL(LOver + 's500', '/admin/realms/' + REALM + '/identity-provider/instances/entra');
  LOutcome := Measure(
    procedure
    begin
      LIdPs.DeleteIdentityProvider('entra');
    end);
  CheckTooLarge('DeleteIdentityProvider (DELETE), 500 of limit + 1 byte', LURL, LIMIT, LOutcome);

  GServer.Reset;
  LIdPs := TIAM4DKeycloakIdentityProviderManager.Create('token', GServer.URL(LOver + 's400'), REALM,
    HTTPConfig(5000));
  LURL := GServer.URL(LOver + 's400', '/admin/realms/' + REALM + '/identity-provider/instances');
  LOutcome := Measure(
    procedure
    begin
      LIdPs.CreateIdentityProvider(TIAM4DIdentityProvider.Create('entra', IAM4D_IDP_PROVIDER_OIDC));
    end);
  CheckTooLarge('CreateIdentityProvider (JSON POST), 400 of limit + 1 byte', LURL, LIMIT, LOutcome);

  GServer.Reset;
  LIdPs := TIAM4DKeycloakIdentityProviderManager.Create('token', GServer.URL(LAtLimit), REALM, HTTPConfig(5000));
  LOutcome := Measure(
    procedure
    begin
      Check('GetIdentityProviders, body of exactly the limit: empty list',
        Length(LIdPs.GetIdentityProviders('', 0, 10)) = 0);
    end);
  CheckNoError('GetIdentityProviders, body of exactly the limit: no error', LOutcome);
end;

/// <summary>
/// MaxResponseBytes of the Admin API managers: IAM4D_ADMIN_MAX_RESPONSE_BYTES by default, a lower
/// limit applies to the next request (also through an async manager on it), 0 reads any length, a
/// negative value is refused
/// </summary>
procedure TestAdminResponseLimitProperty;
const
  LIMIT = 1024 * 1024;
var
  LOver, LURL: string;
  LUsers: IIAM4DUserManager;
  LUsersAsync: IIAM4DUserManagerAsync;
  LIdPs: IIAM4DIdentityProviderManager;
  LManager: TIAM4DKeycloakUserManager;
  LUser: TIAM4DUser;
  LOutcome: TOutcome;
  LRaised: Boolean;
begin
  LOver := 'big' + IntToStr(LIMIT + 1);
  GServer.Reset;
  LUsers := TIAM4DKeycloakUserManager.Create('token', GServer.URL(LOver), REALM, HTTPConfig(5000));
  LManager := LUsers as TIAM4DKeycloakUserManager;
  Check('MaxResponseBytes: IAM4D_ADMIN_MAX_RESPONSE_BYTES by default',
    LManager.MaxResponseBytes = IAM4D_ADMIN_MAX_RESPONSE_BYTES, IntToStr(LManager.MaxResponseBytes));

  LRaised := False;
  try
    LManager.MaxResponseBytes := -1;
  except
    on EArgumentOutOfRangeException do
      LRaised := True;
  end;
  Check('MaxResponseBytes -1: EArgumentOutOfRangeException', LRaised);
  Check('MaxResponseBytes -1 refused: limit unchanged', LManager.MaxResponseBytes = IAM4D_ADMIN_MAX_RESPONSE_BYTES,
    IntToStr(LManager.MaxResponseBytes));

  // A lower limit: a body that the default reads is now too large
  LManager.MaxResponseBytes := LIMIT;
  LURL := GServer.URL(LOver, '/admin/realms/' + REALM + '/users?username=mario&exact=true');
  LOutcome := Measure(
    procedure
    begin
      LUsers.GetUserByUsername('mario');
    end);
  CheckTooLarge('MaxResponseBytes 1 MiB: GetUserByUsername, 1 MiB + 1 byte', LURL, LIMIT, LOutcome);

  GServer.Reset;
  LUsersAsync := TIAM4DKeycloakUserManagerAsync.Create(LUsers);
  LOutcome := Measure(
    procedure
    begin
      LUsersAsync.GetUserByUsernameAsync('mario').Run.WaitForCompletion(30000, True);
    end);
  CheckTooLarge('MaxResponseBytes 1 MiB: async manager on it, 1 MiB + 1 byte', LURL, LIMIT, LOutcome);
  LUsersAsync := nil;

  // No limit: a body over the default is read and parsed
  GServer.Reset;
  LUsers := TIAM4DKeycloakUserManager.Create('token', GServer.URL('pad' + IntToStr(IAM4D_ADMIN_MAX_RESPONSE_BYTES + 1)),
    REALM, HTTPConfig(5000));
  (LUsers as TIAM4DKeycloakUserManager).MaxResponseBytes := 0;
  LOutcome := Measure(
    procedure
    begin
      LUser := LUsers.GetUserByUsername('mario');
    end);
  CheckNoError('MaxResponseBytes 0: body of 16 MiB + 1 byte read', LOutcome);
  if LOutcome.ErrorClass = '' then
    CheckEquals('MaxResponseBytes 0: user', 'mario', LUser.Username);

  // The identity provider manager has the same property
  GServer.Reset;
  LIdPs := TIAM4DKeycloakIdentityProviderManager.Create('token', GServer.URL(LOver), REALM, HTTPConfig(5000));
  (LIdPs as TIAM4DKeycloakIdentityProviderManager).MaxResponseBytes := LIMIT;
  LURL := GServer.URL(LOver, '/admin/realms/' + REALM + '/identity-provider/instances?first=0&max=10');
  LOutcome := Measure(
    procedure
    begin
      LIdPs.GetIdentityProviders('', 0, 10);
    end);
  CheckTooLarge('identity provider manager, MaxResponseBytes 1 MiB: 1 MiB + 1 byte', LURL, LIMIT, LOutcome);
end;

/// <summary>
/// TIAM4DAuthorizedHTTPClient.MaxResponseBytes: no limit by default; with one, a longer body raises
/// EIAM4DResponseTooLargeException, a 401 included (not retried with a new token)
/// </summary>
procedure TestAuthorizedHTTPResponseLimit;
const
  LIMIT = 1024 * 1024;
  BIG = 'big2097152';
var
  LClient: IIAM4DClient;
  LAPI: TIAM4DAuthorizedHTTPClient;
  LResponse: IHTTPResponse;
  LURL, LTarget: string;
  LOutcome: TOutcome;
  LCount: Integer;
begin
  GServer.Reset;
  LClient := BuildClientCredentials(GServer.URL('ok'), 5000);
  LClient.AuthenticateClient;
  LAPI := TIAM4DAuthorizedHTTPClient.Create(LClient);
  try
    LAPI.HTTPClient.ResponseTimeout := 5000;
    Check('MaxResponseBytes: 0 by default', LAPI.MaxResponseBytes = 0, IntToStr(LAPI.MaxResponseBytes));
    GServer.Reset;
    LResponse := LAPI.Get(GServer.URL(BIG, '/api'));
    Check('AuthorizedHTTP without a limit: 2 MiB read whole', (LResponse.StatusCode = 200) and
      (Length(LResponse.ContentAsString) = 2097152), Format('%d, %d', [LResponse.StatusCode,
      Length(LResponse.ContentAsString)]));
    LResponse := nil;

    LAPI.MaxResponseBytes := LIMIT;
    for LTarget in TArray<string>.Create(GServer.URL(BIG, '/api?x=1'), GServer.URL(BIG + 's500', '/api')) do
    begin
      LURL := LTarget;
      GServer.Reset;
      LOutcome := Measure(
        procedure
        begin
          LAPI.Get(LURL);
        end);
      CheckTooLarge('AuthorizedHTTP Get, 2 MiB over 1 MiB, ' + PathOf(LURL), LURL, LIMIT, LOutcome);
    end;

    GServer.Reset;
    LURL := GServer.URL(BIG + 's401', '/api');
    LOutcome := Measure(
      procedure
      begin
        LAPI.Get(LURL);
      end);
    CheckTooLarge('AuthorizedHTTP Get, 401 of 2 MiB', LURL, LIMIT, LOutcome);
    LCount := GServer.RequestCount('/token');
    Check('AuthorizedHTTP, 401 over the limit: token not renewed', LCount = 0, Format('%d token requests', [LCount]));

    GServer.Reset;
    LURL := GServer.URL(BIG + 's201', '/api');
    LOutcome := Measure(
      procedure
      begin
        LAPI.Post(LURL, '{"a":1}', 'application/json');
      end);
    CheckTooLarge('AuthorizedHTTP Post, 201 of 2 MiB', LURL, LIMIT, LOutcome);

    // At the limit: whole body, and the request body sent
    GServer.Reset;
    LResponse := LAPI.Post(GServer.URL('big' + IntToStr(LIMIT), '/api'), '{"a":1}', 'application/json');
    Check('AuthorizedHTTP Post, body of exactly the limit: read whole', (LResponse.StatusCode = 200) and
      (Length(LResponse.ContentAsString) = LIMIT), Format('%d, %d', [LResponse.StatusCode,
      Length(LResponse.ContentAsString)]));
    CheckEquals('AuthorizedHTTP Post with a limit: request body', '{"a":1}', GServer.LastRequest.Body);
    LResponse := nil;
  finally
    LAPI.Free;
  end;
end;

procedure TestBuildWaitsForDiscovery;
var
  LClient: IIAM4DClient;
  LOutcome: TOutcome;
begin
  // Build waited at most 30 s, then released the client still being configured
  GServer.Reset;
  LOutcome := Measure(
    procedure
    begin
      LClient := BuildClientCredentials(GServer.URL('hdr31000'), 45000);
    end);
  CheckNoError(Format('timeout 45 s, discovery answering after 31 s: Build succeeds (%d ms)', [LOutcome.ElapsedMs]),
    LOutcome);
  Check('client configured', Assigned(LClient) and (LClient.Issuer = GServer.URL('hdr31000', '/realms/' + REALM)));
end;

// ---------------------------------------------------------------------------
// Watchdog
// ---------------------------------------------------------------------------

procedure StartWatchdog;
begin
  GWatchdogStop := TEvent.Create(nil, True, False, '');
  GWatchdog := TThread.CreateAnonymousThread(
    procedure
    begin
      while GWatchdogStop.WaitFor(250) = wrTimeout do
      begin
        if (GDeadline <> 0) and (TThread.GetTickCount64 > GDeadline) then
        begin
          Writeln('  FAIL  hang in "', GCurrentTest, '"');
          Flush(Output);
          {$IFDEF MSWINDOWS}
          ExitProcess(98);
          {$ELSE}
          _exit(98);
          {$ENDIF}
        end;
      end;
    end);
  GWatchdog.FreeOnTerminate := False;
  GWatchdog.Start;
end;

procedure StopWatchdog;
begin
  GWatchdogStop.SetEvent;
  GWatchdog.WaitFor;
  FreeAndNil(GWatchdog);
  FreeAndNil(GWatchdogStop);
end;

procedure RunTest(const AName: string; const ATest: TProc);
begin
  Writeln(AName);
  Flush(Output);
  GCurrentTest := AName;
  GDeadline := TThread.GetTickCount64 + TEST_DEADLINE_MS;
  try
    ATest();
  except
    on E: Exception do
    begin
      Inc(GFailed);
      Writeln('  FAIL  unexpected ', E.ClassName, ': ', E.Message);
    end;
  end;
  GDeadline := 0;
end;

begin
  ReportMemoryLeaksOnShutdown := True;
  IsMultiThread := True;

  StartWatchdog;
  try
    try
      GServer := TSlowServer.Create;
    except
      on E: Exception do
      begin
        Writeln('Cannot start the slow server: ', E.Message);
        ExitCode := 99;
        Exit;
      end;
    end;
    try
      Writeln(Format('Slow server on %s, timeouts %d ms', [GServer.URL('ok'), TIMEOUT_MS]));
      RunTest('Timeouts of the HTTP clients', TestClientConfiguration);
      RunTest('Builder timeouts', TestBuilderTimeouts);
      RunTest('Builder timeout methods', TestBuilderTimeoutMethods);
      RunTest('GetWithRetry (discovery and JWKS requests)', TestGetWithRetry);
      RunTest('PostFormUrlEncodedWithRetry', TestPostForm);
      RunTest('EncodeFormBody', TestEncodeFormBody);
      RunTest('Network errors and retryable statuses', TestNetworkErrors);
      RunTest('Retry-After (GetWithRetry and PostFormUrlEncodedWithRetry)', TestRetryAfter);
      RunTest('Size limit of the response body', TestResponseLimit);
      RunTest('Size limit of token, UserInfo, revocation and end session responses', TestProtocolResponseLimit);
      RunTest('Keycloak client: discovery', TestKeycloakDiscovery);
      RunTest('Keycloak client: token request', TestKeycloakToken);
      RunTest('Keycloak client: token renewal', TestKeycloakRenewal);
      RunTest('Keycloak client: configured again', TestKeycloakReconfigure);
      RunTest('JWKS provider', TestJWKS);
      RunTest('JWKS provider: backoff after a failed refresh', TestJWKSBackoff);
      RunTest('Admin API', TestAdminAPI);
      RunTest('Admin API through a client configured again', TestAdminPoolAfterConfigure);
      RunTest('User manager', TestUserManager);
      RunTest('Required actions not in TIAM4DRequiredAction', TestUnknownRequiredActions);
      RunTest('Identity provider manager', TestIdentityProviderManager);
      RunTest('Size limit of the Admin API responses', TestAdminResponseLimit);
      RunTest('MaxResponseBytes of the Admin API managers', TestAdminResponseLimitProperty);
      RunTest('Size limit of TIAM4DAuthorizedHTTPClient', TestAuthorizedHTTPResponseLimit);
      RunTest('Build waits for a slow discovery (31 s)', TestBuildWaitsForDiscovery);
      // Let pool threads release their closures before the leak report
      Sleep(500);
    finally
      GServer.Free;
      GServer := nil;
    end;
  finally
    StopWatchdog;
  end;

  if GetEnvironmentVariable('IAM4D_TEST_LEAK') = '1' then
  begin
    GLeak := TObject.Create;
    Writeln('IAM4D_TEST_LEAK=1: one ', GLeak.ClassName, ' leaked on purpose');
  end;

  Writeln;
  Writeln(Format('Passed: %d  Failed: %d', [GPassed, GFailed]));
  ExitCode := GFailed;
end.
