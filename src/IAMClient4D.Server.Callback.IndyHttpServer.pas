{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.Server.Callback.IndyHttpServer.pas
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

unit IAMClient4D.Server.Callback.IndyHttpServer;

interface

uses
  System.SysUtils,
  System.Classes,
  IdCustomHTTPServer,
  IdHTTPServer,
  IdContext,
  IdGlobal,
  IAMClient4D.Server.Callback.Core;

type
  /// <summary>
  /// Indy-based HTTP callback server for OAuth2 redirects.
  /// </summary>
  /// <remarks>
  /// Implementation: Uses TIdHTTPServer from Indy components.
  /// Threading: Indy handles requests on separate threads automatically.
  /// Lifecycle: Call Start before auth flow, Stop when done. Stop returns once the connection
  /// threads are gone (at most 5 s): a connection accepted while stopping cannot hang it (see
  /// TIAM4DCallbackServerScheduler in the implementation).
  /// Port binding: Validates port > 0 and automatically adds leading '/' to redirect path.
  /// HTML responses: Generates styled HTML pages for success/error/listening states.
  /// Success page: sent when the handler accepts the callback, before the code is exchanged; its
  /// text only sends the user back to the application, which shows how the login ended.
  /// Error handling: OAuth2 error responses (error/error_description, also with a code) go to the
  /// callback handler, which ends the login with them or rejects them (error page, login still waiting).
  /// Every value of the request shown in a page is HTML-escaped.
  /// Response headers: Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline';
  /// frame-ancestors 'none'" and X-Frame-Options DENY on every response: a page set with
  /// SetPageTexts runs no script and loads nothing (images, style sheets, fonts); inline styles only.
  /// Connections: each read waits at most 15 s; then the connection is closed if its request line
  /// has not arrived, or the request is answered with the headers received. An idle connection
  /// does not keep a thread.
  /// Favicon: Returns 204 No Content for /favicon.ico requests.
  /// </remarks>
  TIAM4DIndyHttpCallbackServer = class(TInterfacedObject, IIAM4DHttpCallbackServer)
  private
    FServer: TIdHTTPServer;
    // Serializes Stop, Start and SetCallbackHandler: the thread of the callback request and the caller
    // may stop at once, and a start or a callback set during a stop would be undone by its end
    FStopLock: TObject;
    // Written under FStopLock and FCallbackLock, read by the connection threads under FCallbackLock
    // only (a leaf: they never wait for FStopLock, which a stop holds while it waits for them)
    FCallback: TProc< TIAM4DCallbackResponseType, string >;
    FCallbackLock: TObject;
    FPort: Word;
    FRedirectPath: string;
    // Read by the connection threads, written by SetPageTexts: under FPageTextsLock
    FPageTexts: TIAM4DCallbackPageTexts;
    FPageTextsLock: TObject;
    // Requests being answered: Stop lets them send their page
    FActiveRequests: Integer;

    procedure DoConnect(AContext: TIdContext);
    procedure DoCommandGet(AContext: TIdContext; ARequestInfo: TIdHTTPRequestInfo; AResponseInfo: TIdHTTPResponseInfo);
    procedure HandleCommandGet(ARequestInfo: TIdHTTPRequestInfo; AResponseInfo: TIdHTTPResponseInfo);
    procedure DoStopLocked;
    procedure SetCallback(const AValue: TProc< TIAM4DCallbackResponseType, string >);
  protected
    /// <summary>
    /// Starts HTTP server on configured port. Waits for a Stop in progress: not to be called on a
    /// connection thread of this server (in its callback).
    /// </summary>
    procedure Start;
    /// <summary>
    /// Stops HTTP server and clears callback handler.
    /// </summary>
    procedure Stop;
    /// <summary>
    /// Returns true if server is active.
    /// </summary>
    function IsRunning: Boolean;
    /// <summary>
    /// Sets callback handler for OAuth2 redirects. Waits for a Stop in progress, as Start.
    /// </summary>
    procedure SetCallbackHandler(const Handler: TProc< TIAM4DCallbackResponseType, string >);
    /// <summary>
    /// Returns HTML base page template with title, heading, and body.
    /// </summary>
    function GetHtmlBasePage(const ATitle, AHeading, ABody: string; const AHeadingStyle: string = ''): string;
    /// <summary>
    /// Returns HTML page of an accepted callback (the code is not exchanged yet).
    /// </summary>
    function GetHtmlAuthSuccessPage: string; overload;
    /// <summary>The same page with ATexts: one set of texts for the whole answer.</summary>
    function GetHtmlAuthSuccessPage(const ATexts: TIAM4DCallbackPageTexts): string; overload;
    /// <summary>
    /// Returns HTML error page with error message.
    /// </summary>
    function GetHtmlAuthErrorPage(const AErrorMessage: string): string; overload;
    /// <summary>The same page with ATexts: one set of texts for the whole answer.</summary>
    function GetHtmlAuthErrorPage(const ATexts: TIAM4DCallbackPageTexts; const AErrorMessage: string): string;
      overload;
    /// <summary>
    /// Returns HTML page for missing callback handler.
    /// </summary>
    function GetHtmlCallbackHandlerNotSet: string; overload;
    /// <summary>The same page with ATexts: one set of texts for the whole answer.</summary>
    function GetHtmlCallbackHandlerNotSet(const ATexts: TIAM4DCallbackPageTexts): string; overload;
    /// <summary>
    /// Returns HTML page for non-IAM callback requests.
    /// </summary>
    function GetHtmlNotIAMCallbackPage: string; overload;
    /// <summary>The same page with ATexts: one set of texts for the whole answer.</summary>
    function GetHtmlNotIAMCallbackPage(const ATexts: TIAM4DCallbackPageTexts): string; overload;
    /// <summary>
    /// Returns HTML page shown when server is listening.
    /// </summary>
    function GetHtmlAppListeningPage: string; overload;
    /// <summary>The same page with ATexts: one set of texts for the whole answer.</summary>
    function GetHtmlAppListeningPage(const ATexts: TIAM4DCallbackPageTexts): string; overload;
    /// <summary>
    /// Returns HTML 404 not found page.
    /// </summary>
    function GetHtmlNotFoundPage: string; overload;
    /// <summary>The same page with ATexts: one set of texts for the whole answer.</summary>
    function GetHtmlNotFoundPage(const ATexts: TIAM4DCallbackPageTexts): string; overload;
    /// <summary>
    /// Returns page text configuration.
    /// </summary>
    function GetPageTexts: TIAM4DCallbackPageTexts;
    /// <summary>
    /// Replaces the page texts (thread-safe).
    /// </summary>
    procedure SetPageTexts(const AValue: TIAM4DCallbackPageTexts);
  public
    /// <summary>
    /// Creates Indy HTTP callback server on specified port and redirect path.
    /// </summary>
    constructor Create(const APort: Word; const ARedirectPath: string);
    /// <summary>
    /// Destroys server and stops if running.
    /// </summary>
    destructor Destroy; override;
    /// <summary>
    /// Returns the actual port the server is listening on.
    /// </summary>
    function GetListeningPort: Word;
{$IFDEF IAM4D_TEST_HOOKS}
  private
    class var FTestOnRequest: TProc<string>;
    class var FTestReadTimeoutMs: Integer;
    class function GetTestOnRequest: TProc<string>; static;
    class procedure SetTestOnRequest(const AValue: TProc<string>); static;
    class function GetTestReadTimeoutMs: Integer; static;
    class procedure SetTestReadTimeoutMs(AValue: Integer); static;
  public
    // Test hooks (IAM4D_TEST_HOOKS only), read by the connection threads: a test may set them while a
    // server runs
    // Called with the path of each request while it counts as running
    class property TestOnRequest: TProc<string> read GetTestOnRequest write SetTestOnRequest;
    // Read timeout of the connections in ms; 0 keeps CONNECTION_READ_TIMEOUT_MS
    class property TestReadTimeoutMs: Integer read GetTestReadTimeoutMs write SetTestReadTimeoutMs;
{$ENDIF}
  end;

implementation

{TIndyHttpCallbackServer}

uses
  System.SyncObjs,
  IdYarn,
  IdThread,
  IdScheduler,
  IdSchedulerOfThread,
  IdSchedulerOfThreadDefault,
  IAMClient4D.Common.Constants,
  IAMClient4D.Exceptions;

const
  // Upper bound for the running requests to send their page before Active := False
  REQUESTS_STOP_TIMEOUT_MS = 2000;
  // Upper bound for the connection threads to end after Active := False
  THREADS_STOP_TIMEOUT_MS = 5000;
  // Poll interval of TerminateAllYarns (Indy's own is 500 ms)
  YARNS_POLL_MS = 5;
  // Upper bound of each read of a connection; Indy's default waits forever, so a connection that
  // sends nothing (a browser preconnect, a local process) kept its thread until Stop
  CONNECTION_READ_TIMEOUT_MS = 15000;

threadvar
  // True on a connection thread answering a request: Stop must not wait for itself
  GServingCallbackRequest: Boolean;

{$IFDEF IAM4D_TEST_HOOKS}
var
  // TestOnRequest: a closure copied while another thread replaces it would be released twice
  GTestHooksLock: TLightweightMREW;

class function TIAM4DIndyHttpCallbackServer.GetTestOnRequest: TProc<string>;
begin
  GTestHooksLock.BeginRead;
  try
    Result := FTestOnRequest;
  finally
    GTestHooksLock.EndRead;
  end;
end;

class procedure TIAM4DIndyHttpCallbackServer.SetTestOnRequest(const AValue: TProc<string>);
var
  LPrevious: TProc<string>;
begin
  GTestHooksLock.BeginWrite;
  try
    LPrevious := FTestOnRequest;
    FTestOnRequest := AValue;
  finally
    GTestHooksLock.EndWrite;
  end;
  // LPrevious released here, outside the lock
end;

class function TIAM4DIndyHttpCallbackServer.GetTestReadTimeoutMs: Integer;
begin
  Result := TInterlocked.CompareExchange(FTestReadTimeoutMs, 0, 0);
end;

class procedure TIAM4DIndyHttpCallbackServer.SetTestReadTimeoutMs(AValue: Integer);
begin
  TInterlocked.Exchange(FTestReadTimeoutMs, AValue);
end;
{$ENDIF}

type
  /// <summary>
  /// Connection threads alive: shared by the scheduler and its threads, which may outlive it.
  /// </summary>
  IIAM4DThreadCount = interface
    ['{3F1B8E52-7C4A-4D1E-9A63-2B5C0D8E4F17}']
    procedure Increment;
    procedure Decrement;
    function Value: Integer;
  end;

  TIAM4DThreadCount = class(TInterfacedObject, IIAM4DThreadCount)
  private
    FValue: Integer;
  public
    procedure Increment;
    procedure Decrement;
    function Value: Integer;
  end;

  /// <summary>
  /// Connection thread of the callback server: counted until it is freed.
  /// </summary>
  TIAM4DCallbackServerThread = class(TIdThreadWithTask)
  private
    FCount: IIAM4DThreadCount;
  public
    destructor Destroy; override;
  end;

  /// <summary>
  /// Thread scheduler of the callback server: works around two Indy races of Active := False.
  /// </summary>
  /// <remarks>
  /// 1. A connection accepted while the server stops gets a thread that Indy may terminate before
  /// it runs: TIdThread.Execute then exits without releasing its yarn, and
  /// TIdScheduler.TerminateAllYarns waits for it forever. The yarn of a finished thread is released here.
  /// 2. TerminateAllYarns returns while connection threads are still freeing their contexts, which
  /// leave the context list of the server: freeing the server at that moment is a use after free.
  /// Stop waits for them with WaitForThreads.
  /// 3. TIdScheduler.TerminateAllYarns sleeps 500 ms whenever a connection is still open (e.g. a
  /// browser preconnect): it is polled here every YARNS_POLL_MS instead.
  /// </remarks>
  TIAM4DCallbackServerScheduler = class(TIdSchedulerOfThreadDefault)
  private
    FThreadCount: IIAM4DThreadCount;
  protected
    procedure InitComponent; override;
  public
    function NewThread: TIdThreadWithTask; override;
    procedure TerminateYarn(AYarn: TIdYarn); override;
    procedure TerminateAllYarns; override;
    /// <summary>
    /// Waits until every connection thread is freed; False on timeout.
    /// </summary>
    function WaitForThreads(ATimeoutMs: Cardinal): Boolean;
  end;

{ TIAM4DThreadCount }

procedure TIAM4DThreadCount.Increment;
begin
  TInterlocked.Increment(FValue);
end;

procedure TIAM4DThreadCount.Decrement;
begin
  TInterlocked.Decrement(FValue);
end;

function TIAM4DThreadCount.Value: Integer;
begin
  Result := TInterlocked.CompareExchange(FValue, 0, 0);
end;

{ TIAM4DCallbackServerThread }

destructor TIAM4DCallbackServerThread.Destroy;
var
  LCount: IIAM4DThreadCount;
begin
  LCount := FCount;
  FCount := nil;
  // Frees the context, which leaves the context list of the server
  inherited Destroy;
  if Assigned(LCount) then
    LCount.Decrement;
end;

{ TIAM4DCallbackServerScheduler }

procedure TIAM4DCallbackServerScheduler.InitComponent;
begin
  inherited InitComponent;
  FThreadClass := TIAM4DCallbackServerThread;
  FThreadCount := TIAM4DThreadCount.Create;
end;

function TIAM4DCallbackServerScheduler.NewThread: TIdThreadWithTask;
begin
  Result := inherited NewThread;
  // Created suspended: nothing runs before the counter is attached
  FThreadCount.Increment;
  (Result as TIAM4DCallbackServerThread).FCount := FThreadCount;
end;

procedure TIAM4DCallbackServerScheduler.TerminateYarn(AYarn: TIdYarn);
var
  LThread: TIdThreadWithTask;
  LYarn: TIdYarn;
begin
  LThread := TIdYarnOfThread(AYarn).Thread;
  if (LThread <> nil) and LThread.Finished then
  begin
    // Nobody else would release it: freeing the yarn removes it from ActiveYarns and frees the thread
    LYarn := AYarn;
    IdDisposeAndNil(LYarn);
  end
  else
    inherited TerminateYarn(AYarn);
end;

procedure TIAM4DCallbackServerScheduler.TerminateAllYarns;
var
  I: Integer;
  LList: TIdYarnList;
begin
  // Same loop as TIdScheduler.TerminateAllYarns, with a short poll
  while True do
  begin
    // Unlocked between the checks: ending threads remove their yarn
    LList := ActiveYarns.LockList;
    try
      if LList.Count = 0 then
        Break;
      for I := LList.Count - 1 downto 0 do
        TerminateYarn(LList.Items[I]);
    finally
      ActiveYarns.UnlockList;
    end;
    Sleep(YARNS_POLL_MS);
  end;
end;

function TIAM4DCallbackServerScheduler.WaitForThreads(ATimeoutMs: Cardinal): Boolean;
var
  LStart: UInt64;
begin
  LStart := TThread.GetTickCount64;
  while FThreadCount.Value > 0 do
  begin
    if TThread.GetTickCount64 - LStart >= ATimeoutMs then
      Exit(False);
    Sleep(2);
  end;
  Result := True;
end;

/// <summary>
/// Escapes HTML special characters to prevent XSS attacks.
/// </summary>
/// <remarks>
/// SECURITY: Must be applied to all user-controlled input before HTML insertion.
/// </remarks>
function HTMLEscape(const AText: string): string;
begin
  Result := TIAM4DCallbackPageTexts.EscapeHTML(AText);
end;

constructor TIAM4DIndyHttpCallbackServer.Create(const APort: Word; const ARedirectPath: string);
begin
  inherited Create;

  if ARedirectPath.Trim.IsEmpty then
    raise EIAM4DServerCallbackException.Create('RedirectPath cannot be empty');

  FPort := APort;
  FRedirectPath := ARedirectPath;

  if not FRedirectPath.StartsWith('/') then
    FRedirectPath := '/' + FRedirectPath;

  FStopLock := TObject.Create;
  FCallbackLock := TObject.Create;
  FServer := TIdHTTPServer.Create(nil);
  // Owned by FServer; kept across Start/Stop
  FServer.Scheduler := TIAM4DCallbackServerScheduler.Create(FServer);

  with FServer.Bindings.Add do
  begin
    IP := '127.0.0.1';
    Port := FPort;
  end;
  FServer.OnConnect := DoConnect;
  FServer.OnCommandGet := DoCommandGet;
  FPageTextsLock := TObject.Create;
  FPageTexts := TIAM4DCallbackPageTexts.CreateDefault;
end;

destructor TIAM4DIndyHttpCallbackServer.Destroy;
begin
  // Create raised before the server (empty RedirectPath): no FStopLock, nothing to stop
  if Assigned(FServer) then
    Stop;
  FServer.Free;
  FStopLock.Free;
  FCallbackLock.Free;
  FPageTextsLock.Free;

  inherited;
end;

procedure TIAM4DIndyHttpCallbackServer.DoConnect(AContext: TIdContext);
{$IFDEF IAM4D_TEST_HOOKS}
var
  LTestTimeout: Integer;
{$ENDIF}
begin
  // Per read, not per request: Indy has no deadline for a whole request
  AContext.Connection.IOHandler.ReadTimeout := CONNECTION_READ_TIMEOUT_MS;
{$IFDEF IAM4D_TEST_HOOKS}
  LTestTimeout := TestReadTimeoutMs;
  if LTestTimeout > 0 then
    AContext.Connection.IOHandler.ReadTimeout := LTestTimeout;
{$ENDIF}
end;

procedure TIAM4DIndyHttpCallbackServer.DoCommandGet(AContext: TIdContext; ARequestInfo: TIdHTTPRequestInfo; AResponseInfo: TIdHTTPResponseInfo);
{$IFDEF IAM4D_TEST_HOOKS}
var
  LTestOnRequest: TProc<string>;
{$ENDIF}
begin
  TInterlocked.Increment(FActiveRequests);
  GServingCallbackRequest := True;
  try
{$IFDEF IAM4D_TEST_HOOKS}
    // A copy: the test may replace it meanwhile
    LTestOnRequest := TestOnRequest;
    if Assigned(LTestOnRequest) then
      LTestOnRequest(ARequestInfo.Document);
{$ENDIF}
    HandleCommandGet(ARequestInfo, AResponseInfo);
    // After ContentType, which may reset it; the pages declare UTF-8
    AResponseInfo.CharSet := 'utf-8';
    // Sent now, not after this event: a login ending meanwhile stops the server and would cut the page
    AResponseInfo.WriteContent;
  finally
    GServingCallbackRequest := False;
    TInterlocked.Decrement(FActiveRequests);
  end;
end;

procedure TIAM4DIndyHttpCallbackServer.HandleCommandGet(ARequestInfo: TIdHTTPRequestInfo;
  AResponseInfo: TIdHTTPResponseInfo);
var
  LIsIAMCallback: Boolean;
  LReceivedCode: string;
  LReceivedState: string;
  LHost: string;
  LCallback: TProc< TIAM4DCallbackResponseType, string >;
  LTexts: TIAM4DCallbackPageTexts;
begin
  // A copy, called outside the lock
  TMonitor.Enter(FCallbackLock);
  try
    LCallback := FCallback;
  finally
    TMonitor.Exit(FCallbackLock);
  end;
  LTexts := GetPageTexts;

  // Pages with code and state: not cached, not sent as Referer
  AResponseInfo.CacheControl := 'no-store';
  AResponseInfo.CustomHeaders.Values['Referrer-Policy'] := 'no-referrer';
  AResponseInfo.CustomHeaders.Values['X-Content-Type-Options'] := 'nosniff';
  // The pages have inline styles only: no script, nothing loaded, never in a frame
  AResponseInfo.CustomHeaders.Values['Content-Security-Policy'] :=
    'default-src ''none''; style-src ''unsafe-inline''; frame-ancestors ''none''';
  AResponseInfo.CustomHeaders.Values['X-Frame-Options'] := 'DENY';

  // The server listens on 127.0.0.1: another Host is a page of another site (DNS rebinding)
  LHost := ARequestInfo.Host.ToLower;
  if LHost.StartsWith('[') then
    LHost := LHost.Substring(0, LHost.IndexOf(']') + 1)
  else if LHost.Contains(':') then
    LHost := LHost.Substring(0, LHost.IndexOf(':'));
  if not ((LHost = 'localhost') or (LHost = '127.0.0.1') or (LHost = '[::1]')) then
  begin
    AResponseInfo.ResponseNo := 400;
    AResponseInfo.ContentType := 'text/plain';
    AResponseInfo.ContentText := 'Bad Request';
    Exit;
  end;

  if ARequestInfo.Document = '/favicon.ico' then
  begin
    AResponseInfo.ResponseNo := 204;
    AResponseInfo.ContentText := '';
    AResponseInfo.FreeContentStream := True;
  end
  else
  begin
    // Plain HTTP loopback server: the Host has been checked above
    var LFullURL: string := 'http://' + ARequestInfo.Host;

    LFullURL := LFullURL + ARequestInfo.Document;

    if ARequestInfo.QueryParams <> '' then
      LFullURL := LFullURL + '?' + ARequestInfo.QueryParams;

    LIsIAMCallback := False;
    if ARequestInfo.Document = FRedirectPath then
      LIsIAMCallback := True;

    if LIsIAMCallback then
    begin
      LReceivedCode := ARequestInfo.Params.Values[IAM4D_OAUTH2_PARAM_CODE];
      LReceivedState := ARequestInfo.Params.Values[IAM4D_OAUTH2_PARAM_STATE];

      // error first: a response with error and code is an error response (the handler ends the
      // login with it), never the page of an accepted callback. Same test as
      // TIAM4DOAuth2CallbackResult.IsError: page and handler agree on what an error response is
      if ARequestInfo.Params.Values['error'].Trim <> '' then
      begin
        var LErrorCode: string := ARequestInfo.Params.Values['error'];
        var LErrorDesc: string := ARequestInfo.Params.Values['error_description'];
        var LErrorHtml: string := GetHtmlAuthErrorPage(LTexts,
          Format('%s<br><br>%s', [HTMLEscape(LErrorCode), HTMLEscape(LErrorDesc)]));
        // Error response of the authorization server: the handler ends the login with it, or
        // raises when it cannot be trusted (no state of the flow) and the login keeps waiting
        if Assigned(LCallback) then
        begin
          try
            LCallback(crtCheckResponseIAM, LFullURL);
          except
            on E: Exception do
            begin
              LCallback(crtOther, E.Message);
              LErrorHtml := GetHtmlAuthErrorPage(LTexts, HTMLEscape(E.Message));
            end;
          end;
        end;
        AResponseInfo.ResponseNo := 400;
        AResponseInfo.ContentType := 'text/html';
        AResponseInfo.ContentText := LErrorHtml;
      end
      else if (LReceivedCode <> '') and (LReceivedState <> '') then
      begin
        if Assigned(LCallback) then
        begin
          try
            LCallback(crtCheckResponseIAM, LFullURL);

            // Callback accepted: the code is exchanged after this page, whose text does not say
            // how the login ends (the application does)
            AResponseInfo.ContentType := 'text/html';
            AResponseInfo.ContentText := GetHtmlAuthSuccessPage(LTexts);
            AResponseInfo.ResponseNo := 200;
          except
            on E: Exception do
            begin
              if Assigned(LCallback) then
                LCallback(crtOther, E.Message);
              AResponseInfo.ResponseNo := 400;
              AResponseInfo.ContentText := GetHtmlAuthErrorPage(LTexts, HTMLEscape(E.Message));
              AResponseInfo.ContentType := 'text/html';
            end;
          end;
        end
        else
        begin
          AResponseInfo.ResponseNo := 500;
          AResponseInfo.ContentText := GetHtmlCallbackHandlerNotSet(LTexts);
          AResponseInfo.ContentType := 'text/html';
          raise EIAM4DServerCallbackException.Create(LTexts.CallbackHandlerNotSet)
        end;
      end
      else
      begin
        if Assigned(LCallback) then
          LCallback(crtOther, LTexts.NotIamCallbackBody);
        AResponseInfo.ResponseNo := 200;
        AResponseInfo.ContentText := GetHtmlNotIAMCallbackPage(LTexts);
        AResponseInfo.ContentType := 'text/html';
      end;
    end
    else if ARequestInfo.Document = '/' then
    begin
      if Assigned(LCallback) then
        LCallback(crtOther, LTexts.AppListeningBody);
      AResponseInfo.ResponseNo := 200;
      AResponseInfo.ContentText := GetHtmlAppListeningPage(LTexts);
      AResponseInfo.ContentType := 'text/html';
    end
    else
    begin
      if Assigned(LCallback) then
        LCallback(crtOther, LTexts.NotFoundBody);
      AResponseInfo.ResponseNo := 404;
      AResponseInfo.ContentText := GetHtmlNotFoundPage(LTexts);
      AResponseInfo.ContentType := 'text/html';
    end;
  end;
end;

function TIAM4DIndyHttpCallbackServer.GetHtmlAppListeningPage: string;
begin
  Result := GetHtmlAppListeningPage(GetPageTexts);
end;

function TIAM4DIndyHttpCallbackServer.GetHtmlAppListeningPage(const ATexts: TIAM4DCallbackPageTexts): string;
begin
  Result := '<html><body><h1>' + ATexts.AppListeningHeading + '</h1>' +
    '<p>' + ATexts.AppListeningBody + '</p></body></html>';
end;

function TIAM4DIndyHttpCallbackServer.GetHtmlAuthErrorPage(const AErrorMessage: string): string;
begin
  Result := GetHtmlAuthErrorPage(GetPageTexts, AErrorMessage);
end;

function TIAM4DIndyHttpCallbackServer.GetHtmlAuthErrorPage(const ATexts: TIAM4DCallbackPageTexts;
  const AErrorMessage: string): string;
begin
  Result := GetHtmlBasePage(
    ATexts.PageTitleAuthError,
    ATexts.AuthErrorHeading,
    ATexts.AuthErrorBodyPrefix + AErrorMessage,
    'color: #D32F2F;');
end;

function TIAM4DIndyHttpCallbackServer.GetHtmlAuthSuccessPage: string;
begin
  Result := GetHtmlAuthSuccessPage(GetPageTexts);
end;

function TIAM4DIndyHttpCallbackServer.GetHtmlAuthSuccessPage(const ATexts: TIAM4DCallbackPageTexts): string;
begin
  Result := GetHtmlBasePage(
    ATexts.PageTitleIamCallback,
    ATexts.AuthSuccessHeading,
    ATexts.AuthSuccessBody);
end;

function TIAM4DIndyHttpCallbackServer.GetHtmlBasePage(const ATitle, AHeading, ABody, AHeadingStyle: string): string;
var
  LHeadingStyleAttr: string;
begin
  if AHeadingStyle <> '' then
    LHeadingStyleAttr := ' style="' + AHeadingStyle + '"'
  else
    LHeadingStyleAttr := '';

  Result :=
    '<!DOCTYPE html>' +
    '<html lang="en">' +
    '<head>' +
    '  <meta charset="UTF-8">' +
    '  <meta name="viewport" content="width=device-width, initial-scale=1.0">' +
    '  <title>' + ATitle + '</title>' +
    '  <style>' +
    '    body { font-family: Arial, sans-serif; text-align: center; padding: 50px; }' +
    '    h1 { color: #4CAF50; }' +
    '    p { font-size: 18px; color: #555; }' +
    '  </style>' +
    '</head>' +
    '<body>' +
    '  <h1' + LHeadingStyleAttr + '>' + AHeading + '</h1>' +
    '  <p>' + ABody + '</p>' +
    '</body>' +
    '</html>';
end;

function TIAM4DIndyHttpCallbackServer.GetHtmlCallbackHandlerNotSet: string;
begin
  Result := GetHtmlCallbackHandlerNotSet(GetPageTexts);
end;

function TIAM4DIndyHttpCallbackServer.GetHtmlCallbackHandlerNotSet(const ATexts: TIAM4DCallbackPageTexts): string;
begin
  Result := GetHtmlBasePage(
    ATexts.PageTitleError,
    ATexts.PageTitleError,
    ATexts.CallbackHandlerNotSet,
    'color: #D32F2F;');
end;

function TIAM4DIndyHttpCallbackServer.GetHtmlNotFoundPage: string;
begin
  Result := GetHtmlNotFoundPage(GetPageTexts);
end;

function TIAM4DIndyHttpCallbackServer.GetHtmlNotFoundPage(const ATexts: TIAM4DCallbackPageTexts): string;
begin
  Result := GetHtmlBasePage(
    ATexts.PageTitleNotFound,
    ATexts.PageTitleNotFound,
    ATexts.NotFoundBody,
    'color: #D32F2F;');
end;

function TIAM4DIndyHttpCallbackServer.GetHtmlNotIAMCallbackPage: string;
begin
  Result := GetHtmlNotIAMCallbackPage(GetPageTexts);
end;

function TIAM4DIndyHttpCallbackServer.GetHtmlNotIAMCallbackPage(const ATexts: TIAM4DCallbackPageTexts): string;
begin
  Result := GetHtmlBasePage(
    ATexts.PageTitleAuthEndpoint,
    ATexts.NotIamCallbackHeading,
    ATexts.NotIamCallbackBody,
    'color: #D32F2F;');
end;

function TIAM4DIndyHttpCallbackServer.GetPageTexts: TIAM4DCallbackPageTexts;
begin
  TMonitor.Enter(FPageTextsLock);
  try
    Result := FPageTexts;
  finally
    TMonitor.Exit(FPageTextsLock);
  end;
end;

procedure TIAM4DIndyHttpCallbackServer.SetPageTexts(const AValue: TIAM4DCallbackPageTexts);
begin
  TMonitor.Enter(FPageTextsLock);
  try
    FPageTexts := AValue;
  finally
    TMonitor.Exit(FPageTextsLock);
  end;
end;

function TIAM4DIndyHttpCallbackServer.IsRunning: Boolean;
begin
  Result := FServer.Active;
end;

procedure TIAM4DIndyHttpCallbackServer.SetCallback(const AValue: TProc< TIAM4DCallbackResponseType, string >);
var
  LReplaced: TProc< TIAM4DCallbackResponseType, string >;
begin
  TMonitor.Enter(FCallbackLock);
  try
    LReplaced := FCallback;
    FCallback := AValue;
  finally
    TMonitor.Exit(FCallbackLock);
  end;
  // Released outside the lock: it may hold objects of its owner
  LReplaced := nil;
end;

procedure TIAM4DIndyHttpCallbackServer.SetCallbackHandler(const Handler: TProc< TIAM4DCallbackResponseType, string >);
begin
  // After a stop in progress: its end clears the callback
  TMonitor.Enter(FStopLock);
  try
    SetCallback(Handler);
  finally
    TMonitor.Exit(FStopLock);
  end;
end;

procedure TIAM4DIndyHttpCallbackServer.Start;
begin
  // After a stop in progress: Active := True while it waits for the connection threads would be
  // undone by its end
  TMonitor.Enter(FStopLock);
  try
    if not FServer.Active then
      FServer.Active := True;
  finally
    TMonitor.Exit(FStopLock);
  end;
end;

procedure TIAM4DIndyHttpCallbackServer.Stop;
begin
  // On a connection thread another thread already stopping is enough: waiting for it would
  // deadlock, it waits for this thread to end
  if GServingCallbackRequest then
  begin
    if not TMonitor.TryEnter(FStopLock) then
      Exit;
  end
  else
    TMonitor.Enter(FStopLock);
  try
    DoStopLocked;
  finally
    TMonitor.Exit(FStopLock);
  end;
end;

procedure TIAM4DIndyHttpCallbackServer.DoStopLocked;
var
  LStart: UInt64;
begin
  if FServer.Active then
  begin
    // The request that ended the login (or a concurrent one) is still sending its page
    if not GServingCallbackRequest then
    begin
      LStart := TThread.GetTickCount64;
      while (TInterlocked.CompareExchange(FActiveRequests, 0, 0) > 0) and
            (TThread.GetTickCount64 - LStart < REQUESTS_STOP_TIMEOUT_MS) do
        Sleep(2);
    end;
    FServer.Active := False;
    // Connection threads still ending would use the server after it is freed
    (FServer.Scheduler as TIAM4DCallbackServerScheduler).WaitForThreads(THREADS_STOP_TIMEOUT_MS);
  end;

  // Active := False returns after TerminateAllYarns, which waits for every thread to leave Run (yarns
  // are freed in TIdThread.Cleanup); written under FCallbackLock all the same, as every write
  SetCallback(nil);
end;

function TIAM4DIndyHttpCallbackServer.GetListeningPort: Word;
begin
  if (FServer <> nil) and FServer.Active and (FServer.Bindings.Count > 0) then
    Result := FServer.Bindings[0].Port
  else
    Result := FPort;
end;

end.
