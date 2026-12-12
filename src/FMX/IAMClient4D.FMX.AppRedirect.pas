{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.FMX.AppRedirect.pas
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

unit IAMClient4D.FMX.AppRedirect;

interface

uses
  System.SysUtils;

type
  /// <summary>
  /// Called with every URL the app receives on its scheme: ATaken is False if the login did not take it
  /// (no login waiting, other state): it was ignored.
  /// </summary>
  /// <remarks>The URL holds the authorization code and state: do not log it as it is.</remarks>
  TIAM4DAppRedirectNotify = reference to procedure(const AURL: string; const ATaken: Boolean);

  /// <summary>
  /// How the login page opens on iOS.
  /// </summary>
  /// <remarks>
  /// ilbSafari: in Safari, the redirect comes back through the URL scheme of the app (default).
  /// ilbAuthenticationSession: in an ASWebAuthenticationSession (RFC 8252 B.1): the redirect goes to
  /// the session of this app only, not to any app that registers the same scheme, and the user does
  /// not leave the app. Shares the Safari cookies (single sign-on). Falls back to Safari when the
  /// session cannot start.
  /// </remarks>
  TIAM4DIOSLoginBrowser = (
    ilbSafari,

    ilbAuthenticationSession);

  /// <summary>
  /// Passes the URLs that the operating system hands to the app to TIAM4DAppRedirect.HandleURL, and opens
  /// the login page of the mobile app in the browser.
  /// </summary>
  /// <remarks>
  /// Android: the intent filter of the manifest (ACTION_VIEW on the scheme of the redirect URI) starts or
  /// resumes the main activity; the page opens in a Custom Tab (androidx.browser, falls back to the
  /// browser), without a new task, so that the redirect closes the tab when the activity is singleTask.
  /// The launch intent is delivered once, by the first Install that reads it. A login redirect (a URL
  /// with a state parameter) is recorded (a SHA-256 of it, among the last 8) in the preferences of the
  /// app (IAMClient4D.AppRedirect) before the delivery, so the same redirect is not delivered again to an
  /// activity recreated in the same process (e.g. a configuration change it does not handle) nor to one
  /// restored from the recent apps, also after the death of the process. If the preferences cannot be
  /// read the URL is delivered as before (the login already took that redirect: it is ignored, OnURL
  /// gets it with ATaken False). Other URLs of the scheme are not recorded: delivered at every start.
  /// iOS: TApplicationEvent.OpenURL (CFBundleURLTypes of the info.plist); the page opens in Safari
  /// (TIAM4DPlatformUtils.OpenURL), or in an ASWebAuthenticationSession (AIOSLoginBrowser), which hands
  /// the redirect straight to the app. Windows, macOS and other platforms: Install does nothing.
  ///
  /// The open URL handler of TIAM4DPlatformUtils is process-wide: Install replaces it, Uninstall restores
  /// the previous one unless another handler was assigned after Install (that one stays). A handler of
  /// the listener that the app saved and still calls (e.g. from a wrapper of its own) opens the Custom
  /// Tab or the authentication session only while that listener is installed; afterwards it calls the
  /// handler it replaced, or opens the URL as TIAM4DPlatformUtils.OpenURL does without one. All methods
  /// run on the main thread. From the finalization of the unit on the handler opens nothing of its own
  /// and does not wait for the main thread: OpenURL returns False (on iOS the handler it replaced is
  /// still called). Before it the handler still waits, also after Application.Run has returned, when
  /// the main thread no longer serves the queue: a finalization that runs before the one of this unit
  /// (of a unit of the app, or one that frees the pool given to TAsyncCore.ThreadPool) must not wait
  /// for a thread that may be in OpenURL, such as a login started on a background thread.
  /// </remarks>
  TIAM4DAppRedirectListener = class
  public
    /// <summary>
    /// Starts to listen. Call it once at startup (e.g. in FormCreate).
    /// </summary>
    /// <param name="AOnURL">Optional: called (main thread) with every URL received and whether it was taken</param>
    /// <param name="AUseCustomTabs">Android: opens the pages in a Custom Tab instead of the default way</param>
    /// <param name="AIOSLoginBrowser">iOS: Safari (default) or ASWebAuthenticationSession</param>
    class procedure Install(const AOnURL: TIAM4DAppRedirectNotify = nil;
      const AUseCustomTabs: Boolean = True;
      const AIOSLoginBrowser: TIAM4DIOSLoginBrowser = ilbSafari); static;

    /// <summary>
    /// Stops listening and restores the previous open URL handler, if the one of the listener is still
    /// in place; cancels the authentication session of a login in progress (iOS)
    /// </summary>
    class procedure Uninstall; static;

    /// <summary>
    /// Opens a URL in a Custom Tab (Android). Falls back to the browser if Custom Tabs are not available.
    /// False on the other platforms.
    /// </summary>
    class function OpenInCustomTab(const AURL: string): Boolean; static;
  end;

implementation

uses
  System.Classes,
  System.SyncObjs,
  System.Messaging,
  {$IFDEF ANDROID}
  System.Hash,
  Androidapi.Helpers,
  Androidapi.JNIBridge,
  Androidapi.JNI.JavaTypes,
  Androidapi.JNI.GraphicsContentViewText,
  Androidapi.JNI.Net,
  Androidapi.JNI.App,
  FMX.Platform.Android,
  IAMClient4D.Androidapi.CustomTabs,
  {$ENDIF}
  {$IFDEF IOS}
  Posix.Dlfcn,
  System.Net.URLClient,
  System.NetEncoding,
  Macapi.ObjectiveC,
  Macapi.OCBlocks,
  Macapi.Helpers,
  iOSapi.Foundation,
  iOSapi.UIKit,
  iOSapi.Helpers,
  FMX.Platform,
  FMX.Platform.iOS,
  {$ENDIF}
  IAMClient4D.Common.PlatformUtils,
  IAMClient4D.Callback.Handler.AppRedirect;

{$IFDEF IOS}
// AuthenticationServices is not in the iOS SDK that RAD Studio imports by default: the framework is
// loaded with dlopen and its classes are found by name, no link-time dependency
const
  LIB_AUTHENTICATION_SERVICES = '/System/Library/Frameworks/AuthenticationServices.framework/AuthenticationServices';

type
  ASWebAuthenticationSession = interface;

  TASWebAuthenticationSessionCompletionHandler = procedure(callbackURL: NSURL; error: NSError) of object;

  ASWebAuthenticationPresentationContextProviding = interface(IObjectiveC)
    ['{6ACB2D76-6CEA-45AC-A202-2E7E73904D00}']
    function presentationAnchorForWebAuthenticationSession(session: ASWebAuthenticationSession): UIWindow; cdecl;
  end;

  ASWebAuthenticationSessionClass = interface(NSObjectClass)
    ['{B8E0298F-5C11-43CA-AAB5-99644BAA0907}']
  end;

  ASWebAuthenticationSession = interface(NSObject)
    ['{9770E638-E724-457D-9A1C-D4B0DBA0E7D0}']
    // completionHandler: a block (CompletionBlock), not the method pointer: the RTL would turn that into
    // a new block, never freed, at every call
    function initWithURL(URL: NSURL; callbackURLScheme: NSString; completionHandler: Pointer): Pointer; cdecl;
    procedure setPresentationContextProvider(presentationContextProvider: Pointer); cdecl;
    procedure setPrefersEphemeralWebBrowserSession(prefersEphemeralWebBrowserSession: Boolean); cdecl;
    function start: Boolean; cdecl;
    procedure cancel; cdecl;
  end;

  TASWebAuthenticationSession = class(TOCGenericImport<ASWebAuthenticationSessionClass, ASWebAuthenticationSession>)
  end;

  /// <summary>Window the session is presented on: the key window of the app</summary>
  TPresentationProvider = class(TOCLocal, ASWebAuthenticationPresentationContextProviding)
  public
    function presentationAnchorForWebAuthenticationSession(session: ASWebAuthenticationSession): UIWindow; cdecl;
  end;

  /// <summary>
  /// Completion handler of every session, through one block for the process (CompletionBlock): it
  /// reaches the installed listener, never a freed one. Never instantiated.
  /// </summary>
  TSessionCompletion = class
  public
    class procedure Completed(callbackURL: NSURL; error: NSError);
  end;
{$ENDIF}

type
  TListener = class
  private
    // Never reused: callbacks hold it instead of the address, which a new listener may get again
    FId: Integer;
    FOnURL: TIAM4DAppRedirectNotify;
    // The open URL handler of this listener, and the one it replaced
    FHandler: TIAM4DOpenURLHandler;
    FPreviousHandler: TIAM4DOpenURLHandler;
    FHandlerReplaced: Boolean;
    {$IF Defined(ANDROID) or Defined(IOS)}
    FSubscriptionId: TMessageSubscriptionId;
    FSubscribed: Boolean;
    {$ENDIF}
    FStopped: Boolean;
    {$IFDEF IOS}
    // The session of the login in progress: nil once it completed with a URL or was discarded
    FSession: ASWebAuthenticationSession;
    // state of the authorization URL of FSession: a completion is told from a late one of an older
    // session by the state of its callback URL
    FSessionState: string;
    FProvider: TPresentationProvider;
    {$ENDIF}
    {$IF Defined(ANDROID) or Defined(IOS)}
    procedure ReplaceHandler(const APrevious, AHandler: TIAM4DOpenURLHandler);
    procedure Deliver(const AURL: string);
    {$ENDIF}
    {$IFDEF ANDROID}
    procedure HandleIntentMessage(const Sender: TObject; const M: TMessage);
    procedure ProcessIntent(const AIntent: JIntent);
    procedure CheckLaunchIntent;
    {$ENDIF}
    {$IFDEF IOS}
    procedure HandleApplicationEvent(const Sender: TObject; const M: TMessage);
    function StartAuthenticationSession(const AURL: string): Boolean;
    procedure SessionCompleted(const AURL: string);
    procedure DiscardSession(const ACancel: Boolean);
    {$ENDIF}
  public
    constructor Create(const AOnURL: TIAM4DAppRedirectNotify; const AUseCustomTabs: Boolean;
      const AIOSLoginBrowser: TIAM4DIOSLoginBrowser);
    destructor Destroy; override;
  end;

var
  // Written by Install, Uninstall and the finalization only, on the main thread
  GListener: TListener;
  GLastListenerId: Integer;
  // Set by the finalization (main thread): Install does nothing afterwards, RunOnMainThread runs nothing
  GClosed: Boolean;

/// <summary>The installed listener if it is the one with AId, otherwise nil. Main thread.</summary>
function InstalledListener(const AId: Integer): TListener;
begin
  if Assigned(GListener) and (GListener.FId = AId) then
    Result := GListener
  else
    Result := nil;
end;

{$IF Defined(ANDROID) or Defined(IOS)}
const
  CALL_PENDING = 0;
  CALL_RUNNING = 1;
  CALL_DONE = 2;
  CALL_ABANDONED = 3;

/// <summary>
/// Runs AProc on the main thread and waits for it, as Synchronize, raising its exception. False, without
/// running it, once the finalization has started: from then on the main thread no longer serves the
/// queue, and Synchronize would wait for ever. It stops on GClosed only: after Application.Run has
/// returned and before this finalization it still waits (TIAM4DAppRedirectListener, remarks).
/// </summary>
function RunOnMainThread(const AProc: TProc): Boolean;
var
  LState: Integer;
  LError: TObject;
begin
  if System.Classes.TThread.CurrentThread.ThreadID = MainThreadID then
  begin
    if GClosed then
      Exit(False);
    AProc();
    Exit(True);
  end;

  // Shared with the queued call: it runs AProc only if the waiter has not given up, and the waiter
  // gives up only while AProc has not started
  LState := CALL_PENDING;
  LError := nil;
  System.Classes.TThread.Queue(nil,
    procedure
    begin
      if GClosed or (TInterlocked.CompareExchange(LState, CALL_RUNNING, CALL_PENDING) <> CALL_PENDING) then
        Exit;
      try
        AProc();
      except
        LError := TObject(AcquireExceptionObject);
      end;
      TInterlocked.Exchange(LState, CALL_DONE);
    end);

  // Polled: the finalization may start while the call waits in the queue
  while TInterlocked.CompareExchange(LState, CALL_PENDING, CALL_PENDING) <> CALL_DONE do
  begin
    if GClosed and (TInterlocked.CompareExchange(LState, CALL_ABANDONED, CALL_PENDING) = CALL_PENDING) then
      Exit(False);
    System.Classes.TThread.Sleep(10);
  end;
  if Assigned(LError) then
    raise LError;
  Result := True;
end;
{$ENDIF}

{$IFDEF ANDROID}
var
  // Launch intent already read: getIntent returns it for the whole life of the activity, and each
  // Install reads it again. Main thread. Its extras are not touched: unparceling them can raise
  GLaunchIntentRead: JIntent;

const
  // Preferences of the app holding the SHA-256 of the last launch URLs delivered: they outlive the
  // process, as the launch intent does when the system restores the activity
  LAUNCH_PREFS_NAME = 'IAMClient4D.AppRedirect';
  LAUNCH_PREFS_KEY = 'DeliveredLaunchURLs';
  LAUNCH_URLS_KEPT = 8;

/// <summary>
/// True the first time a launch URL is seen: records it (its SHA-256, not the URL with its code) in the
/// preferences of the app before it is delivered. False when it was delivered already, in this process
/// or in one that died since (an activity restored from the recent apps or recreated gets the intent
/// of the first start again). Preferences not readable: True, as without the record. Main thread.
/// </summary>
function RecordLaunchURL(const AURL: string): Boolean;
var
  LPrefs: JSharedPreferences;
  LHash, LStored: string;
  LHashes: TArray<string>;
  LIndex: Integer;
begin
  LHash := THashSHA2.GetHashString(AURL);
  try
    LPrefs := TAndroidHelper.Context.getSharedPreferences(StringToJString(LAUNCH_PREFS_NAME),
      TJContext.JavaClass.MODE_PRIVATE);
    LStored := JStringToString(LPrefs.getString(StringToJString(LAUNCH_PREFS_KEY), StringToJString('')));
  except
    Exit(True);
  end;
  LHashes := LStored.Split([','], TStringSplitOptions.ExcludeEmpty);
  for LIndex := 0 to High(LHashes) do
    if LHashes[LIndex] = LHash then
      Exit(False);
  // The newest first, the oldest dropped
  if Length(LHashes) >= LAUNCH_URLS_KEPT then
    SetLength(LHashes, LAUNCH_URLS_KEPT - 1);
  LHashes := [LHash] + LHashes;
  try
    // commit, not apply: written before the delivery, which may end the process
    LPrefs.edit.putString(StringToJString(LAUNCH_PREFS_KEY), StringToJString(string.Join(',', LHashes))).commit;
  except
    // Not recorded: delivered all the same
  end;
  Result := True;
end;

/// <summary>
/// True when the URL carries a state parameter, as every redirect of a login does (code or error).
/// Other URLs of the scheme (fixed links of the app) are not recorded
/// </summary>
function HasStateParam(const AURL: string): Boolean;
var
  LStart: Integer;
  LParam: string;
begin
  LStart := AURL.IndexOfAny(['?', '#']);
  if LStart < 0 then
    Exit(False);
  for LParam in AURL.Substring(LStart + 1).Split(['&', '#']) do
    if LParam.StartsWith('state=') then
      Exit(True);
  Result := False;
end;

/// <summary>The URL of an ACTION_VIEW intent, '' for any other</summary>
function ViewURLOf(const AIntent: JIntent): string;
begin
  if (AIntent <> nil) and (AIntent.getAction <> nil) and
    (JStringToString(AIntent.getAction) = JStringToString(TJIntent.JavaClass.ACTION_VIEW)) and
    (AIntent.getDataString <> nil) then
    Result := JStringToString(AIntent.getDataString)
  else
    Result := '';
end;

/// <summary>ACTION_VIEW from the activity: no new task, so that the redirect closes the page</summary>
function OpenWithView(const AURL: string): Boolean;
var
  LIntent: JIntent;
begin
  LIntent := TJIntent.JavaClass.init(TJIntent.JavaClass.ACTION_VIEW);
  LIntent.setData(StrToJURI(AURL));
  TAndroidHelper.Activity.startActivity(LIntent);
  Result := True;
end;

function LaunchCustomTab(const AURL: string): Boolean;
var
  LBuilder: JCustomTabsIntent_Builder;
  LTabs: JCustomTabsIntent;
begin
  try
    LBuilder := TJCustomTabsIntent_Builder.JavaClass.init;
    LBuilder.setShowTitle(True);
    LTabs := LBuilder.build;
    // The activity as the context: the tab joins the task of the app and the redirect closes it
    LTabs.launchUrl(TAndroidHelper.Activity, StrToJURI(AURL));
    Result := True;
  except
    on EJNIException do
      // androidx.browser is not in the package, or the call failed
      Result := OpenWithView(AURL);
  end;
end;

function IsWebURL(const AURL: string): Boolean;
begin
  Result := AURL.StartsWith('http://', True) or AURL.StartsWith('https://', True);
end;

/// <summary>A web URL in a Custom Tab (AWebAsCustomTab), otherwise ACTION_VIEW. Main thread</summary>
function OpenInActivity(const AURL: string; const AWebAsCustomTab: Boolean): Boolean;
begin
  if AWebAsCustomTab and IsWebURL(AURL) then
    Result := LaunchCustomTab(AURL)
  else
    Result := OpenWithView(AURL);
end;

function OpenOnMainThread(const AURL: string; const AWebAsCustomTab: Boolean): Boolean;
var
  LResult: Boolean;
begin
  LResult := False;
  try
    // Nothing opened once the unit is finalized
    RunOnMainThread(
      procedure
      begin
        LResult := OpenInActivity(AURL, AWebAsCustomTab);
      end);
  except
    LResult := False;
  end;
  Result := LResult;
end;

/// <summary>
/// What TIAM4DPlatformUtils.OpenURL does on Android without a handler: ACTION_VIEW in a new task, on
/// the calling thread
/// </summary>
function OpenAsDefault(const AURL: string): Boolean;
var
  LIntent: JIntent;
begin
  try
    LIntent := TJIntent.JavaClass.init(TJIntent.JavaClass.ACTION_VIEW);
    LIntent.setData(StrToJURI(AURL));
    LIntent.setFlags(TJIntent.JavaClass.FLAG_ACTIVITY_NEW_TASK);
    TAndroidHelper.Activity.startActivity(LIntent);
    Result := True;
  except
    Result := False;
  end;
end;
{$ENDIF}

{$IFDEF IOS}
{ TPresentationProvider }

function TPresentationProvider.presentationAnchorForWebAuthenticationSession(
  session: ASWebAuthenticationSession): UIWindow;
begin
  Result := TiOSHelper.SharedApplication.keyWindow;
end;

/// <summary>Scheme of the redirect_uri of an authorization URL ('' if none)</summary>
function RedirectSchemeOf(const AURL: string): string;
var
  LRedirect: string;
  LColon: Integer;
begin
  Result := '';
  try
    LRedirect := TURI.Create(AURL).ParameterByName['redirect_uri'];
  except
    Exit;
  end;
  LColon := Pos(':', LRedirect);
  if LColon > 1 then
    Result := Copy(LRedirect, 1, LColon - 1);
  // A web redirect is not for the session: it waits for a custom scheme
  if SameText(Result, 'http') or SameText(Result, 'https') then
    Result := '';
end;

/// <summary>What TIAM4DPlatformUtils.OpenURL does on iOS without a handler</summary>
function OpenInSafari(const AURL: string): Boolean;
var
  LURL: NSURL;
begin
  LURL := TNSURL.Wrap(TNSURL.OCClass.URLWithString(StrToNSStr(AURL)));
  Result := Assigned(LURL);
  if Result then
    TiOSHelper.SharedApplication.openURL(LURL, nil, nil);
end;

var
  GAuthServicesLoaded: Integer; // 0: not tried, 1: loaded, -1: not available

function AuthenticationServicesAvailable: Boolean;
begin
  if GAuthServicesLoaded = 0 then
  begin
    if dlopen(MarshaledAString(LIB_AUTHENTICATION_SERVICES), RTLD_LAZY) <> 0 then
      GAuthServicesLoaded := 1
    else
      GAuthServicesLoaded := -1;
  end;
  Result := GAuthServicesLoaded = 1;
end;

/// <summary>Decoded value of the query parameter AName of a URL ('' if none)</summary>
function QueryParamOf(const AURL, AName: string): string;
var
  LQuery: string;
  LPos: Integer;
  LPair: string;
begin
  Result := '';
  LQuery := AURL;
  LPos := Pos('#', LQuery);
  if LPos > 0 then
    LQuery := Copy(LQuery, 1, LPos - 1);
  LPos := Pos('?', LQuery);
  if LPos = 0 then
    Exit;
  for LPair in Copy(LQuery, LPos + 1, MaxInt).Split(['&']) do
    if LPair.StartsWith(AName + '=') then
    begin
      try
        Result := TNetEncoding.URL.Decode(Copy(LPair, Length(AName) + 2, MaxInt));
      except
        Result := '';
      end;
      Exit;
    end;
end;

var
  // Completion handler of every session. Main thread. Owned by TObjCBlocks, which frees it at the end
  // of the process: freed earlier, its slot could go to another block while a session (cancelled, not
  // yet released by UIKit) still calls it
  GCompletionBlock: Pointer;

/// <summary>The completion block of the sessions (nil if it cannot be made). Main thread.</summary>
function CompletionBlock: Pointer;
var
  LHandler: TASWebAuthenticationSessionCompletionHandler;
begin
  if GCompletionBlock = nil then
  begin
    // Self is the class: an owner no one passes to TObjCBlocks.FreeBlocks
    LHandler := TSessionCompletion.Completed;
    GCompletionBlock := TObjCBlocks.SetEvent(TMethod(LHandler), TypeInfo(TASWebAuthenticationSessionCompletionHandler));
  end;
  Result := GCompletionBlock;
end;

var
  // Depth of the completion handlers running (main thread): a session is not cancelled from inside
  // one, which may be its own
  GCompleting: Integer;

/// <summary>
/// Releases a session (cancelled first if ACancel) and a presentation provider (either may be nil) from
/// the main queue: the caller may run inside the completion handler of that session, and UIKit may still
/// use them until it returns. At once after the finalization, when the queue no longer runs.
/// </summary>
procedure ReleaseLater(const ASession: ASWebAuthenticationSession; const AProvider: TPresentationProvider;
  const ACancel: Boolean = False);
var
  LSession: ASWebAuthenticationSession;
  LProvider: TPresentationProvider;
begin
  LSession := ASession;
  LProvider := AProvider;
  if (LSession = nil) and (LProvider = nil) then
    Exit;
  if GClosed then
  begin
    if Assigned(LSession) then
    begin
      if ACancel then
        LSession.cancel;
      LSession.release;
    end;
    LProvider.Free;
    Exit;
  end;
  System.Classes.TThread.ForceQueue(nil,
    procedure
    begin
      if Assigned(LSession) then
      begin
        // No effect on a session that has completed
        if ACancel then
          LSession.cancel;
        LSession.release;
      end;
      LProvider.Free;
    end);
end;
{$ENDIF}

{ TListener }

constructor TListener.Create(const AOnURL: TIAM4DAppRedirectNotify; const AUseCustomTabs: Boolean;
  const AIOSLoginBrowser: TIAM4DIOSLoginBrowser);
{$IF Defined(ANDROID) or Defined(IOS)}
var
  LId: Integer;
  LPrevious: TIAM4DOpenURLHandler;
{$ENDIF}
begin
  inherited Create;
  Inc(GLastListenerId);
  FId := GLastListenerId;
  FOnURL := AOnURL;
  {$IF Defined(ANDROID) or Defined(IOS)}
  LId := FId;
  {$ENDIF}

  {$IFDEF ANDROID}
  if AUseCustomTabs then
  begin
    // A caller may hold this handler after Uninstall: it opens a Custom Tab only while this listener
    // is installed (read on the main thread), otherwise it does what the handler it replaced does
    LPrevious := TIAM4DPlatformUtils.OpenURLHandler;
    ReplaceHandler(LPrevious,
      function(const AURL: string): Boolean
      var
        LResult, LInstalled: Boolean;
      begin
        LResult := False;
        LInstalled := False;
        try
          // Once the unit is finalized nothing is opened, and nothing else is called: the handler
          // replaced may wait for the main thread too
          if not RunOnMainThread(
            procedure
            begin
              LInstalled := Assigned(InstalledListener(LId));
              if LInstalled then
                LResult := OpenInActivity(AURL, True);
            end) then
            Exit(False);
        except
          Exit(False);
        end;
        if not LInstalled then
          if Assigned(LPrevious) then
            LResult := LPrevious(AURL)
          else
            LResult := OpenAsDefault(AURL);
        Result := LResult;
      end);
  end;

  FSubscriptionId := TMessageManager.DefaultManager.SubscribeToMessage(TMessageReceivedNotification,
    HandleIntentMessage);
  FSubscribed := True;
  MainActivity.registerIntentAction(TJIntent.JavaClass.ACTION_VIEW);

  // The intent that started the app (cold start from the redirect): the form must exist first
  TThread.ForceQueue(nil,
    procedure
    var
      LListener: TListener;
    begin
      // Uninstall, or a new Install, may have run meanwhile
      LListener := InstalledListener(LId);
      if Assigned(LListener) then
        LListener.CheckLaunchIntent;
    end);
  {$ENDIF}

  {$IFDEF IOS}
  if AIOSLoginBrowser = ilbAuthenticationSession then
  begin
    // A caller may hold this handler after Uninstall: it reads the listener only on the main thread,
    // while installed, and keeps its own copy of the previous handler
    LPrevious := TIAM4DPlatformUtils.OpenURLHandler;
    ReplaceHandler(LPrevious,
      function(const AURL: string): Boolean
      var
        LResult: Boolean;
      begin
        LResult := False;
        // UIKit: main thread only. Once the unit is finalized neither the session nor Safari is opened
        RunOnMainThread(
          procedure
          var
            LListener: TListener;
          begin
            LListener := InstalledListener(LId);
            if Assigned(LListener) then
              LResult := LListener.StartAuthenticationSession(AURL);
          end);
        if not LResult then
          // Not an authorization URL with a custom scheme, or no session: Safari as before
          if Assigned(LPrevious) then
            LResult := LPrevious(AURL)
          else
            RunOnMainThread(
              procedure
              begin
                LResult := OpenInSafari(AURL);
              end);
        Result := LResult;
      end);
  end;

  FSubscriptionId := TMessageManager.DefaultManager.SubscribeToMessage(TApplicationEventMessage,
    HandleApplicationEvent);
  FSubscribed := True;
  {$ENDIF}
end;

destructor TListener.Destroy;
begin
  FStopped := True;
  {$IFDEF ANDROID}
  if FSubscribed then
    TMessageManager.DefaultManager.Unsubscribe(TMessageReceivedNotification, FSubscriptionId);
  {$ENDIF}
  {$IFDEF IOS}
  if FSubscribed then
    TMessageManager.DefaultManager.Unsubscribe(TApplicationEventMessage, FSubscriptionId);
  // Released from the main queue: this may run inside a completion handler (OnURL calling Uninstall)
  DiscardSession(True);
  ReleaseLater(nil, FProvider);
  FProvider := nil;
  {$ENDIF}
  // Only while it is still the handler of this listener: one assigned after it stays
  if FHandlerReplaced then
    TIAM4DPlatformUtils.ReplaceOpenURLHandler(FHandler, FPreviousHandler);
  inherited;
end;

{$IF Defined(ANDROID) or Defined(IOS)}
procedure TListener.ReplaceHandler(const APrevious, AHandler: TIAM4DOpenURLHandler);
begin
  FPreviousHandler := APrevious;
  FHandler := AHandler;
  FHandlerReplaced := True;
  TIAM4DPlatformUtils.OpenURLHandler := AHandler;
end;

procedure TListener.Deliver(const AURL: string);
var
  LTaken: Boolean;
  LOnURL: TIAM4DAppRedirectNotify;
begin
  if FStopped or AURL.IsEmpty then
    Exit;
  // OnURL may call Uninstall, which frees this listener and its reference to OnURL: nothing of the
  // listener is used after this point, here or in the callers
  LOnURL := FOnURL;
  LTaken := TIAM4DAppRedirect.HandleURL(AURL);
  if Assigned(LOnURL) then
    LOnURL(AURL, LTaken);
end;
{$ENDIF}

{$IFDEF ANDROID}
procedure TListener.ProcessIntent(const AIntent: JIntent);
begin
  // Not recorded: FMXNativeActivity.onNewIntent does not call setIntent, so this intent never becomes
  // the one CheckLaunchIntent reads (getIntent keeps the launch intent)
  Deliver(ViewURLOf(AIntent));
end;

procedure TListener.HandleIntentMessage(const Sender: TObject; const M: TMessage);
begin
  if M is TMessageReceivedNotification then
    ProcessIntent(TMessageReceivedNotification(M).Value);
end;

procedure TListener.CheckLaunchIntent;
var
  LIntent: JIntent;
  LURL: string;
begin
  if FStopped then
    Exit;
  LIntent := TAndroidHelper.Activity.getIntent;
  // Read once per intent object (Intent does not override equals: identity), without touching the
  // preferences at every Install
  if (LIntent = nil) or (Assigned(GLaunchIntentRead) and LIntent.equals(GLaunchIntentRead)) then
    Exit;
  GLaunchIntentRead := LIntent;
  // Reopened from the recent apps: the system hands over again the intent of the first start, whose
  // redirect was delivered back then, to a process that died with its login
  if (LIntent.getFlags and TJIntent.JavaClass.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) <> 0 then
    Exit;
  LURL := ViewURLOf(LIntent);
  if LURL = '' then
    Exit;
  // The same redirect in a new Intent: a recreated activity, or one restored after the death of the
  // process without that flag. Its code and state belong to one login: never a new redirect. A fixed
  // link of the app (no state) is delivered at every start, as the same URL may come again
  if HasStateParam(LURL) and not RecordLaunchURL(LURL) then
    Exit;
  Deliver(LURL);
end;
{$ENDIF}

{$IFDEF IOS}
procedure TListener.HandleApplicationEvent(const Sender: TObject; const M: TMessage);
var
  LData: TApplicationEventData;
begin
  if M is TApplicationEventMessage then
  begin
    LData := TApplicationEventMessage(M).Value;
    if (LData.Event = TApplicationEvent.OpenURL) and (LData.Context is TiOSOpenApplicationContext) then
      Deliver(TiOSOpenApplicationContext(LData.Context).URL);
  end;
end;

function TListener.StartAuthenticationSession(const AURL: string): Boolean;
var
  LScheme: string;
  LURL: NSURL;
  LBlock: Pointer;
begin
  Result := False;
  LScheme := RedirectSchemeOf(AURL);
  if LScheme.IsEmpty or not AuthenticationServicesAvailable then
    Exit;

  // One login at a time: a new one replaces the session still open
  DiscardSession(True);

  LURL := TNSURL.Wrap(TNSURL.OCClass.URLWithString(StrToNSStr(AURL)));
  if LURL = nil then
    Exit;
  LBlock := CompletionBlock;
  if LBlock = nil then
    Exit;
  // alloc + init: this object owns the session (released by DiscardSession)
  FSession := TASWebAuthenticationSession.Wrap(
    TASWebAuthenticationSession.Alloc.initWithURL(LURL, StrToNSStr(LScheme), LBlock));
  if FSession = nil then
    Exit;
  FSessionState := QueryParamOf(AURL, 'state');
  if FProvider = nil then
    FProvider := TPresentationProvider.Create;
  FSession.setPresentationContextProvider(FProvider.GetObjectID);
  // Shares the Safari cookies: single sign-on with the browser
  FSession.setPrefersEphemeralWebBrowserSession(False);
  Result := FSession.start;
  if not Result then
    DiscardSession(False);
end;

procedure TListener.SessionCompleted(const AURL: string);
begin
  // Main thread, inside the completion handler. The current session leaves the listener before
  // Deliver: OnURL may call Uninstall or start a new login, and neither must cancel or release it
  // while its handler runs. A callback URL with another state comes from an older session (replaced
  // by a new login, discarded already). No URL (page closed, session cancelled), or no state to compare:
  // which session it was is not known, the current one stays until the next login or Uninstall cancels
  // and releases it (no effect on a session that has completed).
  if not AURL.IsEmpty and not FSessionState.IsEmpty and (QueryParamOf(AURL, 'state') = FSessionState) then
    DiscardSession(False);
  Deliver(AURL);
end;

procedure TListener.DiscardSession(const ACancel: Boolean);
var
  LSession: ASWebAuthenticationSession;
begin
  LSession := FSession;
  FSession := nil;
  FSessionState := '';
  if LSession = nil then
    Exit;
  // Inside a completion handler the session may be the one completing: cancelled after it returns
  if ACancel and (GCompleting = 0) then
    LSession.cancel;
  ReleaseLater(LSession, nil, ACancel and (GCompleting > 0));
end;

/// <summary>
/// A session completed: to the listener installed now, as a redirect through Safari. Main thread. The
/// session of a listener freed by Uninstall was cancelled by it: no callback URL, nothing to deliver.
/// </summary>
procedure CompleteSession(const AURL: string);
begin
  Inc(GCompleting);
  try
    if Assigned(GListener) then
      GListener.SessionCompleted(AURL);
  finally
    Dec(GCompleting);
  end;
end;

{ TSessionCompletion }

class procedure TSessionCompletion.Completed(callbackURL: NSURL; error: NSError);
var
  LURL: string;
begin
  // No callback URL: the user closed the page, or the session failed; the login stays pending as
  // with Safari, the app cancels it
  if callbackURL <> nil then
    LURL := NSStrToStr(callbackURL.absoluteString)
  else
    LURL := '';
  // UIKit calls it on the main thread; otherwise the listener is reached from the main queue
  if System.Classes.TThread.CurrentThread.ThreadID = MainThreadID then
    CompleteSession(LURL)
  else
    System.Classes.TThread.Queue(nil,
      procedure
      begin
        CompleteSession(LURL);
      end);
end;
{$ENDIF}

{ TIAM4DAppRedirectListener }

class procedure TIAM4DAppRedirectListener.Install(const AOnURL: TIAM4DAppRedirectNotify;
  const AUseCustomTabs: Boolean; const AIOSLoginBrowser: TIAM4DIOSLoginBrowser);
begin
  // After the finalization (a form freed later): nothing listens, as for a handler set on
  // TIAM4DPlatformUtils then
  if GClosed then
    Exit;
  Uninstall;
  GListener := TListener.Create(AOnURL, AUseCustomTabs, AIOSLoginBrowser);
end;

class procedure TIAM4DAppRedirectListener.Uninstall;
begin
  FreeAndNil(GListener);
end;

class function TIAM4DAppRedirectListener.OpenInCustomTab(const AURL: string): Boolean;
begin
  {$IFDEF ANDROID}
  Result := OpenOnMainThread(AURL, True);
  {$ELSE}
  Result := False;
  {$ENDIF}
end;

initialization

finalization
  // Closed first: the destructor already finds GListener nil (FreeAndNil) and Install does nothing
  GClosed := True;
  FreeAndNil(GListener);
  {$IFDEF ANDROID}
  GLaunchIntentRead := nil;
  {$ENDIF}

end.
