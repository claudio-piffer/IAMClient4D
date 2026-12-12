program IAM4DTLSTest;

{ Certificate validation and public key pinning over real TLS handshakes.

  Three local HTTPS servers (Indy + TaurusTLS) present the certificates of certs\: a valid
  self-signed RSA certificate, an expired one and an ECDSA P-256 one. The client is the
  THTTPClient of TIAM4DHTTPClientFactory with the SSL helper and validator of the library, as a
  TIAM4DKeycloakClient builds it: what the platform (WinHTTP, libcurl) reports is what is checked.

  The expected pins are computed without IAMClient4D, from the certificate:
    openssl x509 -in rsa.pem -noout -modulus | cut -d= -f2 | tr -d '\r\n' | openssl dgst -sha256
  (SHA-256 of the RSA modulus in uppercase hex, as TCertificate.PublicKey reports it).

  Usage : IAM4DTLSTest [OpenSSL folder]   (Windows: folder of libcrypto/libssl; Linux: system OpenSSL)
  Exit  : number of failed checks; 2 when OpenSSL cannot be loaded and nothing was checked
          (unless IAM4D_ALLOW_SKIP=1: then 0). }

{$APPTYPE CONSOLE}

uses
  System.SysUtils,
  System.Classes,
  System.SyncObjs,
  System.Net.URLClient,
  System.Net.HttpClient,
  IdGlobal,
  IdContext,
  IdCustomHTTPServer,
  IdHTTPServer,
  IdThread,
  TaurusTLS,
  TaurusTLSLoader,
  System.JSON,
  IAMClient4D.Core,
  IAMClient4D.Config.Builder,
  IAMClient4D.Common.Security,
  IAMClient4D.Security.Core,
  IAMClient4D.Security.JWT.JWKS,
  IAMClient4D.Exceptions;

const
  // certs\rsa.pem and certs\expired.pem, see the header for the command
  PIN_RSA = '39ec664322c7ffedbc17ddcd2484994d38f3ef882be8947edfc4a5e73713656a';
  PIN_EXPIRED = 'd522b47ad5d128c0ab15dfeafa5dda6bd1772520934ea00b57429b597220faa8';
  PIN_OTHER = '0000000000000000000000000000000000000000000000000000000000000000';
  PORT_RSA = 18943;
  PORT_EXPIRED = 18944;
  PORT_EC = 18945;

type
  TOutcome = (
    ocAccepted,
    // EIAM4DSSLCertificateException: the certificate was refused
    ocRejected,
    // Any other error: the check fails
    ocError);

  TTLSServer = class
  private
    FHTTP: TIdHTTPServer;
    FIO: TTaurusTLSServerIOHandler;
    procedure QuerySSLPort(APort: TIdPort; var VUseSSL: Boolean);
    procedure CommandGet(AContext: TIdContext; ARequestInfo: TIdHTTPRequestInfo;
      AResponseInfo: TIdHTTPResponseInfo);
  public
    constructor Create(APort: Integer; const ACertDir, AName: string);
    destructor Destroy; override;
  end;

  /// <summary>Messages of TIAM4DSSLCertificateValidator.OnCertificateValidation</summary>
  TValidationLog = class
  private
    FLock: TCriticalSection;
    FText: string;
  public
    constructor Create;
    destructor Destroy; override;
    procedure CertificateValidation(Sender: TObject; const Certificate: TCertificate; Accepted: Boolean;
      Reason: TIAM4DCertificateRejectionReason; const Message: string);
    function Text: string;
  end;

var
  GPassed: Integer = 0;
  GFailed: Integer = 0;

{ TTLSServer }

constructor TTLSServer.Create(APort: Integer; const ACertDir, AName: string);
begin
  inherited Create;
  FIO := TTaurusTLSServerIOHandler.Create(nil);
  FIO.DefaultCert.PublicKey := ACertDir + AName + '.pem';
  FIO.DefaultCert.PrivateKey := ACertDir + AName + '.key';
  FHTTP := TIdHTTPServer.Create(nil);
  FHTTP.IOHandler := FIO;
  FHTTP.OnQuerySSLPort := QuerySSLPort;
  FHTTP.OnCommandGet := CommandGet;
  FHTTP.Bindings.Clear;
  with FHTTP.Bindings.Add do
  begin
    IP := '127.0.0.1';
    Port := APort;
  end;
  FHTTP.Active := True;
end;

destructor TTLSServer.Destroy;
begin
  FHTTP.Active := False;
  FHTTP.Free;
  FIO.Free;
  inherited;
end;

procedure TTLSServer.QuerySSLPort(APort: TIdPort; var VUseSSL: Boolean);
begin
  VUseSSL := True;
end;

procedure TTLSServer.CommandGet(AContext: TIdContext; ARequestInfo: TIdHTTPRequestInfo;
  AResponseInfo: TIdHTTPResponseInfo);
begin
  AResponseInfo.ResponseNo := 200;
  // A key set for the JWKS provider checks: a fetch the certificate allowed succeeds
  if ARequestInfo.Document = '/certs' then
  begin
    AResponseInfo.ContentType := 'application/json';
    AResponseInfo.ContentText := '{"keys":[]}';
  end
  else
  begin
    AResponseInfo.ContentType := 'text/plain';
    AResponseInfo.ContentText := 'tls ok';
  end;
end;

{ TValidationLog }

constructor TValidationLog.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
end;

destructor TValidationLog.Destroy;
begin
  FLock.Free;
  inherited;
end;

procedure TValidationLog.CertificateValidation(Sender: TObject; const Certificate: TCertificate; Accepted: Boolean;
  Reason: TIAM4DCertificateRejectionReason; const Message: string);
begin
  FLock.Enter;
  try
    FText := FText + Message + ' | ';
  finally
    FLock.Leave;
  end;
end;

function TValidationLog.Text: string;
begin
  FLock.Enter;
  try
    Result := FText;
  finally
    FLock.Leave;
  end;
end;

{ Checks }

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
    Writeln('  FAIL  ', AName);
    if ADetail <> '' then
      Writeln('        ', ADetail);
  end;
end;

/// <summary>
/// GET https://127.0.0.1:APort/ with a client built as TIAM4DKeycloakClient builds it: mode
/// AMode, pins APins. ADetail: exception and messages of the validator.
/// </summary>
function Probe(AMode: TIAM4DSSLValidationMode; const APins: TArray<string>; APort: Integer;
  out ADetail: string): TOutcome;
var
  LValidatorObj: TIAM4DSSLCertificateValidator;
  LValidator: IIAM4DSSLCertificateValidator;
  LLog: TValidationLog;
  LHelper: TIAM4DHTTPClientSSLHelper;
  LBuilder: IIAM4DClientConfigBuilder;
  LConfig: TIAM4DClientConfig;
  LClient: THTTPClient;
  LResponse: IHTTPResponse;
  LURL: string;
begin
  LURL := Format('https://127.0.0.1:%d', [APort]);
  LLog := TValidationLog.Create;
  try
    LValidatorObj := TIAM4DSSLCertificateValidator.Create;
    LValidator := LValidatorObj;
    LValidator.SetValidationMode(AMode);
    LValidator.AddPinnedPublicKeys(APins);
    LValidatorObj.OnCertificateValidation := LLog.CertificateValidation;
    LHelper := TIAM4DHTTPClientSSLHelper.Create(LValidator);
    try
      LBuilder := TIAM4DClientConfigBuilder.New
        .ForAuthorizationCode(LURL, 'test', 'tls-test')
        .WithConnectionTimeout(5000)
        .WithResponseTimeout(10000);
      if AMode = svmAllowSelfSigned then
        LBuilder.WithAllowSelfSignedSSL;
      LConfig := LBuilder.Config;
      LClient := TIAM4DHTTPClientFactory.CreateHTTPClient(LConfig, LHelper);
      try
        try
          LResponse := TIAM4DHTTPClientFactory.Execute(LClient, 'GET', LURL + '/');
          if (LResponse.StatusCode = 200) and (LResponse.ContentAsString = 'tls ok') then
            Result := ocAccepted
          else
            Result := ocError;
          ADetail := Format('HTTP %d', [LResponse.StatusCode]);
        except
          on E: EIAM4DSSLCertificateException do
          begin
            Result := ocRejected;
            ADetail := E.ClassName + ': ' + E.Message;
          end;
          on E: Exception do
          begin
            Result := ocError;
            ADetail := E.ClassName + ': ' + E.Message;
          end;
        end;
      finally
        LClient.Free;
      end;
    finally
      LHelper.Free;
    end;
    ADetail := ADetail + ' [validator: ' + LLog.Text + ']';
  finally
    LLog.Free;
  end;
end;

procedure CheckProbe(const AName: string; AMode: TIAM4DSSLValidationMode; const APins: TArray<string>;
  APort: Integer; AExpected: TOutcome; const AMustContain: string = '');
const
  CNames: array[TOutcome] of string = ('accepted', 'rejected', 'error');
var
  LDetail: string;
  LOutcome: TOutcome;
begin
  LOutcome := Probe(AMode, APins, APort, LDetail);
  Check(AName, (LOutcome = AExpected) and ((AMustContain = '') or LDetail.Contains(AMustContain)),
    CNames[LOutcome] + ': ' + LDetail);
end;

function LoadOpenSSL: Boolean;
var
  LLoader: IOpenSSLLoader;
begin
  LLoader := GetOpenSSLLoader;
  if not Assigned(LLoader) then
    Exit(True);
  if ParamCount > 0 then
    LLoader.OpenSSLPath := ParamStr(1);
  try
    Result := LLoader.Load;
  except
    on E: Exception do
    begin
      Writeln('OpenSSL: ', E.Message);
      Result := False;
    end;
  end;
end;

function CertDir: string;
begin
  // tests\bin\TLS\<platform>\<config>\ -> tests\TLS\certs\
  // ExpandFileName drops the trailing delimiter on Linux
  Result := IncludeTrailingPathDelimiter(ExpandFileName(ExtractFilePath(ParamStr(0)) + '..' + PathDelim + '..' + PathDelim + '..' + PathDelim +
    '..' + PathDelim + 'TLS' + PathDelim + 'certs'));
end;

{$IFNDEF LINUX}
/// <summary>
/// A JWKS provider in svmStrict on a validator without pins calls the platform only. Pins added to
/// the validator afterwards (a validator shared with the caller) apply to its next fetch: the
/// validator is called, which its event shows
/// </summary>
procedure CheckPinsAddedLater;
const
  ISSUER = 'https://127.0.0.1:18943';
var
  LValidatorObj: TIAM4DSSLCertificateValidator;
  LValidator: IIAM4DSSLCertificateValidator;
  LLog: TValidationLog;
  LJWKS: IIAM4DJWKSProvider;
  LBefore: string;

  procedure Fetch;
  begin
    try
      LJWKS.GetPublicKey(ISSUER, 'any').Free;
    except
      // Refused in svmStrict (self-signed): only whether the validator was called matters
    end;
  end;

begin
  LLog := TValidationLog.Create;
  try
    LValidatorObj := TIAM4DSSLCertificateValidator.Create;
    LValidator := LValidatorObj;
    LValidatorObj.OnCertificateValidation := LLog.CertificateValidation;
    LJWKS := TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(5000, 10000, svmStrict), LValidator);
    (LJWKS as TIAM4DJWKSProvider).SetJWKSUri(ISSUER, ISSUER + '/certs');
    Fetch;
    LBefore := LLog.Text;
    Check('strict, no pins: the platform alone validates (validator not called)', LBefore = '', LBefore);
    LValidator.AddPinnedPublicKeys([PIN_RSA]);
    // A failed fetch is not repeated at once: ClearCache forgets it, the next lookup fetches
    LJWKS.ClearCache;
    Fetch;
    Check('pins added to the validator afterwards: the next fetch calls it', LLog.Text <> '', 'validator not called');
    LJWKS := nil;
    LValidator := nil;
  finally
    LLog.Free;
  end;
end;

/// <summary>
/// A JWKS provider in svmAllowSelfSigned with a validator pinned to another key: the fetch is
/// refused by the pin check of that validator (the HTTP client of the factory comes with a
/// callback of its own, which knows no pins)
/// </summary>
procedure CheckSelfSignedProviderPins;
const
  ISSUER = 'https://127.0.0.1:18943';
var
  LValidatorObj: TIAM4DSSLCertificateValidator;
  LValidator: IIAM4DSSLCertificateValidator;
  LLog: TValidationLog;
  LJWKS: IIAM4DJWKSProvider;
begin
  LLog := TValidationLog.Create;
  try
    LValidatorObj := TIAM4DSSLCertificateValidator.Create;
    LValidator := LValidatorObj;
    LValidator.SetValidationMode(svmAllowSelfSigned);
    LValidator.AddPinnedPublicKeys([PIN_OTHER]);
    LValidatorObj.OnCertificateValidation := LLog.CertificateValidation;
    LJWKS := TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(5000, 10000, svmAllowSelfSigned), LValidator);
    (LJWKS as TIAM4DJWKSProvider).SetJWKSUri(ISSUER, ISSUER + '/certs');
    try
      LJWKS.GetPublicKey(ISSUER, 'any').Free;
    except
      // Refused: the log says by whom
    end;
    Check('self-signed provider with another pin: refused by the pin check', LLog.Text.Contains('Public key pinning failed'),
      '[validator: ' + LLog.Text + ']');
    LJWKS := nil;
    LValidator := nil;
  finally
    LLog.Free;
  end;
end;
/// <summary>
/// A strict provider sharing the validator of its owner (AHoldSSLMode False, as the Keycloak client
/// does): the owner switches the validator to svmAllowSelfSigned for a new configuration, the
/// provider still refreshes in strict and refuses a self-signed certificate
/// </summary>
procedure CheckProviderKeepsItsMode;
const
  ISSUER = 'https://127.0.0.1:18943';
var
  LValidatorObj: TIAM4DSSLCertificateValidator;
  LValidator: IIAM4DSSLCertificateValidator;
  LLog: TValidationLog;
  LJWKS: IIAM4DJWKSProvider;
  LRefused: Boolean;
begin
  LLog := TValidationLog.Create;
  try
    LValidatorObj := TIAM4DSSLCertificateValidator.Create;
    LValidator := LValidatorObj;
    LValidatorObj.OnCertificateValidation := LLog.CertificateValidation;
    LJWKS := TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(5000, 10000, svmStrict), LValidator, False);
    (LJWKS as TIAM4DJWKSProvider).SetJWKSUri(ISSUER, ISSUER + '/certs');
    LValidator.SetValidationMode(svmAllowSelfSigned);
    // The download fails (the IdP cannot be reached safely), not the lookup of the kid in keys
    // that were downloaded
    LRefused := False;
    try
      LJWKS.GetPublicKey(ISSUER, 'any').Free;
    except
      on E: Exception do
        LRefused := E is EIAM4DJWKSUnavailableException;
    end;
    Check('strict provider, shared validator now self-signed: download refused', LRefused);
    Check('strict provider, shared validator now self-signed: the certificate is not accepted',
      not LLog.Text.Contains('Certificate accepted'), '[validator: ' + LLog.Text + ']');
    LJWKS := nil;
    LValidator := nil;
  finally
    LLog.Free;
  end;
end;
{$ENDIF}

/// <summary>
/// A validator given to the builder (WithSSLValidator) checks the requests of the Keycloak client,
/// the discovery of Build included: its event sees it, its pins refuse another key. The server
/// answers no discovery document: Build then fails after the handshake
/// </summary>
procedure CheckGivenValidator;
const
  BASE_URL = 'https://127.0.0.1:18943';
var
  LValidatorObj: TIAM4DSSLCertificateValidator;
  LValidator: IIAM4DSSLCertificateValidator;
  LLog: TValidationLog;
  LError: string;

  function BuildError: string;
  begin
    Result := '';
    try
      TIAM4DClientConfigBuilder.New.ForPassword(BASE_URL, 'test', 'tls-test').WithAllowSelfSignedSSL
        .WithSSLValidator(LValidator).Build;
    except
      on E: Exception do
        Result := E.ClassName + ': ' + E.Message;
    end;
  end;

begin
  LLog := TValidationLog.Create;
  try
    LValidatorObj := TIAM4DSSLCertificateValidator.Create;
    LValidator := LValidatorObj;
    LValidatorObj.OnCertificateValidation := LLog.CertificateValidation;
    LError := BuildError;
    Check('validator given to the builder: its event sees the discovery of Build',
      LLog.Text.Contains('Certificate accepted') and LError.StartsWith('EIAM4DDiscoveryFailedException'),
      LError + ' [validator: ' + LLog.Text + ']');
{$IFNDEF LINUX}
    LValidator.AddPinnedPublicKeys([PIN_OTHER]);
    LError := BuildError;
    Check('validator given to the builder, another pin: the discovery of Build refused',
      LLog.Text.Contains('Public key pinning failed') and LError.StartsWith('EIAM4DSSLCertificateException'),
      LError + ' [validator: ' + LLog.Text + ']');
{$ENDIF}
    LValidator := nil;
  finally
    LLog.Free;
  end;
end;

procedure RunChecks;
{$IFDEF LINUX}
var
  LRaised: Boolean;
  LValidator: IIAM4DSSLCertificateValidator;
{$ENDIF}
begin
  Writeln('Validation modes');
  CheckProbe('strict: self-signed certificate refused (untrusted root)', svmStrict, nil, PORT_RSA, ocRejected);
  CheckProbe('self-signed mode: self-signed certificate accepted', svmAllowSelfSigned, nil, PORT_RSA, ocAccepted);
  CheckProbe('self-signed mode: expired certificate refused', svmAllowSelfSigned, nil, PORT_EXPIRED, ocRejected,
    'expired');
  CheckProbe('self-signed mode: ECDSA certificate accepted', svmAllowSelfSigned, nil, PORT_EC, ocAccepted);
  CheckGivenValidator;

  Writeln('Public key pinning');
  {$IFDEF LINUX}
  // libcurl calls the validator only for a certificate the system refused: pins are refused
  LValidator := TIAM4DSSLCertificateValidator.Create;
  LRaised := False;
  try
    LValidator.AddPinnedPublicKeys([PIN_RSA]);
  except
    on ENotSupportedException do
      LRaised := True;
  end;
  Check('Linux: AddPinnedPublicKeys refused (ENotSupportedException)', LRaised);
  {$ELSE}
  CheckProbe('pin computed with openssl x509 -modulus accepted', svmAllowSelfSigned, [PIN_RSA], PORT_RSA, ocAccepted);
  CheckProbe('pin given in uppercase accepted', svmAllowSelfSigned, [UpperCase(PIN_RSA)], PORT_RSA, ocAccepted);
  CheckProbe('one of several pins accepted (rotation)', svmAllowSelfSigned, [PIN_OTHER, PIN_RSA], PORT_RSA, ocAccepted);
  CheckProbe('other pin: refused, the hash reported is the openssl one', svmAllowSelfSigned, [PIN_OTHER], PORT_RSA,
    ocRejected, 'hash: ' + PIN_RSA);
  CheckProbe('pin of another certificate refused', svmAllowSelfSigned, [PIN_EXPIRED], PORT_RSA, ocRejected,
    'Public key pinning failed');
  CheckProbe('strict with the right pin: still refused (a pin does not replace the chain)', svmStrict, [PIN_RSA],
    PORT_RSA, ocRejected);
  CheckProbe('expired certificate with its pin refused', svmAllowSelfSigned, [PIN_EXPIRED], PORT_EXPIRED, ocRejected,
    'expired');
  CheckProbe('ECDSA certificate with pins refused (no RSA key reported)', svmAllowSelfSigned, [PIN_RSA], PORT_EC,
    ocRejected, 'no public key reported');
  // A second client of the same process: the pin is checked again (no TLS session reuse that skips it)
  CheckProbe('pin checked again by a later client: other pin refused', svmAllowSelfSigned, [PIN_OTHER], PORT_RSA,
    ocRejected, 'Public key pinning failed');
  CheckPinsAddedLater;
  CheckSelfSignedProviderPins;
  CheckProviderKeepsItsMode;
  {$ENDIF}
end;

var
  LServers: array of TTLSServer;
  LDir: string;
  LWaited: Integer;
begin
  ReportMemoryLeaksOnShutdown := True;
  try
    if not LoadOpenSSL then
    begin
      Writeln('OpenSSL not available: TLS test not run (pass the OpenSSL folder as the first parameter)');
      if GetEnvironmentVariable('IAM4D_ALLOW_SKIP') = '1' then
        ExitCode := 0
      else
        ExitCode := 2;
      Exit;
    end;
    LDir := CertDir;
    Writeln('IAMClient4D TLS test - certificates in ', LDir);
    LServers := [TTLSServer.Create(PORT_RSA, LDir, 'rsa'), TTLSServer.Create(PORT_EXPIRED, LDir, 'expired'),
      TTLSServer.Create(PORT_EC, LDir, 'ec')];
    try
      RunChecks;
    finally
      for var LServer in LServers do
        LServer.Free;
      // A stopped server leaves its connection threads to free themselves (FreeOnTerminate): wait
      // until they are destroyed (their destructor decrements the count), or the process may end
      // first and they are reported as leaks. A thread still alive after 10 s is reported as one
      {$WARN SYMBOL_DEPRECATED OFF}
      LWaited := 0;
      while (GThreadCount.Value > 0) and (LWaited < 10000) do
      begin
        Sleep(10);
        Inc(LWaited, 10);
      end;
      {$WARN SYMBOL_DEPRECATED ON}
    end;
    Writeln;
    Writeln(Format('Passed: %d  Failed: %d', [GPassed, GFailed]));
    ExitCode := GFailed;
  except
    on E: Exception do
    begin
      Writeln(E.ClassName, ': ', E.Message);
      ExitCode := 99;
    end;
  end;
end.
