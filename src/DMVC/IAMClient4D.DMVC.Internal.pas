{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.DMVC.Internal.pas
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
/// Code shared by the IAMClient4D DMVC filters (IAMClient4D.DMVC.Filters) and by the deprecated
/// TIAM4DJWTMiddleware. Not part of the public API: use the filters.
/// </summary>
unit IAMClient4D.DMVC.Internal;

interface

uses
  System.SyncObjs,
  System.Generics.Collections,
  MVCFramework;

type
  /// <summary>
  /// Thread-safe cache of the [IAM4DPublic] attribute of controller actions (class or method level).
  /// Keyed by action name: overloaded actions are public only when every one has the attribute.
  /// </summary>
  IIAM4DPublicActionCache = interface
    ['{3C8F2A17-5B64-4E0D-9A21-7D4E6B19C053}']
    function IsPublic(const AControllerQualifiedClassName, AActionName: string): Boolean;
  end;

  /// <summary>
  /// Thread-safe cache of a value per user, key issuer + #0 + subject (+ #0 + variant), with a time
  /// to live.
  /// </summary>
  /// <remarks>
  /// A TTL of 0 caches nothing. When full (MaxEntries), the expired entries are purged first, then an
  /// eighth of the oldest. Invalidate and Clear grow a generation: a load that started before one
  /// (TryGet gave its generation) does not store what it read, which may be stale.
  /// </remarks>
  TIAM4DSubjectCache<T> = class
  private
    type
      TEntry = record
        Value: T;
        ExpiresAt: Int64; // TIAM4DPlatformUtils.MonotonicMilliseconds
      end;
  private
    FTTLMs: Int64;
    FMaxEntries: Integer;
    FItems: TDictionary<string, TEntry>;
    FLock: TCriticalSection;
    FGeneration: UInt64;
    procedure PurgeExpired(ANow: Int64);
    procedure DropOldest(ACount: Integer);
    /// <summary>The subject of a key, with or without variant</summary>
    class function SubjectOfKey(const AKey: string): string; static;
  public
    constructor Create(ATTLSeconds, AMaxEntries: Integer);
    destructor Destroy; override;
    /// <summary>Issuer + #0 + subject (#0 cannot occur in either)</summary>
    class function Key(const AIssuer, ASubject: string): string; overload; static;
    /// <summary>
    /// Issuer + #0 + subject + #0 + AVariant (#0 removed from it): one entry per variant of the value
    /// of a subject; Invalidate and InvalidateSubject drop every variant
    /// </summary>
    class function Key(const AIssuer, ASubject, AVariant: string): string; overload; static;
    /// <summary>The unexpired value of AKey; AGeneration (also on a miss) is for Store</summary>
    function TryGet(const AKey: string; out AValue: T; out AGeneration: UInt64): Boolean;
    /// <summary>Stores AValue unless the cache was invalidated after AGeneration was read</summary>
    procedure Store(const AKey: string; const AValue: T; AGeneration: UInt64);
    /// <summary>Drops the subject of every issuer, every variant</summary>
    procedure InvalidateSubject(const ASubject: string);
    /// <summary>Drops the subject of AIssuer, every variant</summary>
    procedure Invalidate(const AIssuer, ASubject: string);
    procedure Clear;
    /// <summary>Entries, expired ones included until purged</summary>
    function Count: Integer;
    function Enabled: Boolean;
  end;

function NewIAM4DPublicActionCache: IIAM4DPublicActionCache;

/// <summary>
/// When the request is a GET of a Swagger/OpenAPI JSON document, adds the bearer security scheme
/// and the global security requirement to the response already rendered. Runs after the document
/// has been produced (OnAfterRouting of the middleware, after ANext() in the HTTP filter).
/// </summary>
procedure IAM4DInjectSwaggerSecurityInResponse(AContext: TWebContext);

implementation

uses
  System.SysUtils,
  System.Classes,
  System.JSON,
  System.Rtti,
  System.TypInfo,
  System.Generics.Defaults,
  Web.HTTPApp,
  MVCFramework.Commons,
  MVCFramework.Logger,
  IAMClient4D.Common.PlatformUtils,
  IAMClient4D.DMVC.Attributes;

const
  // Same scheme name used by DMVC Swagger (SECURITY_BEARER_NAME)
  SWAGGER_BEARER_SCHEME = 'bearer';

type
  TIAM4DPublicActionCache = class(TInterfacedObject, IIAM4DPublicActionCache)
  private
    FCache: TDictionary<string, Boolean>;
    FLock: TMultiReadExclusiveWriteSynchronizer;
  public
    constructor Create;
    destructor Destroy; override;
    function IsPublic(const AControllerQualifiedClassName, AActionName: string): Boolean;
  end;

function NewIAM4DPublicActionCache: IIAM4DPublicActionCache;
begin
  Result := TIAM4DPublicActionCache.Create;
end;

{ TIAM4DSubjectCache<T> }

constructor TIAM4DSubjectCache<T>.Create(ATTLSeconds, AMaxEntries: Integer);
begin
  inherited Create;
  if ATTLSeconds < 0 then
    ATTLSeconds := 0;
  if AMaxEntries < 1 then
    AMaxEntries := 1;
  FTTLMs := Int64(ATTLSeconds) * 1000;
  FMaxEntries := AMaxEntries;
  FItems := TDictionary<string, TEntry>.Create;
  FLock := TCriticalSection.Create;
end;

destructor TIAM4DSubjectCache<T>.Destroy;
begin
  FItems.Free;
  FLock.Free;
  inherited;
end;

class function TIAM4DSubjectCache<T>.Key(const AIssuer, ASubject: string): string;
begin
  Result := AIssuer + #0 + ASubject;
end;

class function TIAM4DSubjectCache<T>.Key(const AIssuer, ASubject, AVariant: string): string;
begin
  Result := AIssuer + #0 + ASubject + #0 + AVariant.Replace(#0, '');
end;

class function TIAM4DSubjectCache<T>.SubjectOfKey(const AKey: string): string;
var
  LStart, LEnd: Integer;
begin
  LStart := AKey.IndexOf(#0) + 1;
  if LStart = 0 then
    Exit('');
  LEnd := AKey.IndexOf(#0, LStart);
  if LEnd < 0 then
    LEnd := AKey.Length;
  Result := AKey.Substring(LStart, LEnd - LStart);
end;

function TIAM4DSubjectCache<T>.Enabled: Boolean;
begin
  Result := FTTLMs > 0;
end;

function TIAM4DSubjectCache<T>.TryGet(const AKey: string; out AValue: T; out AGeneration: UInt64): Boolean;
var
  LEntry: TEntry;
begin
  Result := False;
  AValue := Default(T);
  FLock.Enter;
  try
    AGeneration := FGeneration;
    if (FTTLMs = 0) or not FItems.TryGetValue(AKey, LEntry) then
      Exit;
    if TIAM4DPlatformUtils.MonotonicMilliseconds < LEntry.ExpiresAt then
    begin
      AValue := LEntry.Value;
      Result := True;
    end
    else
      FItems.Remove(AKey);
  finally
    FLock.Leave;
  end;
end;

procedure TIAM4DSubjectCache<T>.PurgeExpired(ANow: Int64);
var
  LExpired: TList<string>;
  LPair: TPair<string, TEntry>;
  LKey: string;
begin
  // Caller holds FLock
  LExpired := TList<string>.Create;
  try
    for LPair in FItems do
      if ANow >= LPair.Value.ExpiresAt then
        LExpired.Add(LPair.Key);
    for LKey in LExpired do
      FItems.Remove(LKey);
  finally
    LExpired.Free;
  end;
end;

procedure TIAM4DSubjectCache<T>.DropOldest(ACount: Integer);
var
  LPairs: TArray<TPair<string, TEntry>>;
  I: Integer;
begin
  // Caller holds FLock
  LPairs := FItems.ToArray;
  TArray.Sort<TPair<string, TEntry>>(LPairs, TComparer<TPair<string, TEntry>>.Construct(
    function(const A, B: TPair<string, TEntry>): Integer
    begin
      if A.Value.ExpiresAt < B.Value.ExpiresAt then
        Result := -1
      else if A.Value.ExpiresAt > B.Value.ExpiresAt then
        Result := 1
      else
        Result := 0;
    end));
  for I := 0 to ACount - 1 do
  begin
    if I > High(LPairs) then
      Break;
    FItems.Remove(LPairs[I].Key);
  end;
end;

procedure TIAM4DSubjectCache<T>.Store(const AKey: string; const AValue: T; AGeneration: UInt64);
var
  LEntry: TEntry;
  LNow: Int64;
begin
  if FTTLMs = 0 then
    Exit;
  LNow := TIAM4DPlatformUtils.MonotonicMilliseconds;
  LEntry.Value := AValue;
  LEntry.ExpiresAt := LNow + FTTLMs;
  FLock.Enter;
  try
    // Invalidated or cleared during the load: the value may be stale, the next request reloads
    if FGeneration <> AGeneration then
      Exit;
    if (FItems.Count >= FMaxEntries) and not FItems.ContainsKey(AKey) then
    begin
      PurgeExpired(LNow);
      // Still full: an eighth of the entries, the ones closest to expiry (one TTL for all: the
      // oldest), so one full scan per Max/8 new subjects and the recent ones stay cached
      if FItems.Count >= FMaxEntries then
        DropOldest(FItems.Count - FMaxEntries + 1 + FMaxEntries div 8);
    end;
    FItems.AddOrSetValue(AKey, LEntry);
  finally
    FLock.Leave;
  end;
end;

procedure TIAM4DSubjectCache<T>.InvalidateSubject(const ASubject: string);
var
  LKey: string;
  LKeys: TArray<string>;
begin
  // Every issuer and every variant
  FLock.Enter;
  try
    Inc(FGeneration);
    LKeys := FItems.Keys.ToArray;
    for LKey in LKeys do
      if SubjectOfKey(LKey) = ASubject then
        FItems.Remove(LKey);
  finally
    FLock.Leave;
  end;
end;

procedure TIAM4DSubjectCache<T>.Invalidate(const AIssuer, ASubject: string);
var
  LBase, LPrefix, LKey: string;
  LKeys: TArray<string>;
begin
  LBase := Key(AIssuer, ASubject);
  LPrefix := LBase + #0;
  FLock.Enter;
  try
    Inc(FGeneration);
    FItems.Remove(LBase);
    // Every variant of the subject
    LKeys := FItems.Keys.ToArray;
    for LKey in LKeys do
      if LKey.StartsWith(LPrefix) then
        FItems.Remove(LKey);
  finally
    FLock.Leave;
  end;
end;

procedure TIAM4DSubjectCache<T>.Clear;
begin
  FLock.Enter;
  try
    Inc(FGeneration);
    FItems.Clear;
  finally
    FLock.Leave;
  end;
end;

function TIAM4DSubjectCache<T>.Count: Integer;
begin
  FLock.Enter;
  try
    Result := FItems.Count;
  finally
    FLock.Leave;
  end;
end;

{ TIAM4DPublicActionCache }

constructor TIAM4DPublicActionCache.Create;
begin
  inherited Create;
  FCache := TDictionary<string, Boolean>.Create;
  FLock := TMultiReadExclusiveWriteSynchronizer.Create;
end;

destructor TIAM4DPublicActionCache.Destroy;
begin
  FCache.Free;
  FLock.Free;
  inherited;
end;

function TIAM4DPublicActionCache.IsPublic(const AControllerQualifiedClassName, AActionName: string): Boolean;
var
  LCacheKey: string;
  LFound: Boolean;
  LIsPublic: Boolean;
  LRttiCtx: TRttiContext;
  LRttiType: TRttiType;
  LRttiMethod: TRttiMethod;
  LAttr: TCustomAttribute;
  LActions, LPublicActions: Integer;
  LIsAction, LHasPublic: Boolean;
begin
  LCacheKey := AControllerQualifiedClassName + '.' + AActionName;

  // Fast path: read from cache
  FLock.BeginRead;
  try
    LFound := FCache.TryGetValue(LCacheKey, LIsPublic);
  finally
    FLock.EndRead;
  end;

  if LFound then
    Exit(LIsPublic);

  // Slow path: RTTI inspection
  LIsPublic := False;
  LRttiCtx := TRttiContext.Create;
  try
    LRttiType := LRttiCtx.FindType(AControllerQualifiedClassName);
    // FindType sees only the types of the interface sections, and the context carries the class
    // name only: a controller declared in the implementation section stays protected (once per
    // action, the result is cached)
    if not Assigned(LRttiType) then
      LogW(Format('[IAM4DPublic] not readable for %s.%s: the controller is not declared in the interface ' +
        'section of its unit, the action requires a token', [AControllerQualifiedClassName, AActionName]));
    if Assigned(LRttiType) then
    begin
      // Class-level attribute
      for LAttr in LRttiType.GetAttributes do
        if LAttr is IAM4DPublicAttribute then
        begin
          LIsPublic := True;
          Break;
        end;

      // Method-level attribute. The context carries the action name only, and overloads share it:
      // public only when every action of that name has the attribute (one without it keeps them all
      // protected). The actions as the DMVC router sees them: public methods with MVCPath, inherited
      // ones included, their own attributes (not those of an override)
      if not LIsPublic then
      begin
        LActions := 0;
        LPublicActions := 0;
        for LRttiMethod in LRttiType.GetMethods(AActionName) do
        begin
          if (LRttiMethod.Visibility <> mvPublic) or not (LRttiMethod.MethodKind in [mkProcedure, mkFunction]) then
            Continue;
          LIsAction := False;
          LHasPublic := False;
          for LAttr in LRttiMethod.GetAttributes do
            if LAttr is MVCPathAttribute then
              LIsAction := True
            else if LAttr is IAM4DPublicAttribute then
              LHasPublic := True;
          if not LIsAction then
            Continue;
          Inc(LActions);
          if LHasPublic then
            Inc(LPublicActions);
        end;
        LIsPublic := (LActions > 0) and (LPublicActions = LActions);
      end;
    end;
  finally
    LRttiCtx.Free;
  end;

  FLock.BeginWrite;
  try
    FCache.AddOrSetValue(LCacheKey, LIsPublic);
  finally
    FLock.EndWrite;
  end;

  Result := LIsPublic;
end;

{ Swagger / OpenAPI }

function IsSwaggerDocumentRequest(AContext: TWebContext): Boolean;
var
  LPathInfo, LFileName: string;
begin
  LPathInfo := LowerCase(AContext.Request.PathInfo);
  // The file name only (/api/swagger-v1.json, /openapi3.json): a directory named swagger does
  // not make every .json under it a document
  LFileName := LPathInfo.Substring(LPathInfo.LastIndexOf('/') + 1);
  Result :=
    (AContext.Request.HTTPMethod = TMVCHTTPMethodType.httpGET) and
    (LFileName.Contains('swagger') or
     LFileName.Contains('openapi') or
     LFileName.Contains('api-docs')) and
    LFileName.EndsWith('.json');
end;

function InjectSwaggerSecurity(var AJSON: string): Boolean;

  function EnsureObject(AParent: TJSONObject; const AName: string): TJSONObject;
  var
    LValue: TJSONValue;
  begin
    LValue := AParent.Values[AName];
    if LValue is TJSONObject then
      Exit(TJSONObject(LValue));
    if Assigned(LValue) then
      AParent.RemovePair(AName).Free;
    Result := TJSONObject.Create;
    AParent.AddPair(AName, Result);
  end;

  procedure EnsureGlobalBearerRequirement(ARoot: TJSONObject);
  var
    LValue: TJSONValue;
    LSecArr: TJSONArray;
    LSecArrObj: TJSONObject;
    LIndex: Integer;
  begin
    LValue := ARoot.Values['security'];
    if not (LValue is TJSONArray) then
    begin
      if Assigned(LValue) then
        ARoot.RemovePair('security').Free;
      LSecArr := TJSONArray.Create;
      ARoot.AddPair('security', LSecArr);
    end
    else
      LSecArr := TJSONArray(LValue);

    for LIndex := 0 to LSecArr.Count - 1 do
      if (LSecArr.Items[LIndex] is TJSONObject) and
        Assigned(TJSONObject(LSecArr.Items[LIndex]).Values[SWAGGER_BEARER_SCHEME]) then
        Exit;

    LSecArrObj := TJSONObject.Create;
    LSecArrObj.AddPair(SWAGGER_BEARER_SCHEME, TJSONArray.Create);
    LSecArr.AddElement(LSecArrObj);
  end;

var
  LValue: TJSONValue;
  LRoot, LSchemes, LScheme: TJSONObject;
begin
  Result := False;
  try
    LValue := TJSONObject.ParseJSONValue(AJSON);
    if not (LValue is TJSONObject) then
    begin
      LValue.Free;
      LogW('Swagger security injection skipped: response is not a JSON object');
      Exit;
    end;

    LRoot := TJSONObject(LValue);
    try
      if Assigned(LRoot.Values['openapi']) then
      begin
        // OpenAPI 3.x: HTTP bearer scheme, Swagger UI adds the "Bearer " prefix itself
        LSchemes := EnsureObject(EnsureObject(LRoot, 'components'), 'securitySchemes');
        if not (LSchemes.Values[SWAGGER_BEARER_SCHEME] is TJSONObject) then
        begin
          LScheme := TJSONObject.Create;
          LScheme.AddPair('type', 'http');
          LScheme.AddPair('scheme', 'bearer');
          LScheme.AddPair('bearerFormat', 'JWT');
          LScheme.AddPair('description', 'JWT Bearer token issued by the identity provider (paste the token without the "Bearer " prefix).');
          LSchemes.AddPair(SWAGGER_BEARER_SCHEME, LScheme);
        end;
      end
      else if Assigned(LRoot.Values['swagger']) then
      begin
        // Swagger 2.0 has no bearer scheme: API key in the Authorization header
        LSchemes := EnsureObject(LRoot, 'securityDefinitions');
        if not (LSchemes.Values[SWAGGER_BEARER_SCHEME] is TJSONObject) then
        begin
          LScheme := TJSONObject.Create;
          LScheme.AddPair('type', 'apiKey');
          LScheme.AddPair('name', 'Authorization');
          LScheme.AddPair('in', 'header');
          LScheme.AddPair('description', 'JWT Bearer token. Format: Bearer <token>. Example: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...');
          LSchemes.AddPair(SWAGGER_BEARER_SCHEME, LScheme);
        end;
      end
      else
      begin
        LogW('Swagger security injection skipped: neither a Swagger 2.0 nor an OpenAPI 3 document');
        Exit;
      end;

      EnsureGlobalBearerRequirement(LRoot);

      AJSON := LRoot.ToJSON;
      Result := True;
    finally
      LRoot.Free;
    end;
  except
    on E: Exception do
      LogW('Failed to inject Swagger security definitions: ' + E.Message + sLineBreak +
        'Stack trace: ' + E.StackTrace);
  end;
end;

procedure IAM4DInjectSwaggerSecurityInResponse(AContext: TWebContext);
var
  LResponse: TMVCWebResponse;
  LStream: TStream;
  LBody: string;
  LBytes: TBytes;
begin
  if not IsSwaggerDocumentRequest(AContext) then
    Exit;

  LResponse := AContext.Response;

  // An error answer (no route, an inner filter that raised) is not the document
  if (LResponse.StatusCode < 200) or (LResponse.StatusCode >= 300) then
    Exit;

  // Compressed payloads cannot be rewritten
  if (LResponse.ContentEncoding <> '') or (LResponse.GetCustomHeader('Content-Encoding') <> '') then
    Exit;

  // Document rendered as text
  LBody := LResponse.Content;
  if not LBody.IsEmpty then
  begin
    if InjectSwaggerSecurity(LBody) then
      LResponse.Content := LBody;
    Exit;
  end;

  // Document rendered as stream (SwaggerHTTPFilter and TMVCSwaggerMiddleware use SetContentStream).
  // The stream is rewritten in place: replacing it would leak the previous one
  // on Indy Direct, whose response does not free a replaced ContentStream.
  LStream := LResponse.ContentStream;
  if not (LStream is TMemoryStream) or (LStream.Size = 0) then
    Exit;

  SetLength(LBytes, LStream.Size);
  LStream.Position := 0;
  LStream.ReadBuffer(LBytes, Length(LBytes));
  LStream.Position := 0;
  LBody := TEncoding.UTF8.GetString(LBytes);

  if not InjectSwaggerSecurity(LBody) then
    Exit;

  LBytes := TEncoding.UTF8.GetBytes(LBody);
  LStream.Size := 0;
  LStream.WriteBuffer(LBytes, Length(LBytes));
  LStream.Position := 0;

  // WebBroker computes Content-Length when the stream is assigned
  if Assigned(LResponse.RawWebResponse) then
    LResponse.RawWebResponse.ContentLength := LStream.Size;
end;

end.
