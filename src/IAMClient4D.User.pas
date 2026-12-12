{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.User.pas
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

unit IAMClient4D.User;

interface

uses
  System.SysUtils,
  System.JSON,
  IAMClient4D.Exceptions;

type
  /// <summary>
  /// A value that may be absent: a claim missing from its source is absent, not an empty string.
  /// </summary>
  /// <remarks>
  /// A local declared without assignment is absent (class operator Initialize).
  /// </remarks>
  TIAM4DOptional<T> = record
  private
    FHasValue: Boolean;
    FValue: T;
    function GetValue: T;
  public
    class operator Initialize(out ADest: TIAM4DOptional<T>);
    class function Some(const AValue: T): TIAM4DOptional<T>; static;
    class function None: TIAM4DOptional<T>; static;
    /// <summary>The value, or Default(T) when absent</summary>
    function ValueOrDefault: T; overload;
    /// <summary>The value, or ADefault when absent</summary>
    function ValueOrDefault(const ADefault: T): T; overload;
    function TryGetValue(out AValue: T): Boolean;
    property HasValue: Boolean read FHasValue;
    /// <exception cref="EIAM4DException">The value is absent (check HasValue first)</exception>
    property Value: T read GetValue;
  end;

  /// <summary>
  /// Reference to a claim: a top-level name or a path into nested JSON objects.
  /// </summary>
  /// <remarks>
  /// A string is always a literal top-level name, dots included: 'https://app.example.com/tenant' is
  /// one claim. A nested claim is a list of segments: TIAM4DClaimRef.Path(['realm_access', 'roles']).
  /// Claim names are case-sensitive (RFC 7519 4). An empty reference refers to no claim.
  /// </remarks>
  TIAM4DClaimRef = record
  private
    FSegments: TArray<string>;
  public
    /// <summary>A top-level claim name ('' = no claim)</summary>
    class operator Implicit(const AName: string): TIAM4DClaimRef;
    /// <summary>A top-level claim name ('' = no claim)</summary>
    class function Name(const AName: string): TIAM4DClaimRef; static;
    /// <summary>A claim in nested objects, outermost first</summary>
    /// <exception cref="EArgumentException">An empty segment</exception>
    class function Path(const ASegments: array of string): TIAM4DClaimRef; static;
    function IsEmpty: Boolean;
    /// <summary>The value of the claim in AClaims, nil when absent (JSON null included)</summary>
    function Find(const AClaims: TJSONObject): TJSONValue;
    /// <summary>The segments joined with '.', for display (not a parsable path)</summary>
    function ToString: string;
    property Segments: TArray<string> read FSegments;
  end;

  /// <summary>
  /// Standard claims of OpenID Connect Core 5.1, each a property of IIAM4DUser mapped to a claim
  /// (TIAM4DUserClaimMap). Every other claim of the person is a dynamic attribute.
  /// </summary>
  TIAM4DUserProperty = (
    upUsername,
    upFullName,
    upGivenName,
    upFamilyName,
    upMiddleName,
    upNickname,
    upProfile,
    upPicture,
    upWebsite,
    upEmail,
    upEmailVerified,
    upGender,
    upBirthdate,
    upZoneinfo,
    upLocale,
    upPhoneNumber,
    upPhoneNumberVerified,
    upAddress,
    upUpdatedAt);

  TIAM4DUserProperties = set of TIAM4DUserProperty;

  /// <summary>
  /// Where the data of the person come from.
  /// </summary>
  /// <remarks>
  /// ulmAlwaysUserInfo (default of the client): one call to the UserInfo endpoint, its claims merged
  /// over the ones of the token (TIAM4DUserFactory.MergeClaims).
  /// ulmAuto: the token when it has the claims of the required properties and every required claim,
  /// otherwise one call to the UserInfo endpoint, merged as above.
  /// ulmTokenOnly: never the network; what the token lacks is absent (the DMVC provider still reads
  /// UserInfo for a token without the username: TIAM4DUserProviderConfig).
  /// </remarks>
  TIAM4DUserLoadMode = (
    ulmAuto,
    ulmAlwaysUserInfo,
    ulmTokenOnly);

  /// <summary>Source of the data of the person of an IIAM4DUser</summary>
  TIAM4DUserSource = (
    usIDToken,
    /// <summary>The UserInfo response merged over the claims of the token</summary>
    usUserInfo,
    /// <summary>Resource server (DMVC): the access token of the request</summary>
    usAccessToken);

  /// <summary>Postal address of the person (OpenID Connect Core 5.1.1); a missing member is ''</summary>
  TIAM4DUserAddress = record
  private
    FFormatted: string;
    FStreetAddress: string;
    FLocality: string;
    FRegion: string;
    FPostalCode: string;
    FCountry: string;
  public
    /// <summary>The whole address for display, lines separated by line breaks</summary>
    property Formatted: string read FFormatted;
    property StreetAddress: string read FStreetAddress;
    /// <summary>City or locality</summary>
    property Locality: string read FLocality;
    /// <summary>State, province or region</summary>
    property Region: string read FRegion;
    property PostalCode: string read FPostalCode;
    property Country: string read FCountry;
  end;

  /// <summary>
  /// Claim of each standard property of the user. The same map is applied to the token and to the
  /// UserInfo response; a claim missing from the source leaves its property absent (no fallback).
  /// </summary>
  /// <remarks>
  /// Defaults: the OpenID Connect names (preferred_username, name, given_name, family_name,
  /// middle_name, nickname, profile, picture, website, email, email_verified, gender, birthdate,
  /// zoneinfo, locale, phone_number, phone_number_verified, address, updated_at) and Roles
  /// realm_access.roles. WithClaim returns a copy with one entry changed, e.g.
  /// WithClaim(upUsername, 'upn'); an empty reference disables the property.
  /// A variable declared without assignment has the defaults.
  /// </remarks>
  TIAM4DUserClaimMap = record
  private
    FClaims: array[TIAM4DUserProperty] of TIAM4DClaimRef;
    FRoles: TArray<TIAM4DClaimRef>;
    procedure SetDefaults;
    function GetClaim(AProperty: TIAM4DUserProperty): TIAM4DClaimRef;
  public
    class operator Initialize(out ADest: TIAM4DUserClaimMap);
    class function Default: TIAM4DUserClaimMap; static;
    /// <summary>The OpenID Connect name of the claim of AProperty</summary>
    class function StandardClaim(AProperty: TIAM4DUserProperty): string; static;
    function WithClaim(AProperty: TIAM4DUserProperty; const AClaim: TIAM4DClaimRef): TIAM4DUserClaimMap;
    function WithUsername(const AClaim: TIAM4DClaimRef): TIAM4DUserClaimMap;
    /// <summary>Claims holding roles (array of strings or one string), merged in order; [] = none</summary>
    function WithRoles(const AClaims: array of TIAM4DClaimRef): TIAM4DUserClaimMap;
    property Claims[AProperty: TIAM4DUserProperty]: TIAM4DClaimRef read GetClaim; default;
    property Roles: TArray<TIAM4DClaimRef> read FRoles;
  end;

  /// <summary>
  /// How the user is loaded: load mode, claim map, properties and claims the token must have.
  /// </summary>
  /// <remarks>
  /// RequiredProperties and RequiredClaims matter in ulmAuto only: the token is used when it has the
  /// claim of every required property (through the map; a property disabled in the map is skipped)
  /// and every required claim, otherwise the UserInfo endpoint is called. RequiredProperties default
  /// [upUsername, upGivenName, upFamilyName]; [] with no required claim: the token is used when it has
  /// at least one claim of the person. A required claim missing from the UserInfo response too is not
  /// an error: it is absent. E.g. an application integrated with SPID requires the Italian fiscal
  /// code, mapped in Keycloak to a custom claim: WithRequiredClaims(['fiscal_code']).
  /// A variable declared without assignment has the defaults (ulmAlwaysUserInfo,
  /// TIAM4DUserClaimMap.Default, the default required properties, no required claim).
  /// </remarks>
  TIAM4DUserOptions = record
  private
    FLoadMode: TIAM4DUserLoadMode;
    FClaimMap: TIAM4DUserClaimMap;
    FRequiredProperties: TIAM4DUserProperties;
    FRequiredClaims: TArray<TIAM4DClaimRef>;
    procedure SetDefaults;
  public
    class operator Initialize(out ADest: TIAM4DUserOptions);
    class function Default: TIAM4DUserOptions; static;
    function WithLoadMode(AMode: TIAM4DUserLoadMode): TIAM4DUserOptions;
    function WithClaimMap(const AMap: TIAM4DUserClaimMap): TIAM4DUserOptions;
    /// <summary>The claim of one property, the others unchanged</summary>
    function WithClaim(AProperty: TIAM4DUserProperty; const AClaim: TIAM4DClaimRef): TIAM4DUserOptions;
    function WithRequiredProperties(const AProperties: TIAM4DUserProperties): TIAM4DUserOptions;
    function WithRequiredClaims(const AClaims: array of TIAM4DClaimRef): TIAM4DUserOptions;
    /// <summary>
    /// True when the user is built from the token AClaims alone: ulmTokenOnly, or ulmAuto with the
    /// claims of the required properties, every required claim and at least one claim of the person in
    /// the map (the *_verified flags and updated_at excluded; it matters only without required properties)
    /// </summary>
    function UseToken(const AClaims: TJSONObject): Boolean;
    property LoadMode: TIAM4DUserLoadMode read FLoadMode;
    property ClaimMap: TIAM4DUserClaimMap read FClaimMap;
    property RequiredProperties: TIAM4DUserProperties read FRequiredProperties;
    property RequiredClaims: TArray<TIAM4DClaimRef> read FRequiredClaims;
  end;

  /// <summary>
  /// The authenticated user: identity (Issuer + Sub), standard claims of the person, roles, custom
  /// attributes and raw claims.
  /// </summary>
  /// <remarks>
  /// Immutable: it can be shared by threads. Kept in memory only, never in the token storage.
  /// The account is identified by Issuer + Sub (Key), never by Username or an attribute, which are
  /// data of the person. Sub, Issuer, AuthTime and Roles come from the token; the rest from Source
  /// (with usUserInfo: the UserInfo response merged over the claims of the token).
  /// A claim missing from the source is absent (HasValue False), not an empty string.
  /// Attributes: every other top-level claim of the source (e.g. a fiscal_code or tenant mapped in
  /// Keycloak), without the standard and protocol claims and those of the claim map.
  /// No method puts claim values in messages or exceptions.
  /// </remarks>
  IIAM4DUser = interface
    ['{5E8B2C47-1D93-4A6F-B0E2-7C4D91A3F852}']
    function GetSub: string;
    function GetIssuer: string;
    function GetKey: string;
    function GetUsername: TIAM4DOptional<string>;
    function GetFullName: TIAM4DOptional<string>;
    function GetGivenName: TIAM4DOptional<string>;
    function GetFamilyName: TIAM4DOptional<string>;
    function GetMiddleName: TIAM4DOptional<string>;
    function GetNickname: TIAM4DOptional<string>;
    function GetProfile: TIAM4DOptional<string>;
    function GetPicture: TIAM4DOptional<string>;
    function GetWebsite: TIAM4DOptional<string>;
    function GetEmail: TIAM4DOptional<string>;
    function GetEmailVerified: TIAM4DOptional<Boolean>;
    function GetGender: TIAM4DOptional<string>;
    function GetBirthdate: TIAM4DOptional<string>;
    function GetZoneinfo: TIAM4DOptional<string>;
    function GetLocale: TIAM4DOptional<string>;
    function GetPhoneNumber: TIAM4DOptional<string>;
    function GetPhoneNumberVerified: TIAM4DOptional<Boolean>;
    function GetAddress: TIAM4DOptional<TIAM4DUserAddress>;
    function GetUpdatedAt: TIAM4DOptional<Int64>;
    function GetAuthTime: TIAM4DOptional<Int64>;
    function GetRoles: TArray<string>;
    function GetSource: TIAM4DUserSource;
    function GetClaimsJSON: string;
    function GetAttributeNames: TArray<string>;
    function GetAttributeValue(const AName: string): string;

    /// <summary>True when ARole is one of Roles (case-sensitive)</summary>
    function HasRole(const ARole: string): Boolean;

    /// <summary>True when the user has the custom attribute AName (case-sensitive)</summary>
    function HasAttribute(const AName: string): Boolean;
    /// <summary>
    /// A custom attribute: a string as it is, a number or boolean as its JSON text, an object or array
    /// as JSON; absent when missing
    /// </summary>
    function GetAttribute(const AName: string): TIAM4DOptional<string>;
    function TryGetAttribute(const AName: string; out AValue: string): Boolean;

    /// <summary>True when the source has the claim with a value other than null</summary>
    function HasClaim(const AClaim: TIAM4DClaimRef): Boolean;
    /// <summary>
    /// Any claim of the source, nested ones included: a string as it is, another value as JSON text;
    /// absent when missing or null
    /// </summary>
    function GetClaim(const AClaim: TIAM4DClaimRef): TIAM4DOptional<string>;
    function TryGetClaim(const AClaim: TIAM4DClaimRef; out AValue: string): Boolean;

    /// <summary>Subject: unique within its issuer, never reassigned (OIDC Core 2)</summary>
    property Sub: string read GetSub;
    property Issuer: string read GetIssuer;
    /// <summary>Issuer + #0 + Sub: the key of the account (e.g. of an application registry)</summary>
    property Key: string read GetKey;
    /// <summary>preferred_username</summary>
    property Username: TIAM4DOptional<string> read GetUsername;
    /// <summary>name</summary>
    property FullName: TIAM4DOptional<string> read GetFullName;
    property GivenName: TIAM4DOptional<string> read GetGivenName;
    property FamilyName: TIAM4DOptional<string> read GetFamilyName;
    property MiddleName: TIAM4DOptional<string> read GetMiddleName;
    property Nickname: TIAM4DOptional<string> read GetNickname;
    /// <summary>URL of the profile page</summary>
    property Profile: TIAM4DOptional<string> read GetProfile;
    /// <summary>URL of the profile picture</summary>
    property Picture: TIAM4DOptional<string> read GetPicture;
    property Website: TIAM4DOptional<string> read GetWebsite;
    property Email: TIAM4DOptional<string> read GetEmail;
    property EmailVerified: TIAM4DOptional<Boolean> read GetEmailVerified;
    property Gender: TIAM4DOptional<string> read GetGender;
    /// <summary>YYYY-MM-DD, or YYYY / 0000-MM-DD when a part is withheld (as sent, not parsed)</summary>
    property Birthdate: TIAM4DOptional<string> read GetBirthdate;
    /// <summary>Time zone, e.g. Europe/Rome</summary>
    property Zoneinfo: TIAM4DOptional<string> read GetZoneinfo;
    /// <summary>BCP 47 language tag, e.g. it-IT</summary>
    property Locale: TIAM4DOptional<string> read GetLocale;
    /// <summary>E.164 recommended, e.g. +39 06 1234567 (as sent)</summary>
    property PhoneNumber: TIAM4DOptional<string> read GetPhoneNumber;
    property PhoneNumberVerified: TIAM4DOptional<Boolean> read GetPhoneNumberVerified;
    property Address: TIAM4DOptional<TIAM4DUserAddress> read GetAddress;
    /// <summary>Last update of the data of the person (Unix seconds)</summary>
    property UpdatedAt: TIAM4DOptional<Int64> read GetUpdatedAt;
    /// <summary>auth_time of the token (Unix seconds)</summary>
    property AuthTime: TIAM4DOptional<Int64> read GetAuthTime;
    property Roles: TArray<string> read GetRoles;
    property Source: TIAM4DUserSource read GetSource;
    /// <summary>Names of the custom attributes, in the order of the source</summary>
    property AttributeNames: TArray<string> read GetAttributeNames;
    /// <summary>A custom attribute, '' when missing: User.Attributes['fiscal_code']</summary>
    property Attributes[const AName: string]: string read GetAttributeValue;
    /// <summary>The claims of the source as JSON text</summary>
    property ClaimsJSON: string read GetClaimsJSON;
  end;

  /// <summary>
  /// Builds IIAM4DUser from claims, without network or state.
  /// </summary>
  TIAM4DUserFactory = class
  public
    /// <summary>
    /// User with the given identity, roles and auth_time, and the data of the person read from
    /// AProfileClaims through AMap
    /// </summary>
    /// <exception cref="EIAM4DSecurityValidationException">ASub or AIssuer empty</exception>
    class function Build(const ASub, AIssuer: string; const AAuthTime: TIAM4DOptional<Int64>;
      const ARoles: TArray<string>; const AProfileClaims: TJSONObject; const AMap: TIAM4DUserClaimMap;
      ASource: TIAM4DUserSource): IIAM4DUser; static;
    /// <summary>
    /// User whose sub, iss, auth_time and roles come from AAuthClaims (the token) and the data of the
    /// person from AProfileClaims (the token itself or the UserInfo response)
    /// </summary>
    /// <exception cref="EIAM4DSecurityValidationException">No sub or iss in AAuthClaims</exception>
    class function FromClaims(const AProfileClaims, AAuthClaims: TJSONObject; const AMap: TIAM4DUserClaimMap;
      ASource: TIAM4DUserSource): IIAM4DUser; static;
    /// <summary>
    /// The claims of the token with the UserInfo response merged over them (a new object, owned by the
    /// caller): a claim of the person or custom claim of AUserInfoClaims replaces the one of the token
    /// as a whole (objects and arrays included) or is added, unless UserInfo has it null or blank; a
    /// claim only in the token is kept; the
    /// protocol claims (sub, iss, aud, exp, auth_time, acr, sid, realm_access, resource_access, ...)
    /// stay the ones of the token, which is signed and validated
    /// </summary>
    class function MergeClaims(const ATokenClaims, AUserInfoClaims: TJSONObject): TJSONObject; static;
    /// <summary>True for the protocol claims (JWT, OIDC, Keycloak), never taken from UserInfo</summary>
    class function IsProtocolClaim(const AName: string): Boolean; static;
    /// <summary>Roles of the claims ARefs, in order, without duplicates</summary>
    class function ReadRoles(const AClaims: TJSONObject; const ARefs: TArray<TIAM4DClaimRef>): TArray<string>; static;
    /// <summary>
    /// A string, number or boolean claim as text; absent when missing, null, an object, an array or blank
    /// </summary>
    class function ReadString(const AClaims: TJSONObject; const AClaim: TIAM4DClaimRef): TIAM4DOptional<string>; static;
    /// <summary>
    /// Any claim as text, the rule of every custom claim reader of the library: a string as it is
    /// (blank included), a number or a boolean as its JSON text, an object or an array as compact
    /// JSON; absent when missing or null
    /// </summary>
    class function ReadText(const AClaims: TJSONObject; const AClaim: TIAM4DClaimRef): TIAM4DOptional<string>; static;
    /// <summary>The text of a claim value as ReadText; absent for nil or null</summary>
    class function ValueText(const AValue: TJSONValue): TIAM4DOptional<string>; static;
    /// <summary>A boolean, or the string true/false (any case); otherwise absent</summary>
    class function ReadBoolean(const AClaims: TJSONObject; const AClaim: TIAM4DClaimRef): TIAM4DOptional<Boolean>; static;
    /// <summary>
    /// A number with an integer value (1E3 included), or a string of decimal digits with an optional
    /// minus sign; absent otherwise (1.5, a boolean, beyond Int64 or, for a number, beyond 2^53)
    /// </summary>
    class function ReadInteger(const AClaims: TJSONObject; const AClaim: TIAM4DClaimRef): TIAM4DOptional<Int64>; static;
    /// <summary>
    /// A NumericDate claim in Unix seconds: a JSON number from 0 to 1E15, fraction truncated; otherwise
    /// (a string too) absent
    /// </summary>
    class function ReadNumericDate(const AClaims: TJSONObject; const AClaim: TIAM4DClaimRef): TIAM4DOptional<Int64>; static;
    /// <summary>
    /// An address object (a string is taken as its formatted member); absent when missing or without
    /// any member
    /// </summary>
    class function ReadAddress(const AClaims: TJSONObject; const AClaim: TIAM4DClaimRef): TIAM4DOptional<TIAM4DUserAddress>; static;
    /// <summary>
    /// True for the claims that are never custom attributes: the standard claims of OIDC Core 5.1 and
    /// the protocol claims (JWT, OIDC, Keycloak)
    /// </summary>
    class function IsReservedClaim(const AName: string): Boolean; static;
  end;

  /// <summary>
  /// Reads the status and the headers of a UserInfo response already received: the same errors for
  /// the client of a session and for TIAM4DUserInfoClient. No network, no state.
  /// </summary>
  TIAM4DUserInfoResponse = class
  public
    /// <summary>
    /// error parameter of a WWW-Authenticate challenge (RFC 6750 3, RFC 7235 2.1), e.g. invalid_token;
    /// '' when absent
    /// </summary>
    class function BearerChallengeError(const AChallenge: string): string; static;
    /// <summary>
    /// Retry-After in seconds; 0 when absent or not decimal seconds (an HTTP date, a sign, a
    /// hexadecimal number: TIAM4DHTTPClientFactory.TryParseRetryAfter)
    /// </summary>
    class function RetryAfterSeconds(const AText: string): Integer; static;
    /// <summary>
    /// Raises the error of a UserInfo response that is not 200. The message carries the status, the
    /// error code of the challenge and the Location of a redirect: never the body, which may hold the
    /// data of the person. The error code is also in Context['error'].
    /// </summary>
    /// <exception cref="EIAM4DSessionEndedException">401</exception>
    /// <exception cref="EIAM4DHTTPClientErrorException">Another 4xx</exception>
    /// <exception cref="EIAM4DHTTPServerErrorException">5xx or 429 (RetryAfterSeconds from ARetryAfter)</exception>
    /// <exception cref="EIAM4DException">Redirect (not followed) or another status</exception>
    class procedure RaiseError(AStatus: Integer; const AChallenge, ARetryAfter, ALocation: string); static;
    /// <summary>
    /// Refuses a 200 UserInfo response of type application/jwt (OpenID Connect Core 5.3.2: signed or
    /// encrypted), which is not supported; any other type is parsed as JSON.
    /// </summary>
    /// <exception cref="EIAM4DException">application/jwt</exception>
    class procedure CheckContentType(const AContentType: string); static;
  end;

implementation

uses
  IAMClient4D.Common.Constants,
  IAMClient4D.Core;

const
  // Claims of the protocol: identity, validity, session, authorization (JWT, OIDC Core, RFC 9068, Keycloak)
  PROTOCOL_CLAIMS: array[0..21] of string = (
    'iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti', 'auth_time', 'nonce', 'acr', 'amr', 'azp',
    'at_hash', 'c_hash', 's_hash', 'sid', 'typ', 'session_state', 'scope', 'client_id',
    'realm_access', 'resource_access');
  // Keycloak: allowed CORS origins of the client
  KEYCLOAK_PROTOCOL_CLAIMS: array[0..0] of string = ('allowed-origins');

type
  TIAM4DUserImpl = class(TInterfacedObject, IIAM4DUser)
  private
    FSub: string;
    FIssuer: string;
    FStrings: array[TIAM4DUserProperty] of TIAM4DOptional<string>;
    FEmailVerified: TIAM4DOptional<Boolean>;
    FPhoneNumberVerified: TIAM4DOptional<Boolean>;
    FAddress: TIAM4DOptional<TIAM4DUserAddress>;
    FUpdatedAt: TIAM4DOptional<Int64>;
    FAuthTime: TIAM4DOptional<Int64>;
    FRoles: TArray<string>;
    FSource: TIAM4DUserSource;
    FClaimsJSON: string;
    // Custom attributes, in the order of the source
    FAttributeNames: TArray<string>;
    FAttributeValues: TArray<string>;
    function IndexOfAttribute(const AName: string): Integer;
  public
    function GetSub: string;
    function GetIssuer: string;
    function GetKey: string;
    function GetUsername: TIAM4DOptional<string>;
    function GetFullName: TIAM4DOptional<string>;
    function GetGivenName: TIAM4DOptional<string>;
    function GetFamilyName: TIAM4DOptional<string>;
    function GetMiddleName: TIAM4DOptional<string>;
    function GetNickname: TIAM4DOptional<string>;
    function GetProfile: TIAM4DOptional<string>;
    function GetPicture: TIAM4DOptional<string>;
    function GetWebsite: TIAM4DOptional<string>;
    function GetEmail: TIAM4DOptional<string>;
    function GetEmailVerified: TIAM4DOptional<Boolean>;
    function GetGender: TIAM4DOptional<string>;
    function GetBirthdate: TIAM4DOptional<string>;
    function GetZoneinfo: TIAM4DOptional<string>;
    function GetLocale: TIAM4DOptional<string>;
    function GetPhoneNumber: TIAM4DOptional<string>;
    function GetPhoneNumberVerified: TIAM4DOptional<Boolean>;
    function GetAddress: TIAM4DOptional<TIAM4DUserAddress>;
    function GetUpdatedAt: TIAM4DOptional<Int64>;
    function GetAuthTime: TIAM4DOptional<Int64>;
    function GetRoles: TArray<string>;
    function GetSource: TIAM4DUserSource;
    function GetClaimsJSON: string;
    function GetAttributeNames: TArray<string>;
    function GetAttributeValue(const AName: string): string;
    function HasRole(const ARole: string): Boolean;
    function HasAttribute(const AName: string): Boolean;
    function GetAttribute(const AName: string): TIAM4DOptional<string>;
    function TryGetAttribute(const AName: string; out AValue: string): Boolean;
    function HasClaim(const AClaim: TIAM4DClaimRef): Boolean;
    function GetClaim(const AClaim: TIAM4DClaimRef): TIAM4DOptional<string>;
    function TryGetClaim(const AClaim: TIAM4DClaimRef; out AValue: string): Boolean;
  end;

const
  // Properties read as text; the others have their own type
  STRING_PROPERTIES = [upUsername, upFullName, upGivenName, upFamilyName, upMiddleName, upNickname,
    upProfile, upPicture, upWebsite, upEmail, upGender, upBirthdate, upZoneinfo, upLocale, upPhoneNumber];
  // Not data of the person by themselves: they do not make the token usable in ulmAuto
  NOT_PERSONAL_PROPERTIES = [upEmailVerified, upPhoneNumberVerified, upUpdatedAt];

// The value of a JSON number; False beyond Double (1E400), where AsDouble raises
function TryNumberValue(const ANumber: TJSONNumber; out AValue: Double): Boolean;
begin
  Result := TryStrToFloat(ANumber.Value, AValue, GetJSONFormat);
end;

// A value worth a property: not null, not a blank string
function IsUsable(const AValue: TJSONValue): Boolean;
begin
  Result := Assigned(AValue) and not (AValue is TJSONNull) and
    not ((AValue is TJSONString) and TJSONString(AValue).Value.Trim.IsEmpty);
end;

{ TIAM4DOptional<T> }

class operator TIAM4DOptional<T>.Initialize(out ADest: TIAM4DOptional<T>);
begin
  ADest.FHasValue := False;
  ADest.FValue := Default(T);
end;

class function TIAM4DOptional<T>.Some(const AValue: T): TIAM4DOptional<T>;
begin
  Result.FHasValue := True;
  Result.FValue := AValue;
end;

class function TIAM4DOptional<T>.None: TIAM4DOptional<T>;
begin
  Result.FHasValue := False;
  Result.FValue := Default(T);
end;

function TIAM4DOptional<T>.GetValue: T;
begin
  if not FHasValue then
    raise EIAM4DException.Create('The value is absent: check HasValue first');
  Result := FValue;
end;

function TIAM4DOptional<T>.ValueOrDefault: T;
begin
  if FHasValue then
    Result := FValue
  else
    Result := Default(T);
end;

function TIAM4DOptional<T>.ValueOrDefault(const ADefault: T): T;
begin
  if FHasValue then
    Result := FValue
  else
    Result := ADefault;
end;

function TIAM4DOptional<T>.TryGetValue(out AValue: T): Boolean;
begin
  Result := FHasValue;
  if Result then
    AValue := FValue
  else
    AValue := Default(T);
end;

{ TIAM4DClaimRef }

class operator TIAM4DClaimRef.Implicit(const AName: string): TIAM4DClaimRef;
begin
  Result := Name(AName);
end;

class function TIAM4DClaimRef.Name(const AName: string): TIAM4DClaimRef;
begin
  if AName.Trim.IsEmpty then
    Result.FSegments := nil
  else
    Result.FSegments := [AName.Trim];
end;

class function TIAM4DClaimRef.Path(const ASegments: array of string): TIAM4DClaimRef;
var
  LIndex: Integer;
begin
  SetLength(Result.FSegments, Length(ASegments));
  for LIndex := 0 to High(ASegments) do
  begin
    if ASegments[LIndex].Trim.IsEmpty then
      raise EArgumentException.Create('Claim path: empty segment');
    Result.FSegments[LIndex] := ASegments[LIndex].Trim;
  end;
end;

function TIAM4DClaimRef.IsEmpty: Boolean;
begin
  Result := Length(FSegments) = 0;
end;

function TIAM4DClaimRef.Find(const AClaims: TJSONObject): TJSONValue;
var
  LSegment: string;
begin
  Result := nil;
  if not Assigned(AClaims) or IsEmpty then
    Exit;
  Result := AClaims;
  for LSegment in FSegments do
  begin
    if not (Result is TJSONObject) then
      Exit(nil);
    // Exact name of the pair: never interpreted as a path
    Result := TJSONObject(Result).Values[LSegment];
    if not Assigned(Result) then
      Exit;
  end;
  if Result is TJSONNull then
    Result := nil;
end;

function TIAM4DClaimRef.ToString: string;
begin
  Result := string.Join('.', FSegments);
end;

{ TIAM4DUserClaimMap }

class operator TIAM4DUserClaimMap.Initialize(out ADest: TIAM4DUserClaimMap);
begin
  ADest.SetDefaults;
end;

class function TIAM4DUserClaimMap.StandardClaim(AProperty: TIAM4DUserProperty): string;
const
  NAMES: array[TIAM4DUserProperty] of string = (
    'preferred_username', 'name', 'given_name', 'family_name', 'middle_name', 'nickname', 'profile',
    'picture', 'website', 'email', 'email_verified', 'gender', 'birthdate', 'zoneinfo', 'locale',
    'phone_number', 'phone_number_verified', 'address', 'updated_at');
begin
  Result := NAMES[AProperty];
end;

procedure TIAM4DUserClaimMap.SetDefaults;
var
  LProperty: TIAM4DUserProperty;
begin
  for LProperty := Low(TIAM4DUserProperty) to High(TIAM4DUserProperty) do
    FClaims[LProperty] := StandardClaim(LProperty);
  FRoles := [TIAM4DClaimRef.Path(['realm_access', 'roles'])];
end;

class function TIAM4DUserClaimMap.Default: TIAM4DUserClaimMap;
begin
  // Every field set: Result may be the destination of the call, with other values
  Result.SetDefaults;
end;

function TIAM4DUserClaimMap.GetClaim(AProperty: TIAM4DUserProperty): TIAM4DClaimRef;
begin
  Result := FClaims[AProperty];
end;

function TIAM4DUserClaimMap.WithClaim(AProperty: TIAM4DUserProperty;
  const AClaim: TIAM4DClaimRef): TIAM4DUserClaimMap;
begin
  Result := Self;
  Result.FClaims[AProperty] := AClaim;
end;

function TIAM4DUserClaimMap.WithUsername(const AClaim: TIAM4DClaimRef): TIAM4DUserClaimMap;
begin
  Result := WithClaim(upUsername, AClaim);
end;

function TIAM4DUserClaimMap.WithRoles(const AClaims: array of TIAM4DClaimRef): TIAM4DUserClaimMap;
var
  LClaim: TIAM4DClaimRef;
begin
  Result := Self;
  Result.FRoles := nil;
  for LClaim in AClaims do
    if not LClaim.IsEmpty then
      Result.FRoles := Result.FRoles + [LClaim];
end;

{ TIAM4DUserOptions }

procedure TIAM4DUserOptions.SetDefaults;
begin
  FLoadMode := ulmAlwaysUserInfo;
  FClaimMap := TIAM4DUserClaimMap.Default;
  FRequiredProperties := [upUsername, upGivenName, upFamilyName];
  FRequiredClaims := nil;
end;

class operator TIAM4DUserOptions.Initialize(out ADest: TIAM4DUserOptions);
begin
  ADest.SetDefaults;
end;

class function TIAM4DUserOptions.Default: TIAM4DUserOptions;
begin
  // Every field set: Result may be the destination of the call, with other values
  Result.SetDefaults;
end;

function TIAM4DUserOptions.WithRequiredProperties(const AProperties: TIAM4DUserProperties): TIAM4DUserOptions;
begin
  Result := Self;
  Result.FRequiredProperties := AProperties;
end;

function TIAM4DUserOptions.WithLoadMode(AMode: TIAM4DUserLoadMode): TIAM4DUserOptions;
begin
  Result := Self;
  Result.FLoadMode := AMode;
end;

function TIAM4DUserOptions.WithClaimMap(const AMap: TIAM4DUserClaimMap): TIAM4DUserOptions;
begin
  Result := Self;
  Result.FClaimMap := AMap;
end;

function TIAM4DUserOptions.WithClaim(AProperty: TIAM4DUserProperty;
  const AClaim: TIAM4DClaimRef): TIAM4DUserOptions;
begin
  Result := Self;
  Result.FClaimMap := FClaimMap.WithClaim(AProperty, AClaim);
end;

function TIAM4DUserOptions.WithRequiredClaims(const AClaims: array of TIAM4DClaimRef): TIAM4DUserOptions;
var
  LClaim: TIAM4DClaimRef;
begin
  Result := Self;
  Result.FRequiredClaims := nil;
  for LClaim in AClaims do
    if not LClaim.IsEmpty then
      Result.FRequiredClaims := Result.FRequiredClaims + [LClaim];
end;

function TIAM4DUserOptions.UseToken(const AClaims: TJSONObject): Boolean;
var
  LProperty: TIAM4DUserProperty;
  LClaim: TIAM4DClaimRef;
begin
  case FLoadMode of
    ulmTokenOnly:
      Exit(True);
    ulmAlwaysUserInfo:
      Exit(False);
  end;
  // A token with other data of the person but without a required one reads UserInfo
  for LProperty in FRequiredProperties do
  begin
    LClaim := FClaimMap[LProperty];
    if not LClaim.IsEmpty and not IsUsable(LClaim.Find(AClaims)) then
      Exit(False);
  end;
  for LClaim in FRequiredClaims do
    if not IsUsable(LClaim.Find(AClaims)) then
      Exit(False);
  for LProperty := Low(TIAM4DUserProperty) to High(TIAM4DUserProperty) do
    if not (LProperty in NOT_PERSONAL_PROPERTIES) and IsUsable(FClaimMap[LProperty].Find(AClaims)) then
      Exit(True);
  Result := False;
end;

{ TIAM4DUserFactory }

class function TIAM4DUserFactory.IsProtocolClaim(const AName: string): Boolean;
var
  LName: string;
begin
  for LName in PROTOCOL_CLAIMS do
    if AName = LName then
      Exit(True);
  for LName in KEYCLOAK_PROTOCOL_CLAIMS do
    if AName = LName then
      Exit(True);
  Result := False;
end;

class function TIAM4DUserFactory.IsReservedClaim(const AName: string): Boolean;
var
  LProperty: TIAM4DUserProperty;
begin
  for LProperty := Low(TIAM4DUserProperty) to High(TIAM4DUserProperty) do
    if AName = TIAM4DUserClaimMap.StandardClaim(LProperty) then
      Exit(True);
  Result := IsProtocolClaim(AName);
end;

class function TIAM4DUserFactory.MergeClaims(const ATokenClaims, AUserInfoClaims: TJSONObject): TJSONObject;
var
  LPair: TJSONPair;
  LName: string;
  LValue: TJSONValue;
begin
  Result := TJSONObject.Create;
  try
    // The order of the token, then the claims only UserInfo has, in its order
    if Assigned(ATokenClaims) then
      for LPair in ATokenClaims do
      begin
        LName := LPair.JsonString.Value;
        // A repeated name (invalid JSON object) keeps its first value
        if Assigned(Result.GetValue(LName)) then
          Continue;
        LValue := nil;
        if Assigned(AUserInfoClaims) and not IsProtocolClaim(LName) then
          LValue := AUserInfoClaims.GetValue(LName);
        // A null or a blank string of UserInfo says nothing: the value of the token stays
        if not IsUsable(LValue) then
          LValue := LPair.JsonValue;
        Result.AddPair(LName, LValue.Clone as TJSONValue);
      end;
    if Assigned(AUserInfoClaims) then
      for LPair in AUserInfoClaims do
      begin
        LName := LPair.JsonString.Value;
        if IsProtocolClaim(LName) or Assigned(Result.GetValue(LName)) then
          Continue;
        Result.AddPair(LName, LPair.JsonValue.Clone as TJSONValue);
      end;
  except
    Result.Free;
    raise;
  end;
end;

class function TIAM4DUserFactory.ReadString(const AClaims: TJSONObject;
  const AClaim: TIAM4DClaimRef): TIAM4DOptional<string>;
var
  LValue: TJSONValue;
begin
  Result := TIAM4DOptional<string>.None;
  LValue := AClaim.Find(AClaims);
  if not IsUsable(LValue) then
    Exit;
  if LValue is TJSONString then
    Result := TIAM4DOptional<string>.Some(TJSONString(LValue).Value)
  else if (LValue is TJSONNumber) or (LValue is TJSONBool) then
    // e.g. a numeric employee number: its JSON text
    Result := TIAM4DOptional<string>.Some(LValue.ToJSON);
end;

class function TIAM4DUserFactory.ValueText(const AValue: TJSONValue): TIAM4DOptional<string>;
begin
  if not Assigned(AValue) or (AValue is TJSONNull) then
    Result := TIAM4DOptional<string>.None
  else if AValue is TJSONString then
    Result := TIAM4DOptional<string>.Some(TJSONString(AValue).Value)
  else
    // A number as received (1.5, 1E3), true/false, compact JSON of an object or an array
    Result := TIAM4DOptional<string>.Some(AValue.ToJSON);
end;

class function TIAM4DUserFactory.ReadText(const AClaims: TJSONObject;
  const AClaim: TIAM4DClaimRef): TIAM4DOptional<string>;
begin
  Result := ValueText(AClaim.Find(AClaims));
end;

class function TIAM4DUserFactory.ReadInteger(const AClaims: TJSONObject;
  const AClaim: TIAM4DClaimRef): TIAM4DOptional<Int64>;
const
  // Integers a Double holds exactly
  MAX_EXACT = 9007199254740992.0;
var
  LValue: TJSONValue;
  LText: string;
  LNumber: Double;
  LInteger: Int64;
  LStart, LIndex: Integer;
begin
  Result := TIAM4DOptional<Int64>.None;
  LValue := AClaim.Find(AClaims);
  if LValue is TJSONNumber then
  begin
    if TryStrToInt64(TJSONNumber(LValue).Value, LInteger) then
      Exit(TIAM4DOptional<Int64>.Some(LInteger));
    // 1E3, 7.0: an integer value written otherwise
    if TryNumberValue(TJSONNumber(LValue), LNumber) and (Abs(LNumber) <= MAX_EXACT) and (Frac(LNumber) = 0) then
      Result := TIAM4DOptional<Int64>.Some(Trunc(LNumber));
  end
  else if LValue is TJSONString then
  begin
    // Decimal digits only: TryStrToInt64 alone also takes $1E, 0x1E and blanks
    LText := TJSONString(LValue).Value;
    LStart := 1;
    if LText.StartsWith('-') then
      LStart := 2;
    if LStart > LText.Length then
      Exit;
    for LIndex := LStart to LText.Length do
      if not CharInSet(LText[LIndex], ['0'..'9']) then
        Exit;
    if TryStrToInt64(LText, LInteger) then
      Result := TIAM4DOptional<Int64>.Some(LInteger);
  end;
end;

class function TIAM4DUserFactory.ReadBoolean(const AClaims: TJSONObject;
  const AClaim: TIAM4DClaimRef): TIAM4DOptional<Boolean>;
var
  LValue: TJSONValue;
begin
  Result := TIAM4DOptional<Boolean>.None;
  LValue := AClaim.Find(AClaims);
  if LValue is TJSONBool then
    Result := TIAM4DOptional<Boolean>.Some(TJSONBool(LValue).AsBoolean)
  // Some identity providers send it as a string
  else if (LValue is TJSONString) and SameText(TJSONString(LValue).Value.Trim, 'true') then
    Result := TIAM4DOptional<Boolean>.Some(True)
  else if (LValue is TJSONString) and SameText(TJSONString(LValue).Value.Trim, 'false') then
    Result := TIAM4DOptional<Boolean>.Some(False);
end;

class function TIAM4DUserFactory.ReadNumericDate(const AClaims: TJSONObject;
  const AClaim: TIAM4DClaimRef): TIAM4DOptional<Int64>;
var
  LValue: TJSONValue;
  LNumber: Double;
begin
  Result := TIAM4DOptional<Int64>.None;
  LValue := AClaim.Find(AClaims);
  if (LValue is TJSONNumber) and TryNumberValue(TJSONNumber(LValue), LNumber) and (LNumber >= 0) and
    (LNumber < 1E15) then
    Result := TIAM4DOptional<Int64>.Some(Trunc(LNumber));
end;

class function TIAM4DUserFactory.ReadAddress(const AClaims: TJSONObject;
  const AClaim: TIAM4DClaimRef): TIAM4DOptional<TIAM4DUserAddress>;

  function Member(const AObject: TJSONObject; const AName: string): string;
  var
    LValue: TJSONValue;
  begin
    LValue := AObject.Values[AName];
    if LValue is TJSONString then
      Result := TJSONString(LValue).Value
    else if LValue is TJSONNumber then
      // e.g. a numeric postal code
      Result := LValue.ToJSON
    else
      Result := '';
  end;

var
  LValue: TJSONValue;
  LObject: TJSONObject;
  LAddress: TIAM4DUserAddress;
begin
  Result := TIAM4DOptional<TIAM4DUserAddress>.None;
  LValue := AClaim.Find(AClaims);
  if not IsUsable(LValue) then
    Exit;
  if LValue is TJSONString then
  begin
    LAddress.FFormatted := TJSONString(LValue).Value;
    Exit(TIAM4DOptional<TIAM4DUserAddress>.Some(LAddress));
  end;
  if not (LValue is TJSONObject) then
    Exit;
  LObject := TJSONObject(LValue);
  LAddress.FFormatted := Member(LObject, 'formatted');
  LAddress.FStreetAddress := Member(LObject, 'street_address');
  LAddress.FLocality := Member(LObject, 'locality');
  LAddress.FRegion := Member(LObject, 'region');
  LAddress.FPostalCode := Member(LObject, 'postal_code');
  LAddress.FCountry := Member(LObject, 'country');
  if (LAddress.FFormatted + LAddress.FStreetAddress + LAddress.FLocality + LAddress.FRegion +
    LAddress.FPostalCode + LAddress.FCountry).Trim.IsEmpty then
    Exit;
  Result := TIAM4DOptional<TIAM4DUserAddress>.Some(LAddress);
end;

class function TIAM4DUserFactory.ReadRoles(const AClaims: TJSONObject;
  const ARefs: TArray<TIAM4DClaimRef>): TArray<string>;

  procedure AddRole(const ARole: string; var ARoles: TArray<string>);
  var
    LRole: string;
  begin
    if ARole.IsEmpty then
      Exit;
    // Case-sensitive, as the identity provider names them
    for LRole in ARoles do
      if LRole = ARole then
        Exit;
    ARoles := ARoles + [ARole];
  end;

var
  LRef: TIAM4DClaimRef;
  LValue, LItem: TJSONValue;
begin
  Result := nil;
  for LRef in ARefs do
  begin
    LValue := LRef.Find(AClaims);
    if LValue is TJSONString then
      AddRole(TJSONString(LValue).Value, Result)
    else if LValue is TJSONArray then
      for LItem in TJSONArray(LValue) do
        if LItem is TJSONString then
          AddRole(TJSONString(LItem).Value, Result);
  end;
end;

// Top-level claim names the map reads (a nested path reads into its first segment, left as attribute)
function MappedClaimNames(const AMap: TIAM4DUserClaimMap): TArray<string>;
var
  LProperty: TIAM4DUserProperty;
  LRef: TIAM4DClaimRef;
begin
  Result := nil;
  for LProperty := Low(TIAM4DUserProperty) to High(TIAM4DUserProperty) do
    if Length(AMap[LProperty].Segments) = 1 then
      Result := Result + [AMap[LProperty].Segments[0]];
  for LRef in AMap.Roles do
    if Length(LRef.Segments) = 1 then
      Result := Result + [LRef.Segments[0]];
end;

class function TIAM4DUserFactory.Build(const ASub, AIssuer: string; const AAuthTime: TIAM4DOptional<Int64>;
  const ARoles: TArray<string>; const AProfileClaims: TJSONObject; const AMap: TIAM4DUserClaimMap;
  ASource: TIAM4DUserSource): IIAM4DUser;
var
  LUser: TIAM4DUserImpl;
  LProperty: TIAM4DUserProperty;
  LMapped: TArray<string>;
  LPair: TJSONPair;
  LName, LMappedName: string;
  LIsAttribute: Boolean;
begin
  // Issuer + Sub identify the account: without them there is no user
  if ASub.Trim.IsEmpty then
    raise EIAM4DSecurityValidationException.Create('The token has no subject (sub): the user cannot be identified',
      ecTokenInvalid);
  if AIssuer.Trim.IsEmpty then
    raise EIAM4DSecurityValidationException.Create('The token has no issuer (iss): the user cannot be identified',
      ecTokenInvalid);

  LUser := TIAM4DUserImpl.Create;
  Result := LUser;
  LUser.FSub := ASub;
  LUser.FIssuer := AIssuer;
  LUser.FAuthTime := AAuthTime;
  LUser.FRoles := Copy(ARoles);
  LUser.FSource := ASource;
  for LProperty in STRING_PROPERTIES do
    LUser.FStrings[LProperty] := ReadString(AProfileClaims, AMap[LProperty]);
  LUser.FEmailVerified := ReadBoolean(AProfileClaims, AMap[upEmailVerified]);
  LUser.FPhoneNumberVerified := ReadBoolean(AProfileClaims, AMap[upPhoneNumberVerified]);
  LUser.FAddress := ReadAddress(AProfileClaims, AMap[upAddress]);
  LUser.FUpdatedAt := ReadNumericDate(AProfileClaims, AMap[upUpdatedAt]);

  if not Assigned(AProfileClaims) then
  begin
    LUser.FClaimsJSON := '{}';
    Exit;
  end;
  LUser.FClaimsJSON := AProfileClaims.ToJSON;

  // Custom attributes: what is neither standard, nor protocol, nor read by the map
  LMapped := MappedClaimNames(AMap);
  for LPair in AProfileClaims do
  begin
    LName := LPair.JsonString.Value;
    if IsReservedClaim(LName) or not IsUsable(LPair.JsonValue) then
      Continue;
    LIsAttribute := True;
    for LMappedName in LMapped do
      if LMappedName = LName then
      begin
        LIsAttribute := False;
        Break;
      end;
    // A repeated name (invalid JSON object) keeps its first value
    if not LIsAttribute or (LUser.IndexOfAttribute(LName) >= 0) then
      Continue;
    LUser.FAttributeNames := LUser.FAttributeNames + [LName];
    LUser.FAttributeValues := LUser.FAttributeValues + [ValueText(LPair.JsonValue).Value];
  end;
end;

class function TIAM4DUserFactory.FromClaims(const AProfileClaims, AAuthClaims: TJSONObject;
  const AMap: TIAM4DUserClaimMap; ASource: TIAM4DUserSource): IIAM4DUser;
var
  LSub, LIssuer: TIAM4DOptional<string>;
begin
  LSub := ReadString(AAuthClaims, 'sub');
  LIssuer := ReadString(AAuthClaims, 'iss');
  Result := Build(LSub.ValueOrDefault, LIssuer.ValueOrDefault, ReadNumericDate(AAuthClaims, 'auth_time'),
    ReadRoles(AAuthClaims, AMap.Roles), AProfileClaims, AMap, ASource);
end;

{ TIAM4DUserInfoResponse }

class function TIAM4DUserInfoResponse.BearerChallengeError(const AChallenge: string): string;
const
  CNAME = 'error';
  CSEPARATORS = [' ', #9, ','];
var
  LPos, LLength: Integer;
  LChar: Char;
  LInQuotes, LBoundary: Boolean;

  // RFC 7235 2.1: BWS "=" BWS ( token / quoted-string ) from AIndex. False: not the parameter
  function ReadValue(AIndex: Integer; out AValue: string): Boolean;
  begin
    AValue := '';
    while (AIndex < LLength) and CharInSet(AChallenge.Chars[AIndex], [' ', #9]) do
      Inc(AIndex);
    if (AIndex >= LLength) or (AChallenge.Chars[AIndex] <> '=') then
      Exit(False);
    Inc(AIndex);
    while (AIndex < LLength) and CharInSet(AChallenge.Chars[AIndex], [' ', #9]) do
      Inc(AIndex);
    Result := True;
    if (AIndex < LLength) and (AChallenge.Chars[AIndex] = '"') then
    begin
      Inc(AIndex);
      while (AIndex < LLength) and (AChallenge.Chars[AIndex] <> '"') do
      begin
        // quoted-pair
        if (AChallenge.Chars[AIndex] = '\') and (AIndex + 1 < LLength) then
          Inc(AIndex);
        AValue := AValue + AChallenge.Chars[AIndex];
        Inc(AIndex);
      end;
      // Unterminated: no value
      if AIndex >= LLength then
        AValue := '';
    end
    else
      while (AIndex < LLength) and not CharInSet(AChallenge.Chars[AIndex], CSEPARATORS) do
      begin
        AValue := AValue + AChallenge.Chars[AIndex];
        Inc(AIndex);
      end;
  end;

begin
  Result := '';
  LLength := AChallenge.Length;
  LPos := 0;
  LInQuotes := False;
  // True where a parameter name may begin: not inside error_description, nor inside a quoted value
  LBoundary := True;
  while LPos < LLength do
  begin
    LChar := AChallenge.Chars[LPos];
    if LInQuotes then
    begin
      // quoted-pair: the next character is not the end of the value
      if LChar = '\' then
        Inc(LPos)
      else if LChar = '"' then
        LInQuotes := False;
    end
    else if LChar = '"' then
    begin
      LInQuotes := True;
      LBoundary := False;
    end
    else if CharInSet(LChar, CSEPARATORS) then
      LBoundary := True
    else
    begin
      // Parameter names are case-insensitive
      if LBoundary and SameText(AChallenge.Substring(LPos, Length(CNAME)), CNAME) and
        ReadValue(LPos + Length(CNAME), Result) then
        Exit;
      LBoundary := False;
    end;
    Inc(LPos);
  end;
  Result := '';
end;

class function TIAM4DUserInfoResponse.RetryAfterSeconds(const AText: string): Integer;
begin
  if not TIAM4DHTTPClientFactory.TryParseRetryAfter(AText, Result) then
    Result := 0;
end;

class procedure TIAM4DUserInfoResponse.RaiseError(AStatus: Integer; const AChallenge, ARetryAfter,
  ALocation: string);
var
  LError: string;
  LException: EIAM4DException;
begin
  LError := BearerChallengeError(AChallenge);
  if AStatus = 401 then
    LException := EIAM4DSessionEndedException.Create
  else if (AStatus = 429) or ((AStatus >= 500) and (AStatus <= 599)) then
    // Rate limiting is retried as a 5xx
    LException := EIAM4DHTTPServerErrorException.CreateFromResponse(AStatus, '',
      Format('User info failed: %d', [AStatus]), RetryAfterSeconds(ARetryAfter))
  else if (AStatus >= 400) and (AStatus <= 499) then
  begin
    if LError.IsEmpty then
      LException := EIAM4DHTTPClientErrorException.CreateFromResponse(AStatus, '',
        Format('User info failed: %d', [AStatus]))
    else
      LException := EIAM4DHTTPClientErrorException.CreateFromResponse(AStatus, '',
        Format('User info failed: %d (%s)', [AStatus, LError]));
  end
  else if (AStatus >= 300) and (AStatus <= 399) then
    // Not followed: the bearer token would travel to another address
    LException := EIAM4DException.CreateFmt('User info failed: %d - redirect to "%s" not followed',
      [AStatus, ALocation])
  else
    // 1xx or a 2xx other than 200: the body is not read
    LException := EIAM4DException.CreateFmt('User info failed: unexpected status %d', [AStatus]);
  if not LError.IsEmpty then
    LException.WithContext(IAM4D_OAUTH2_ERROR, LError);
  raise LException;
end;

class procedure TIAM4DUserInfoResponse.CheckContentType(const AContentType: string);
var
  LType: string;
  LSemicolon: Integer;
begin
  LType := AContentType;
  LSemicolon := LType.IndexOf(';');
  if LSemicolon >= 0 then
    LType := LType.Substring(0, LSemicolon);
  if SameText(LType.Trim, 'application/jwt') then
    raise EIAM4DException.Create('User info failed: the response is a signed or encrypted JWT (application/jwt), ' +
      'not supported: configure the client of the token for a JSON response (in Keycloak no "User info signed ' +
      'response algorithm" and no "User info response encryption")');
end;

{ TIAM4DUserImpl }

function TIAM4DUserImpl.GetSub: string;
begin
  Result := FSub;
end;

function TIAM4DUserImpl.GetIssuer: string;
begin
  Result := FIssuer;
end;

function TIAM4DUserImpl.GetKey: string;
begin
  // #0 cannot occur in either
  Result := FIssuer + #0 + FSub;
end;

function TIAM4DUserImpl.GetUsername: TIAM4DOptional<string>;
begin
  Result := FStrings[upUsername];
end;

function TIAM4DUserImpl.GetFullName: TIAM4DOptional<string>;
begin
  Result := FStrings[upFullName];
end;

function TIAM4DUserImpl.GetGivenName: TIAM4DOptional<string>;
begin
  Result := FStrings[upGivenName];
end;

function TIAM4DUserImpl.GetFamilyName: TIAM4DOptional<string>;
begin
  Result := FStrings[upFamilyName];
end;

function TIAM4DUserImpl.GetMiddleName: TIAM4DOptional<string>;
begin
  Result := FStrings[upMiddleName];
end;

function TIAM4DUserImpl.GetNickname: TIAM4DOptional<string>;
begin
  Result := FStrings[upNickname];
end;

function TIAM4DUserImpl.GetProfile: TIAM4DOptional<string>;
begin
  Result := FStrings[upProfile];
end;

function TIAM4DUserImpl.GetPicture: TIAM4DOptional<string>;
begin
  Result := FStrings[upPicture];
end;

function TIAM4DUserImpl.GetWebsite: TIAM4DOptional<string>;
begin
  Result := FStrings[upWebsite];
end;

function TIAM4DUserImpl.GetEmail: TIAM4DOptional<string>;
begin
  Result := FStrings[upEmail];
end;

function TIAM4DUserImpl.GetEmailVerified: TIAM4DOptional<Boolean>;
begin
  Result := FEmailVerified;
end;

function TIAM4DUserImpl.GetGender: TIAM4DOptional<string>;
begin
  Result := FStrings[upGender];
end;

function TIAM4DUserImpl.GetBirthdate: TIAM4DOptional<string>;
begin
  Result := FStrings[upBirthdate];
end;

function TIAM4DUserImpl.GetZoneinfo: TIAM4DOptional<string>;
begin
  Result := FStrings[upZoneinfo];
end;

function TIAM4DUserImpl.GetLocale: TIAM4DOptional<string>;
begin
  Result := FStrings[upLocale];
end;

function TIAM4DUserImpl.GetPhoneNumber: TIAM4DOptional<string>;
begin
  Result := FStrings[upPhoneNumber];
end;

function TIAM4DUserImpl.GetPhoneNumberVerified: TIAM4DOptional<Boolean>;
begin
  Result := FPhoneNumberVerified;
end;

function TIAM4DUserImpl.GetAddress: TIAM4DOptional<TIAM4DUserAddress>;
begin
  Result := FAddress;
end;

function TIAM4DUserImpl.GetUpdatedAt: TIAM4DOptional<Int64>;
begin
  Result := FUpdatedAt;
end;

function TIAM4DUserImpl.GetAuthTime: TIAM4DOptional<Int64>;
begin
  Result := FAuthTime;
end;

function TIAM4DUserImpl.GetRoles: TArray<string>;
begin
  Result := Copy(FRoles);
end;

function TIAM4DUserImpl.GetSource: TIAM4DUserSource;
begin
  Result := FSource;
end;

function TIAM4DUserImpl.GetClaimsJSON: string;
begin
  Result := FClaimsJSON;
end;

function TIAM4DUserImpl.IndexOfAttribute(const AName: string): Integer;
var
  LIndex: Integer;
begin
  // Case-sensitive, as claim names (RFC 7519 4)
  for LIndex := 0 to High(FAttributeNames) do
    if FAttributeNames[LIndex] = AName then
      Exit(LIndex);
  Result := -1;
end;

function TIAM4DUserImpl.GetAttributeNames: TArray<string>;
begin
  Result := Copy(FAttributeNames);
end;

function TIAM4DUserImpl.GetAttributeValue(const AName: string): string;
begin
  Result := GetAttribute(AName).ValueOrDefault;
end;

function TIAM4DUserImpl.HasAttribute(const AName: string): Boolean;
begin
  Result := IndexOfAttribute(AName) >= 0;
end;

function TIAM4DUserImpl.GetAttribute(const AName: string): TIAM4DOptional<string>;
var
  LIndex: Integer;
begin
  LIndex := IndexOfAttribute(AName);
  if LIndex < 0 then
    Result := TIAM4DOptional<string>.None
  else
    Result := TIAM4DOptional<string>.Some(FAttributeValues[LIndex]);
end;

function TIAM4DUserImpl.TryGetAttribute(const AName: string; out AValue: string): Boolean;
begin
  Result := GetAttribute(AName).TryGetValue(AValue);
end;

function TIAM4DUserImpl.HasRole(const ARole: string): Boolean;
var
  LRole: string;
begin
  for LRole in FRoles do
    if LRole = ARole then
      Exit(True);
  Result := False;
end;

function TIAM4DUserImpl.GetClaim(const AClaim: TIAM4DClaimRef): TIAM4DOptional<string>;
var
  LClaims: TJSONValue;
begin
  Result := TIAM4DOptional<string>.None;
  // Parsed on each call: the object stays immutable, so threads can share it
  LClaims := TJSONObject.ParseJSONValue(FClaimsJSON);
  try
    if LClaims is TJSONObject then
      Result := TIAM4DUserFactory.ReadText(TJSONObject(LClaims), AClaim);
  finally
    LClaims.Free;
  end;
end;

function TIAM4DUserImpl.HasClaim(const AClaim: TIAM4DClaimRef): Boolean;
begin
  Result := GetClaim(AClaim).HasValue;
end;

function TIAM4DUserImpl.TryGetClaim(const AClaim: TIAM4DClaimRef; out AValue: string): Boolean;
begin
  Result := GetClaim(AClaim).TryGetValue(AValue);
end;

end.
