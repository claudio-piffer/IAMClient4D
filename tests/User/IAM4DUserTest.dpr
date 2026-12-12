program IAM4DUserTest;

{ Test of the user object (IAMClient4D.User): claim map, standard properties, custom attributes,
  load mode rule, roles. No network: the claims are JSON built here, as an id_token or a UserInfo
  response would carry them. The UserInfo calls of a client are in tests/KeycloakClient.

  Usage : IAM4DUserTest
          Builds for Win32, Win64 and Linux64.
  Exit  : number of failed checks (0 = all passed). }

{$APPTYPE CONSOLE}

uses
  System.SysUtils,
  System.JSON,
  System.NetEncoding,
  System.Generics.Collections,
  IAMClient4D.Exceptions,
  IAMClient4D.Core,
  IAMClient4D.UserManagement.Core,
  IAMClient4D.UserManagement.Helpers,
  IAMClient4D.UserManagement.Validation,
  IAMClient4D.User;

const
  ISSUER = 'https://keycloak.example.com/realms/test';
  SUBJECT = 'b7c4f5e2-0d1a-4c3e-9f8b-1a2b3c4d5e6f';
  // A fiscal code: never in a message
  FISCAL_CODE = 'RSSMRA80A01H501U';
  // An id_token without data of the person (Keycloak with the profile and email scopes off)
  BARE_ID_TOKEN = '{"iss":"' + ISSUER + '","sub":"' + SUBJECT + '","aud":"app","exp":1900000000,' +
    '"iat":1800000000,"auth_time":1799999990,"typ":"ID","azp":"app","sid":"s-1","acr":"1",' +
    '"realm_access":{"roles":["user","admin"]}}';
  // An id_token with data of the person
  FULL_ID_TOKEN = '{"iss":"' + ISSUER + '","sub":"' + SUBJECT + '","aud":"app","exp":1900000000,' +
    '"iat":1800000000,"typ":"ID","preferred_username":"mario.rossi","given_name":"Mario",' +
    '"family_name":"Rossi","name":"Mario Rossi","email":"mario.rossi@example.com","email_verified":true}';

var
  GPassed: Integer = 0;
  GFailed: Integer = 0;

function Check(const AName: string; ACondition: Boolean; const ADetail: string = ''): Boolean;
begin
  Result := ACondition;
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
end;

procedure CheckEquals(const AName, AExpected, AActual: string);
begin
  Check(AName, AExpected = AActual, Format('expected "%s", got "%s"', [AExpected, AActual]));
end;

function Text(const AValue: TIAM4DOptional<string>): string;
begin
  if AValue.HasValue then
    Result := '"' + AValue.Value + '"'
  else
    Result := '(absent)';
end;

function Claims(const AJSON: string): TJSONObject;
begin
  Result := TJSONObject.ParseJSONValue(AJSON) as TJSONObject;
  if Result = nil then
    raise Exception.Create('Test JSON not valid: ' + AJSON);
end;

/// <summary>User from AProfile (data of the person) and AAuth (identity, roles, auth_time)</summary>
function UserOf(const AProfile, AAuth: string; const AMap: TIAM4DUserClaimMap;
  ASource: TIAM4DUserSource = usUserInfo): IIAM4DUser;
var
  LProfile, LAuth: TJSONObject;
begin
  LProfile := Claims(AProfile);
  try
    LAuth := Claims(AAuth);
    try
      Result := TIAM4DUserFactory.FromClaims(LProfile, LAuth, AMap, ASource);
    finally
      LAuth.Free;
    end;
  finally
    LProfile.Free;
  end;
end;

/// <summary>UserInfo response: sub of the test plus AMembers (each with its leading comma)</summary>
function UserInfo(const AMembers: string): string;
begin
  Result := '{"sub":"' + SUBJECT + '"' + AMembers + '}';
end;

function PairNames(const AObject: TJSONObject): TArray<string>;
var
  LPair: TJSONPair;
begin
  Result := nil;
  for LPair in AObject do
    Result := Result + [LPair.JsonString.Value];
end;

function UsesToken(const AOptions: TIAM4DUserOptions; const AToken: string): Boolean;
var
  LClaims: TJSONObject;
begin
  LClaims := Claims(AToken);
  try
    Result := AOptions.UseToken(LClaims);
  finally
    LClaims.Free;
  end;
end;

/// <summary>Class of the exception raised by AProc (nil: none) and its message</summary>
function Raised(const AProc: TProc; out AMessage: string): TClass;
begin
  Result := nil;
  AMessage := '';
  try
    AProc();
  except
    on E: Exception do
    begin
      Result := E.ClassType;
      AMessage := E.Message;
    end;
  end;
end;

procedure TestOptional;
var
  LValue: TIAM4DOptional<string>;
  LText, LMessage: string;
begin
  Check('declared without assignment: absent', not LValue.HasValue);
  CheckEquals('absent: ValueOrDefault', '', LValue.ValueOrDefault);
  CheckEquals('absent: ValueOrDefault(default)', 'n/a', LValue.ValueOrDefault('n/a'));
  Check('absent: TryGetValue False', not LValue.TryGetValue(LText));
  Check('absent: Value raises EIAM4DException', Raised(
    procedure
    begin
      LValue.Value;
    end, LMessage) = EIAM4DException, LMessage);
  LValue := TIAM4DOptional<string>.Some('');
  Check('Some(''''): present, the empty string is a value', LValue.HasValue and (LValue.Value = ''));
  LValue := TIAM4DOptional<string>.None;
  Check('None: absent', not LValue.HasValue);
end;

procedure TestClaimRef;
var
  LClaims: TJSONObject;
  LRef: TIAM4DClaimRef;
  LMessage: string;
begin
  LClaims := Claims('{"a.b":"dotted","a":{"b":"nested","n":null},"https://app.example.com/tenant":"acme"}');
  try
    LRef := 'a.b';
    CheckEquals('a string is a literal name, dots included', 'dotted', LRef.Find(LClaims).Value);
    CheckEquals('Path reads nested objects', 'nested', TIAM4DClaimRef.Path(['a', 'b']).Find(LClaims).Value);
    CheckEquals('URI claim name', 'acme', TIAM4DClaimRef('https://app.example.com/tenant').Find(LClaims).Value);
    Check('nested null: not found', TIAM4DClaimRef.Path(['a', 'n']).Find(LClaims) = nil);
    Check('path through a string: not found', TIAM4DClaimRef.Path(['a.b', 'x']).Find(LClaims) = nil);
    Check('names are case-sensitive', TIAM4DClaimRef('A.B').Find(LClaims) = nil);
    LRef := '  ';
    Check('blank name: empty reference', LRef.IsEmpty and (LRef.Find(LClaims) = nil));
    CheckEquals('ToString of a path', 'realm_access.roles', TIAM4DClaimRef.Path(['realm_access', 'roles']).ToString);
    Check('empty segment: EArgumentException', Raised(
      procedure
      begin
        TIAM4DClaimRef.Path(['a', '']);
      end, LMessage) = EArgumentException, LMessage);
  finally
    LClaims.Free;
  end;
end;

procedure TestDefaultMap;
var
  LMap: TIAM4DUserClaimMap;
  LProperty: TIAM4DUserProperty;
  LNames: string;
begin
  // A variable declared without assignment has the defaults (managed record)
  LNames := '';
  for LProperty := Low(TIAM4DUserProperty) to High(TIAM4DUserProperty) do
    LNames := LNames + LMap[LProperty].ToString + ' ';
  CheckEquals('default map: the OpenID Connect standard claims',
    'preferred_username name given_name family_name middle_name nickname profile picture website email ' +
    'email_verified gender birthdate zoneinfo locale phone_number phone_number_verified address updated_at ',
    LNames);
  Check('default roles: realm_access.roles', (Length(LMap.Roles) = 1) and
    (LMap.Roles[0].ToString = 'realm_access.roles'));
  // WithClaim returns a copy
  CheckEquals('WithClaim: copy changed', 'upn', LMap.WithUsername('upn')[upUsername].ToString);
  CheckEquals('WithClaim: original unchanged', 'preferred_username', LMap[upUsername].ToString);
  Check('WithRoles([]): none', Length(LMap.WithRoles([]).Roles) = 0);
end;

procedure TestStandardClaims;
var
  LUser: IIAM4DUser;
begin
  LUser := UserOf(UserInfo(
    ',"preferred_username":"mario.rossi","name":"Mario Rossi","given_name":"Mario","family_name":"Rossi",' +
    '"middle_name":"Giuseppe","nickname":"Mariolino","profile":"https://example.com/p",' +
    '"picture":"https://example.com/p.png","website":"https://example.com","email":"m@example.com",' +
    '"email_verified":"false","gender":"male","birthdate":"0000-01-31","zoneinfo":"Europe/Rome","locale":"it-IT",' +
    '"phone_number":"+39 06 1234567","phone_number_verified":"True","address":{"street_address":"Via Roma 1",' +
    '"locality":"Roma","postal_code":100,"country":"IT"},"updated_at":1700000000.5'),
    BARE_ID_TOKEN, TIAM4DUserClaimMap.Default);
  CheckEquals('sub of the token', SUBJECT, LUser.Sub);
  CheckEquals('iss of the token', ISSUER, LUser.Issuer);
  CheckEquals('key', ISSUER + #0 + SUBJECT, LUser.Key);
  CheckEquals('username', '"mario.rossi"', Text(LUser.Username));
  CheckEquals('full name', '"Mario Rossi"', Text(LUser.FullName));
  CheckEquals('given name', '"Mario"', Text(LUser.GivenName));
  CheckEquals('family name', '"Rossi"', Text(LUser.FamilyName));
  CheckEquals('middle name', '"Giuseppe"', Text(LUser.MiddleName));
  CheckEquals('nickname', '"Mariolino"', Text(LUser.Nickname));
  CheckEquals('profile', '"https://example.com/p"', Text(LUser.Profile));
  CheckEquals('picture', '"https://example.com/p.png"', Text(LUser.Picture));
  CheckEquals('website', '"https://example.com"', Text(LUser.Website));
  CheckEquals('email', '"m@example.com"', Text(LUser.Email));
  Check('email_verified from the string "false"', LUser.EmailVerified.HasValue and not LUser.EmailVerified.Value);
  CheckEquals('gender', '"male"', Text(LUser.Gender));
  CheckEquals('birthdate as sent (year withheld)', '"0000-01-31"', Text(LUser.Birthdate));
  CheckEquals('zoneinfo', '"Europe/Rome"', Text(LUser.Zoneinfo));
  CheckEquals('locale', '"it-IT"', Text(LUser.Locale));
  CheckEquals('phone number as sent', '"+39 06 1234567"', Text(LUser.PhoneNumber));
  Check('phone_number_verified from the string "True"', LUser.PhoneNumberVerified.HasValue and
    LUser.PhoneNumberVerified.Value);
  if Check('address', LUser.Address.HasValue) then
  begin
    CheckEquals('address: street', 'Via Roma 1', LUser.Address.Value.StreetAddress);
    CheckEquals('address: numeric postal code as text', '100', LUser.Address.Value.PostalCode);
    CheckEquals('address: missing member empty', '', LUser.Address.Value.Region);
  end;
  Check('updated_at, fraction truncated', LUser.UpdatedAt.HasValue and (LUser.UpdatedAt.Value = 1700000000));
  Check('auth_time of the token', LUser.AuthTime.HasValue and (LUser.AuthTime.Value = 1799999990));
  CheckEquals('roles of the token', 'user,admin', string.Join(',', LUser.Roles));
  Check('source', LUser.Source = usUserInfo);

  // Values that are not usable: absent
  LUser := UserOf(UserInfo(',"preferred_username":"  ","name":null,"given_name":["a"],"family_name":{"x":1},' +
    '"email_verified":"yes","address":{},"updated_at":"1700000000","locale":""'), BARE_ID_TOKEN,
    TIAM4DUserClaimMap.Default);
  Check('blank string: absent', not LUser.Username.HasValue);
  Check('null: absent', not LUser.FullName.HasValue);
  Check('array or object for a string property: absent', not LUser.GivenName.HasValue and
    not LUser.FamilyName.HasValue);
  Check('email_verified neither boolean nor true/false: absent', not LUser.EmailVerified.HasValue);
  Check('address without members: absent', not LUser.Address.HasValue);
  Check('updated_at as a string: absent', not LUser.UpdatedAt.HasValue);
  Check('empty locale: absent', not LUser.Locale.HasValue);
  Check('nothing at all: absent', not LUser.Email.HasValue and not LUser.PhoneNumber.HasValue and
    not LUser.Birthdate.HasValue);

  // Address as a plain string: its formatted member
  LUser := UserOf(UserInfo(',"address":"Via Roma 1, Roma"'), BARE_ID_TOKEN, TIAM4DUserClaimMap.Default);
  Check('address as a string: formatted', LUser.Address.HasValue and
    (LUser.Address.Value.Formatted = 'Via Roma 1, Roma'));
end;

procedure TestCustomAttributes;
var
  LUser: IIAM4DUser;
  LValue: string;
begin
  LUser := UserOf(UserInfo(',"preferred_username":"mario.rossi","fiscal_code":"' + FISCAL_CODE + '",' +
    '"matricola":12345,"active":true,"tenant":{"id":7},"groups":["a","b"],"https://app.example.com/tenant":"acme",' +
    '"blank":" ","nothing":null,"iat":1,"aud":"x","scope":"openid","allowed-origins":["*"],"email":"m@example.com"'),
    BARE_ID_TOKEN, TIAM4DUserClaimMap.Default);
  CheckEquals('attributes: custom claims only, in the order of the source',
    'fiscal_code,matricola,active,tenant,groups,https://app.example.com/tenant',
    string.Join(',', LUser.AttributeNames));
  CheckEquals('string as it is', FISCAL_CODE, LUser.Attributes['fiscal_code']);
  CheckEquals('number as JSON text', '12345', LUser.Attributes['matricola']);
  CheckEquals('boolean as JSON text', 'true', LUser.Attributes['active']);
  CheckEquals('object as JSON', '{"id":7}', LUser.Attributes['tenant']);
  CheckEquals('array as JSON', '["a","b"]', LUser.Attributes['groups']);
  CheckEquals('URI name', 'acme', LUser.Attributes['https://app.example.com/tenant']);
  Check('blank and null: not attributes', not LUser.HasAttribute('blank') and not LUser.HasAttribute('nothing'));
  Check('protocol claims: not attributes', not LUser.HasAttribute('iat') and not LUser.HasAttribute('aud') and
    not LUser.HasAttribute('scope') and not LUser.HasAttribute('sub') and not LUser.HasAttribute('allowed-origins'));
  Check('standard claims: not attributes', not LUser.HasAttribute('email') and
    not LUser.HasAttribute('preferred_username'));
  Check('case-sensitive', not LUser.HasAttribute('CODICE_FISCALE'));
  Check('GetAttribute of a missing one: absent', not LUser.GetAttribute('missing').HasValue);
  CheckEquals('Attributes[] of a missing one: empty', '', LUser.Attributes['missing']);
  Check('TryGetAttribute', LUser.TryGetAttribute('fiscal_code', LValue) and (LValue = FISCAL_CODE));
  // AttributeNames is a copy
  LUser.AttributeNames[0] := 'changed';
  CheckEquals('AttributeNames is a copy', 'fiscal_code', LUser.AttributeNames[0]);

  // Raw access, nested included
  CheckEquals('GetClaim nested', '"7"', Text(LUser.GetClaim(TIAM4DClaimRef.Path(['tenant', 'id']))));
  CheckEquals('GetClaim of a standard claim', '"m@example.com"', Text(LUser.GetClaim('email')));
  Check('HasClaim of null: False', not LUser.HasClaim('nothing'));

  // No custom claim: no attribute
  LUser := UserOf(FULL_ID_TOKEN, FULL_ID_TOKEN, TIAM4DUserClaimMap.Default, usIDToken);
  Check('id_token with standard claims only: no attribute', Length(LUser.AttributeNames) = 0,
    string.Join(',', LUser.AttributeNames));
end;

procedure TestFiscalCode;
var
  LUser: IIAM4DUser;
begin
  // The library does not know fiscal codes: a custom attribute, as sent
  LUser := UserOf(UserInfo(',"fiscal_code":"rssmra80a01h501u"'), BARE_ID_TOKEN, TIAM4DUserClaimMap.Default);
  CheckEquals('lowercase: as sent', 'rssmra80a01h501u', LUser.Attributes['fiscal_code']);
  LUser := UserOf(UserInfo(',"fiscal_code":" RSSMRA 80A01 H501U "'), BARE_ID_TOKEN, TIAM4DUserClaimMap.Default);
  CheckEquals('with spaces: as sent', ' RSSMRA 80A01 H501U ', LUser.Attributes['fiscal_code']);
  LUser := UserOf(UserInfo(',"fiscal_code":"TINIT-' + FISCAL_CODE + '"'), BARE_ID_TOKEN, TIAM4DUserClaimMap.Default);
  CheckEquals('SPID prefix: as sent', 'TINIT-' + FISCAL_CODE, LUser.Attributes['fiscal_code']);
  LUser := UserOf(UserInfo(',"fiscal_code":"???"'), BARE_ID_TOKEN, TIAM4DUserClaimMap.Default);
  CheckEquals('anomalous value: kept', '???', LUser.Attributes['fiscal_code']);
  LUser := UserOf(UserInfo(''), BARE_ID_TOKEN, TIAM4DUserClaimMap.Default);
  Check('absent (user without one): no attribute, no error', not LUser.HasAttribute('fiscal_code'));
  LUser := UserOf(UserInfo(',"fiscal_code":""'), BARE_ID_TOKEN, TIAM4DUserClaimMap.Default);
  Check('empty: no attribute', not LUser.HasAttribute('fiscal_code'));
  // In the token as well as in the UserInfo response
  LUser := UserOf('{"iss":"' + ISSUER + '","sub":"' + SUBJECT + '","fiscal_code":"' + FISCAL_CODE + '"}',
    BARE_ID_TOKEN, TIAM4DUserClaimMap.Default, usIDToken);
  CheckEquals('in the token', FISCAL_CODE, LUser.Attributes['fiscal_code']);
end;

procedure TestClaimMapCases;
var
  LMap: TIAM4DUserClaimMap;
  LUser: IIAM4DUser;
  LProfile: string;
begin
  // Username from upn: not an attribute; preferred_username is not used (no fallback)
  LMap := TIAM4DUserClaimMap.Default.WithUsername('upn');
  LUser := UserOf(UserInfo(',"preferred_username":"mario.rossi","upn":"mrossi@corp.example.com"'), BARE_ID_TOKEN, LMap);
  CheckEquals('upn: username', '"mrossi@corp.example.com"', Text(LUser.Username));
  Check('upn: not an attribute', not LUser.HasAttribute('upn'));
  LUser := UserOf(UserInfo(',"preferred_username":"mario.rossi"'), BARE_ID_TOKEN, LMap);
  CheckEquals('upn missing: absent, no fallback', '(absent)', Text(LUser.Username));

  // Employee number, as a string or a number
  LMap := TIAM4DUserClaimMap.Default.WithUsername('matricola');
  CheckEquals('matricola string', '"A-001"', Text(UserOf(UserInfo(',"matricola":"A-001"'), BARE_ID_TOKEN,
    LMap).Username));
  CheckEquals('matricola number', '"12345"', Text(UserOf(UserInfo(',"matricola":12345'), BARE_ID_TOKEN,
    LMap).Username));

  // The same map on the token and on the UserInfo response
  LMap := TIAM4DUserClaimMap.Default.WithUsername('upn').WithClaim(upEmail, 'mail');
  LProfile := ',"upn":"mrossi@corp.example.com","mail":"m@corp.example.com"';
  LUser := UserOf('{"iss":"' + ISSUER + '","sub":"' + SUBJECT + '"' + LProfile + '}', BARE_ID_TOKEN, LMap, usIDToken);
  CheckEquals('same map, token: username', '"mrossi@corp.example.com"', Text(LUser.Username));
  CheckEquals('same map, token: email', '"m@corp.example.com"', Text(LUser.Email));
  LUser := UserOf(UserInfo(LProfile), BARE_ID_TOKEN, LMap, usUserInfo);
  CheckEquals('same map, UserInfo: username', '"mrossi@corp.example.com"', Text(LUser.Username));
  CheckEquals('same map, UserInfo: email', '"m@corp.example.com"', Text(LUser.Email));

  // Nested claim; its outer object stays an attribute
  LMap := TIAM4DUserClaimMap.Default.WithUsername(TIAM4DClaimRef.Path(['anagrafica', 'matricola']));
  LUser := UserOf(UserInfo(',"anagrafica":{"matricola":"E-42"}'), BARE_ID_TOKEN, LMap);
  CheckEquals('nested: username', '"E-42"', Text(LUser.Username));
  CheckEquals('nested: outer object attribute', '{"matricola":"E-42"}', LUser.Attributes['anagrafica']);

  // Disabled property
  LMap := TIAM4DUserClaimMap.Default.WithClaim(upEmail, '');
  LUser := UserOf(UserInfo(',"email":"m@example.com"'), BARE_ID_TOKEN, LMap);
  Check('disabled: absent and not an attribute', not LUser.Email.HasValue and not LUser.HasAttribute('email'));

  // Roles: array or single string, merged in order without duplicates, from the auth claims only
  LMap := TIAM4DUserClaimMap.Default.WithRoles(['roles', 'group', TIAM4DClaimRef.Path(['realm_access', 'roles'])]);
  LUser := UserOf(UserInfo(',"roles":["forged"]'), '{"iss":"' + ISSUER + '","sub":"' + SUBJECT +
    '","roles":["b","a"],"group":"a","realm_access":{"roles":["c","B"]}}', LMap);
  CheckEquals('roles: merged, ordered, case-sensitive', 'b,a,c,B', string.Join(',', LUser.Roles));
  Check('roles: not from the profile claims', not LUser.HasRole('forged'));
  Check('roles claim of the map: not an attribute', not LUser.HasAttribute('roles'));
  // Roles is a copy
  LUser.Roles[0] := 'changed';
  Check('Roles is a copy', LUser.HasRole('b') and not LUser.HasRole('changed'));
end;

procedure TestLoadModeRule;
var
  LOptions, LAuto: TIAM4DUserOptions;
begin
  // Declared without assignment: always UserInfo, default map, username, given and family name required
  Check('default options: always UserInfo', LOptions.LoadMode = ulmAlwaysUserInfo);
  Check('default required properties', LOptions.RequiredProperties = [upUsername, upGivenName, upFamilyName]);
  Check('default: no required claim', Length(LOptions.RequiredClaims) = 0);
  Check('Default = declared without assignment', (TIAM4DUserOptions.Default.LoadMode = LOptions.LoadMode) and
    (TIAM4DUserOptions.Default.RequiredProperties = LOptions.RequiredProperties));
  Check('always UserInfo: never the token', not UsesToken(LOptions, FULL_ID_TOKEN));

  LAuto := TIAM4DUserOptions.Default.WithLoadMode(ulmAuto);
  Check('auto, id_token with username, given and family name: token', UsesToken(LAuto, FULL_ID_TOKEN));
  Check('auto, id_token without data: UserInfo', not UsesToken(LAuto, BARE_ID_TOKEN));
  Check('auto, only email_verified and updated_at: UserInfo', not UsesToken(LAuto,
    '{"sub":"s","email_verified":true,"phone_number_verified":true,"updated_at":1}'));
  Check('auto, a custom claim only: UserInfo', not UsesToken(LAuto, '{"sub":"s","fiscal_code":"X"}'));
  // Required properties: other data of the person without one of them is not enough
  Check('auto, email without username: UserInfo', not UsesToken(LAuto,
    '{"sub":"s","given_name":"g","family_name":"f","email":"e@example.com"}'));
  Check('auto, username without family name: UserInfo', not UsesToken(LAuto,
    '{"sub":"s","preferred_username":"u","given_name":"g","email":"e@example.com"}'));
  Check('auto, blank given name: UserInfo', not UsesToken(LAuto,
    '{"sub":"s","preferred_username":"u","given_name":" ","family_name":"f"}'));
  Check('auto, upn mapped and present: token', UsesToken(LAuto.WithClaim(upUsername, 'upn'),
    '{"sub":"s","upn":"u","given_name":"g","family_name":"f"}'));
  Check('auto, upn mapped, only preferred_username: UserInfo', not UsesToken(LAuto.WithClaim(upUsername, 'upn'),
    '{"sub":"s","preferred_username":"u","given_name":"g","family_name":"f"}'));
  Check('auto, a disabled required property is skipped', UsesToken(LAuto.WithClaim(upFamilyName, ''),
    '{"sub":"s","preferred_username":"u","given_name":"g"}'));
  Check('auto, required [upUsername]: username alone', UsesToken(LAuto.WithRequiredProperties([upUsername]),
    '{"sub":"s","preferred_username":"u"}'));
  Check('auto, required [upEmail] added: missing email: UserInfo', not UsesToken(
    LAuto.WithRequiredProperties(LAuto.RequiredProperties + [upEmail]), StringReplace(FULL_ID_TOKEN,
    '"email":"mario.rossi@example.com",', '', [])));
  // No required property: at least one claim of the person
  Check('auto, required []: email alone: token', UsesToken(LAuto.WithRequiredProperties([]),
    '{"sub":"s","email":"e@example.com"}'));
  Check('auto, required []: no data: UserInfo', not UsesToken(LAuto.WithRequiredProperties([]), BARE_ID_TOKEN));

  // Required claims (e.g. SPID)
  LOptions := LAuto.WithRequiredClaims(['fiscal_code']);
  Check('required missing: UserInfo', not UsesToken(LOptions, FULL_ID_TOKEN));
  Check('required present: token', UsesToken(LOptions,
    Copy(FULL_ID_TOKEN, 1, Length(FULL_ID_TOKEN) - 1) + ',"fiscal_code":"' + FISCAL_CODE + '"}'));
  Check('required blank: UserInfo', not UsesToken(LOptions,
    Copy(FULL_ID_TOKEN, 1, Length(FULL_ID_TOKEN) - 1) + ',"fiscal_code":""}'));
  Check('required nested', UsesToken(LAuto.WithRequiredProperties([]).WithRequiredClaims(
    [TIAM4DClaimRef.Path(['a', 'b'])]), '{"name":"n","a":{"b":"x"}}'));
  Check('WithRequiredClaims([]): none', Length(LOptions.WithRequiredClaims([]).RequiredClaims) = 0);

  Check('token only: always the token', UsesToken(TIAM4DUserOptions.Default.WithLoadMode(ulmTokenOnly)
    .WithRequiredClaims(['fiscal_code']), BARE_ID_TOKEN));
end;

procedure TestMergeClaims;
var
  LToken, LUserInfo, LMerged: TJSONObject;
  LUser: IIAM4DUser;
begin
  LToken := Claims('{"iss":"' + ISSUER + '","sub":"' + SUBJECT + '","aud":"app","auth_time":100,"acr":"1",' +
    '"realm_access":{"roles":["user"]},"preferred_username":"old.name","email":"old@example.com",' +
    '"only_token":"t","groups":["/a","/b"],"address":{"locality":"Roma","country":"IT"}}');
  try
    LUserInfo := Claims('{"sub":"' + SUBJECT + '","iss":"https://evil.example.com","aud":"other",' +
      '"auth_time":999,"acr":"2","realm_access":{"roles":["admin"]},"preferred_username":"new.name",' +
      '"given_name":"Mario","groups":["/c"],"address":{"locality":"Milano"},"fiscal_code":"' + FISCAL_CODE + '"}');
    try
      LMerged := TIAM4DUserFactory.MergeClaims(LToken, LUserInfo);
      try
        CheckEquals('protocol claim iss: the token', ISSUER, LMerged.GetValue<string>('iss'));
        CheckEquals('protocol claim aud: the token', 'app', LMerged.GetValue<string>('aud'));
        CheckEquals('protocol claim auth_time: the token', '100', LMerged.GetValue('auth_time').ToJSON);
        CheckEquals('protocol claim acr: the token', '1', LMerged.GetValue<string>('acr'));
        CheckEquals('realm_access: the token', '{"roles":["user"]}', LMerged.GetValue('realm_access').ToJSON);
        CheckEquals('claim of the person: UserInfo wins', 'new.name', LMerged.GetValue<string>('preferred_username'));
        CheckEquals('only in the token: kept', 'old@example.com', LMerged.GetValue<string>('email'));
        CheckEquals('custom only in the token: kept', 't', LMerged.GetValue<string>('only_token'));
        CheckEquals('only in UserInfo: added', 'Mario', LMerged.GetValue<string>('given_name'));
        CheckEquals('custom only in UserInfo: added', FISCAL_CODE, LMerged.GetValue<string>('fiscal_code'));
        CheckEquals('array: replaced as a whole', '["/c"]', LMerged.GetValue('groups').ToJSON);
        CheckEquals('object: replaced as a whole', '{"locality":"Milano"}', LMerged.GetValue('address').ToJSON);
        CheckEquals('order: the token, then UserInfo only',
          'iss,sub,aud,auth_time,acr,realm_access,preferred_username,email,only_token,groups,address,' +
          'given_name,fiscal_code', string.Join(',', PairNames(LMerged)));
      finally
        LMerged.Free;
      end;

      // Through the factory: identity and roles of the token, data merged
      LMerged := TIAM4DUserFactory.MergeClaims(LToken, LUserInfo);
      try
        LUser := TIAM4DUserFactory.FromClaims(LMerged, LToken, TIAM4DUserClaimMap.Default, usUserInfo);
      finally
        LMerged.Free;
      end;
      CheckEquals('user: issuer of the token', ISSUER, LUser.Issuer);
      CheckEquals('user: roles of the token', 'user', string.Join(',', LUser.Roles));
      CheckEquals('user: auth_time of the token', '100', IntToStr(LUser.AuthTime.Value));
      CheckEquals('user: username of UserInfo', '"new.name"', Text(LUser.Username));
      CheckEquals('user: email only in the token', '"old@example.com"', Text(LUser.Email));
      CheckEquals('user: attributes of both', 'only_token,groups,fiscal_code', string.Join(',', LUser.AttributeNames));
    finally
      LUserInfo.Free;
    end;

    // A null or a blank string of UserInfo does not hide what the token says
    LUserInfo := Claims('{"sub":"' + SUBJECT + '","preferred_username":null,"email":"  ","only_token":"",' +
      '"groups":[],"given_name":null}');
    try
      LMerged := TIAM4DUserFactory.MergeClaims(LToken, LUserInfo);
      try
        CheckEquals('null in UserInfo: the token', 'old.name', LMerged.GetValue<string>('preferred_username'));
        CheckEquals('blank string in UserInfo: the token', 'old@example.com', LMerged.GetValue<string>('email'));
        CheckEquals('empty string in UserInfo: the token', 't', LMerged.GetValue<string>('only_token'));
        CheckEquals('empty array in UserInfo: a value, it replaces', '[]', LMerged.GetValue('groups').ToJSON);
        CheckEquals('null only in UserInfo: added as it is', 'null', LMerged.GetValue('given_name').ToJSON);
        LUser := TIAM4DUserFactory.FromClaims(LMerged, LToken, TIAM4DUserClaimMap.Default, usUserInfo);
      finally
        LMerged.Free;
      end;
      CheckEquals('user: username of the token, null in UserInfo', '"old.name"', Text(LUser.Username));
      CheckEquals('user: null only in UserInfo, no given name', '(absent)', Text(LUser.GivenName));
    finally
      LUserInfo.Free;
    end;

    // nil UserInfo: a copy of the token; nil token: UserInfo without protocol claims
    LMerged := TIAM4DUserFactory.MergeClaims(LToken, nil);
    try
      CheckEquals('nil UserInfo: copy of the token', LToken.ToJSON, LMerged.ToJSON);
    finally
      LMerged.Free;
    end;
  finally
    LToken.Free;
  end;
  LUserInfo := Claims('{"sub":"x","email":"e@example.com"}');
  try
    LMerged := TIAM4DUserFactory.MergeClaims(nil, LUserInfo);
    try
      CheckEquals('nil token: UserInfo without protocol claims', '{"email":"e@example.com"}', LMerged.ToJSON);
    finally
      LMerged.Free;
    end;
  finally
    LUserInfo.Free;
  end;
end;

procedure TestIdentityRequired;
var
  LMessage: string;
  LClass: TClass;
begin
  LClass := Raised(
    procedure
    begin
      UserOf(UserInfo(',"fiscal_code":"' + FISCAL_CODE + '"'), '{"iss":"' + ISSUER + '"}',
        TIAM4DUserClaimMap.Default);
    end, LMessage);
  Check('no sub: EIAM4DSecurityValidationException', LClass = EIAM4DSecurityValidationException, LMessage);
  Check('no sub: no claim value in the message', not LMessage.Contains(FISCAL_CODE), LMessage);
  LClass := Raised(
    procedure
    begin
      UserOf(UserInfo(''), '{"sub":"' + SUBJECT + '"}', TIAM4DUserClaimMap.Default);
    end, LMessage);
  Check('no iss: EIAM4DSecurityValidationException', LClass = EIAM4DSecurityValidationException, LMessage);
  Check('no iss: no sub in the message', not LMessage.Contains(SUBJECT), LMessage);
end;

/// <summary>Exception of a UserInfo answer: class, message and Context['error'] ('' when absent)</summary>
function UserInfoError(AStatus: Integer; const AChallenge, ARetryAfter, ALocation: string;
  out AMessage, AError: string): Exception;
begin
  Result := nil;
  AMessage := '';
  AError := '';
  try
    TIAM4DUserInfoResponse.RaiseError(AStatus, AChallenge, ARetryAfter, ALocation);
  except
    on E: Exception do
    begin
      Result := Exception(AcquireExceptionObject);
      AMessage := E.Message;
      if (E is EIAM4DException) and not EIAM4DException(E).Context.TryGetValue('error', AError) then
        AError := '';
    end;
  end;
end;

// True when CheckUserInfoContentType refuses AContentType with an EIAM4DException (AMessage)
function ContentTypeRefused(const AContentType: string; out AMessage: string): Boolean;
begin
  AMessage := '';
  try
    TIAM4DUserInfoResponse.CheckContentType(AContentType);
    Result := False;
  except
    on E: EIAM4DException do
    begin
      AMessage := E.Message;
      Result := E.ClassType = EIAM4DException;
    end;
  end;
end;

procedure TestUserInfoErrors;
var
  LError: Exception;
  LMessage, LCode: string;
begin
  // WWW-Authenticate
  CheckEquals('challenge: error', 'invalid_token',
    TIAM4DUserInfoResponse.BearerChallengeError('Bearer realm="r", error="invalid_token", error_description="x"'));
  CheckEquals('challenge: error first', 'insufficient_scope',
    TIAM4DUserInfoResponse.BearerChallengeError('Bearer error="insufficient_scope"'));
  CheckEquals('challenge: error_description alone is not error', '',
    TIAM4DUserInfoResponse.BearerChallengeError('Bearer error_description="invalid_token"'));
  CheckEquals('challenge: error after error_description', 'invalid_token',
    TIAM4DUserInfoResponse.BearerChallengeError('Bearer error_description="a",error="invalid_token"'));
  // RFC 7235: names in any case, a token or a quoted string as value, blanks around "="
  CheckEquals('challenge: name in another case', 'invalid_token',
    TIAM4DUserInfoResponse.BearerChallengeError('Bearer realm="r", Error="invalid_token"'));
  CheckEquals('challenge: value as a token', 'insufficient_scope',
    TIAM4DUserInfoResponse.BearerChallengeError('Bearer error=insufficient_scope, error_description="x"'));
  CheckEquals('challenge: value as a token, last', 'invalid_token',
    TIAM4DUserInfoResponse.BearerChallengeError('Bearer realm="r",error=invalid_token'));
  CheckEquals('challenge: blanks around the equal sign', 'invalid_token',
    TIAM4DUserInfoResponse.BearerChallengeError('Bearer error = "invalid_token"'));
  CheckEquals('challenge: tab before the parameter', 'invalid_token',
    TIAM4DUserInfoResponse.BearerChallengeError('Bearer realm="r",'#9'error="invalid_token"'));
  CheckEquals('challenge: error= inside another value is not the parameter', 'invalid_token',
    TIAM4DUserInfoResponse.BearerChallengeError(
      'Bearer error_description="the error=\"other\", error=\"x\" case", error="invalid_token"'));
  CheckEquals('challenge: only inside another value', '',
    TIAM4DUserInfoResponse.BearerChallengeError('Bearer error_description="see error=\"x\""'));
  CheckEquals('challenge: escaped quote in the value', 'a"b',
    TIAM4DUserInfoResponse.BearerChallengeError('Bearer error="a\"b"'));
  CheckEquals('challenge: empty value', '', TIAM4DUserInfoResponse.BearerChallengeError('Bearer error=""'));
  CheckEquals('challenge: none', '', TIAM4DUserInfoResponse.BearerChallengeError(''));
  CheckEquals('challenge: unterminated', '', TIAM4DUserInfoResponse.BearerChallengeError('Bearer error="'));

  // Retry-After
  Check('Retry-After: seconds', TIAM4DUserInfoResponse.RetryAfterSeconds(' 30 ') = 30);
  Check('Retry-After: HTTP date is 0', TIAM4DUserInfoResponse.RetryAfterSeconds('Wed, 21 Oct 2026 07:28:00 GMT') = 0);
  Check('Retry-After: negative is 0', TIAM4DUserInfoResponse.RetryAfterSeconds('-5') = 0);
  Check('Retry-After: absent is 0', TIAM4DUserInfoResponse.RetryAfterSeconds('') = 0);
  Check('Retry-After: decimal digits only ($1E, 0x1E, +5 are 0)',
    (TIAM4DUserInfoResponse.RetryAfterSeconds('$1E') = 0) and (TIAM4DUserInfoResponse.RetryAfterSeconds('0x1E') = 0) and
    (TIAM4DUserInfoResponse.RetryAfterSeconds('+5') = 0));

  LError := UserInfoError(401, 'Bearer error="invalid_token"', '', '', LMessage, LCode);
  try
    Check('401: EIAM4DSessionEndedException', LError is EIAM4DSessionEndedException, LMessage);
    CheckEquals('401: error in the context', 'invalid_token', LCode);
  finally
    LError.Free;
  end;

  LError := UserInfoError(403, 'Bearer error="insufficient_scope"', '', '', LMessage, LCode);
  try
    Check('403: EIAM4DHTTPClientErrorException 403', (LError is EIAM4DHTTPClientErrorException) and
      (EIAM4DHTTPClientErrorException(LError).StatusCode = 403), LMessage);
    CheckEquals('403: message', 'User info failed: 403 (insufficient_scope)', LMessage);
    CheckEquals('403: error in the context', 'insufficient_scope', LCode);
  finally
    LError.Free;
  end;

  LError := UserInfoError(429, '', '7', '', LMessage, LCode);
  try
    Check('429: EIAM4DHTTPServerErrorException with Retry-After', (LError is EIAM4DHTTPServerErrorException) and
      (EIAM4DHTTPServerErrorException(LError).StatusCode = 429) and
      (EIAM4DHTTPServerErrorException(LError).RetryAfterSeconds = 7), LMessage);
    CheckEquals('429: message', 'User info failed: 429', LMessage);
  finally
    LError.Free;
  end;

  LError := UserInfoError(503, '', '12', '', LMessage, LCode);
  try
    Check('503: EIAM4DHTTPServerErrorException with Retry-After', (LError is EIAM4DHTTPServerErrorException) and
      (EIAM4DHTTPServerErrorException(LError).StatusCode = 503) and
      (EIAM4DHTTPServerErrorException(LError).RetryAfterSeconds = 12), LMessage);
  finally
    LError.Free;
  end;

  LError := UserInfoError(302, '', '', 'https://other.example.com/userinfo', LMessage, LCode);
  try
    Check('302: EIAM4DException, not an HTTP error class', LError.ClassType = EIAM4DException, LMessage);
    CheckEquals('302: message names the Location',
      'User info failed: 302 - redirect to "https://other.example.com/userinfo" not followed', LMessage);
  finally
    LError.Free;
  end;

  // A 2xx other than 200 (e.g. a proxy): only the status, never the body
  LError := UserInfoError(203, '', '', '', LMessage, LCode);
  try
    Check('203: EIAM4DException', LError.ClassType = EIAM4DException, LMessage);
    CheckEquals('203: message', 'User info failed: unexpected status 203', LMessage);
  finally
    LError.Free;
  end;

  // Signed or encrypted UserInfo: refused with a clear message, not as a JSON parse error
  Check('application/jwt: refused', ContentTypeRefused('application/jwt', LMessage), LMessage);
  Check('application/jwt: message names the cause', LMessage.Contains('signed or encrypted JWT'), LMessage);
  Check('application/jwt with parameters: refused', ContentTypeRefused(' Application/JWT; charset=utf-8', LMessage), LMessage);
  Check('application/json: accepted', not ContentTypeRefused('application/json; charset=utf-8', LMessage), LMessage);
  Check('no Content-Type: accepted', not ContentTypeRefused('', LMessage), LMessage);
end;

function IntText(const AValue: TIAM4DOptional<Int64>): string;
begin
  if AValue.HasValue then
    Result := IntToStr(AValue.Value)
  else
    Result := '(absent)';
end;

// The claim readers of every unit: names are keys, null is absent, text of any JSON value
procedure TestClaimReaders;
var
  LClaims: TJSONObject;
  LMessage: string;
begin
  LClaims := Claims('{"s":"x","blank":"","n":null,"dec":1.5,"exp3":1E3,"seven":7.0,"big":1E400,' +
    '"t":true,"arr":["a",1],"obj":{"k":"v"},"a.b":"flat","a":{"b":"nested"},"int":42,"neg":"-7",' +
    '"hex":"$1E","spaced":" 42","istr":"42","one":1,"strdate":"1700000000","date":1700000000.9,' +
    '"maxint":9223372036854775807}');
  try
    CheckEquals('text: string', '"x"', Text(TIAM4DUserFactory.ReadText(LClaims, 's')));
    CheckEquals('text: blank string is a value', '""', Text(TIAM4DUserFactory.ReadText(LClaims, 'blank')));
    CheckEquals('text: null absent', '(absent)', Text(TIAM4DUserFactory.ReadText(LClaims, 'n')));
    CheckEquals('text: missing absent', '(absent)', Text(TIAM4DUserFactory.ReadText(LClaims, 'missing')));
    CheckEquals('text: decimal number as received', '"1.5"', Text(TIAM4DUserFactory.ReadText(LClaims, 'dec')));
    CheckEquals('text: exponent as received', '"1E3"', Text(TIAM4DUserFactory.ReadText(LClaims, 'exp3')));
    CheckEquals('text: boolean', '"true"', Text(TIAM4DUserFactory.ReadText(LClaims, 't')));
    CheckEquals('text: array as JSON', '"["a",1]"', Text(TIAM4DUserFactory.ReadText(LClaims, 'arr')));
    CheckEquals('text: object as JSON', '"{"k":"v"}"', Text(TIAM4DUserFactory.ReadText(LClaims, 'obj')));
    CheckEquals('text: dotted name is a key', '"flat"', Text(TIAM4DUserFactory.ReadText(LClaims, 'a.b')));
    CheckEquals('string property: array absent', '(absent)', Text(TIAM4DUserFactory.ReadString(LClaims, 'arr')));

    CheckEquals('integer: number', '42', IntText(TIAM4DUserFactory.ReadInteger(LClaims, 'int')));
    CheckEquals('integer: 1E3', '1000', IntText(TIAM4DUserFactory.ReadInteger(LClaims, 'exp3')));
    CheckEquals('integer: 7.0', '7', IntText(TIAM4DUserFactory.ReadInteger(LClaims, 'seven')));
    CheckEquals('integer: 1.5 absent, not truncated', '(absent)', IntText(TIAM4DUserFactory.ReadInteger(LClaims, 'dec')));
    CheckEquals('integer: string of digits', '42', IntText(TIAM4DUserFactory.ReadInteger(LClaims, 'istr')));
    CheckEquals('integer: negative string', '-7', IntText(TIAM4DUserFactory.ReadInteger(LClaims, 'neg')));
    CheckEquals('integer: $1E absent', '(absent)', IntText(TIAM4DUserFactory.ReadInteger(LClaims, 'hex')));
    CheckEquals('integer: blanks absent', '(absent)', IntText(TIAM4DUserFactory.ReadInteger(LClaims, 'spaced')));
    CheckEquals('integer: boolean absent', '(absent)', IntText(TIAM4DUserFactory.ReadInteger(LClaims, 't')));
    CheckEquals('integer: 1E400 absent, no exception', '(absent)', IntText(TIAM4DUserFactory.ReadInteger(LClaims, 'big')));
    CheckEquals('integer: High(Int64)', '9223372036854775807', IntText(TIAM4DUserFactory.ReadInteger(LClaims, 'maxint')));

    CheckEquals('NumericDate: fraction truncated', '1700000000', IntText(TIAM4DUserFactory.ReadNumericDate(LClaims, 'date')));
    CheckEquals('NumericDate: string absent', '(absent)', IntText(TIAM4DUserFactory.ReadNumericDate(LClaims, 'strdate')));
    CheckEquals('NumericDate: 1E400 absent, no exception', '(absent)',
      IntText(TIAM4DUserFactory.ReadNumericDate(LClaims, 'big')));
    Check('boolean: number 1 absent', not TIAM4DUserFactory.ReadBoolean(LClaims, 'one').HasValue);
  finally
    LClaims.Free;
  end;
  Check('nil claims: absent, no exception', Raised(
    procedure
    begin
      TIAM4DUserFactory.ReadText(nil, 's');
      TIAM4DUserFactory.ReadInteger(nil, 's');
    end, LMessage) = nil, LMessage);
end;

// TIAM4DUserInfo (IAMClient4D.Core) reads claims as IIAM4DUser does
procedure TestUserInfoRecord;
var
  LClaims: TJSONObject;
  LInfo: TIAM4DUserInfo;
  LCustom: TDictionary<string, string>;
  LValue: string;
begin
  // A repeated name: what a parser keeps of an invalid JSON object
  LClaims := Claims('{"sub":"u-1","preferred_username":"mario","email_verified":"TRUE","updated_at":1700000000.5,' +
    '"https://app.example.com/tenant":"acme","a.b":"flat","a":{"b":"nested"},"groups":["/g1","/g2"],' +
    '"address":{"locality":"Roma"},"nothing":null,"level":1.5,"dup":"first","dup":"second"}');
  try
    LInfo := TIAM4DUserInfo.FromJSONObject(LClaims);
  finally
    LClaims.Free;
  end;
  CheckEquals('UserInfo: sub', 'u-1', LInfo.Sub);
  Check('UserInfo: email_verified from "TRUE"', LInfo.EmailVerified);
  Check('UserInfo: updated_at with a fraction', LInfo.UpdatedAt = 1700000000, IntToStr(LInfo.UpdatedAt));
  CheckEquals('GetCustomClaim: URI name is a key', 'acme', LInfo.GetCustomClaim('https://app.example.com/tenant'));
  CheckEquals('GetCustomClaim: dotted name is a key, not a path', 'flat', LInfo.GetCustomClaim('a.b'));
  CheckEquals('GetCustomClaim: array as JSON', '["/g1","/g2"]', LInfo.GetCustomClaim('groups'));
  CheckEquals('GetCustomClaim: null', '', LInfo.GetCustomClaim('nothing'));
  LCustom := nil;
  try
    try
      LCustom := LInfo.GetCustomClaims;
    except
      on E: Exception do
        Check('GetCustomClaims: no exception on a repeated name', False, E.ClassName + ': ' + E.Message);
    end;
    if Assigned(LCustom) then
    begin
      CheckEquals('GetCustomClaims: repeated name keeps the first value', 'first', LCustom['dup']);
      Check('GetCustomClaims: array as JSON', LCustom.TryGetValue('groups', LValue) and (LValue = '["/g1","/g2"]'),
        LValue);
      Check('GetCustomClaims: object as JSON', LCustom.TryGetValue('address', LValue) and
        (LValue = '{"locality":"Roma"}'), LValue);
      Check('GetCustomClaims: decimal as received', LCustom.TryGetValue('level', LValue) and (LValue = '1.5'), LValue);
      Check('GetCustomClaims: null left out', not LCustom.ContainsKey('nothing'));
      Check('GetCustomClaims: standard claims left out', not LCustom.ContainsKey('preferred_username'));
    end;
  finally
    LCustom.Free;
  end;
end;

// TIAM4DIDTokenClaims: the payload of an id_token (signature not checked)
procedure TestIDTokenClaims;
var
  LToken: string;
  LClaims: TIAM4DIDTokenClaims;
begin
  LToken := TNetEncoding.Base64URL.Encode('{"alg":"none"}') + '.' + TNetEncoding.Base64URL.Encode(
    '{"sub":"u-1","exp":1900000000.75,"iat":"1800000000","nothing":null,"amr":["pwd","otp"],' +
    '"https://app.example.com/tenant":"acme"}') + '.sig';
  LClaims := TIAM4DIDTokenClaims.FromIDToken(LToken.Replace('=', ''));
  Check('id_token: exp with a fraction', LClaims.ExpiresAt = 1900000000, IntToStr(LClaims.ExpiresAt));
  Check('id_token: iat as a string is no NumericDate', LClaims.IssuedAt = 0, IntToStr(LClaims.IssuedAt));
  Check('id_token: null claim absent', not LClaims.HasClaim('nothing'));
  CheckEquals('id_token: null claim reads empty', '', LClaims.GetClaim('nothing'));
  CheckEquals('id_token: array as JSON', '["pwd","otp"]', LClaims.GetClaim('amr'));
  CheckEquals('id_token: URI name is a key', 'acme', LClaims.GetClaim('https://app.example.com/tenant'));
end;

// TIAM4DUserHelper.FromJSON (admin API representation): booleans of any TJSONBool, null never 'null'
procedure TestUserRepresentation;
var
  LJSON: TJSONObject;
  LUser: IAMClient4D.UserManagement.Core.TIAM4DUser;
  LAttr: TIAM4DUserAttribute;
  LFound: Boolean;
begin
  // UseBool: TJSONBool instances, not TJSONTrue/TJSONFalse
  LJSON := TJSONObject.ParseJSONValue('{"id":"id-1","username":null,"email":null,"enabled":true,' +
    '"emailVerified":true,"attributes":{"phone":["123",null],"gone":null,"single":"x"},' +
    '"requiredActions":["VERIFY_EMAIL",null]}', True) as TJSONObject;
  try
    LUser := IAMClient4D.UserManagement.Core.TIAM4DUser.FromJSON(LJSON);
  finally
    LJSON.Free;
  end;
  CheckEquals('representation: id', 'id-1', LUser.ID);
  CheckEquals('representation: null username is empty', '', LUser.Username);
  CheckEquals('representation: null email is empty', '', LUser.Email);
  Check('representation: enabled from TJSONBool', LUser.Enabled);
  Check('representation: emailVerified from TJSONBool', LUser.EmailVerified);
  LFound := False;
  for LAttr in LUser.AllAttributes do
  begin
    if LAttr.Name = 'phone' then
    begin
      LFound := True;
      Check('representation: null value of an attribute dropped', (Length(LAttr.Values) = 1) and
        (LAttr.Values[0] = '123'), string.Join(',', LAttr.Values));
    end;
    Check('representation: null attribute left out', LAttr.Name <> 'gone');
  end;
  Check('representation: attribute phone', LFound);
  Check('representation: null required action dropped', (Length(LUser.RequiredActions) = 1) and
    (Length(LUser.OtherRequiredActions) = 0));

  // enabled: True only when absent or true; null or another type never enables
  LJSON := TJSONObject.ParseJSONValue('{"id":"id-2","enabled":null,"emailVerified":"true"}') as TJSONObject;
  try
    LUser := IAMClient4D.UserManagement.Core.TIAM4DUser.FromJSON(LJSON);
  finally
    LJSON.Free;
  end;
  Check('representation: enabled null is False', not LUser.Enabled);
  Check('representation: emailVerified as a string is False', not LUser.EmailVerified);
  LJSON := TJSONObject.ParseJSONValue('{"id":"id-3"}') as TJSONObject;
  try
    LUser := IAMClient4D.UserManagement.Core.TIAM4DUser.FromJSON(LJSON);
  finally
    LJSON.Free;
  end;
  Check('representation: enabled absent is True', LUser.Enabled);
end;

// TIAM4DUserHelper.Clone: every field copied, no array shared with the original
procedure TestUserClone;
var
  LUser: IAMClient4D.UserManagement.Core.TIAM4DUser;
  LClone: IAMClient4D.UserManagement.Core.TIAM4DUser;
begin
  LUser := IAMClient4D.UserManagement.Core.TIAM4DUser.Create('mario', 'm@example.com', 'Mario', 'Rossi');
  LUser.ID := 'id-1';
  LUser.FederationLink := 'ldap-1';
  LUser.Attributes['phone'] := ['123'];
  LUser.RequiredActions := [raVerifyEmail];
  LUser.OtherRequiredActions := ['VERIFY_PROFILE', 'webauthn-register'];

  LClone := LUser.Clone;
  CheckEquals('clone: id', 'id-1', LClone.ID);
  CheckEquals('clone: federation link', 'ldap-1', LClone.FederationLink);
  CheckEquals('clone: other required actions', 'VERIFY_PROFILE,webauthn-register',
    string.Join(',', LClone.OtherRequiredActions));

  // In-place writes on the clone must not reach the original
  LClone.OtherRequiredActions[0] := 'CHANGED';
  LClone.RequiredActions[0] := raUpdatePassword;
  LClone.AllAttributes[0].Values[0] := '999';
  CheckEquals('clone: other required actions not shared', 'VERIFY_PROFILE', LUser.OtherRequiredActions[0]);
  Check('clone: required actions not shared', LUser.RequiredActions[0] = raVerifyEmail);
  CheckEquals('clone: attribute values not shared', '123', LUser.Attributes['phone'][0]);
end;

// Username and email: the helper of the admin API user and the validator apply the same rules
procedure TestUserValidation;
const
  CUsernames: array[0..7] of string = ('', 'ab', 'abc', 'MARIO_R-1', 'mario.rossi+test@example.com',
    'not valid!', 'mario#rossi', #$E0'bc');
  CEmails: array[0..5] of string = ('', 'm@example.com', 'a@b', 'no-at', 'a@b@c', 'mario rossi@example.com');

  function AdminUser(const AUsername, AEmail: string): IAMClient4D.UserManagement.Core.TIAM4DUser;
  begin
    Result := IAMClient4D.UserManagement.Core.TIAM4DUser.Create(AUsername, AEmail, '', '');
  end;

  // The message of IsValid* is the one Validate* raises ('' and no exception when valid)
  procedure CheckSameAsValidate(const AName, AValue: string; AEmail: Boolean);
  var
    LValid: Boolean;
    LMessage, LRaisedMessage: string;
    LRaised: TClass;
  begin
    if AEmail then
    begin
      LValid := TIAM4DUserManagementValidator.IsValidEmail(AValue, LMessage);
      LRaised := Raised(procedure begin TIAM4DUserManagementValidator.ValidateEmail(AValue) end, LRaisedMessage);
      Check(AName + ': bool overload agrees', LValid = TIAM4DUserManagementValidator.IsValidEmail(AValue));
    end
    else
    begin
      LValid := TIAM4DUserManagementValidator.IsValidUsername(AValue, LMessage);
      LRaised := Raised(procedure begin TIAM4DUserManagementValidator.ValidateUsername(AValue) end, LRaisedMessage);
      Check(AName + ': bool overload agrees', LValid = TIAM4DUserManagementValidator.IsValidUsername(AValue));
    end;
    if LValid then
      Check(AName + ': valid, no message, Validate does not raise', (LMessage = '') and (LRaised = nil),
        LMessage + ' / ' + LRaisedMessage)
    else
    begin
      Check(AName + ': Validate raises EIAM4DInvalidUserDataException',
        LRaised = EIAM4DInvalidUserDataException, LRaisedMessage);
      // EIAM4DInvalidUserDataException puts its prefix before the message
      CheckEquals(AName + ': same message as Validate', LRaisedMessage, 'Invalid user data: ' + LMessage);
    end;
  end;

var
  LValue, LMessage: string;
begin
  // Username: length 3-255, letters, numbers, '.', '_', '-', '@', '+'
  Check('username "": not valid', not AdminUser('', '').HasValidUsername);
  Check('username of 2 characters: not valid', not AdminUser('ab', '').HasValidUsername);
  Check('username of 3 characters: valid', AdminUser('abc', '').HasValidUsername);
  Check('username of 255 characters: valid', AdminUser(StringOfChar('a', 255), '').HasValidUsername);
  Check('username of 256 characters: not valid', not AdminUser(StringOfChar('a', 256), '').HasValidUsername);
  Check('username with capitals, "_" and "-": valid', AdminUser('MARIO_R-1', '').HasValidUsername);
  Check('username with "@" and "+": valid', AdminUser('mario.rossi+test@example.com', '').HasValidUsername);
  Check('username with a space: not valid', not AdminUser('not valid!', '').HasValidUsername);
  Check('username with "#": not valid', not AdminUser('mario#rossi', '').HasValidUsername);
  Check('username with an accented letter: not valid', not AdminUser(#$E0'bc', '').HasValidUsername);

  // Email: optional on the user, at most 320 characters
  Check('email "": valid on the user (optional)', AdminUser('abc', '').HasValidEmail);
  Check('email "" for the validator: not valid', not TIAM4DUserManagementValidator.IsValidEmail(''));
  Check('email m@example.com: valid', AdminUser('abc', 'm@example.com').HasValidEmail);
  Check('email with capitals: valid', AdminUser('abc', 'Mario.Rossi@Example.COM').HasValidEmail);
  Check('email without "@": not valid', not AdminUser('abc', 'no-at').HasValidEmail);
  Check('email with two "@": not valid', not AdminUser('abc', 'a@b@c').HasValidEmail);
  Check('email with a space: not valid', not AdminUser('abc', 'mario rossi@example.com').HasValidEmail);
  LValue := StringOfChar('a', 320 - Length('@example.com')) + '@example.com';
  Check('email of 320 characters: valid', AdminUser('abc', LValue).HasValidEmail);
  Check('email of 321 characters: not valid', not AdminUser('abc', 'a' + LValue).HasValidEmail);

  // IsValid: the messages of the validator
  Check('IsValid: valid user without email', AdminUser('mario', '').IsValid(LMessage) and (LMessage = ''), LMessage);
  Check('IsValid: valid user with email', AdminUser('mario', 'm@example.com').IsValid(LMessage) and (LMessage = ''),
    LMessage);
  Check('IsValid: empty username', not AdminUser('', 'm@example.com').IsValid(LMessage));
  CheckEquals('IsValid: empty username message', 'Username cannot be empty', LMessage);
  Check('IsValid: short username', not AdminUser('ab', '').IsValid(LMessage));
  CheckEquals('IsValid: short username message', 'Username must be at least 3 characters long', LMessage);
  Check('IsValid: username with "!"', not AdminUser('not valid!', '').IsValid(LMessage));
  Check('IsValid: username message lists "@" and "+"', LMessage.Contains('"@" and "+"'), LMessage);
  Check('IsValid: username checked first', not AdminUser('ab', 'no-at').IsValid(LMessage) and
    LMessage.StartsWith('Username'), LMessage);
  Check('IsValid: bad email', not AdminUser('mario', 'no-at').IsValid(LMessage));
  CheckEquals('IsValid: bad email message', 'Email format is invalid: no-at', LMessage);
  Check('IsValid without message: bad email', not AdminUser('mario', 'no-at').IsValid);

  // IsValid* and Validate* give the same answer and the same message
  for LValue in CUsernames do
    CheckSameAsValidate('username "' + LValue + '"', LValue, False);
  CheckSameAsValidate('username of 256 characters', StringOfChar('a', 256), False);
  for LValue in CEmails do
    CheckSameAsValidate('email "' + LValue + '"', LValue, True);
  CheckSameAsValidate('email of 321 characters', StringOfChar('a', 309) + '@example.com', True);
end;

procedure RunTest(const AName: string; const ATest: TProc);
begin
  Writeln(AName);
  try
    ATest();
  except
    on E: Exception do
      Check('unexpected ' + E.ClassName + ': ' + E.Message, False);
  end;
end;

begin
  ReportMemoryLeaksOnShutdown := True;
  RunTest('TIAM4DOptional', TestOptional);
  RunTest('TIAM4DClaimRef', TestClaimRef);
  RunTest('Default claim map', TestDefaultMap);
  RunTest('Standard claims of OIDC Core 5.1', TestStandardClaims);
  RunTest('Custom attributes', TestCustomAttributes);
  RunTest('Fiscal code as a custom attribute', TestFiscalCode);
  RunTest('Claim map: other names, nested, disabled, roles', TestClaimMapCases);
  RunTest('Load mode: token or UserInfo', TestLoadModeRule);
  RunTest('UserInfo merged over the token', TestMergeClaims);
  RunTest('Issuer and sub required', TestIdentityRequired);
  RunTest('UserInfo errors', TestUserInfoErrors);
  RunTest('Claim readers (every unit)', TestClaimReaders);
  RunTest('TIAM4DUserInfo record', TestUserInfoRecord);
  RunTest('TIAM4DIDTokenClaims', TestIDTokenClaims);
  RunTest('User representation of the admin API', TestUserRepresentation);
  RunTest('Clone of the admin API user', TestUserClone);
  RunTest('Username and email of the admin API user', TestUserValidation);
  Writeln;
  Writeln(Format('Passed: %d  Failed: %d', [GPassed, GFailed]));
  ExitCode := GFailed;
end.
