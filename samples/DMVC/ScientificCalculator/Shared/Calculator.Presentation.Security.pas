unit Calculator.Presentation.Security;

{ Presentation layer, shared by both servers: the roles of the API and the
  bridge from the user of IAMClient4D (Context.IAMUser) to the application layer. }

interface

uses
  MVCFramework,
  Calculator.Application.Caller;

const
  // Client roles of the "api-server" client in Keycloak
  ROLE_CALCULATOR_USER = 'calculator-user';
  ROLE_CALCULATOR_ADVANCED = 'calculator-advanced';

type
  /// <summary>The user of the caller (GET /api/me).</summary>
  TUserProfile = class
  private
    FSubject: string;
    FUserName: string;
    FName: string;
    FEmail: string;
    FClientId: string;
    FRoles: TArray<string>;
    FExpiresAt: string;
    FCanUseCalculator: Boolean;
    FCanUseAdvanced: Boolean;
  public
    property Subject: string read FSubject write FSubject;
    property UserName: string read FUserName write FUserName;
    property Name: string read FName write FName;
    property Email: string read FEmail write FEmail;
    /// <summary>Client that obtained the token (azp).</summary>
    property ClientId: string read FClientId write FClientId;
    /// <summary>Roles seen by the API: token roles, realm roles, roles of the audience client.</summary>
    property Roles: TArray<string> read FRoles write FRoles;
    /// <summary>ISO 8601 in UTC.</summary>
    property ExpiresAt: string read FExpiresAt write FExpiresAt;
    property CanUseCalculator: Boolean read FCanUseCalculator write FCanUseCalculator;
    property CanUseAdvanced: Boolean read FCanUseAdvanced write FCanUseAdvanced;
  end;

/// <summary>
/// The authenticated caller. Raises 401 (with a WWW-Authenticate challenge)
/// when the request carries no valid token, 403 when its user cannot be read
/// (a token of no person, e.g. client credentials), 503 when UserInfo fails.
/// </summary>
function CallerOf(const AContext: TWebContext): TCaller;

/// <summary>CallerOf, after checking that the caller has ARole (403 otherwise).</summary>
function CallerWithRole(const AContext: TWebContext; const ARole: string): TCaller;

/// <summary>The profile of the authenticated caller; the caller owns it.</summary>
function UserProfileOf(const AContext: TWebContext): TUserProfile;

implementation

uses
  System.SysUtils,
  System.DateUtils,
  IAMClient4D.User,
  IAMClient4D.DMVC.Helpers;

function CallerOf(const AContext: TWebContext): TCaller;
var
  LUser: IIAM4DUser;
begin
  AContext.RequireAuthentication;
  // The user of the library: access token or UserInfo, as the configuration says
  LUser := AContext.IAMUser;
  Result := TCaller.Create(LUser.Sub, LUser.Username.ValueOrDefault);
end;

function CallerWithRole(const AContext: TWebContext; const ARole: string): TCaller;
begin
  AContext.RequireAnyRole([ARole]);
  Result := CallerOf(AContext);
end;

function UserProfileOf(const AContext: TWebContext): TUserProfile;
var
  LUser: IIAM4DUser;
begin
  AContext.RequireAuthentication;
  // Access token or UserInfo, as the configuration says (401/403/503 when it cannot be read)
  LUser := AContext.IAMUser;
  Result := TUserProfile.Create;
  Result.Subject := LUser.Sub;
  Result.UserName := LUser.Username.ValueOrDefault;
  Result.Name := LUser.FullName.ValueOrDefault;
  Result.Email := LUser.Email.ValueOrDefault;
  Result.Roles := LUser.Roles;
  Result.CanUseCalculator := LUser.HasRole(ROLE_CALCULATOR_USER);
  Result.CanUseAdvanced := LUser.HasRole(ROLE_CALCULATOR_ADVANCED);
  // Data of the token, not of the person
  Result.ClientId := AContext.JWT.AuthorizedParty;
  Result.ExpiresAt := DateToISO8601(AContext.JWT.ExpirationTime, True);
end;

end.
