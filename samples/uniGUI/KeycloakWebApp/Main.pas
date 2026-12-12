unit Main;

interface

uses
  Windows,
  Messages,
  SysUtils,
  Variants,
  Classes,
  Graphics,
  Controls,
  Forms,
  uniGUITypes,
  uniGUIAbstractClasses,
  uniGUIClasses,
  uniGUIRegClasses,
  uniGUIForm,
  uniButton,
  uniGUIBaseClasses,
  uniPanel,
  uniMemo,
  uniLabel,
  uniStatusBar,
  uniSweetAlert,
  Vcl.Imaging.pngimage,
  uniImage,
  uniEdit;

type
  TMainForm = class(TUniForm)
    UniContainerPanel1: TUniContainerPanel;
    UniContainerPanel2: TUniContainerPanel;
    AccessTokeniButton: TUniButton;
    ValidateTokenButton: TUniButton;
    UserInfoButton: TUniButton;
    UniStatusBar1: TUniStatusBar;
    LogoutButton: TUniButton;
    UniSweetAlert: TUniSweetAlert;
    UniImage1: TUniImage;
    UniMemo1: TUniMemo;
    UniContainerPanel3: TUniContainerPanel;
    ExpectedAUDEdit: TUniEdit;
    procedure UniFormCreate(Sender: TObject);
    procedure AccessTokeniButtonClick(Sender: TObject);
    procedure ValidateTokenButtonClick(Sender: TObject);
    procedure UserInfoButtonClick(Sender: TObject);
    procedure LogoutButtonClick(Sender: TObject);
    procedure UniFormActivate(Sender: TObject);
    procedure UniFormShow(Sender: TObject);
  private
    { Private declarations }
  public
    { Public declarations }
  end;

function MainForm: TMainForm;

implementation

{$R *.dfm}

uses
  System.JSON,
  IAMClient4D.User,
  uniGUIVars,
  MainModule,
  uniGUIApplication,
  IAMClient4D.Security.Core,
  IAMClient4D.Security.JWT,
  IAMClient4D.Common.Security,
  IAMClient4D.Core;

function MainForm: TMainForm;
begin
  Result := TMainForm(UniMainModule.GetFormInstance(TMainForm));
end;

procedure TMainForm.UniFormCreate(Sender: TObject);
begin
  AccessTokeniButton.JSInterface.JSCall('addCls', ['mybtn-primary']);
  ValidateTokenButton.JSInterface.JSCall('addCls', ['mybtn-warning']);
  UserInfoButton.JSInterface.JSCall('addCls', ['mybtn-success']);
  LogoutButton.JSInterface.JSCall('addCls', ['mybtn-danger']);
  UniStatusBar1.Height := 30;
  UniStatusBar1.JSInterface.JSCall('addCls', ['mystatus']);
end;

procedure TMainForm.AccessTokeniButtonClick(Sender: TObject);
begin
  UniMemo1.Lines.Clear;
  UniMemo1.Lines.Add(UniMainModule.IAMClient.GetAccessToken);
end;

procedure TMainForm.ValidateTokenButtonClick(Sender: TObject);
var
  LJWTValidator: IIAM4DJWTValidator;
  LClaims: TJSONObject;
  LExpectedAud, LToken: string;
begin
  LToken := UniMainModule.IAMClient.GetAccessToken;
  UniMemo1.Lines.Clear;
  UniMemo1.Lines.Add(LToken);
  LExpectedAud := Trim(ExpectedAUDEdit.Text);
  // Strict, as the client of MainModule: a self-signed Keycloak certificate is refused
  LJWTValidator := TIAM4DJWTValidator.Create(UniMainModule.IAMClient.Issuer, LExpectedAud, svmStrict);
  try
    if LExpectedAud.IsEmpty then
      (LJWTValidator as IIAM4DJWTValidatorConfigurable).AudienceValidationEnabled := False;

    // The token itself: the memo text ends with a line break
    if LJWTValidator.ValidateToken(LToken, LClaims) then
    begin
      try
        UniMemo1.Lines.Clear;
        UniMemo1.Lines.Add(LClaims.Format(4));
      finally
        LClaims.Free;
      end;
    end;
  except on E: Exception do
    begin
      with UniSweetAlert do
      begin
        Title := 'JWT Validation error';
        Text := E.Message;
        AlertType := TAlertType.atError;

        ShowConfirmButton := True;
        ConfirmButtonText := 'Ok';
        ConfirmButtonColor := $0003131;
        ShowCancelButton := False;

        AllowOutsideClick := False;
        AllowEscapeKey := False;
        Show;
      end;
    end;
  end;
end;

procedure TMainForm.UserInfoButtonClick(Sender: TObject);
var
  LUser: IIAM4DUser;
  LName: string;
begin
  UniMemo1.Lines.Clear;
  // Loaded by the login of this session: no network
  LUser := UniMainModule.IAMClient.GetUser;
  if not Assigned(LUser) then
    Exit;
  UniMemo1.Lines.Add('=== User ===');
  UniMemo1.Lines.Add('Sub: ' + LUser.Sub);
  UniMemo1.Lines.Add('Username: ' + LUser.Username.ValueOrDefault);
  UniMemo1.Lines.Add('Name: ' + LUser.FullName.ValueOrDefault);
  UniMemo1.Lines.Add('Email: ' + LUser.Email.ValueOrDefault);
  if LUser.EmailVerified.HasValue then
    UniMemo1.Lines.Add('Email Verified: ' + BoolToStr(LUser.EmailVerified.Value, True));
  // Custom claims mapped in Keycloak (e.g. fiscal_code)
  for LName in LUser.AttributeNames do
    UniMemo1.Lines.Add(LName + ': ' + LUser.Attributes[LName]);
end;

procedure TMainForm.LogoutButtonClick(Sender: TObject);
begin
  UniMemo1.Lines.Clear;

  UniMainModule.IAMClient.Logout;
  UniSession.TerminateAfterSecs(0);
  TUniGUIApplication(UniApplication).Terminate;
end;

procedure TMainForm.UniFormActivate(Sender: TObject);
begin
  UniSession.AddJS(Format('history.replaceState({}, "", "%s");', ['/']));
end;

procedure TMainForm.UniFormShow(Sender: TObject);
var
  LUser: IIAM4DUser;
begin
  UniMemo1.Lines.Clear;
  if Assigned(UniMainModule.IAMClient) then
  begin
    UniMemo1.Lines.Add(UniMainModule.IAMClient.GetAccessToken);
    LUser := UniMainModule.IAMClient.GetUser;
    if Assigned(LUser) then
      UniStatusBar1.Panels.Items[0].Text := Format('Welcome %s', [LUser.Username.ValueOrDefault(LUser.Sub)]);
  end;
end;

initialization
  RegisterAppFormClass(TMainForm);

end.

