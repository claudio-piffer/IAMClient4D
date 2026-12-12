{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.Server.Callback.Core.pas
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

unit IAMClient4D.Server.Callback.Core;

interface

uses
  System.SysUtils,
  IAMClient4D.Exceptions;

type
  /// <summary>
  /// Callback response type enumeration.
  /// </summary>
  TIAM4DCallbackResponseType = (crtCheckResponseIAM, crtOther);

  /// <summary>
  /// Texts of the pages of the local callback server that a configuration sets
  /// (TIAM4DClientConfig.WithCallbackPages): the page of an accepted callback and the error page.
  /// </summary>
  /// <remarks>
  /// Plain text, HTML-escaped in the page. An empty value keeps the default text.
  /// Title: the title of the page and its heading. ErrorMessage: shown above the error the page
  /// reports (error and error_description of the authorization server, or why the callback was refused).
  /// </remarks>
  TIAM4DCallbackPages = record
    SuccessTitle: string;
    SuccessMessage: string;
    ErrorTitle: string;
    ErrorMessage: string;
    class function Create(const ASuccessTitle, ASuccessMessage: string; const AErrorTitle: string = '';
      const AErrorMessage: string = ''): TIAM4DCallbackPages; static;
  end;

  /// <summary>
  /// Customizable text content for OAuth2 callback HTML pages.
  /// </summary>
  /// <remarks>
  /// HTML: the values are written into the pages as they are. Values of the request are escaped by
  /// the server; WithPages escapes the texts it sets. TIAM4DIndyHttpCallbackServer sends the pages
  /// with a Content-Security-Policy: no scripts, nothing loaded (images, style sheets, fonts),
  /// inline styles only.
  /// </remarks>
  TIAM4DCallbackPageTexts = record
    PageTitleIamCallback: string;
    PageTitleAuthError: string;
    PageTitleError: string;
    PageTitleAuthEndpoint: string;
    PageTitleAppListening: string;
    PageTitleNotFound: string;

    // Page of an accepted callback, sent before the code exchange: no outcome in its text
    AuthSuccessHeading: string;
    AuthSuccessBody: string;

    AuthErrorHeading: string;
    AuthErrorBodyPrefix: string;
    CallbackHandlerNotSet: string;

    NotIamCallbackHeading: string;
    NotIamCallbackBody: string;
    AppListeningHeading: string;
    AppListeningBody: string;
    NotFoundBody: string;

    /// <summary>
    /// Creates default English text content for callback pages.
    /// </summary>
    class function CreateDefault: TIAM4DCallbackPageTexts; static;
    /// <summary>
    /// Copy with the non-empty texts of APages, HTML-escaped
    /// </summary>
    function WithPages(const APages: TIAM4DCallbackPages): TIAM4DCallbackPageTexts;
    /// <summary>
    /// AText with &amp; &lt; &gt; &quot; and &#39; escaped, for HTML content and attribute values
    /// </summary>
    class function EscapeHTML(const AText: string): string; static;
  end;

  /// <summary>
  /// HTTP callback server interface for OAuth2 redirect handling.
  /// </summary>
  /// <remarks>
  /// Runs local HTTP server to receive OAuth2 authorization callbacks.
  /// Usage: Call Start before authorization flow, Stop when done.
  /// Handler: Set callback handler to process authorization codes.
  /// HTML pages: Customizable success/error pages shown to user after redirect.
  /// Thread-safety: Implementation should handle concurrent requests.
  /// </remarks>
  IIAM4DHttpCallbackServer = interface
    ['{0399FD00-0C1E-45DD-B470-302827620453}']
    /// <summary>
    /// Starts HTTP server on configured port.
    /// </summary>
    procedure Start;
    /// <summary>
    /// Stops HTTP server and releases port.
    /// </summary>
    procedure Stop;
    /// <summary>
    /// Returns true if server is running.
    /// </summary>
    function IsRunning: Boolean;
    /// <summary>
    /// Sets callback handler invoked when OAuth2 redirect is received.
    /// </summary>
    procedure SetCallbackHandler(const Handler: TProc<TIAM4DCallbackResponseType, string>);
    /// <summary>
    /// Returns HTML base page with title, heading, and body.
    /// </summary>
    function GetHtmlBasePage(const ATitle, AHeading, ABody: string; const AHeadingStyle: string = ''): string;
    /// <summary>
    /// Returns HTML page shown when the callback is accepted (the code is not exchanged yet).
    /// </summary>
    function GetHtmlAuthSuccessPage: string;
    /// <summary>
    /// Returns HTML page shown on authorization error.
    /// </summary>
    function GetHtmlAuthErrorPage(const AErrorMessage: string): string;
    /// <summary>
    /// Returns HTML page shown when callback handler not configured.
    /// </summary>
    function GetHtmlCallbackHandlerNotSet: string;
    /// <summary>
    /// Returns HTML page shown for non-IAM callback requests.
    /// </summary>
    function GetHtmlNotIAMCallbackPage: string;
    /// <summary>
    /// Returns HTML page shown when server is listening.
    /// </summary>
    function GetHtmlAppListeningPage: string;
    /// <summary>
    /// Returns HTML page shown for 404 not found.
    /// </summary>
    function GetHtmlNotFoundPage: string;
    /// <summary>
    /// Returns current page text configuration.
    /// </summary>
    function GetPageTexts: TIAM4DCallbackPageTexts;
    /// <summary>
    /// Replaces the page texts; thread-safe, the next page uses them
    /// </summary>
    procedure SetPageTexts(const AValue: TIAM4DCallbackPageTexts);
    /// <summary>
    /// Returns the actual port the server is listening on.
    /// </summary>
    function GetListeningPort: Word;

    property PageTexts: TIAM4DCallbackPageTexts read GetPageTexts write SetPageTexts;
  end;

implementation

{ TIAM4DCallbackPages }

class function TIAM4DCallbackPages.Create(const ASuccessTitle, ASuccessMessage, AErrorTitle,
  AErrorMessage: string): TIAM4DCallbackPages;
begin
  Result.SuccessTitle := ASuccessTitle;
  Result.SuccessMessage := ASuccessMessage;
  Result.ErrorTitle := AErrorTitle;
  Result.ErrorMessage := AErrorMessage;
end;

{TCallbackPageTexts}

class function TIAM4DCallbackPageTexts.CreateDefault: TIAM4DCallbackPageTexts;
begin
  Result.PageTitleIamCallback := 'Return to the application';
  Result.PageTitleAuthError := 'Authentication Error';
  Result.PageTitleError := 'Error';
  Result.PageTitleAuthEndpoint := 'Authentication Endpoint';
  Result.PageTitleAppListening := 'Application Listening';
  Result.PageTitleNotFound := 'Page Not Found';

  // Shown before the code exchange: the outcome of the login is not known yet. Neutral: the
  // browser may be a tab the application still uses, so the page does not tell to close it
  Result.AuthSuccessHeading := 'Return to the application';
  Result.AuthSuccessBody := 'Go back to the application to continue.';

  Result.AuthErrorHeading := 'Authentication Error';
  Result.AuthErrorBodyPrefix := 'An issue occurred: ';
  Result.CallbackHandlerNotSet := 'Callback handler not set for IAM redirect.';

  Result.NotIamCallbackHeading := 'Authentication Endpoint';
  Result.NotIamCallbackBody := 'This URL is intended for IAM callbacks after an authentication flow. Please start the login process from the main application.';
  Result.AppListeningHeading := 'Your Application is Listening!';
  Result.AppListeningBody := 'Start the authentication flow.';
  Result.NotFoundBody := 'Page not found.';
end;

function TIAM4DCallbackPageTexts.WithPages(const APages: TIAM4DCallbackPages): TIAM4DCallbackPageTexts;
begin
  Result := Self;
  if APages.SuccessTitle <> '' then
  begin
    Result.PageTitleIamCallback := EscapeHTML(APages.SuccessTitle);
    Result.AuthSuccessHeading := Result.PageTitleIamCallback;
  end;
  if APages.SuccessMessage <> '' then
    Result.AuthSuccessBody := EscapeHTML(APages.SuccessMessage);
  if APages.ErrorTitle <> '' then
  begin
    Result.PageTitleAuthError := EscapeHTML(APages.ErrorTitle);
    Result.AuthErrorHeading := Result.PageTitleAuthError;
  end;
  // The details of the error follow the prefix: on a line of their own
  if APages.ErrorMessage <> '' then
    Result.AuthErrorBodyPrefix := EscapeHTML(APages.ErrorMessage) + '<br><br>';
end;

class function TIAM4DCallbackPageTexts.EscapeHTML(const AText: string): string;
var
  LBuilder: TStringBuilder;
  LChar: Char;
begin
  LBuilder := TStringBuilder.Create(Length(AText) * 2);
  try
    for LChar in AText do
      case LChar of
        '&': LBuilder.Append('&amp;');
        '<': LBuilder.Append('&lt;');
        '>': LBuilder.Append('&gt;');
        '"': LBuilder.Append('&quot;');
        '''': LBuilder.Append('&#39;');
      else
        LBuilder.Append(LChar);
      end;
    Result := LBuilder.ToString;
  finally
    LBuilder.Free;
  end;
end;

end.