(*
  DelphiSBOM — CycloneDX 1.6 SBOM Generator for Delphi Applications
  Copyright (c) 2026 Ian
  MIT Licence — see LICENCE file

  TestOnlineCheckLogon.pas — The online check's HTTP client never answers a Windows logon challenge
  (NTLM or Negotiate) with the user's credentials, against a local server on 127.0.0.2 (no network)
*)
unit TestOnlineCheckLogon;

interface

uses
  DUnitX.TestFramework;

type
  /// <summary>
  ///   The HTTP fetch DefaultHttpGet returns, against a local server answering 401 NTLM or Negotiate.
  /// </summary>
  [TestFixture]
  TOnlineCheckLogonTests = class
  public
    /// <summary>
    ///   Proves a host that is not local (127.0.0.2), answering a GitHub API request with a 401 NTLM
    ///   or Negotiate challenge, receives no Authorization header: the user's Windows logon is never
    ///   sent.  With the RTL's default (UseDefaultCredentials True) WinHTTP's automatic logon policy
    ///   is LOW, and any host that asks gets it.
    /// </summary>
    /// <param name="AChallenge">The WWW-Authenticate scheme the server asks for.</param>
    [Test]
    [NamedTestCase( 'NTLM', 'NTLM' )]
    [NamedTestCase( 'Negotiate', 'Negotiate' )]
    procedure NoAutomaticWindowsLogonToAnotherHost( const AChallenge: string );
  end;

implementation

uses
  Winapi.Winsock2,
  System.SysUtils, System.Classes, System.SyncObjs,
  uOnlineCheck;

type
  /// <summary>
  ///   A one-thread HTTP/1.1 server on a loopback address: a request without an Authorization header
  ///   gets a 401 carrying Challenge as its WWW-Authenticate, any other a 200.  Every request's header
  ///   block is recorded.
  /// </summary>
  TChallengeServer = class( TThread )
  private
    /// <summary>The listening socket.</summary>
    FListen: TSocket;
    /// <summary>The port the system chose.</summary>
    FPort: Word;
    /// <summary>The WWW-Authenticate value sent with each 401.</summary>
    FChallenge: string;
    /// <summary>The header blocks received.</summary>
    FRequests: TStringList;
    /// <summary>Guards FRequests.</summary>
    FLock: TCriticalSection;
  protected
    /// <summary>Accepts and answers connections until the listening socket is closed.</summary>
    procedure Execute; override;
  public
    /// <summary>Opens the listening socket on AAddress; the thread starts once construction succeeds.</summary>
    /// <param name="AAddress">The IPv4 loopback address to listen on, dotted.</param>
    /// <param name="AChallenge">The WWW-Authenticate value for each 401.</param>
    /// <exception cref="EOSError">The socket could not be opened or bound.</exception>
    constructor Create( const AAddress: AnsiString; const AChallenge: string );
    /// <summary>Closes the socket and waits for the thread.</summary>
    destructor Destroy; override;
    /// <summary>Starts the thread once construction has succeeded.</summary>
    procedure AfterConstruction; override;
    /// <summary>The header blocks received so far, joined.</summary>
    /// <returns>Every request's header block, one after another.</returns>
    function Requests: string;
    /// <summary>The number of requests received.</summary>
    /// <returns>The count.</returns>
    function RequestCount: Integer;
    /// <summary>The port the server listens on.</summary>
    property Port: Word read FPort;
  end;

constructor TChallengeServer.Create( const AAddress: AnsiString; const AChallenge: string );
var
  Data: TWSAData;
  Addr: TSockAddrIn;
  Len: Integer;
begin

  inherited Create( True );
  FChallenge        := AChallenge;
  FRequests         := TStringList.Create;
  FLock             := TCriticalSection.Create;
  FListen           := INVALID_SOCKET;

  if WSAStartup( $0202, Data ) <> 0 then
    RaiseLastOSError;

  FListen           := socket( AF_INET, SOCK_STREAM, IPPROTO_TCP );

  if FListen = INVALID_SOCKET then
    RaiseLastOSError;

  Addr              := Default( TSockAddrIn );
  Addr.sin_family   := AF_INET;
  Addr.sin_addr.S_addr := inet_addr( PAnsiChar( AAddress ) );

  if ( bind( FListen, PSockAddr( @Addr )^, SizeOf( Addr ) ) <> 0 ) or ( listen( FListen, 4 ) <> 0 ) then
    RaiseLastOSError;

  Len               := SizeOf( Addr );
  getsockname( FListen, PSockAddr( @Addr )^, Len );
  FPort             := ntohs( Addr.sin_port );

end;

procedure TChallengeServer.AfterConstruction;
begin

  inherited AfterConstruction;
  Start;

end;

destructor TChallengeServer.Destroy;
begin

  if FListen <> INVALID_SOCKET then
    closesocket( FListen );

  inherited Destroy;
  FLock.Free;
  FRequests.Free;
  WSACleanup;

end;

function TChallengeServer.Requests: string;
begin

  FLock.Enter;
  try
    Result          := FRequests.Text;
  finally
    FLock.Leave;
  end;

end;

function TChallengeServer.RequestCount: Integer;
begin

  FLock.Enter;
  try
    Result          := FRequests.Count;
  finally
    FLock.Leave;
  end;

end;

procedure TChallengeServer.Execute;
var
  Buffer: array[ 0..4095 ] of AnsiChar;
begin

  while not Terminated do
  begin
    var Client      := accept( FListen, nil, nil );

    if Client = INVALID_SOCKET then
      Exit;

    try
      // A connection the client opens and never uses must not hold recv (and so Destroy) for ever.
      var TimeoutMs: Cardinal := 5000;
      setsockopt( Client, SOL_SOCKET, SO_RCVTIMEO, PAnsiChar( @TimeoutMs ), SizeOf( TimeoutMs ) );

      var Text: AnsiString := '';

      while Pos( AnsiString( #13#10#13#10 ), Text ) = 0 do
      begin
        var Got     := recv( Client, Buffer, SizeOf( Buffer ), 0 );

        if Got <= 0 then
          Break;

        var Old     := Length( Text );
        SetLength( Text, Old + Got );
        Move( Buffer, Text[ Old + 1 ], Got );
      end;

      var Head      := string( Text );

      FLock.Enter;
      try
        FRequests.Add( Head );
      finally
        FLock.Leave;
      end;

      var Reply: AnsiString;

      if not LowerCase( Head ).Contains( #10'authorization:' ) then
        Reply       := AnsiString( 'HTTP/1.1 401 Unauthorized'#13#10'WWW-Authenticate: ' + FChallenge +
          #13#10'Content-Length: 0'#13#10'Connection: close'#13#10#13#10 )
      else
        Reply       := 'HTTP/1.1 200 OK'#13#10'Content-Length: 2'#13#10'Connection: close'#13#10#13#10'[]';

      send( Client, PAnsiChar( Reply )^, Length( Reply ), 0 );
    finally
      closesocket( Client );
    end;
  end;

end;

procedure TOnlineCheckLogonTests.NoAutomaticWindowsLogonToAnotherHost( const AChallenge: string );
begin

  var Server        := TChallengeServer.Create( '127.0.0.2', AChallenge );
  try
    var Status      := 0;
    DefaultHttpGet( '' )( Format( 'http://127.0.0.2:%d/repos/acme/widgets', [ Server.Port ] ), Status );

    Assert.IsTrue( Server.RequestCount > 0, 'The server was not reached' );
    Assert.DoesNotContain( LowerCase( Server.Requests ), #10'authorization:',
      AChallenge + ': Windows logon credentials were sent to a host that is not local' );
    Assert.AreEqual( 401, Status, AChallenge + ': the challenge is the answer' );
  finally
    Server.Free;
  end;

end;

end.
