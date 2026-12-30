%% Feel free to use, reuse and abuse the code in this file.

-module(cookie_set_h).

-export([init/2]).

init(Req0, State) ->
	SetCookieList = set_cookie_list(Req0),
	Req = set_raw_cookies(SetCookieList, Req0),
	{ok, cowboy_req:reply(204, Req), State}.

%% cowboy_req:set_resp_header/3 rejects set-cookie. The lines stay
%% in order, including two cookies with the same name.
set_raw_cookies(Cookies, Req) ->
	Headers = maps:get(resp_headers, Req, #{}),
	Req#{resp_headers => Headers#{<<"set-cookie">> => Cookies}}.

-define(HOST, "web-platform.test").

set_cookie_list(#{qs := <<"domain_with_and_without_leading_period">>}) ->
	[
		<<"a=b; Path=/; Domain=." ?HOST>>,
		<<"a=c; Path=/; Domain=" ?HOST>>
	];
set_cookie_list(#{qs := <<"domain_with_leading_period">>}) ->
	[<<"a=b; Path=/; Domain=." ?HOST>>];
set_cookie_list(#{qs := <<"domain_matches_host">>}) ->
	[<<"a=b; Path=/; Domain=" ?HOST>>];
set_cookie_list(#{qs := <<"domain_missing">>}) ->
	[<<"a=b; Path=/;">>];
set_cookie_list(#{qs := <<"path_default">>}) ->
	[<<"cookie-path-default=1">>];
set_cookie_list(#{qs := <<"path_default_expire">>}) ->
	[<<"cookie-path-default=1; Max-Age=0">>];
set_cookie_list(#{qs := <<"path=",Path/bits>>}) ->
	[[<<"a=b; Path=">>, Path]];
set_cookie_list(Req=#{qs := <<"prefix">>}) ->
	[cowboy_req:header(<<"please-set-cookie">>, Req)];
set_cookie_list(#{qs := <<"secure_http">>}) ->
	[<<"secure_from_nonsecure_http=1; Secure; Path=/">>];
set_cookie_list(#{qs := <<"secure_https">>}) ->
	[<<"secure_from_secure_http=1; Secure; Path=/">>];
set_cookie_list(Req=#{qs := <<"ttb=",_/bits>>}) ->
	#{ttb := SetCookies} = cowboy_req:match_qs([ttb], Req),
	case binary_to_term(SetCookies) of
		List when is_list(List) -> List;
		Bin -> [Bin]
	end.
