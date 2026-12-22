%% Copyright (c) Loïc Hoguin <essen@ninenines.eu>
%%
%% Permission to use, copy, modify, and/or distribute this software for any
%% purpose with or without fee is hereby granted, provided that the above
%% copyright notice and this permission notice appear in all copies.
%%
%% THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
%% WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
%% MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
%% ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
%% WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
%% ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
%% OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

-module(gun_cookies).

-export([add_cookie_header/5]).
-export([cookie_sendable/1]).
-export([domain_match/2]).
-export([gc/1]).
-export([path_match/2]).
-export([query/2]).
-export([session_gc/1]).
-export([set_cookie/5]).
-export([set_cookie_header/7]).

-ifdef(TEST).
-export([wpt_http_state_test_files/1]). %% Also used in rfc6265bis_SUITE.
-endif.

-type store_state() :: any().

-type store() :: {module(), store_state()}.
-export_type([store/0]).

-type cookie() :: #{
	name := binary(),
	value := binary(),
	domain := binary(),
	path := binary(),
	creation_time := calendar:datetime(),
	last_access_time := calendar:datetime(),
	expiry_time := calendar:datetime() | infinity,
	persistent := boolean(),
	host_only := boolean(),
	secure_only := boolean(),
	http_only := boolean(),
	same_site := default | none | strict | lax
}.
-export_type([cookie/0]).

-callback init(any()) -> store().

-callback query(State, uri_string:uri_map())
	-> {ok, [gun_cookies:cookie()], State}
	when State::store_state().

-callback set_cookie_secure_match(store_state(), #{
	name := binary(),
%	secure_only := true,
	domain := binary(),
	path := binary()
}) -> match | nomatch.

-callback set_cookie_get_exact_match(State, #{
	name := binary(),
	domain := binary(),
	host_only := boolean(),
	path := binary()
}) -> {ok, cookie(), State} | error
	when State::store_state().

-callback store(State, cookie())
	-> {ok, State} | {error, any()}
	when State::store_state().

-callback gc(State)
	-> {ok, State}
	when State::store_state().

-callback session_gc(State)
	-> {ok, State}
	when State::store_state().

-spec add_cookie_header(binary(), iodata(), iodata(), Headers, Store)
	-> {Headers, Store} when Headers :: [{binary(), iodata()}], Store :: undefined | store().
add_cookie_header(_, _, _, Headers, Store=undefined) ->
	{Headers, Store};
add_cookie_header(Scheme, Authority, PathWithQs, Headers0, Store0) ->
	case request_target(Scheme, Authority, PathWithQs) of
		error ->
			{Headers0, Store0};
		{ok, URIMap} ->
			add_cookie_header(URIMap, Headers0, Store0)
	end.

add_cookie_header(URIMap, Headers0, Store0) ->
	{ok, Cookies0, Store} = query(Store0, URIMap),
	%% One pair cookie/1 refuses must not discard the rest of the header.
	%% The list store has already removed that cookie; another store may not.
	Cookies = lists:filtermap(fun cookie_pair/1, Cookies0),
	Headers = case Cookies of
		[] ->
			Headers0;
		_ ->
			%% We put cookies at the end of the headers list as it's the least important header.
			Headers0 ++ [{<<"cookie">>, lists:join(<<"; ">>, Cookies)}]
	end,
	{Headers, Store}.

%% cookie/1 rejects a semicolon, '=' in the name, and any control
%% other than tab. Those octets cannot go into a Cookie header.
cookie_pair(#{name := Name, value := Value}) when is_binary(Name), is_binary(Value) ->
	try cow_cookie:cookie([{Name, Value}]) of
		Pair -> {true, Pair}
	catch error:badarg ->
		false
	end;
cookie_pair(_) ->
	false.

%% A path that is not a valid URI must not take the connection down.
%% The caller simply sends or stores no cookies for that target.
request_target(Scheme, Authority, PathWithQs) ->
	try
		#{host := Host, path := Path} =
			uri_string:parse([Scheme, <<"://">>, Authority, PathWithQs]),
		URIMap = #{path := _, host := _} = uri_string:normalize(#{
			scheme => Scheme,
			host => iolist_to_binary(Host),
			path => iolist_to_binary(Path)
		}, [return_map]),
		{ok, URIMap}
	catch _:_ ->
		error
	end.

-spec cookie_sendable(map()) -> boolean().
cookie_sendable(Cookie) ->
	cookie_pair(Cookie) =/= false.

-spec domain_match(binary(), binary()) -> boolean().
domain_match(String, String) ->
	true;
domain_match(String, DomainString) ->
	SkipLen = byte_size(String) - byte_size(DomainString) - 1,
	case String of
		<<_:SkipLen/unit:8, $., DomainString/binary>> ->
			case inet:parse_strict_address(binary_to_list(String)) of
				{ok, _} ->
					false;
				{error, einval} ->
					true
			end;
		_ ->
			false
	end.

-spec gc(Store) -> {ok, Store} when Store::store().
gc({Mod, State0}) ->
	{ok, State} = Mod:gc(State0),
	{ok, {Mod, State}}.

-spec path_match(binary(), binary()) -> boolean().
path_match(Path, Path) ->
	true;
path_match(ReqPath, CookiePath) ->
	Len = byte_size(CookiePath),
	CookieLast = binary:last(CookiePath),
	case ReqPath of
		<<CookiePath:Len/binary, _/bits>> when CookieLast =:= $/ ->
			true;
		<<CookiePath:Len/binary, $/, _/bits>> ->
			true;
		_ ->
			false
	end.

-ifdef(TEST).
path_match_test_() ->
	Tests = [
		{<<"/">>, <<"/">>, true},
		{<<"/path/to/resource">>, <<"/path/to/resource">>, true},
		{<<"/path/">>, <<"/path/">>, true},
		{<<"/path/to/resource">>, <<"/path/">>, true},
		{<<"/path/to/resource">>, <<"/path">>, true},
		{<<"/path/to/resource">>, <<"/path/to/">>, true},
		{<<"/path/to/resource">>, <<"/path/to">>, true},
		{<<"/path/to/resource">>, <<"/pa">>, false},
		{<<"/path/to/resource">>, <<"/pat">>, false},
		{<<"/path/to/resource">>, <<"/path/to/r">>, false},
		{<<"/abc">>, <<"/def">>, false}
	],
	[{iolist_to_binary(io_lib:format("(~p,~p)", [PA, PB])),
		fun() -> Res = path_match(PA, PB) end}
	|| {PA, PB, Res} <- Tests].
-endif.

%% @todo The given URI must be normalized.
-spec query(Store, uri_string:uri_map())
	-> {ok, [cookie()], Store}
	when Store::store().
query({Mod, State0}, URI) ->
	{ok, Cookies0, State} = Mod:query(State0, URI),
	Cookies = lists:sort(fun
		(#{path := P, creation_time := CTA}, #{path := P, creation_time := CTB}) ->
			CTA =< CTB;
		(#{path := PA}, #{path := PB}) ->
			PA > PB
	end, Cookies0),
	{ok, Cookies, {Mod, State}}.

-spec session_gc(Store) -> {ok, Store} when Store::store().
session_gc({Mod, State0}) ->
	{ok, State} = Mod:session_gc(State0),
	{ok, {Mod, State}}.

%% @todo The given URI must be normalized.
-spec set_cookie(Store, uri_string:uri_map(), binary(), binary(), cow_cookie:cookie_attrs())
	-> {ok, Store} | {error, any()} when Store::store().
set_cookie(_, _, Name, Value, _) when byte_size(Name) + byte_size(Value) > 4096 ->
	{error, larger_than_4096_bytes};
set_cookie(Store, URI=#{host := Host}, Name, Value, Attrs) ->
	%% This is where we would add a feature to block cookies (like a blacklist).
	CurrentTime = erlang:universaltime(),
	Cookie0 = #{
		name => Name,
		value => Value,
		creation_time => CurrentTime,
		last_access_time => CurrentTime
	},
	Cookie = case Attrs of
		#{max_age := ExpiryTime} ->
			Cookie0#{
				persistent => true,
				expiry_time => ExpiryTime
			};
		#{expires := ExpiryTime} ->
			Cookie0#{
				persistent => true,
				expiry_time => ExpiryTime
			};
		_ ->
			Cookie0#{
				persistent => false,
				expiry_time => infinity
			}
	end,
	Domain0 = canonical_domain(maps:get(domain, Attrs, <<>>)),
	Domain = case is_public_suffix(Domain0) of
		false ->
			Domain0;
		true when Host =:= Domain0 ->
			<<>>;
		true ->
			{error, domain_is_public_suffix}
	end,
	case Domain of
		<<>> ->
			set_cookie(Store, URI, Attrs, Cookie#{
				host_only => true,
				domain => Host
			});
		Error = {error, _} ->
			Error;
		_ ->
			case domain_match(Host, Domain) of
				true ->
					set_cookie(Store, URI, Attrs, Cookie#{
						host_only => false,
						domain => Domain
					});
				false ->
					{error, domain_match_failed}
			end
	end.

set_cookie(Store, URI, Attrs, Cookie0) ->
	Cookie1 = case Attrs of
		#{path := Path} ->
			Cookie0#{path => Path};
		_ ->
			Cookie0#{path => default_path(URI)}
	end,
	SecureOnly = maps:get(secure, Attrs, false),
	case {SecureOnly, maps:get(scheme, URI)} of
		{true, <<"http">>} ->
			{error, secure_scheme_only};
		_ ->
			Cookie = Cookie1#{
				secure_only => SecureOnly,
				http_only => maps:get(http_only, Attrs, false)
			},
			%% This is where we would drop cookies from non-HTTP APIs.
			set_cookie1(Store, URI, Attrs, Cookie)
	end.

default_path(#{path := Path}) ->
	case binary:matches(Path, <<"/">>) of
		[] -> <<"/">>;
		Matches ->
			case lists:last(Matches) of
				{0, _} -> <<"/">>;
				{Pos, _} -> binary:part(Path, 0, Pos)
			end
	end;
default_path(_) ->
	<<"/">>.

set_cookie1(Store, URI=#{scheme := <<"http">>}, Attrs, Cookie=#{secure_only := false}) ->
	Match = maps:with([name, domain, path], Cookie),
	case set_cookie_secure_match(Store, Match) of
		match ->
			{error, secure_cookie_matches};
		nomatch ->
			set_cookie2(Store, URI, Attrs, Cookie)
	end;
set_cookie1(Store, URI, Attrs, Cookie) ->
	set_cookie2(Store, URI, Attrs, Cookie).

set_cookie_secure_match({Mod, State}, Match) ->
	Mod:set_cookie_secure_match(State, Match).

set_cookie2(Store, _URI, Attrs, Cookie0) ->
	Cookie = Cookie0#{same_site => maps:get(same_site, Attrs, default)},
	%% Gun has no document, so a request is same-site (RFC6265bis 5.2).
	%% SameSite=Strict, Lax and Default are therefore stored and sent.
	%% SameSite=None still requires the Secure attribute.
	case Cookie of
		#{same_site := none, secure_only := false} ->
			{error, samesite_none_requires_secure};
		_ ->
			set_cookie3(Store, Attrs, Cookie)
	end.

set_cookie3(Store, Attrs, Cookie=#{name := Name, value := Value,
		host_only := HostOnly, secure_only := SecureOnly}) ->
	Path = maps:get(path, Attrs, undefined),
	case known_prefix(Name) of
		secure when not SecureOnly ->
			{error, name_prefix_secure_requires_secure_only};
		host when not SecureOnly ->
			{error, name_prefix_host_requires_secure_only};
		host when not HostOnly ->
			{error, name_prefix_host_requires_host_only};
		host when Path =/= <<"/">> ->
			{error, name_prefix_host_requires_top_level_path};
		none when Name =:= <<>> ->
			case known_prefix(Value) of
				none ->
					set_cookie_store(Store, Cookie);
				_ ->
					{error, nameless_cookie_prefix}
			end;
		_ ->
			set_cookie_store(Store, Cookie)
	end.

%% Prefixes are matched case-insensitively. The rest is not.
known_prefix(<<"__", Chars:4/binary, "-", _/bits>>) ->
	case ascii_lower(Chars) of
		<<"host">> -> host;
		_ -> none
	end;
known_prefix(<<"__", Chars:6/binary, "-", _/bits>>) ->
	case ascii_lower(Chars) of
		<<"secure">> -> secure;
		_ -> none
	end;
known_prefix(_) ->
	none.

is_public_suffix(Domain) ->
	try gun_public_suffix:match(Domain)
	catch error:badarg -> false
	end.

canonical_domain(Domain) ->
	trim_trailing_dots(ascii_lower(Domain)).

trim_trailing_dots(<<>>) ->
	<<>>;
trim_trailing_dots(Domain) ->
	case binary:last(Domain) of
		$. -> trim_trailing_dots(binary:part(Domain, 0, byte_size(Domain) - 1));
		_ -> Domain
	end.

ascii_lower(Bin) ->
	<< <<(ascii_lower_byte(C))>> || <<C>> <= Bin >>.

ascii_lower_byte(C) when C >= $A, C =< $Z -> C + 32;
ascii_lower_byte(C) -> C.

set_cookie_store(Store0, Cookie) ->
	%% cookie/1 would reject this value. Do not replace the cookie
	%% already stored. An expiry in the past still deletes it.
	case cookie_sendable(Cookie) orelse cookie_expired(Cookie) of
		false ->
			{ok, Store0};
		true ->
			Match = maps:with([name, domain, host_only, path], Cookie),
			case set_cookie_get_exact_match(Store0, Match) of
				{ok, #{creation_time := CreationTime}, Store} ->
					%% This is where we would reject a new non-HTTP cookie
					%% if the OldCookie has http_only set to true.
					store(Store, Cookie#{creation_time => CreationTime});
				error ->
					store(Store0, Cookie)
			end
	end.

cookie_expired(#{expiry_time := infinity}) ->
	false;
cookie_expired(#{expiry_time := ExpiryTime}) ->
	erlang:universaltime() >= ExpiryTime.

set_cookie_get_exact_match({Mod, State0}, Match) ->
	case Mod:set_cookie_get_exact_match(State0, Match) of
		{ok, Cookie, State} ->
			{ok, Cookie, {Mod, State}};
		Error ->
			Error
	end.

store({Mod, State0}, Cookie) ->
	case Mod:store(State0, Cookie) of
		{ok, State} ->
			{ok, {Mod, State}};
		%% @todo Is this return value useful? Can't it just return {ok, State}?
		Error ->
			Error
	end.

-spec set_cookie_header(binary(), iodata(), iodata(), cow_http:status(),
	Headers, Store, #{cookie_ignore_informational := boolean()})
	-> {Headers, Store} when Headers :: [{binary(), iodata()}], Store :: undefined | store().
%% Don't set cookies when cookie store isn't configured.
set_cookie_header(_, _, _, _, _, Store=undefined, _) ->
	Store;
%% Ignore cookies set on informational responses when configured to do so.
%% This includes cookies set to Websocket upgrade responses!
set_cookie_header(_, _, _, Status, _, Store, #{cookie_ignore_informational := true})
		when Status >= 100, Status =< 199 ->
	Store;
set_cookie_header(Scheme, Authority, PathWithQs, _, Headers, Store0, _) ->
	case request_target(Scheme, Authority, PathWithQs) of
		error ->
			Store0;
		{ok, URIMap} ->
			set_cookie_header(URIMap, Headers, Store0)
	end.

set_cookie_header(URIMap, Headers, Store0) ->
	SetCookies = [SC || {<<"set-cookie">>, SC} <- Headers],
	lists:foldl(fun(SC, Store1) ->
		case cow_cookie:parse_set_cookie(SC) of
			{ok, N, V, A} ->
				case set_cookie(Store1, URIMap, N, V, A) of
					{ok, Store} -> Store;
					{error, _} -> Store1
				end;
			ignore ->
				Store1
		end
	end, Store0, SetCookies).

-ifdef(TEST).
gc_test() ->
	URIMap = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/path/to/resource">>},
	Store0 = gun_cookies_list:init(),
	%% Add a cookie that expires in 2 seconds. GC. Cookie can be retrieved.
	{ok, N0, V0, A0} = cow_cookie:parse_set_cookie(<<"a=b; Path=/; Max-Age=2">>),
	{ok, Store1} = set_cookie(Store0, URIMap, N0, V0, A0),
	{ok, Store2} = gc(Store1),
	{ok, [_], _} = query(Store2, URIMap),
	%% Wait 3 seconds. GC. Cookie was removed.
	timer:sleep(3000),
	{ok, Store} = gc(Store2),
	{ok, [], _} = query(Store, URIMap),
	ok.

gc_expiry_time_infinity_test() ->
	URIMap = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/path/to/resource">>},
	Store0 = gun_cookies_list:init(),
	%% Add a session cookie. GC. Cookie can be retrieved.
	{ok, N0, V0, A0} = cow_cookie:parse_set_cookie(<<"a=b; Path=/">>),
	{ok, Store1} = set_cookie(Store0, URIMap, N0, V0, A0),
	{ok, Store} = gc(Store1),
	{ok, [_], _} = query(Store, URIMap),
	ok.

session_gc_test() ->
	URIMap = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/path/to/resource">>},
	Store0 = gun_cookies_list:init(),
	%% Add a persistent and a session cookie. GC session cookies. Only persistent can be retrieved.
	{ok, N0, V0, A0} = cow_cookie:parse_set_cookie(<<"s=s; Path=/">>),
	{ok, Store1} = set_cookie(Store0, URIMap, N0, V0, A0),
	{ok, N1, V1, A1} = cow_cookie:parse_set_cookie(<<"p=p; Path=/; Max-Age=999">>),
	{ok, Store2} = set_cookie(Store1, URIMap, N1, V1, A1),
	{ok, Store} = session_gc(Store2),
	{ok, [#{name := <<"p">>}], _} = query(Store, URIMap),
	ok.

max_cookies_evicts_oldest_test() ->
	URI = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	Access = {{2024, 1, 1}, {0, 0, 0}},
	Store0 = gun_cookies_list:init(#{max_cookies => 3}),
	{ok, Store1} = set_cookie(Store0, URI, <<"a">>, <<"1">>, #{}),
	{ok, Store2} = set_cookie(Store1, URI, <<"b">>, <<"1">>, #{}),
	{ok, Store3} = set_cookie(Store2, URI, <<"c">>, <<"1">>, #{}),
	{gun_cookies_list, State3=#{cookies := Cookies3}} = Store3,
	Cookies4 = [case N of
		<<"a">> -> C#{last_access_time => Access, creation_time => {{2024, 1, 1}, {0, 0, 1}}};
		<<"b">> -> C#{last_access_time => Access, creation_time => {{2024, 1, 1}, {0, 0, 2}}};
		<<"c">> -> C#{last_access_time => Access, creation_time => {{2024, 1, 1}, {0, 0, 3}}}
	end || C=#{name := N} <- Cookies3],
	Store4 = {gun_cookies_list, State3#{cookies => Cookies4}},
	{ok, Store} = set_cookie(Store4, URI, <<"d">>, <<"1">>, #{}),
	{ok, Cookies, _} = query(Store, URI),
	[<<"b">>, <<"c">>, <<"d">>] = lists:sort([N || #{name := N} <- Cookies]),
	ok.

max_cookies_evicts_lru_test() ->
	URI = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	Store0 = gun_cookies_list:init(#{max_cookies => 3}),
	{ok, Store1} = set_cookie(Store0, URI, <<"a">>, <<"1">>, #{}),
	{ok, Store2} = set_cookie(Store1, URI, <<"b">>, <<"1">>, #{}),
	{ok, Store3} = set_cookie(Store2, URI, <<"c">>, <<"1">>, #{}),
	{gun_cookies_list, State3=#{cookies := Cookies3}} = Store3,
	Cookies4 = [case N of
		<<"a">> -> C#{last_access_time => {{2024, 1, 1}, {0, 0, 3}}};
		<<"b">> -> C#{last_access_time => {{2024, 1, 1}, {0, 0, 1}}};
		<<"c">> -> C#{last_access_time => {{2024, 1, 1}, {0, 0, 2}}}
	end || C=#{name := N} <- Cookies3],
	Store4 = {gun_cookies_list, State3#{cookies => Cookies4}},
	{ok, Store} = set_cookie(Store4, URI, <<"d">>, <<"1">>, #{}),
	{ok, Cookies, _} = query(Store, URI),
	[<<"a">>, <<"c">>, <<"d">>] = lists:sort([N || #{name := N} <- Cookies]),
	ok.

max_cookies_replace_does_not_evict_test() ->
	URI = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	Store0 = gun_cookies_list:init(#{max_cookies => 2}),
	{ok, Store1} = set_cookie(Store0, URI, <<"a">>, <<"1">>, #{}),
	{ok, Store2} = set_cookie(Store1, URI, <<"b">>, <<"1">>, #{}),
	{ok, Store} = set_cookie(Store2, URI, <<"a">>, <<"2">>, #{}),
	{ok, Cookies, _} = query(Store, URI),
	[{<<"a">>, <<"2">>}, {<<"b">>, <<"1">>}]
		= lists:sort([{N, V} || #{name := N, value := V} <- Cookies]),
	ok.

max_cookies_expired_evicted_first_test() ->
	URI = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	Now = erlang:universaltime(),
	Past = {{2020, 1, 1}, {0, 0, 0}},
	Older = {{2019, 1, 1}, {0, 0, 0}},
	Store0 = gun_cookies_list:init(#{max_cookies => 2}),
	{gun_cookies_list, State0} = Store0,
	Live = #{
		name => <<"live">>,
		value => <<"1">>,
		domain => <<"example.org">>,
		path => <<"/">>,
		creation_time => Older,
		last_access_time => Older,
		expiry_time => infinity,
		persistent => false,
		host_only => true,
		secure_only => false,
		http_only => false,
		same_site => default
	},
	Expired = #{
		name => <<"exp">>,
		value => <<"1">>,
		domain => <<"example.org">>,
		path => <<"/">>,
		creation_time => Now,
		last_access_time => Now,
		expiry_time => Past,
		persistent => true,
		host_only => true,
		secure_only => false,
		http_only => false,
		same_site => default
	},
	Store1 = {gun_cookies_list, State0#{cookies => [Expired, Live]}},
	{ok, Store} = set_cookie(Store1, URI, <<"new">>, <<"1">>, #{}),
	{ok, Cookies, _} = query(Store, URI),
	[<<"live">>, <<"new">>] = lists:sort([N || #{name := N} <- Cookies]),
	ok.

max_cookies_zero_test() ->
	URI = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	Store0 = gun_cookies_list:init(#{max_cookies => 0}),
	{ok, Store} = set_cookie(Store0, URI, <<"a">>, <<"1">>, #{}),
	{ok, [], _} = query(Store, URI),
	ok.

max_cookies_infinity_test() ->
	URI = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	Store0 = gun_cookies_list:init(#{
		max_cookies => infinity,
		max_cookies_per_domain => infinity
	}),
	Store = lists:foldl(fun(N, S0) ->
		{ok, S} = set_cookie(S0, URI, integer_to_binary(N), <<"v">>, #{}),
		S
	end, Store0, lists:seq(1, 60)),
	{ok, Cookies, _} = query(Store, URI),
	60 = length(Cookies),
	ok.

max_cookies_default_test() ->
	{gun_cookies_list, #{
		max_cookies := 50,
		max_cookies_per_domain := 20
	}} = gun_cookies_list:init(),
	URI = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	Store0 = gun_cookies_list:init(),
	Store = lists:foldl(fun(N, S0) ->
		{ok, S} = set_cookie(S0, URI, integer_to_binary(N), <<"v">>, #{}),
		S
	end, Store0, lists:seq(1, 21)),
	{ok, Cookies, _} = query(Store, URI),
	20 = length(Cookies),
	ok.

max_cookies_per_domain_test() ->
	URI = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	Store0 = gun_cookies_list:init(#{
		max_cookies => infinity,
		max_cookies_per_domain => 2
	}),
	{ok, Store1} = set_cookie(Store0, URI, <<"a">>, <<"1">>, #{}),
	{ok, Store2} = set_cookie(Store1, URI, <<"b">>, <<"1">>, #{}),
	{ok, Store} = set_cookie(Store2, URI, <<"c">>, <<"1">>, #{}),
	{ok, Cookies, _} = query(Store, URI),
	2 = length(Cookies),
	true = lists:keymember(<<"c">>, 1, [{N, V} || #{name := N, value := V} <- Cookies]),
	ok.

max_cookies_evicts_same_domain_first_test() ->
	URIA = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	URIB = #{scheme => <<"http">>, host => <<"example.net">>, path => <<"/">>},
	Store0 = gun_cookies_list:init(#{
		max_cookies => 2,
		max_cookies_per_domain => infinity
	}),
	{ok, Store1} = set_cookie(Store0, URIA, <<"a">>, <<"1">>, #{}),
	{ok, Store2} = set_cookie(Store1, URIB, <<"b">>, <<"1">>, #{}),
	{ok, Store} = set_cookie(Store2, URIA, <<"a2">>, <<"1">>, #{}),
	{ok, CookiesA, _} = query(Store, URIA),
	{ok, CookiesB, _} = query(Store, URIB),
	[<<"a2">>] = [N || #{name := N} <- CookiesA],
	[<<"b">>] = [N || #{name := N} <- CookiesB],
	ok.

max_cookies_other_domain_not_blocked_test() ->
	URIA = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	URIB = #{scheme => <<"http">>, host => <<"example.net">>, path => <<"/">>},
	Store0 = gun_cookies_list:init(),
	Store1 = lists:foldl(fun(N, S0) ->
		{ok, S} = set_cookie(S0, URIA, integer_to_binary(N), <<"v">>, #{}),
		S
	end, Store0, lists:seq(1, 20)),
	{ok, Store} = set_cookie(Store1, URIB, <<"b">>, <<"1">>, #{}),
	{ok, CookiesA, _} = query(Store, URIA),
	{ok, CookiesB, _} = query(Store, URIB),
	20 = length(CookiesA),
	[<<"b">>] = [N || #{name := N} <- CookiesB],
	ok.

max_cookies_per_registrable_domain_test() ->
	URIA = #{scheme => <<"http">>, host => <<"a.example.org">>, path => <<"/">>},
	URIB = #{scheme => <<"http">>, host => <<"b.example.org">>, path => <<"/">>},
	Store0 = gun_cookies_list:init(#{
		max_cookies => infinity,
		max_cookies_per_domain => 2
	}),
	{ok, Store1} = set_cookie(Store0, URIA, <<"a">>, <<"1">>, #{}),
	{ok, Store2} = set_cookie(Store1, URIB, <<"b">>, <<"1">>, #{}),
	{ok, Store} = set_cookie(Store2, URIA, <<"a2">>, <<"1">>, #{}),
	{ok, CookiesA, _} = query(Store, URIA),
	{ok, CookiesB, _} = query(Store, URIB),
	2 = length(CookiesA) + length(CookiesB),
	true = lists:member(<<"a2">>, [N || #{name := N} <- CookiesA]),
	ok.

max_cookies_psl_hosts_not_shared_test() ->
	URIA = #{scheme => <<"http">>, host => <<"a.ck">>, path => <<"/">>},
	URIB = #{scheme => <<"http">>, host => <<"b.ck">>, path => <<"/">>},
	Store0 = gun_cookies_list:init(#{
		max_cookies => infinity,
		max_cookies_per_domain => 2
	}),
	{ok, Store1} = set_cookie(Store0, URIA, <<"a1">>, <<"1">>, #{}),
	{ok, Store2} = set_cookie(Store1, URIA, <<"a2">>, <<"1">>, #{}),
	{ok, Store3} = set_cookie(Store2, URIB, <<"b1">>, <<"1">>, #{}),
	{ok, Store} = set_cookie(Store3, URIB, <<"b2">>, <<"1">>, #{}),
	{ok, CookiesA, _} = query(Store, URIA),
	{ok, CookiesB, _} = query(Store, URIB),
	2 = length(CookiesA),
	2 = length(CookiesB),
	ok.

max_cookies_trailing_dot_same_quota_test() ->
	URI = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	URIDot = #{scheme => <<"http">>, host => <<"example.org.">>, path => <<"/">>},
	Store0 = gun_cookies_list:init(#{
		max_cookies => infinity,
		max_cookies_per_domain => 2
	}),
	{ok, Store1} = set_cookie(Store0, URI, <<"a">>, <<"1">>, #{}),
	{ok, Store2} = set_cookie(Store1, URI, <<"b">>, <<"1">>, #{}),
	{ok, Store} = set_cookie(Store2, URIDot, <<"c">>, <<"1">>, #{}),
	{gun_cookies_list, #{cookies := All}} = Store,
	2 = length(All),
	ok.

%% rfc6265bis: path comparison is not symmetric. A Secure cookie at
%% /login does not block a non-secure cookie at / or /foo; it does
%% block /login and /login/en.
secure_cookie_nonsecure_broader_path_test() ->
	SecureURI = #{scheme => <<"https">>, host => <<"example.org">>, path => <<"/login">>},
	{ok, Store1} = set_cookie(gun_cookies_list:init(), SecureURI, <<"a">>, <<"1">>,
		#{secure => true, path => <<"/login">>}),
	InsecureURI = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	{ok, _} = set_cookie(Store1, InsecureURI, <<"a">>, <<"2">>, #{path => <<"/">>}),
	ok.

secure_cookie_nonsecure_same_or_nested_path_test() ->
	SecureURI = #{scheme => <<"https">>, host => <<"example.org">>, path => <<"/login">>},
	{ok, Store1} = set_cookie(gun_cookies_list:init(), SecureURI, <<"a">>, <<"1">>,
		#{secure => true, path => <<"/login">>}),
	InsecureURI = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/login">>},
	{error, secure_cookie_matches} = set_cookie(Store1, InsecureURI, <<"a">>, <<"2">>,
		#{path => <<"/login">>}),
	{error, secure_cookie_matches} = set_cookie(Store1, InsecureURI#{path => <<"/login/en">>},
		<<"a">>, <<"2">>, #{path => <<"/login/en">>}),
	ok.

set_cookie_trailing_dot_public_suffix_test() ->
	URI = #{scheme => <<"http">>, host => <<"example.com.">>, path => <<"/">>},
	{error, domain_is_public_suffix} = set_cookie(
		gun_cookies_list:init(), URI, <<"a">>, <<"1">>, #{domain => <<"com.">>}),
	ok.

set_cookie_non_utf8_domain_attr_test() ->
	URI = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	{error, domain_match_failed} = set_cookie(
		gun_cookies_list:init(), URI, <<"a">>, <<"1">>, #{domain => <<128>>}),
	ok.

max_cookies_non_utf8_domain_test() ->
	URI = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	Store0 = gun_cookies_list:init(#{max_cookies => 2}),
	{ok, Store1} = set_cookie(Store0, URI, <<"a">>, <<"1">>, #{}),
	{gun_cookies_list, State1=#{cookies := [Cookie]}} = Store1,
	Store2 = {gun_cookies_list, State1#{cookies => [Cookie#{domain => <<128>>}, Cookie]}},
	{ok, Store3} = set_cookie(Store2, URI, <<"b">>, <<"1">>, #{}),
	{gun_cookies_list, State3} = Store3,
	Store4 = {gun_cookies_list, State3#{cookies => [Cookie#{domain => <<128, ".com">>}]}},
	{ok, _} = set_cookie(Store4, URI, <<"c">>, <<"1">>, #{}),
	ok.

max_cookies_gc_trims_excess_test() ->
	URI = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	Store0 = gun_cookies_list:init(#{max_cookies => 1}),
	{ok, Store1} = set_cookie(Store0, URI, <<"a">>, <<"1">>, #{}),
	{gun_cookies_list, State1=#{cookies := [Cookie]}} = Store1,
	Store2 = {gun_cookies_list, State1#{cookies => [Cookie#{name => <<"x">>}, Cookie]}},
	{ok, Store} = gc(Store2),
	{ok, Cookies, _} = query(Store, URI),
	1 = length(Cookies),
	ok.

%% Most of the tests for this module are converted from the
%% Web platform test suite. At the time of writing they could
%% be found at https://github.com/web-platform-tests/wpt/tree/master/cookies
%%
%% Some of the tests use files from wpt directly, namely the
%% http-state ones. They are copied to the test/wpt/cookies directory.

-define(HOST, "web-platform.test").

%% WPT: domain/domain-attribute-host-with-and-without-leading-period
%% WPT: domain/domain-attribute-host-with-leading-period
wpt_domain_with_and_without_leading_period_test() ->
	URIMap = #{scheme => <<"http">>, host => <<?HOST>>, path => <<"/path/to/resource">>},
	Store0 = gun_cookies_list:init(),
	%% Add a cookie with a leading period in the domain. Cookie can be retrieved.
	{ok, N0, V0, A0} = cow_cookie:parse_set_cookie(<<"a=b; Path=/; Domain=." ?HOST>>),
	{ok, Store1} = set_cookie(Store0, URIMap, N0, V0, A0),
	{ok, [#{value := <<"b">>}], _} = query(Store1, URIMap),
	{ok, [#{value := <<"b">>}], _} = query(Store1, URIMap#{host => <<"sub." ?HOST>>}),
	%% Add a cookie without a leading period in the domain. Overrides the existing cookie.
	{ok, N1, V1, A1} = cow_cookie:parse_set_cookie(<<"a=c; Path=/; Domain=" ?HOST>>),
	{ok, Store} = set_cookie(Store1, URIMap, N1, V1, A1),
	{ok, [#{value := <<"c">>}], _} = query(Store, URIMap),
	{ok, [#{value := <<"c">>}], _} = query(Store, URIMap#{host => <<"sub." ?HOST>>}),
	ok.

%% WPT: domain/domain-attribute-matches-host
wpt_domain_matches_host_test() ->
	URIMap = #{scheme => <<"http">>, host => <<?HOST>>, path => <<"/path/to/resource">>},
	Store0 = gun_cookies_list:init(),
	%% Add a cookie without a leading period in the domain. Cookie can be retrieved.
	{ok, N1, V1, A1} = cow_cookie:parse_set_cookie(<<"a=c; Path=/; Domain=" ?HOST>>),
	{ok, Store} = set_cookie(Store0, URIMap, N1, V1, A1),
	{ok, [#{value := <<"c">>}], _} = query(Store, URIMap),
	{ok, [#{value := <<"c">>}], _} = query(Store, URIMap#{host => <<"sub." ?HOST>>}),
	ok.

%% WPT: domain/domain-attribute-missing
wpt_domain_missing_test() ->
	URIMap = #{scheme => <<"http">>, host => <<?HOST>>, path => <<"/path/to/resource">>},
	Store0 = gun_cookies_list:init(),
	%% Add a cookie without a domain attribute. Cookie is not sent on subdomains.
	{ok, N1, V1, A1} = cow_cookie:parse_set_cookie(<<"a=c; Path=/">>),
	{ok, Store} = set_cookie(Store0, URIMap, N1, V1, A1),
	{ok, [#{value := <<"c">>}], _} = query(Store, URIMap),
	{ok, [], _} = query(Store, URIMap#{host => <<"sub." ?HOST>>}),
	ok.

%% WPT: http-state/*-tests
wpt_http_state_test_files() ->
	wpt_http_state_test_files("test/").

wpt_http_state_test_files(TestPath) ->
	filelib:wildcard(TestPath ++ "wpt/cookies/*-test") -- [
		TestPath ++ "wpt/cookies/attribute0023-test", %% Doesn't match the spec (path override).
		TestPath ++ "wpt/cookies/disabled-chromium0020-test", %% Maximum cookie name of 4096 characters.
		TestPath ++ "wpt/cookies/disabled-chromium0022-test" %% Nonsense.
	].

wpt_http_state_test_() ->
	URIMap0 = #{scheme => <<"http">>, host => <<"home.example.org">>, path => <<"/cookie-parser">>},
	TestFiles = wpt_http_state_test_files(),
	[{F, fun() ->
		{ok, Test} = file:read_file(F),
		%% We don't want the final empty line.
		Lines = lists:reverse(tl(lists:reverse(string:split(Test, <<"\n">>, all)))),
		{Store, URIMap2} = lists:foldl(fun
			(<<"Set-Cookie: ",SetCookie/bits>>, Acc={Store0, URIMap1}) ->
				case cow_cookie:parse_set_cookie(SetCookie) of
					{ok, N, V, A} ->
						%% We use the URIMap that corresponds to the request.
						case set_cookie(Store0, URIMap0, N, V, A) of
							{ok, Store1} -> {Store1, URIMap1};
							{error, _} -> Acc
						end;
					ignore ->
						Acc
				end;
			(<<"Set-Cookie:">>, Acc) ->
				Acc;
			(<<"Location: ",Location/bits>>, {Store0, URIMap1}) ->
				{Store0, maps:merge(URIMap1, uri_string:normalize(Location, [return_map]))}
		end, {gun_cookies_list:init(), URIMap0}, Lines),
		%% We must change the URI if it wasn't already changed by the test.
		URIMap = case URIMap2 of
			URIMap0 -> maps:merge(URIMap0, uri_string:normalize(<<"/cookie-parser-result">>, [return_map]));
			_ -> URIMap2
		end,
		{ok, Cookies, _} = query(Store, URIMap),
		case file:read_file(iolist_to_binary(string:replace(F, <<"-test">>, <<"-expected">>))) of
			{ok, ExpectedFile} when ExpectedFile =:= <<>>; ExpectedFile =:= <<"\n">> ->
				[] = Cookies,
				ok;
			{ok, <<"Cookie: ",CookiesBin0/bits>>} ->
				%% We only care about the first line.
				[CookiesBin, <<>>|_] = string:split(CookiesBin0, <<"\n">>, all),
				CookiesBin = iolist_to_binary(cow_cookie:cookie(
					[{Name, Value} || #{name := Name, value := Value} <- Cookies])),
				ok
		end
	end} || F <- TestFiles].

%% WPT: path/default
wpt_path_default_test() ->
	URIMap = #{scheme => <<"http">>, host => <<?HOST>>, path => <<"/path/to/resource">>},
	Store0 = gun_cookies_list:init(),
	%% Add a cookie without a path attribute.
	{ok, N1, V1, A1} = cow_cookie:parse_set_cookie(<<"cookies-path-default=1">>),
	{ok, Store1} = set_cookie(Store0, URIMap, N1, V1, A1),
	%% Confirm the cookie was stored with the proper default path,
	%% and gets sent for the same path, other resources at the same level or child paths.
	{ok, [#{path := <<"/path/to">>}], _} = query(Store1, URIMap),
	{ok, [#{path := <<"/path/to">>}], _} = query(Store1, URIMap#{path => <<"/path/to/other">>}),
	{ok, [#{path := <<"/path/to">>}], _} = query(Store1, URIMap#{path => <<"/path/to/resource/sub">>}),
	%% Confirm that the cookie cannot be retrieved for parent or unrelated paths.
	{ok, [], _} = query(Store1, URIMap#{path => <<"/path">>}),
	{ok, [], _} = query(Store1, URIMap#{path => <<"/path/toon">>}),
	{ok, [], _} = query(Store1, URIMap#{path => <<"/">>}),
	%% Expire the cookie.
	{ok, N2, V2, A2} = cow_cookie:parse_set_cookie(<<"cookies-path-default=1; Max-Age=0">>),
	{ok, Store} = set_cookie(Store1, URIMap, N2, V2, A2),
	{ok, [], _} = query(Store, URIMap),
	{ok, [], _} = query(Store, URIMap#{path => <<"/path/to/other">>}),
	{ok, [], _} = query(Store, URIMap#{path => <<"/path/to/resource/sub">>}),
	ok.

%% WPT: path/match
wpt_path_match_test_() ->
	URIMap = #{
		scheme => <<"http">>,
		host => <<?HOST>>,
		path => <<"/cookies/resources/echo-cookie.html">>
	},
	MatchTests = [
		<<"/">>,
		<<"match.html">>,
		<<"cookies">>,
		<<"/cookies">>,
		<<"/cookies/">>,
		<<"/cookies/resources/echo-cookie.html">>
	],
	NegTests = [
		<<"/cook">>,
		<<"/w/">>
	],
	[{P, fun() ->
		{ok, N1, V1, A1} = cow_cookie:parse_set_cookie(<<"a=b; Path=",P/binary>>),
		{ok, Store0} = set_cookie(gun_cookies_list:init(), URIMap, N1, V1, A1),
		{ok, [#{name := <<"a">>}], _} = query(Store0, URIMap),
		{ok, N2, V2, A2} = cow_cookie:parse_set_cookie(<<"a=b; Max-Age=0; Path=",P/binary>>),
		{ok, Store} = set_cookie(Store0, URIMap, N2, V2, A2),
		{ok, [], _} = query(Store, URIMap)
	end} || P <- MatchTests]
	++
	[{P, fun() ->
		{ok, N, V, A} = cow_cookie:parse_set_cookie(<<"a=b; Path=",P/binary>>),
		{ok, Store} = set_cookie(gun_cookies_list:init(), URIMap, N, V, A),
		{ok, [], _} = query(Store, URIMap)
	end} || P <- NegTests].

%% WPT: prefix/__host.header
wpt_prefix_host_test_() ->
	Tests = [
		{<<"http">>, <<"__Host-foo=bar; Path=/;">>, false},
		{<<"http">>, <<"__Host-foo=bar; Path=/;domain=" ?HOST>>, false},
		{<<"http">>, <<"__Host-foo=bar; Path=/;Max-Age=10">>, false},
		{<<"http">>, <<"__Host-foo=bar; Path=/;HttpOnly">>, false},
		{<<"http">>, <<"__Host-foo=bar; Secure; Path=/;">>, false},
		{<<"http">>, <<"__Host-foo=bar; Secure; Path=/;domain=" ?HOST>>, false},
		{<<"http">>, <<"__Host-foo=bar; Secure; Path=/;Max-Age=10">>, false},
		{<<"http">>, <<"__Host-foo=bar; Secure; Path=/;HttpOnly">>, false},
		{<<"http">>, <<"__Host-foo=bar; Secure; Path=/; Domain=" ?HOST "; ">>, false},
		{<<"http">>, <<"__Host-foo=bar; Secure; Path=/; Domain=" ?HOST "; domain=" ?HOST>>, false},
		{<<"http">>, <<"__Host-foo=bar; Secure; Path=/; Domain=" ?HOST "; Max-Age=10">>, false},
		{<<"http">>, <<"__Host-foo=bar; Secure; Path=/; Domain=" ?HOST "; HttpOnly">>, false},
		{<<"http">>, <<"__Host-foo=bar; Secure; Path=/cookies/resources/list.py">>, false},
		{<<"https">>, <<"__Host-foo=bar; Path=/;">>, false},
		{<<"https">>, <<"__Host-foo=bar; Path=/;Max-Age=10">>, false},
		{<<"https">>, <<"__Host-foo=bar; Path=/;HttpOnly">>, false},
		{<<"https">>, <<"__Host-foo=bar; Secure; Path=/;">>, true},
		{<<"https">>, <<"__Host-foo=bar; Secure; Path=/;Max-Age=10">>, true},
		{<<"https">>, <<"__Host-foo=bar; Secure; Path=/;HttpOnly">>, true},
		{<<"https">>, <<"__Host-foo=bar; Secure; Path=/; Domain=" ?HOST "; ">>, false},
		{<<"https">>, <<"__Host-foo=bar; Secure; Path=/; Domain=" ?HOST "; Max-Age=10">>, false},
		{<<"https">>, <<"__Host-foo=bar; Secure; Path=/; Domain=" ?HOST "; HttpOnly">>, false},
		{<<"https">>, <<"__Host-foo=bar; Secure; Path=/cookies/resources/list.py">>, false}
	],
	wpt_prefix_common(Tests, <<"__Host-foo">>).

%% WPT: prefix/__secure.header
wpt_prefix_secure_test_() ->
	Tests = [
		{<<"http">>, <<"__Secure-foo=bar; Path=/;">>, false},
		{<<"http">>, <<"__Secure-foo=bar; Path=/;domain=" ?HOST>>, false},
		{<<"http">>, <<"__Secure-foo=bar; Path=/;Max-Age=10">>, false},
		{<<"http">>, <<"__Secure-foo=bar; Path=/;HttpOnly">>, false},
		{<<"http">>, <<"__Secure-foo=bar; Secure; Path=/;">>, false},
		{<<"http">>, <<"__Secure-foo=bar; Secure; Path=/;domain=" ?HOST>>, false},
		{<<"http">>, <<"__Secure-foo=bar; Secure; Path=/;Max-Age=10">>, false},
		{<<"http">>, <<"__Secure-foo=bar; Secure; Path=/;HttpOnly">>, false},
		{<<"https">>, <<"__Secure-foo=bar; Path=/;">>, false},
		{<<"https">>, <<"__Secure-foo=bar; Path=/;Max-Age=10">>, false},
		{<<"https">>, <<"__Secure-foo=bar; Path=/;HttpOnly">>, false},
		{<<"https">>, <<"__Secure-foo=bar; Secure; Path=/;">>, true},
		{<<"https">>, <<"__Secure-foo=bar; Secure; Path=/;Max-Age=10">>, true},
		{<<"https">>, <<"__Secure-foo=bar; Secure; Path=/;HttpOnly">>, true}
		%% Missing two SameSite cases from prefix/__secure.header.https. (Not implemented.)
	],
	wpt_prefix_common(Tests, <<"__Secure-foo">>).

wpt_prefix_common(Tests, Name) ->
	URIMap0 = #{
		host => <<?HOST>>,
		path => <<"/cookies/resources/set.py">>
	},
	[{<<S/binary," ",H/binary>>, fun() ->
		URIMap1 = URIMap0#{scheme => S},
		{ok, N, V, A} = cow_cookie:parse_set_cookie(H),
		case set_cookie(gun_cookies_list:init(), URIMap1, N, V, A) of
			{ok, Store} when Res =:= true ->
				URIMap = URIMap1#{path => <<"/cookies/resources/list.py">>},
				{ok, [#{name := Name}], _} = query(Store, URIMap),
				ok;
			{error, _} ->
				ok
		end
	end} || {S, H, Res} <- Tests].

%% WPT: samesite-none-secure/ (Not implemented.)
%% WPT: samesite/ (Not implemented.)

wpt_secure_https_test() ->
	URIMap = #{
		scheme => <<"https">>,
		host => <<?HOST>>,
		path => <<"/cookies/secure/any.html">>
	},
	{ok, N, V, A} = cow_cookie:parse_set_cookie(<<"secure_from_secure_http=1; Secure; Path=/">>),
	{ok, Store} = set_cookie(gun_cookies_list:init(), URIMap, N, V, A),
	{ok, [#{name := <<"secure_from_secure_http">>}], _} = query(Store, URIMap),
	ok.

wpt_secure_http_test() ->
	URIMap = #{
		scheme => <<"http">>,
		host => <<?HOST>>,
		path => <<"/cookies/secure/any.html">>
	},
	{ok, N, V, A} = cow_cookie:parse_set_cookie(<<"secure_from_nonsecure_http=1; Secure; Path=/">>),
	{error, secure_scheme_only} = set_cookie(gun_cookies_list:init(), URIMap, N, V, A),
	ok.

%% WPT: secure/set-from-ws* (Anything special required?)

prefix_case_insensitive_test() ->
	Https = #{scheme => <<"https">>, host => <<"example.org">>, path => <<"/">>},
	{error, name_prefix_secure_requires_secure_only} = set_cookie(
		gun_cookies_list:init(), Https, <<"__secure-foo">>, <<"bar">>, #{}),
	{error, name_prefix_secure_requires_secure_only} = set_cookie(
		gun_cookies_list:init(), Https, <<"__SeCuRe-foo">>, <<"bar">>, #{}),
	{error, name_prefix_secure_requires_secure_only} = set_cookie(
		gun_cookies_list:init(), Https, <<"__SEcure-foo">>, <<"bar">>, #{}),
	{ok, StoreS} = set_cookie(gun_cookies_list:init(), Https,
		<<"__sEcUrE-foo">>, <<"bar">>, #{secure => true}),
	{ok, [#{name := <<"__sEcUrE-foo">>}], _} = query(StoreS, Https),
	{error, name_prefix_host_requires_secure_only} = set_cookie(
		gun_cookies_list:init(), Https, <<"__HOST-foo">>, <<"bar">>,
		#{path => <<"/">>}),
	{error, name_prefix_host_requires_host_only} = set_cookie(
		gun_cookies_list:init(), Https, <<"__host-foo">>, <<"bar">>,
		#{secure => true, path => <<"/">>, domain => <<"example.org">>}),
	{error, name_prefix_host_requires_top_level_path} = set_cookie(
		gun_cookies_list:init(), Https, <<"__HoSt-foo">>, <<"bar">>,
		#{secure => true, path => <<"/cookies">>}),
	{ok, StoreH} = set_cookie(gun_cookies_list:init(), Https,
		<<"__HoSt-foo">>, <<"bar">>, #{secure => true, path => <<"/">>}),
	{ok, [#{name := <<"__HoSt-foo">>}], _} = query(StoreH, Https),
	%% A non-UTF-8 octet inside the prefix window must not crash.
	%% __host- is 7 octets and __secure- is 9.
	{ok, _} = set_cookie(gun_cookies_list:init(), Https,
		<<255, 255, 255, 255, 255, 255, 255, 255, 255>>, <<"v">>, #{}),
	{ok, _} = set_cookie(gun_cookies_list:init(), Https,
		<<"__Ho", 255, "t-x">>, <<"v">>, #{secure => true, path => <<"/">>}),
	Name = <<"__host", 16#C3, 16#A9>>,
	{ok, StoreN} = set_cookie(gun_cookies_list:init(), Https,
		Name, <<"1">>, #{}),
	{ok, [#{name := Name}], _} = query(StoreN, Https),
	ok.

%% A nameless cookie whose value begins with a prefix is ignored.
nameless_cookie_prefix_test() ->
	URI = #{scheme => <<"https">>, host => <<"example.org">>, path => <<"/">>},
	Reject = [
		<<"__Secure-abc">>,
		<<"__secure-abc=123">>,
		<<"__SEcure-abc">>,
		<<"__Host-abc">>,
		<<"__HoSt-abc=123">>
	],
	[begin
		{error, nameless_cookie_prefix} = set_cookie(
			gun_cookies_list:init(), URI, <<>>, Value, #{secure => true})
	end || Value <- Reject],
	{ok, Store} = set_cookie(gun_cookies_list:init(), URI,
		<<>>, <<"__Secure">>, #{}),
	{ok, [#{name := <<>>, value := <<"__Secure">>}], _} = query(Store, URI),
	ok.

%% SameSite=None is stored only when the cookie is also Secure.
samesite_none_requires_secure_test() ->
	Https = #{scheme => <<"https">>, host => <<"example.org">>, path => <<"/">>},
	Http = Https#{scheme := <<"http">>},
	{error, samesite_none_requires_secure} = set_cookie(
		gun_cookies_list:init(), Https, <<"a">>, <<"b">>, #{same_site => none}),
	{error, samesite_none_requires_secure} = set_cookie(
		gun_cookies_list:init(), Http, <<"a">>, <<"b">>, #{same_site => none}),
	{ok, _} = set_cookie(gun_cookies_list:init(), Https, <<"a">>, <<"b">>,
		#{same_site => none, secure => true}),
	%% Secure is rejected first on an insecure request.
	{error, secure_scheme_only} = set_cookie(gun_cookies_list:init(), Http,
		<<"a">>, <<"b">>, #{same_site => none, secure => true}),
	{ok, Store} = set_cookie(gun_cookies_list:init(), Http, <<"a">>, <<"b">>,
		#{same_site => lax}),
	{ok, [#{same_site := lax}], _} = query(Store, Http),
	ok.

%% Expired cookies are removed when the store is queried.
query_drops_expired_test() ->
	URI = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	Now = erlang:universaltime(),
	Past = {{2020, 1, 1}, {0, 0, 0}},
	{gun_cookies_list, State0} = gun_cookies_list:init(),
	Base = #{
		name => <<"live">>,
		value => <<"1">>,
		domain => <<"example.org">>,
		path => <<"/">>,
		creation_time => Now,
		last_access_time => Now,
		expiry_time => infinity,
		persistent => false,
		host_only => true,
		secure_only => false,
		http_only => false,
		same_site => default
	},
	Expired = Base#{name => <<"exp">>, expiry_time => Past, persistent => true},
	EqualNow = Base#{name => <<"now">>, expiry_time => Now, persistent => true},
	Store0 = {gun_cookies_list, State0#{cookies => [Expired, EqualNow, Base]}},
	{ok, Cookies, Store} = gun_cookies:query(Store0, URI),
	[<<"live">>] = [N || #{name := N} <- Cookies],
	{gun_cookies_list, #{cookies := Left}} = Store,
	[<<"live">>] = [N || #{name := N} <- Left],
	ok.

%% A cookie cookie/1 cannot serialize is omitted from the header
%% and removed from the jar. The other cookies are still sent.
query_drops_unsendable_test() ->
	URI = #{scheme => <<"http">>, host => <<"example.org">>, path => <<"/">>},
	Now = erlang:universaltime(),
	{gun_cookies_list, State0} = gun_cookies_list:init(),
	Base = #{
		domain => <<"example.org">>,
		path => <<"/">>,
		creation_time => Now,
		last_access_time => Now,
		expiry_time => infinity,
		persistent => false,
		host_only => true,
		secure_only => false,
		http_only => false,
		same_site => default
	},
	Good = [
		Base#{name => <<"good">>, value => <<"yes">>},
		Base#{name => <<"a b">>, value => <<"c,d">>},
		Base#{name => <<"tab">>, value => <<"a\tb">>},
		Base#{name => <<"high">>, value => <<128>>},
		Base#{name => <<"keep">>, value => <<"1">>, domain => <<"other.example">>}
	],
	Bad = [
		Base#{name => <<"crlf">>, value => <<"b\r\nX: y">>},
		Base#{name => <<"lf">>, value => <<"b\n">>},
		Base#{name => <<"nul">>, value => <<0>>},
		Base#{name => <<"del">>, value => <<127>>},
		Base#{name => <<"semi">>, value => <<"a;b">>},
		Base#{name => <<"a=b">>, value => <<"c">>},
		Base#{name => <<"away">>, value => <<1>>, domain => <<"other.example">>}
	],
	Store0 = {gun_cookies_list, State0#{cookies => Good ++ Bad}},
	{Headers, Store1} = add_cookie_header(<<"http">>, <<"example.org">>, <<"/">>,
		[{<<"accept">>, <<"*/*">>}], Store0),
	[{<<"accept">>, <<"*/*">>}, {<<"cookie">>, Cookie}] = Headers,
	Bin = iolist_to_binary(Cookie),
	nomatch = binary:match(Bin, <<"crlf">>),
	nomatch = binary:match(Bin, <<"\r">>),
	nomatch = binary:match(Bin, <<"\n">>),
	nomatch = binary:match(Bin, <<";b">>),
	nomatch = binary:match(Bin, <<"a=b=">>),
	{_, _} = binary:match(Bin, <<"good=yes">>),
	{_, _} = binary:match(Bin, <<"a b=c,d">>),
	{_, _} = binary:match(Bin, <<"tab=a\tb">>),
	{_, _} = binary:match(Bin, <<"high=", 128>>),
	[<<"a b">>, <<"good">>, <<"high">>, <<"keep">>, <<"tab">>] =
		lists:sort([N || #{name := N} <- cookies_of(Store1)]),
	%% Nothing sendable: no Cookie header, and the bad cookies are gone.
	StoreBad = {gun_cookies_list, State0#{cookies => Bad}},
	{[{<<"accept">>, <<"*/*">>}], Store2} = add_cookie_header(
		<<"http">>, <<"example.org">>, <<"/">>,
		[{<<"accept">>, <<"*/*">>}], StoreBad),
	[] = cookies_of(Store2),
	%% gc removes them without a request.
	{ok, Store3} = gc(Store0),
	[<<"a b">>, <<"good">>, <<"high">>, <<"keep">>, <<"tab">>] =
		lists:sort([N || #{name := N} <- cookies_of(Store3)]),
	%% A later insert drops bad cookies already in the jar.
	{ok, Store4} = set_cookie(StoreBad, URI, <<"new">>, <<"1">>, #{}),
	[<<"new">>] = lists:sort([N || #{name := N} <- cookies_of(Store4)]),
	%% An unsendable insert does not take a slot or evict a good cookie.
	{ok, Store5} = set_cookie(Store4, URI, <<"nope">>, <<"a;b">>, #{}),
	[<<"new">>] = lists:sort([N || #{name := N} <- cookies_of(Store5)]),
	Init = gun_cookies_list:init(#{max_cookies => 1, max_cookies_per_domain => 1}),
	{ok, Full} = set_cookie(Init, URI, <<"a">>, <<"1">>, #{}),
	{ok, Full2} = set_cookie(Full, URI, <<"b">>, <<"x;y">>, #{}),
	[<<"a">>] = lists:sort([N || #{name := N} <- cookies_of(Full2)]),
	{[{<<"cookie">>, Cookie1}], _} = add_cookie_header(
		<<"http">>, <<"example.org">>, <<"/">>, [], Full2),
	<<"a=1">> = iolist_to_binary(Cookie1),
	%% Replacing a stored cookie with a value cookie/1 rejects keeps the old one.
	{ok, Repl} = set_cookie(Full, URI, <<"a">>, <<"x;y">>, #{}),
	[#{name := <<"a">>, value := <<"1">>}] = cookies_of(Repl),
	{ok, Two} = set_cookie(gun_cookies_list:init(), URI, <<"a">>, <<"1">>, #{}),
	{ok, Two1} = set_cookie(Two, URI, <<"b">>, <<"2">>, #{}),
	{[{<<"cookie">>, Cookie2}], _} = add_cookie_header(
		<<"http">>, <<"example.org">>, <<"/">>, [], Two1),
	<<"a=1; b=2">> = iolist_to_binary(Cookie2),
	{ok, Two2} = set_cookie(Two1, URI, <<"a">>, <<"x;y">>, #{}),
	[<<"a">>, <<"b">>] = lists:sort([N || #{name := N} <- cookies_of(Two2)]),
	[<<"1">>] = [V || #{name := <<"a">>, value := V} <- cookies_of(Two2)],
	%% A past expiry still deletes, including when the value cannot be sent.
	Past = {{2020, 1, 1}, {0, 0, 0}},
	{ok, Gone} = set_cookie(Full, URI, <<"a">>, <<"x;y">>, #{max_age => Past}),
	[] = cookies_of(Gone),
	{ok, Gone2} = set_cookie(Two1, URI, <<"a">>, <<"1">>, #{max_age => Past}),
	[<<"b">>] = [N || #{name := N} <- cookies_of(Gone2)],
	ok.

cookies_of({gun_cookies_list, #{cookies := Cookies}}) ->
	Cookies.
-endif.
