%% Feel free to use, reuse and abuse the code in this file.

-module(cookie_informational_h).

-export([init/2]).

init(Req0, State) ->
	%% inform/3 and reply/4 reject a set-cookie header. cast/2 sends
	%% the 103 as given. The final response carries its cookie in resp_headers.
	cowboy_req:cast({inform, 103,
		#{<<"set-cookie">> => [<<"informational=1">>]}}, Req0),
	Headers = maps:get(resp_headers, Req0, #{}),
	Req1 = Req0#{resp_headers => Headers#{<<"set-cookie">> => [<<"final=1">>]}},
	Req = cowboy_req:reply(204, Req1),
	{ok, Req, State}.
