%% Feel free to use, reuse and abuse the code in this file.

-module(read_body_h).

-export([init/2]).

init(Req0, State) ->
	{ok, _Body, Req} = cowboy_req:read_body(Req0),
	{ok, cowboy_req:reply(200, #{}, <<"ok">>, Req), State}.
