%% Feel free to use, reuse and abuse the code in this file.

-module(inform_flood_h).

-export([init/2]).

init(Req0, State) ->
	_ = [cowboy_req:inform(103, Req0) || _ <- lists:seq(1, 9)],
	{ok, cowboy_req:reply(200, #{}, <<"ignored">>, Req0), State}.
