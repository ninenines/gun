%% Content handler that rejects every body chunk.

-module(gun_reject_h).
-behavior(gun_content_handler).

-export([init/5]).
-export([handle/3]).

init(_, _, _, _, _) ->
	{ok, undefined}.

handle(_, _, _) ->
	{error, invalid_content, "The content is invalid."}.
