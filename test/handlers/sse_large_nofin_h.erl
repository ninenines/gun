%% One Server-Sent Events event larger than the default limit,
%% with no blank line and no end of stream.

-module(sse_large_nofin_h).

-export([init/2]).

init(Req0, State) ->
	Req = cowboy_req:stream_reply(200, #{
		<<"content-type">> => <<"text/event-stream">>
	}, Req0),
	Body = <<"data: ", (binary:copy(<<$x>>, 12000))/binary>>,
	ok = cowboy_req:stream_body(Body, nofin, Req),
	{cowboy_loop, Req, State}.
