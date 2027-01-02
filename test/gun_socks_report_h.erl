%% Copyright (c) 2026 SCALICON INC.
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

-module(gun_socks_report_h).

-export([start_capture/3, stop_capture/3]).
-export([adding_handler/1, removing_handler/1, log/2, filter/2]).

%% Only per-connection reports are intercepted. Assertions inspect unmodified
%% events in memory; raw reports and fake credential strings are never forwarded.
start_capture(ConnPid, User, Pass) ->
	Parent = self(),
	Tag = make_ref(),
	{Pid, Monitor} = spawn_monitor(fun() -> capture(Parent, Tag, ConnPid, User, Pass) end),
	receive
		{Tag, ready} -> {Pid, Monitor, Tag};
		{'DOWN', Monitor, process, Pid, _} -> ct:fail(logger_capture_setup_failed)
	after 5000 -> ct:fail(logger_capture_setup_timeout)
	end.

stop_capture(Pid, Monitor, Tag) ->
	Pid ! stop,
	receive
		{Tag, restored, true} -> ok;
		{Tag, restored, false} -> ct:fail(logger_state_not_restored)
	after 5000 -> ct:fail(logger_capture_cleanup_timeout)
	end,
	receive
		{'DOWN', Monitor, process, Pid, normal} -> ok;
		{'DOWN', Monitor, process, Pid, _} -> ct:fail(logger_capture_cleanup_failed)
	after 5000 -> ct:fail(logger_capture_process_leaked)
	end.

capture(Parent, Tag, ConnPid, User, Pass) ->
	OwnerMonitor = monitor(process, Parent),
	Primary = logger:get_primary_config(),
	Handlers = lists:sort(logger:get_handler_config()),
	false = lists:member(?MODULE, logger:get_handler_ids()),
	true = lists:all(fun(#{filters := Filters}) ->
		not lists:keymember(?MODULE, 1, Filters)
	end, Handlers),
	try
		ok = logger:set_primary_config(level, all),
		lists:foreach(fun(#{id := Id}) ->
			ok = logger:add_handler_filter(Id, ?MODULE, {fun ?MODULE:filter/2, ConnPid})
		end, Handlers),
		ok = logger:add_handler(?MODULE, ?MODULE, #{level => all,
			config => #{owner => Parent, tag => Tag, target => ConnPid, user => User, pass => Pass}}),
		Parent ! {Tag, ready},
		receive
			stop -> ok;
			{'DOWN', OwnerMonitor, process, Parent, _} -> ok
		end
	after
		logger:remove_handler(?MODULE),
		lists:foreach(fun(#{id := Id}) -> logger:remove_handler_filter(Id, ?MODULE) end, Handlers),
		ok = logger:set_primary_config(level, maps:get(level, Primary)),
		Restored = Primary =:= logger:get_primary_config()
			andalso Handlers =:= lists:sort(logger:get_handler_config()),
		Parent ! {Tag, restored, Restored},
		demonitor(OwnerMonitor, [flush])
	end.

adding_handler(Config) -> {ok, Config}.
removing_handler(_) -> ok.

filter(#{meta := #{pid := ConnPid}}, ConnPid) -> stop;
filter(Event, _) -> Event.

log(#{meta := #{pid := ConnPid}} = Event,
		#{config := #{owner := Owner, tag := Tag, target := ConnPid, user := User, pass := Pass}}) ->
	Encoded = term_to_binary(Event),
	Termination = case Event of
		#{msg := {report, #{label := {gen_statem, terminate}}}} -> true;
		_ -> false
	end,
	FunctionClause = case Event of
		#{msg := {report, #{reason := {error, function_clause, _}}}} -> true;
		_ -> false
	end,
	Owner ! {Tag, #{termination => Termination, function_clause => FunctionClause,
		username => binary:match(Encoded, User) =/= nomatch,
		password => binary:match(Encoded, Pass) =/= nomatch}},
	ok;
log(_, _) -> ok.
