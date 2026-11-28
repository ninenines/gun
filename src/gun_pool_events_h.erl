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

-module(gun_pool_events_h).

-export([init/2]).
-export([domain_lookup_start/2]).
-export([domain_lookup_end/2]).
-export([connect_start/2]).
-export([connect_end/2]).
-export([tls_handshake_start/2]).
-export([tls_handshake_end/2]).
-export([request_start/2]).
-export([request_headers/2]).
-export([request_end/2]).
-export([push_promise_start/2]).
-export([push_promise_end/2]).
-export([response_start/2]).
-export([response_inform/2]).
-export([response_headers/2]).
-export([response_trailers/2]).
-export([response_end/2]).
-export([ws_upgrade/2]).
-export([ws_recv_frame_start/2]).
-export([ws_recv_frame_header/2]).
-export([ws_recv_frame_end/2]).
-export([ws_send_frame_start/2]).
-export([ws_send_frame_end/2]).
-export([protocol_changed/2]).
-export([origin_changed/2]).
-export([cancel/2]).
-export([disconnect/2]).
-export([terminate/2]).

init(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

domain_lookup_start(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

domain_lookup_end(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

connect_start(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

connect_end(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

tls_handshake_start(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

tls_handshake_end(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

%% The table contains {ConnPid, ActiveStreams, PendingStreams}.
%% Pending streams are reserved by the pool manager when it gives
%% out the connection for a new request. When the request starts
%% we convert one pending stream into an active stream. Requests
%% that were not reserved (for example when the connection was
%% obtained via gun_pool:checkout/2) do not decrease the number
%% of pending streams below 0.
request_start(Event=#{stream_ref := StreamRef}, State=#{table := Tid}) ->
	_ = ets:update_counter(Tid, self(), [{2, +1}, {3, -1, 0, 0}], {self(), 0, 0}),
	propagate(Event, State#{
		StreamRef => {nofin, nofin}
	}, ?FUNCTION_NAME).

request_headers(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

request_end(Event=#{stream_ref := StreamRef}, State0=#{table := Tid}) ->
	State = case State0 of
		#{StreamRef := {nofin, fin}} ->
			_ = ets:update_counter(Tid, self(), -1),
			maps:remove(StreamRef, State0);
		#{StreamRef := {nofin, IsFin}} ->
			State0#{StreamRef => {fin, IsFin}};
		%% Cancel on HTTP/2 or HTTP/3 already released the slot.
		_ ->
			State0
	end,
	propagate(Event, State, ?FUNCTION_NAME).

push_promise_start(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

push_promise_end(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

response_start(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

response_inform(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

response_headers(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

response_trailers(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

response_end(Event=#{stream_ref := StreamRef}, State0=#{table := Tid}) ->
	State = case State0 of
		#{StreamRef := {fin, nofin}} ->
			_ = ets:update_counter(Tid, self(), -1),
			maps:remove(StreamRef, State0);
		#{StreamRef := {IsFin, nofin}} ->
			State0#{StreamRef => {IsFin, fin}};
		%% A pushed stream calls response_end without request_start.
		%% The ref is unknown, so the counter stays unchanged.
		%% Cancel on HTTP/2 or HTTP/3 already released the slot.
		_ ->
			State0
	end,
	propagate(Event, State, ?FUNCTION_NAME).

ws_upgrade(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

ws_recv_frame_start(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

ws_recv_frame_header(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

ws_recv_frame_end(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

ws_send_frame_start(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

ws_send_frame_end(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

protocol_changed(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

origin_changed(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

%% HTTP/1.1 only silences the stream. The response still occupies
%% the connection, so request_end and response_end release the slot.
%% HTTP/2 and HTTP/3 retire the stream.
cancel(Event=#{stream_ref := StreamRef, protocol := Protocol}, State0=#{table := Tid}) ->
	State = case {Protocol, State0} of
		{http, _} ->
			State0;
		{Proto, #{StreamRef := _}} when Proto =:= http2; Proto =:= http3 ->
			_ = ets:update_counter(Tid, self(), -1),
			maps:remove(StreamRef, State0);
		{Proto, _} when Proto =:= http2; Proto =:= http3 ->
			State0
	end,
	propagate(Event, State, ?FUNCTION_NAME).

disconnect(Event, State=#{table := Tid}) ->
	%% The ets:delete/2 call might fail when the pool has shut down.
	try
		true = ets:delete(Tid, self())
	catch _:_ ->
		ok
	end,
	propagate(Event, maps:with([event_handler, table], State), ?FUNCTION_NAME).

terminate(Event, State) ->
	propagate(Event, State, ?FUNCTION_NAME).

propagate(Event, State=#{event_handler := {Mod, ModState0}}, Fun) ->
	ModState = Mod:Fun(Event, ModState0),
	State#{event_handler => {Mod, ModState}};
propagate(_, State, _) ->
	State.
