%% @private
%% @doc State machine for obtaining a TGT using a pre-derived key (e.g. from
%%      a keytab) for principals which do not require pre-authentication.
-module(krb_auth_keytab_fsm).
-behaviour(gen_statem).

-include("KRB5.hrl").

-compile([{parse_transform, lager_transform}]).

-export([
    start_link/2,
    await/1,
    start_link_and_await/2
]).

-export([
    init/1,
    callback_mode/0,
    terminate/3,
    done/3,
    wait/3,
    auth/3
]).

-type result() :: {ok, krb_proto:ticket()} | {error, term()}.

-spec start_link_and_await(config(), ProtoFSM :: pid()) -> result().
start_link_and_await(Config, ProtoFSM) ->
    {ok, Pid} = start_link(Config, ProtoFSM),
    await(Pid).

-spec start_link(config(), ProtoFSM :: pid()) -> {ok, pid()}.
start_link(Config, ProtoFSM) ->
    gen_statem:start_link(?MODULE, [Config, ProtoFSM], []).

-spec await(pid()) -> result().
await(Pid) ->
    gen_statem:call(Pid, await).

-type secs() :: integer().

-type config() :: #{
    realm => string(),
    principal => [string()],
    key => krb_crypto:base_key(),
    flags => [krb_proto:kdc_flag()],
    etypes => [krb_crypto:etype()],
    lifetime => secs()
}.

-record(?MODULE, {
    proto :: pid(),
    config :: config(),
    key :: krb_crypto:base_key(),
    nonce :: undefined | integer(),
    result :: undefined | result(),
    awaiters = [] :: [gen_statem:from()]
}).

init([Config, ProtoFSM]) ->
    #{key := Key} = Config,
    S0 = #?MODULE{config = Config, proto = ProtoFSM, key = Key},
    {ok, wait, S0}.

wait(enter, _PrevState, _S0 = #?MODULE{}) ->
    keep_state_and_data;
wait({call, From}, await, S0 = #?MODULE{awaiters = Aws0}) ->
    S1 = S0#?MODULE{awaiters = [From | Aws0]},
    {next_state, auth, S1}.

done({call, From}, await, _S0 = #?MODULE{result = Res}) ->
    gen_statem:reply(From, Res),
    keep_state_and_data;
done(enter, _PrevState, S0 = #?MODULE{awaiters = Froms, result = Res}) ->
    [gen_statem:reply(From, Res) || From <- Froms],
    {keep_state, S0#?MODULE{awaiters = []}, [{state_timeout, 0, die}]};
done(state_timeout, die, S0 = #?MODULE{}) ->
    {stop, normal, S0}.

terminate(normal, _State, #?MODULE{}) ->
    ok;
terminate(Why, State, #?MODULE{}) ->
    lager:debug("terminating from ~p due to ~p", [State, Why]),
    ok.

callback_mode() -> [state_functions, state_enter].

auth(enter, _PrevState, S0 = #?MODULE{}) ->
    {keep_state, S0, [{state_timeout, 0, req}]};
auth(state_timeout, req, S0 = #?MODULE{proto = P, config = C}) ->
    #{realm := Realm, principal := Principal} = C,

    Options = sets:from_list(
        maps:get(flags, C, [renewable, proxiable, forwardable])
    ),
    Lifetime = maps:get(lifetime, C, 4 * 3600),
    ETypes = maps:get(etypes, C, krb_crypto:default_etypes()),
    Nonce = rand:uniform(1 bsl 31),

    ReqBody = #'KDC-REQ-BODY'{
        'kdc-options' = krb_proto:encode_kdc_flags(Options),
        cname = #'PrincipalName'{
            'name-type' = 1,
            'name-string' = Principal
        },
        sname = #'PrincipalName'{
            'name-type' = 2,
            'name-string' = ["krbtgt", Realm]
        },
        realm = Realm,
        till = krb_proto:system_time_to_krbtime(
            erlang:system_time(second) + Lifetime, second
        ),
        nonce = Nonce,
        etype = ETypes
    },
    Req = #'KDC-REQ'{
        pvno = 5,
        'msg-type' = 10,
        padata = [],
        'req-body' = ReqBody
    },
    S1 = S0#?MODULE{nonce = Nonce},
    {ok, Pid} = krb_req_fsm:start_link(
        'AS-REQ', Req, ['AS-REP', 'KRB-ERROR'], P
    ),
    case krb_req_fsm:await(Pid) of
        {ok, Msg} ->
            auth(krb, Msg, S1);
        {error, Msg = #'KRB-ERROR'{}} ->
            auth(krb, Msg, S1);
        {error, Why} ->
            S2 = S1#?MODULE{result = {error, Why}},
            {next_state, done, S2}
    end;
auth(krb, R0 = #'KDC-REP'{}, S0 = #?MODULE{nonce = Nonce, key = Key}) ->
    NowKrb = krb_proto:system_time_to_krbtime(
        erlang:system_time(second), second
    ),

    case krb_proto:decrypt(Key, as_rep_encpart, R0) of
        {ok, R1} ->
            #'KDC-REP'{'enc-part' = EP} = R1,

            Err =
                case EP of
                    #'EncKDCRepPart'{nonce = Nonce, endtime = End, flags = Flags} ->
                        EndBin = iolist_to_binary([End]),
                        if
                            (EndBin > NowKrb) ->
                                case sets:is_element(initial, Flags) of
                                    true -> none;
                                    false -> {bad_flags, sets:to_list(Flags)}
                                end;
                            true ->
                                {bad_endtime, End}
                        end;
                    #'EncKDCRepPart'{nonce = BadNonce} ->
                        {bad_nonce, BadNonce};
                    _ ->
                        bad_encpart_rec
                end,
            case Err of
                none ->
                    #?MODULE{config = #{principal := Principal}} = S0,
                    T = krb_proto:ticket_from_rep(Principal, R1),
                    S1 = S0#?MODULE{result = {ok, T}},
                    {next_state, done, S1};
                _ ->
                    S1 = S0#?MODULE{result = {error, {invalid_enc_part, Err}}},
                    {next_state, done, S1}
            end;
        {error, Why} ->
            S1 = S0#?MODULE{result = {error, {decrypt_failed, Why}}},
            {next_state, done, S1}
    end;
auth(
    krb,
    #'KRB-ERROR'{'error-code' = 'KDC_ERR_PREAUTH_REQUIRED'},
    S0 = #?MODULE{}
) ->
    S1 = S0#?MODULE{result = {error, preauth_required}},
    {next_state, done, S1};
auth(
    krb,
    #'KRB-ERROR'{'error-code' = 'KDC_ERR_PREAUTH_FAILED'},
    S0 = #?MODULE{}
) ->
    S1 = S0#?MODULE{result = {error, bad_key}},
    {next_state, done, S1};
auth(
    krb,
    #'KRB-ERROR'{'error-code' = 'KRB_AP_ERR_BAD_INTEGRITY'},
    S0 = #?MODULE{}
) ->
    S1 = S0#?MODULE{result = {error, bad_key}},
    {next_state, done, S1};
auth(
    krb,
    #'KRB-ERROR'{'error-code' = 'KDC_ERR_ETYPE_NOSUPP'},
    S0 = #?MODULE{}
) ->
    S1 = S0#?MODULE{result = {error, no_matching_etypes}},
    {next_state, done, S1};
auth(
    krb,
    #'KRB-ERROR'{'error-code' = 'KDC_ERR_C_PRINCIPAL_UNKNOWN'},
    S0 = #?MODULE{}
) ->
    S1 = S0#?MODULE{result = {error, bad_principal}},
    {next_state, done, S1};
auth(
    krb,
    #'KRB-ERROR'{'error-code' = 'KDC_ERR_PRINCIPAL_NOT_UNIQUE'},
    S0 = #?MODULE{}
) ->
    S1 = S0#?MODULE{result = {error, bad_principal}},
    {next_state, done, S1};
auth(
    krb,
    #'KRB-ERROR'{'error-code' = 'KDC_ERR_POLICY'},
    S0 = #?MODULE{}
) ->
    S1 = S0#?MODULE{result = {error, bad_principal}},
    {next_state, done, S1};
auth(
    krb,
    #'KRB-ERROR'{'error-code' = 'KRB_ERR_GENERIC', 'e-text' = Txt},
    S0 = #?MODULE{}
) ->
    S1 = S0#?MODULE{result = {error, {krb5, generic, Txt}}},
    {next_state, done, S1};
auth(
    krb,
    #'KRB-ERROR'{'error-code' = Other},
    S0 = #?MODULE{}
) ->
    S1 = S0#?MODULE{result = {error, {krb5, Other}}},
    {next_state, done, S1}.
