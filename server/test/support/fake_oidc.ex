defmodule Wx.FakeOIDC do
  @moduledoc """
  An OpenID Connect provider on a local port, for tests of Wx.OIDC: its configuration, its
  keys, the token endpoint and userinfo, like Authelia's or Pocket ID's. `start/0` starts it;
  `code/3` makes a code the token endpoint answers with an ID token of these claims.
  """

  use Plug.Router

  plug :match
  plug Plug.Parsers, parsers: [:urlencoded]
  plug :dispatch

  @client_id "wx-test"
  @client_secret "wx-test-secret"

  def client_id, do: @client_id
  def client_secret, do: @client_secret

  @doc "Starts it: `%{issuer:, key:}` (the key signs its tokens)."
  def start do
    key = JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.merge(%{"kid" => "test-key"})
    {:ok, codes} = Agent.start_link(fn -> %{} end)
    {:ok, server} = Bandit.start_link(plug: {__MODULE__, %{}}, port: 0, ip: :loopback, startup_log: false)
    {:ok, {_ip, port}} = ThousandIsland.listener_info(server)
    issuer = "http://localhost:#{port}"
    :persistent_term.put({__MODULE__, port}, %{issuer: issuer, key: key, codes: codes})
    %{issuer: issuer, key: key, codes: codes, server: server}
  end

  @doc """
  A code for these claims: the ID token gets `iss`, `aud`, `exp`, `iat` and the `nonce`
  unless `claims` says otherwise. `userinfo:` is what userinfo answers (default: the claims).
  `key:` signs the token with another key.
  """
  def code(idp, nonce, claims, opts \\ []) do
    now = System.system_time(:second)
    id = Map.merge(%{"iss" => idp.issuer, "aud" => @client_id, "exp" => now + 300, "iat" => now, "nonce" => nonce}, claims)
    code = Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
    Agent.update(idp.codes, &Map.put(&1, code, %{id: id, userinfo: Keyword.get(opts, :userinfo, claims), key: Keyword.get(opts, :key, idp.key)}))
    code
  end

  @doc "Serves `bytes` at `/pictures/<name>`, as Pocket ID serves people's pictures; its address."
  def picture(idp, name, bytes) do
    Agent.update(idp.codes, &Map.put(&1, {:picture, name}, bytes))
    "#{idp.issuer}/pictures/#{name}"
  end

  @doc "A JWK that isn't the provider's."
  def other_key, do: JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.merge(%{"kid" => "test-key"})

  defp idp(conn), do: :persistent_term.get({__MODULE__, conn.port})

  get "/.well-known/openid-configuration" do
    %{issuer: issuer} = idp(conn)

    json(conn, %{
      issuer: issuer,
      authorization_endpoint: issuer <> "/authorize",
      token_endpoint: issuer <> "/token",
      userinfo_endpoint: issuer <> "/userinfo",
      jwks_uri: issuer <> "/jwks",
      response_types_supported: ["code"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["RS256"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
      grant_types_supported: ["authorization_code"],
      scopes_supported: ["openid", "email", "profile", "groups"]
    })
  end

  get "/jwks" do
    {_, public} = idp(conn).key |> JOSE.JWK.to_public() |> JOSE.JWK.to_map()
    json(conn, %{keys: [Map.merge(public, %{"use" => "sig", "alg" => "RS256"})]})
  end

  post "/token" do
    %{codes: codes} = idp(conn)
    # client_secret_basic or client_secret_post, as the provider says it takes.
    authorized =
      conn |> get_req_header("authorization") |> List.first() == "Basic " <> Base.encode64("#{@client_id}:#{@client_secret}") or
        (conn.body_params["client_id"] == @client_id and conn.body_params["client_secret"] == @client_secret)
    code = conn.body_params["code"]
    # Used once.
    found = Agent.get_and_update(codes, &Map.pop(&1, code))

    cond do
      not authorized -> conn |> send_resp(401, ~s({"error":"invalid_client"}))
      is_nil(found) -> conn |> put_resp_content_type("application/json") |> send_resp(400, ~s({"error":"invalid_grant"}))
      true ->
        access = Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
        Agent.update(codes, &Map.put(&1, {:access, access}, found.userinfo))
        {_, id_token} = found.key |> JOSE.JWT.sign(%{"alg" => "RS256", "kid" => "test-key"}, found.id) |> JOSE.JWS.compact()
        json(conn, %{access_token: access, token_type: "Bearer", expires_in: 300, id_token: id_token})
    end
  end

  get "/userinfo" do
    %{codes: codes} = idp(conn)

    with "Bearer " <> access <- conn |> get_req_header("authorization") |> List.first() || "",
         %{} = info <- Agent.get(codes, &Map.get(&1, {:access, access})) do
      json(conn, info)
    else
      _ -> send_resp(conn, 401, "")
    end
  end

  get "/pictures/:name" do
    case Agent.get(idp(conn).codes, &Map.get(&1, {:picture, name})) do
      nil -> send_resp(conn, 404, "")
      bytes -> conn |> put_resp_content_type("image/png") |> send_resp(200, bytes)
    end
  end

  match _, do: send_resp(conn, 404, "")

  defp json(conn, body), do: conn |> put_resp_content_type("application/json") |> send_resp(200, Jason.encode!(body))
end
