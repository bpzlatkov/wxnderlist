defmodule Wx.OIDC do
  @moduledoc """
  Signing in on the web with the server's own identity provider (OpenID Connect), such as
  Authelia or Pocket ID: docs/self-hosting.md, "Signing in with your identity provider".
  Off unless `OIDC_ISSUER` is set. One provider per server.

  1. `start/0`: the browser goes to the provider with a random `state`, `nonce` and PKCE
     verifier, which its session keeps (`WxWeb.OIDCController`).
  2. `finish/3`: the provider sends it back with a code. `oidcc` trades the code for tokens
     and checks the ID token (signature, issuer, audience, expiry, nonce); the provider's
     userinfo adds what the ID token leaves out (Authelia puts email and groups there).
  3. The account: the one this provider account signed in to before; else the one with its
     email, when the provider says the email is verified (it's linked then, which the
     security log and the account's email say), but never an admin's; else a new one, only
     for someone in `OIDC_ALLOWED_GROUP`. With `OIDC_ALLOWED_GROUP`, signing in needs that
     group every time. Someone signed in links their own (`start/1` with their id): that's
     how an admin does.
  4. `OIDC_ADMIN_GROUP` (self-hosted): people in it are made admins when they sign in, and
     people not in it members (never the last admin).

  `OIDC_ONLY=on` turns off sign-in codes by email: the web shows only this. Sign-in links
  (Add a Device, an admin's) and codes from another device still work, so the apps sign in
  with those.
  """

  require Logger
  import Ecto.Query
  alias Wx.{Accounts, Repo, User}

  @provider Wx.OIDC.Provider

  @doc "The settings (`:oidc` in the app env, from OIDC_* in runtime.exs), or nil when it's off."
  def config, do: Application.get_env(:wxnderlist, :oidc)

  def on?, do: is_map(config())

  @doc "Only this signs in on the web: no sign-in codes by email."
  def only?, do: on?() and config()[:only] == true

  @doc "Whether signing in makes an account for someone who has none: only for `OIDC_ALLOWED_GROUP`."
  def makes_accounts?, do: on?() and is_binary(config()[:allowed_group])

  @doc "What the button and messages call the provider."
  def name, do: (config() || %{})[:name] || "Single sign-on"

  @doc "The provider's configuration and keys, fetched and kept fresh (`oidcc`), when it's on."
  def children do
    if on?() do
      c = config()
      # A provider that doesn't answer is asked again, a second to a minute later: never stopping,
      # which would take the server down with it.
      [{Oidcc.ProviderConfiguration.Worker,
        %{issuer: c.issuer, name: provider(), backoff_type: :random_exponential, backoff_min: 1_000, backoff_max: 60_000,
          provider_configuration_opts: %{quirks: %{allow_unsafe_http: local_http?(c.issuer)}}}}]
    else
      []
    end
  end

  # Plain http only for a provider on this machine (development, tests).
  defp local_http?(issuer) do
    %URI{scheme: scheme, host: host} = URI.parse(issuer)
    scheme == "http" and host in ["localhost", "127.0.0.1", "::1"]
  end

  defp provider, do: config()[:provider] || @provider

  def redirect_uri, do: Wx.Emails.url("/auth/oidc/callback")

  @doc """
  Where to send the browser, and what its session keeps until it comes back:
  `{:ok, url, %{"state" => …, "nonce" => …, "verifier" => …}}`.
  """
  def start(link_user_id \\ nil) do
    c = config()
    pending = %{"state" => random(), "nonce" => random(), "verifier" => random(), "link" => link_user_id}

    opts = %{redirect_uri: redirect_uri(), scopes: c.scopes, state: pending["state"], nonce: pending["nonce"], pkce_verifier: pending["verifier"]}

    case Oidcc.create_redirect_url(provider(), c.client_id, c.client_secret, opts) do
      {:ok, url} -> {:ok, IO.iodata_to_binary(url), pending}
      {:error, reason} -> failed(:start, reason)
    end
  catch
    # The provider's configuration isn't there yet (it was down when the server started).
    :exit, reason -> failed(:start, reason)
  end

  @doc """
  The provider sent the browser back: `params` are its query, `pending` what `start/1` gave
  the session. `{:ok, %{user:, token:, new_user:, new_account:}}` like any sign-in, or
  `{:error, reason}` (`message/1` says it in words). When `start/1` was given someone's id,
  that's who is linked (`{:ok, :linked}`): `opts[:signed_in]` must be them.
  """
  def finish(params, pending, opts \\ [])

  def finish(%{"code" => code, "state" => state}, %{"state" => expected, "nonce" => nonce, "verifier" => verifier} = pending, opts)
      when is_binary(code) and is_binary(state) and is_binary(expected) do
    c = config()

    with true <- Plug.Crypto.secure_compare(state, expected) || {:error, :expired},
         {:ok, token} <- retrieve(code, %{redirect_uri: redirect_uri(), nonce: nonce, pkce_verifier: verifier}),
         claims = claims(token, c) do
      case pending["link"] do
        nil -> signed_in(claims, c, opts)
        id -> link_signed_in(id, opts[:signed_in], claims, c)
      end
    end
  end

  def finish(%{"error" => "access_denied"}, _pending, _opts), do: {:error, :cancelled}

  # The provider's own error code (RFC 6749: a short word like invalid_scope), for whoever runs it.
  def finish(%{"error" => error}, _pending, _opts) when is_binary(error) do
    Logger.warning("OIDC sign-in failed at the provider: #{String.replace(error, ~r/[^a-z_]/, "") |> String.slice(0, 40)}")
    {:error, :provider}
  end

  def finish(_params, _pending, _opts), do: {:error, :expired}

  defp signed_in(claims, c, opts) do
    with {:ok, user, new?, guessed?} <- account(claims, c) do
      admins(user, claims, c)
      Wx.OIDC.Picture.later(user, claims, c)
      Wx.Security.signed_in(user, opts[:device], "oidc", new?)
      {:ok, %{user: user, token: Accounts.issue_token(user, opts[:device]), new_user: new?, new_account: guessed?}}
    end
  end

  # Linking from Settings: the browser is signed in as the person who asked, and their provider
  # account isn't another account's here.
  defp link_signed_in(id, %User{id: id, kind: "person"} = user, %{"iss" => iss, "sub" => sub} = claims, c) when is_binary(iss) and is_binary(sub) do
    with :ok <- allowed(claims, c) do
      case Repo.one(from u in User, where: u.oidc_issuer == ^iss and u.oidc_sub == ^sub and is_nil(u.deleted_at), select: u.id) do
        nil -> with({:ok, _, _, _} <- link(user, iss, sub, :any), do: picture(user, claims, c))
        ^id -> picture(user, claims, c)
        _other -> {:error, :identity_taken}
      end
    end
  end

  defp link_signed_in(_id, _signed_in, _claims, _c), do: {:error, :expired}

  defp picture(user, claims, c) do
    Wx.OIDC.Picture.later(user, claims, c)
    {:ok, :linked}
  end

  defp retrieve(code, opts) do
    c = config()

    case Oidcc.retrieve_token(code, provider(), c.client_id, c.client_secret, opts) do
      {:ok, %Oidcc.Token{} = token} -> {:ok, token}
      {:error, reason} -> failed(:token, reason)
    end
  catch
    :exit, reason -> failed(:token, reason)
  end

  # The checked ID token's claims, with the userinfo's added (the signed ID token wins where both say).
  defp claims(%Oidcc.Token{id: %Oidcc.Token.Id{claims: id_claims}} = token, c) do
    case Oidcc.retrieve_userinfo(token, provider(), c.client_id, c.client_secret, %{}) do
      {:ok, info} when is_map(info) -> Map.merge(info, id_claims)
      _ -> id_claims
    end
  catch
    :exit, _ -> id_claims
  end

  defp failed(step, reason) do
    Logger.warning("OIDC sign-in failed at #{step}: #{reason(reason)}")
    {:error, :provider}
  end

  # What went wrong, never what it was about: no code, token, claim's value or address.
  @doc false
  def reason({:missing_claim, {claim, _expected}, _claims}) when is_binary(claim), do: "the ID token's #{claim} isn't this server's"
  def reason({:http_error, status, _body}) when is_integer(status), do: "the provider answered #{status}"
  def reason(reason) when is_atom(reason), do: to_string(reason)
  def reason(reason) when is_tuple(reason) and is_atom(elem(reason, 0)), do: to_string(elem(reason, 0))
  def reason(_), do: "unknown"

  # ── The account ─────────────────────────────────────────────────────────

  defp account(%{"iss" => iss, "sub" => sub} = claims, c) when is_binary(iss) and is_binary(sub) do
    with :ok <- allowed(claims, c) do
      case Repo.one(from u in User, where: u.oidc_issuer == ^iss and u.oidc_sub == ^sub and is_nil(u.deleted_at)) do
        %User{} = user -> {:ok, user, false, false}
        nil -> by_email(claims, iss, sub, c)
      end
    end
  end

  defp account(_claims, _c), do: {:error, :provider}

  # The groups the provider says, or nil when it says none (the claim isn't there).
  defp groups(claims, c) do
    case claims[c.groups_claim] do
      groups when is_list(groups) -> Enum.filter(groups, &is_binary/1)
      group when is_binary(group) -> [group]
      _ -> nil
    end
  end

  # Someone refused for their groups is logged with why, for whoever runs the server: the
  # groups the provider said, or, when it said none, the names of the claims it did send.
  defp allowed(claims, c) do
    groups = groups(claims, c)

    cond do
      not is_binary(c[:allowed_group]) ->
        :ok

      is_list(groups) and c.allowed_group in groups ->
        :ok

      is_list(groups) ->
        Logger.warning("OIDC sign-in refused: #{inspect(c.groups_claim)} doesn't have OIDC_ALLOWED_GROUP #{inspect(c.allowed_group)}; it has #{names(groups)}")
        {:error, :not_in_group}

      true ->
        Logger.warning("OIDC sign-in refused: no #{inspect(c.groups_claim)} claim in the ID token or userinfo (is the groups scope allowed?); the claims are #{names(Map.keys(claims))}")
        {:error, :not_in_group}
    end
  end

  defp names([]), do: "none"
  defp names(names), do: names |> Enum.filter(&is_binary/1) |> Enum.take(30) |> Enum.map_join(", ", &inspect(String.slice(&1, 0, 60)))

  defp by_email(claims, iss, sub, c) do
    email = Wx.SignIn.normalize(if is_binary(claims["email"]), do: claims["email"], else: "")

    cond do
      not Wx.SignIn.address?(email) -> {:error, :no_email}
      not verified?(claims, c) -> {:error, :unverified}
      user = Accounts.get_user_by_email(email) -> link(user, iss, sub, :by_email)
      makes_accounts?() -> create(claims, email, iss, sub)
      true -> {:error, :not_added}
    end
  end

  defp verified?(claims, c), do: c[:trust_email] == true or claims["email_verified"] in [true, "true"]

  # By email, never an admin's account: whoever can make the provider say an admin's address
  # is theirs would be one. An admin signs in another way and links theirs in Settings.
  defp link(%User{kind: "person"} = user, iss, sub, how) do
    cond do
      user.oidc_issuer == iss and is_binary(user.oidc_sub) and user.oidc_sub != sub -> {:error, :linked_elsewhere}
      how == :by_email and Wx.People.admin?(user) -> {:error, :admin}
      true -> linked(user, iss, sub)
    end
  end

  defp link(_user, _iss, _sub, _how), do: {:error, :not_added}

  defp linked(user, iss, sub) do
    Repo.update_all(where(User, id: ^user.id), set: [oidc_issuer: iss, oidc_sub: sub])
    Wx.Security.record(user, :oidc_linked, name: name())
    user |> Wx.Emails.account_changed(:oidc_linked, name: name()) |> Wx.Mailer.send("account_changed")

    # Someone an admin added, signing in for the first time: new to them.
    case Wx.SelfHosted.on?() && Wx.Security.first_sign_in(user) do
      %{"guessed" => guessed?} -> {:ok, Repo.get!(User, user.id), true, guessed?}
      _ -> {:ok, Repo.get!(User, user.id), false, false}
    end
  end

  defp create(claims, email, iss, sub) do
    given = Enum.find([claims["name"], claims["preferred_username"]], &(is_binary(&1) and String.trim(&1) != ""))
    name = if given, do: given |> String.trim() |> String.slice(0, Wx.Limits.get(:name_length)), else: Wx.SignIn.guess_name(email)

    with true <- Repo.aggregate(where(User, [u], u.kind == "person" and is_nil(u.deleted_at)), :count) < Wx.People.max() || {:error, :full},
         {:ok, user} <- Accounts.create_user(%{"email" => email, "name" => name}, by: :oidc) do
      Repo.update_all(where(User, id: ^user.id), set: [oidc_issuer: iss, oidc_sub: sub])
      {:ok, _} = Wx.SampleList.create(user)
      Wx.Security.record(user, :oidc_account, name: name())
      Wx.People.changed()
      {:ok, Repo.get!(User, user.id), true, is_nil(given)}
    else
      {:error, :full} ->
        {:error, :full}

      {:error, :closed} ->
        {:error, :not_added}

      {:error, _} ->
        {:error, :provider}
    end
  end

  # People in the admin group are admins, and people not in it members, on a self-hosted
  # server. Only when the provider said the groups: a missing claim changes nothing.
  defp admins(%User{kind: "person"} = user, claims, c) do
    groups = groups(claims, c)

    if Wx.SelfHosted.on?() and is_binary(c[:admin_group]) and is_list(groups) do
      # The last admin stays one (Wx.People says so): nothing to do about that here.
      Wx.People.set_admin(:command_line, user.id, c.admin_group in groups)
    end

    :ok
  end

  defp admins(_user, _claims, _c), do: :ok

  @doc "What to tell someone whose sign-in didn't finish (nil: they cancelled it)."
  def message(:cancelled), do: nil
  def message(:expired), do: "That sign-in took too long, or began in another browser. Try again."
  def message(:not_in_group), do: "Your #{name()} account isn't allowed on this server. " <> Wx.SelfHosted.ask()
  def message(:not_added), do: "There's no account here for you. " <> Wx.SelfHosted.ask()
  def message(:no_email), do: "#{name()} didn't share your email address, so there's no account to sign in to. Ask whoever runs it to allow the email scope."
  def message(:unverified), do: "#{name()} didn't say your email address is verified, so it can't sign in to the account with that address. " <> Wx.SelfHosted.ask()
  def message(:admin), do: "That's an admin's account: it isn't linked by email. Sign in another way, then link your #{name()} account in Settings ▸ Account."
  def message(:identity_taken), do: "That #{name()} account already signs in to another account here."
  def message(:full), do: "This server has as many people as it can. " <> Wx.SelfHosted.ask()
  def message(:linked_elsewhere), do: "The account with your email address signs in with another #{name()} account."
  def message(_), do: "Signing in with #{name()} didn't work. Try again."

  defp random, do: :crypto.strong_rand_bytes(32) |> Base.url_encode64(padding: false)
end
