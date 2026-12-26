defmodule WxWeb.OIDCTest do
  @moduledoc """
  Signing in with the server's identity provider (Wx.OIDC), against a provider on a local port
  (Wx.FakeOIDC): there and back in a browser, which account it signs in to, who gets one, admins,
  what it refuses, and `OIDC_ONLY`.
  """
  # Not async: it changes the app's settings.
  use WxWeb.ConnCase, async: false

  import Phoenix.LiveViewTest, only: [live: 2, has_element?: 2, has_element?: 3]
  import Wx.{SelfHostedHelpers, SyncHelpers}
  alias Wx.{FakeOIDC, Repo, User}

  setup do
    idp = FakeOIDC.start()
    provider = :"oidc_provider_#{System.unique_integer([:positive])}"

    start_supervised!(
      {Oidcc.ProviderConfiguration.Worker, %{issuer: idp.issuer, name: provider, provider_configuration_opts: %{quirks: %{allow_unsafe_http: true}}}}
    )

    oidc(%{issuer: idp.issuer, client_id: FakeOIDC.client_id(), client_secret: FakeOIDC.client_secret(), name: "Pocket ID",
      scopes: ~w(openid email profile groups), groups_claim: "groups", provider: provider})

    {:ok, idp: idp}
  end

  defp oidc(settings), do: setting(:oidc, settings)
  defp also(more), do: setting(:oidc, Map.merge(Application.get_env(:wxnderlist, :oidc), more))

  # To the provider: where it was sent, with what to check it by.
  defp go do
    conn = build_conn() |> get("/auth/oidc")
    url = redirected_to(conn, 302)
    query = url |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()
    {conn, url, query}
  end

  # The whole way: to the provider, which says these claims, and back.
  defp sign_in_as(idp, claims, opts \\ []) do
    {conn, _url, q} = go()
    code = FakeOIDC.code(idp, q["nonce"], claims, opts)
    conn |> recycle() |> get("/auth/oidc/callback", %{"code" => code, "state" => q["state"]})
  end

  # Signed in as `user`, linking their account at the provider from Settings.
  defp link_as(idp, user, claims) do
    conn =
      build_conn()
      |> Plug.Test.init_test_session(%{})
      |> put_session(:token, Wx.Accounts.issue_token(user, "Web"))
      |> post("/auth/oidc/link")

    q = conn |> redirected_to(302) |> URI.parse() |> Map.fetch!(:query) |> URI.decode_query()
    code = FakeOIDC.code(idp, q["nonce"], claims)
    conn |> recycle() |> get("/auth/oidc/callback", %{"code" => code, "state" => q["state"]})
  end

  defp signed_in(conn) do
    assert redirected_to(conn, 302) =~ ~r{^/(app|welcome)}
    conn |> get_session(:token) |> Wx.Accounts.user_for_token()
  end

  defp refused(conn, text) do
    html = html_response(conn, 200)
    assert html =~ text
    refute get_session(conn, :token)
    html
  end

  defp claims(sub, email, extra \\ %{}), do: Map.merge(%{"sub" => sub, "email" => email, "email_verified" => true, "name" => "Ann Avery"}, extra)

  test "the browser goes to the provider with a state, a nonce and a PKCE challenge, back to this server" do
    {_conn, url, q} = go()
    assert url =~ ~r{^http://localhost:\d+/authorize\?}
    assert q["client_id"] == FakeOIDC.client_id() and q["response_type"] == "code"
    assert q["redirect_uri"] == Wx.Emails.url("/auth/oidc/callback")
    assert q["code_challenge_method"] == "S256" and byte_size(q["code_challenge"]) == 43
    assert byte_size(q["state"]) >= 43 and byte_size(q["nonce"]) >= 43
    assert q["scope"] =~ "openid"
  end

  test "an account with the provider's verified email: linked, signed in, and said so", %{idp: idp} do
    ann = user!("ann")
    user = idp |> sign_in_as(claims("ann-sub", ann.email)) |> signed_in()
    assert user.id == ann.id
    assert %{oidc_sub: "ann-sub"} = Repo.get!(User, ann.id)
    kinds = for e <- Wx.Security.events(ann), do: e.kind
    assert "oidc_linked" in kinds and "signed_in" in kinds
    assert Enum.any?(Wx.Security.events(ann), &(Wx.Security.describe(&1) =~ "with Pocket ID"))
    email = ann.email
    assert_received {:email, %{subject: "Your Wxnderlist account changed", to: [{_, ^email}], text_body: "Your Wxnderlist account can now sign in with your Pocket ID account." <> _}}

    # Next time it's found by the provider's account, whatever the email says now.
    again = idp |> sign_in_as(claims("ann-sub", "ann-new@example.com")) |> signed_in()
    assert again.id == user.id
  end

  test "an email the provider doesn't say is verified links nothing, unless the server trusts it", %{idp: idp} do
    ann = user!("ann")
    idp |> sign_in_as(claims("ann-sub", ann.email, %{"email_verified" => false})) |> refused("didn&#39;t say your email address is verified")
    assert is_nil(Repo.get!(User, ann.id).oidc_sub)

    also(%{trust_email: true})
    assert idp |> sign_in_as(claims("ann-sub", ann.email, %{"email_verified" => false})) |> signed_in() |> Map.get(:id) == ann.id
  end

  test "the account with that email already signs in with another account there: refused", %{idp: idp} do
    ann = user!("ann")
    idp |> sign_in_as(claims("ann-sub", ann.email)) |> signed_in()
    idp |> sign_in_as(claims("someone-else", ann.email)) |> refused("signs in with another Pocket ID account")
  end

  test "someone with no account: none is made, unless they're in the allowed group", %{idp: idp} do
    self_host()
    idp |> sign_in_as(claims("new-sub", "new@example.com")) |> refused("Ask whoever runs this server to add you.")
    refute Wx.Accounts.get_user_by_email("new@example.com")

    also(%{allowed_group: "wxnderlist"})
    idp |> sign_in_as(claims("new-sub", "new@example.com", %{"groups" => ["other"]})) |> refused("isn&#39;t allowed on this server")
    refute Wx.Accounts.get_user_by_email("new@example.com")

    conn = sign_in_as(idp, claims("new-sub", "new@example.com", %{"groups" => ["wxnderlist"]}))
    user = signed_in(conn)
    assert %{email: "new@example.com", name: "Ann Avery", oidc_sub: "new-sub", server_admin: false} = Repo.get!(User, user.id)
    assert ["signed_in", "oidc_account"] == for(e <- Wx.Security.events(user), do: e.kind)
    # Its name came from the provider: no question about it.
    refute redirected_to(conn, 302) == "/welcome"
  end

  test "the allowed group is needed every time, and a provider that doesn't say the groups lets nobody in", %{idp: idp} do
    ann = user!("ann")
    also(%{allowed_group: "wxnderlist"})
    idp |> sign_in_as(claims("ann-sub", ann.email, %{"groups" => ["wxnderlist"]})) |> signed_in()
    idp |> sign_in_as(claims("ann-sub", ann.email, %{"groups" => []})) |> refused("isn&#39;t allowed on this server")
    idp |> sign_in_as(claims("ann-sub", ann.email)) |> refused("isn&#39;t allowed on this server")
  end

  test "a refusal for the groups says why in the log: the groups said, or the claims there were", %{idp: idp} do
    ann = user!("ann")
    also(%{allowed_group: "wxnderlist"})

    log = ExUnit.CaptureLog.capture_log(fn -> idp |> sign_in_as(claims("ann-sub", ann.email, %{"groups" => ["todo", "admins"]})) |> refused("isn&#39;t allowed") end)
    assert log =~ ~s(OIDC sign-in refused: "groups" doesn't have OIDC_ALLOWED_GROUP "wxnderlist"; it has "todo", "admins")

    log = ExUnit.CaptureLog.capture_log(fn -> idp |> sign_in_as(claims("ann-sub", ann.email)) |> refused("isn&#39;t allowed") end)
    assert log =~ ~s(OIDC sign-in refused: no "groups" claim in the ID token or userinfo)
    assert log =~ ~s("email")
    refute log =~ ann.email
  end

  # The picture is taken in the background: wait for it.
  defp pictures_taken do
    for pid <- Task.Supervisor.children(Wx.RequestSupervisor) do
      ref = Process.monitor(pid)
      assert_receive {:DOWN, ^ref, :process, _, _}
    end
  end

  @png <<0x89, "PNG", 0x0D, 0x0A, 0x1A, 0x0A, "first picture">>
  @jpeg <<0xFF, 0xD8, 0xFF, 0xE0, "second picture">>

  test "the provider's picture is used unless they chose one, and kept in step with it", %{idp: idp} do
    ann = user!("ann")
    url = FakeOIDC.picture(idp, "ann", @png)
    idp |> sign_in_as(claims("ann-sub", ann.email, %{"picture" => url})) |> signed_in()
    pictures_taken()
    first = Repo.get!(User, ann.id)
    assert first.avatar_key =~ ~r"\Aavatars/#{ann.id}/" and first.oidc_avatar_key == first.avatar_key
    assert Wx.Storage.Memory.get(first.avatar_key) == @png
    assert first.revision > ann.revision

    # The same picture again: nothing changes.
    idp |> sign_in_as(claims("ann-sub", ann.email, %{"picture" => url})) |> signed_in()
    pictures_taken()
    assert Repo.get!(User, ann.id).revision == first.revision

    # Changed at the provider: the new one, and the old one's bytes go.
    FakeOIDC.picture(idp, "ann", @jpeg)
    idp |> sign_in_as(claims("ann-sub", ann.email, %{"picture" => url})) |> signed_in()
    pictures_taken()
    second = Repo.get!(User, ann.id)
    assert second.avatar_key != first.avatar_key and Wx.Storage.Memory.get(second.avatar_key) == @jpeg

    # One she chose herself stays.
    own = "avatars/#{ann.id}/#{Wx.UUIDv7.generate()}"
    Wx.Storage.Memory.put(own, @png)
    assert {:ok, _} = Wx.Api.Router.request("PUT", "users/#{ann.id}", %{"revision" => second.revision, "avatar_key" => own}, second)
    FakeOIDC.picture(idp, "ann", @png)
    idp |> sign_in_as(claims("ann-sub", ann.email, %{"picture" => url})) |> signed_in()
    pictures_taken()
    assert Repo.get!(User, ann.id).avatar_key == own

    # Removing it brings the provider's back.
    current = Repo.get!(User, ann.id)
    assert {:ok, _} = Wx.Api.Router.request("PUT", "users/#{ann.id}", %{"revision" => current.revision, "avatar_key" => nil}, current)
    idp |> sign_in_as(claims("ann-sub", ann.email, %{"picture" => url})) |> signed_in()
    pictures_taken()
    back = Repo.get!(User, ann.id)
    assert back.avatar_key && Wx.Storage.Memory.get(back.avatar_key) == @png
  end

  test "a picture is taken only from the provider's address, only if it's an image, and not when OIDC_PICTURE is off", %{idp: idp} do
    ann = user!("ann")
    other_host = String.replace(FakeOIDC.picture(idp, "ann", @png), "localhost", "127.0.0.1")
    not_image = FakeOIDC.picture(idp, "text", "<html>not a picture</html>")

    log =
      ExUnit.CaptureLog.capture_log(fn ->
        for url <- [other_host, not_image, idp.issuer <> "/pictures/missing"] do
          idp |> sign_in_as(claims("ann-sub", ann.email, %{"picture" => url})) |> signed_in()
          pictures_taken()
        end
      end)

    assert Repo.get!(User, ann.id).avatar_key == nil
    assert log =~ "OIDC picture not taken: its address isn't at OIDC_ISSUER's scheme, host and port"
    assert log =~ "OIDC picture not taken: it isn't a JPEG, PNG, WebP or GIF"
    assert log =~ "OIDC picture not taken: the provider answered 404"
    refute log =~ "/pictures/"

    also(%{picture: false})
    idp |> sign_in_as(claims("ann-sub", ann.email, %{"picture" => FakeOIDC.picture(idp, "ann", @png)})) |> signed_in()
    pictures_taken()
    assert Repo.get!(User, ann.id).avatar_key == nil
  end

  test "linking from Settings takes the picture too", %{idp: idp} do
    ann = user!("ann")
    url = FakeOIDC.picture(idp, "ann", @png)
    link_as(idp, ann, claims("ann-sub", ann.email, %{"picture" => url}))
    pictures_taken()
    assert Wx.Storage.Memory.get(Repo.get!(User, ann.id).avatar_key) == @png
  end

  test "groups and email from userinfo count, as Authelia gives them", %{idp: idp} do
    also(%{allowed_group: "wxnderlist"})
    self_host()
    info = %{"sub" => "bob-sub", "email" => "bob@example.com", "email_verified" => true, "groups" => ["wxnderlist"], "name" => "Bob Burns"}
    user = idp |> sign_in_as(%{"sub" => "bob-sub"}, userinfo: info) |> signed_in()
    assert user.email == "bob@example.com" and user.name == "Bob Burns"
  end

  test "the admin group makes admins, and leaving it makes members, never the last admin", %{idp: idp} do
    self_host()
    also(%{admin_group: "admins"})
    ann = admin!("Ann")
    bob = person!("Bob")

    idp |> sign_in_as(claims("bob-sub", bob.email, %{"groups" => ["admins"]})) |> signed_in()
    assert Repo.get!(User, bob.id).server_admin
    idp |> sign_in_as(claims("bob-sub", bob.email, %{"groups" => []})) |> signed_in()
    refute Repo.get!(User, bob.id).server_admin

    # An admin's account is linked from Settings, not by email.
    assert idp |> link_as(ann, claims("ann-sub", ann.email)) |> redirected_to(302) == "/app/settings/account"
    # A provider that doesn't say the groups changes nothing.
    idp |> sign_in_as(claims("ann-sub", ann.email)) |> signed_in()
    assert Repo.get!(User, ann.id).server_admin
    # Ann is the only admin: she stays one.
    idp |> sign_in_as(claims("ann-sub", ann.email, %{"groups" => []})) |> signed_in()
    assert Repo.get!(User, ann.id).server_admin
  end

  test "refused: another browser's state, a code used twice, the wrong nonce, another key, someone else's token", %{idp: idp} do
    ann = user!("ann")

    # A callback this browser didn't start (someone sends you their own sign-in).
    {_conn, _url, q} = go()
    code = FakeOIDC.code(idp, q["nonce"], claims("ann-sub", ann.email))
    build_conn() |> get("/auth/oidc/callback", %{"code" => code, "state" => q["state"]}) |> refused("Try again.")

    # The same callback twice: the session's state is gone after the first.
    {conn, _url, q} = go()
    code = FakeOIDC.code(idp, q["nonce"], claims("ann-sub", ann.email))
    conn = conn |> recycle() |> get("/auth/oidc/callback", %{"code" => code, "state" => q["state"]})
    signed_in(conn)
    build_conn() |> get("/auth/oidc/callback", %{"code" => code, "state" => q["state"]}) |> refused("Try again.")

    # A state that isn't the one this browser was given.
    {conn, _url, q} = go()
    code = FakeOIDC.code(idp, q["nonce"], claims("ann-sub", ann.email))
    conn |> recycle() |> get("/auth/oidc/callback", %{"code" => code, "state" => "forged"}) |> refused("Try again.")

    # A token made for another sign-in, signed by another key, or for another client.
    for {nonce, extra, opts} <- [{"another nonce", %{}, []}, {nil, %{}, [key: FakeOIDC.other_key()]}, {nil, %{"aud" => "another-client"}, []}, {nil, %{"iss" => "https://elsewhere.example"}, []}] do
      {conn, _url, q} = go()
      code = FakeOIDC.code(idp, nonce || q["nonce"], claims("ann-sub", ann.email, extra), opts)
      conn |> recycle() |> get("/auth/oidc/callback", %{"code" => code, "state" => q["state"]}) |> refused("didn&#39;t work")
    end

    # Cancelled at the provider: back to the page, with nothing to say.
    {conn, _url, q} = go()
    html = conn |> recycle() |> get("/auth/oidc/callback", %{"error" => "access_denied", "state" => q["state"]}) |> html_response(200)
    refute html =~ "wx-error"
  end

  test "a provider that doesn't answer: the server keeps going, asks again later, and signing in says it didn't work" do
    also(%{issuer: "http://localhost:1", provider: :oidc_unreachable})
    [child] = Wx.OIDC.children()
    pid = start_supervised!(Supervisor.child_spec(child, id: :unreachable))
    Process.sleep(200)
    assert Process.alive?(pid) and Process.whereis(:oidc_unreachable) == pid
    build_conn() |> get("/auth/oidc") |> refused("Signing in with Pocket ID didn&#39;t work.")
  end

  test "an admin's account isn't linked by email: signed in, they link it in Settings, and then it signs in", %{idp: idp} do
    self_host()
    ann = admin!("Ann")
    idp |> sign_in_as(claims("ann-sub", ann.email)) |> refused("That&#39;s an admin&#39;s account")
    assert is_nil(Repo.get!(User, ann.id).oidc_sub)

    conn = link_as(idp, ann, claims("ann-sub", "anything@example.com", %{"email_verified" => false}))
    assert redirected_to(conn, 302) == "/app/settings/account"
    assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "signs in to this one now"
    assert %{oidc_sub: "ann-sub"} = Repo.get!(User, ann.id)
    assert idp |> sign_in_as(claims("ann-sub", ann.email)) |> signed_in() |> Map.get(:id) == ann.id
  end

  test "linking a provider account that already signs in to another account here: refused, back in Settings", %{idp: idp} do
    ann = user!("ann")
    bob = user!("bob")
    idp |> sign_in_as(claims("shared-sub", ann.email)) |> signed_in()
    conn = link_as(idp, bob, claims("shared-sub", ann.email))
    assert redirected_to(conn, 302) == "/app/settings/account"
    assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "already signs in to another account"
    assert is_nil(Repo.get!(User, bob.id).oidc_sub)
  end

  test "linking needs someone signed in, and a form" do
    assert build_conn() |> post("/auth/oidc/link") |> redirected_to(302) == "/sign_in"
    assert build_conn() |> get("/auth/oidc/link") |> response(404)
  end

  test "settings show whether the provider's account is linked, with a button to link it", %{idp: idp} do
    ann = user!("ann")
    conn = build_conn() |> Plug.Test.init_test_session(%{}) |> put_session(:token, Wx.Accounts.issue_token(ann, "Web"))
    {:ok, view, _html} = live(conn, "/app/settings/account")
    assert has_element?(view, "#oidc-link", "Not linked") and has_element?(view, ~s(#oidc-link form[action="/auth/oidc/link"]))
    idp |> sign_in_as(claims("ann-sub", ann.email)) |> signed_in()
    {:ok, view, _html} = live(conn, "/app/settings/account")
    assert has_element?(view, "#oidc-link", "Linked") and not has_element?(view, "#oidc-link form")
  end

  test "an error from the provider is logged by its code, never more" do
    {conn, _url, q} = go()

    log =
      ExUnit.CaptureLog.capture_log(fn ->
        conn |> recycle() |> get("/auth/oidc/callback", %{"error" => "invalid_scope", "error_description" => "ann@example.com", "state" => q["state"]}) |> refused("didn&#39;t work")
      end)

    assert log =~ "OIDC sign-in failed at the provider: invalid_scope"
    refute log =~ "ann@example.com"
  end

  # config/runtime.exs reads them for every environment but this one, so it's read here as a dev server does.
  defp from_env(env) do
    before = Map.new(env, fn {name, _} -> {name, System.get_env(name)} end)
    System.put_env(env)

    try do
      Config.Reader.read!("config/runtime.exs", env: :dev, target: :host)[:wxnderlist][:oidc]
    after
      System.put_env(before)
    end
  end

  test "OIDC_ISSUER is used as it's typed: a slash at the end has to match the provider's own" do
    client = %{"OIDC_CLIENT_ID" => "c", "OIDC_CLIENT_SECRET" => "s", "OIDC_ONLY" => nil}

    for issuer <- ["https://id.example.com", "https://id.example.com/application/o/wxnderlist/"] do
      assert %{issuer: ^issuer} = from_env(Map.put(client, "OIDC_ISSUER", issuer))
    end

    # Off without it, and not half on.
    assert from_env(Map.put(client, "OIDC_ISSUER", "")) == nil
    assert_raise RuntimeError, ~r/OIDC_CLIENT_SECRET/, fn -> from_env(%{client | "OIDC_CLIENT_SECRET" => nil} |> Map.put("OIDC_ISSUER", "https://id.example.com")) end
    assert_raise RuntimeError, ~r/OIDC_ONLY/, fn -> from_env(%{client | "OIDC_ONLY" => "on"} |> Map.put("OIDC_ISSUER", nil)) end
  end

  test "off: no button, and its addresses aren't there" do
    Application.delete_env(:wxnderlist, :oidc)
    refute build_conn() |> get("/sign_in") |> html_response(200) =~ "oidc-sign-in"
    assert build_conn() |> get("/auth/oidc") |> response(404)
    assert build_conn() |> get("/auth/oidc/callback", %{"code" => "x", "state" => "y"}) |> response(404)
  end

  test "on, the sign-in page has its button next to email" do
    html = build_conn() |> get("/sign_in") |> html_response(200)
    assert html =~ ~s(id="oidc-sign-in") and html =~ "Sign in with Pocket ID"
    assert html =~ ~s(action="/sign_in")
  end

  test "OIDC_ONLY: no email codes on the web or for the apps; links and codes from another device still sign in", %{idp: idp} do
    also(%{only: true})
    ann = user!("ann")

    html = build_conn() |> get("/sign_in") |> html_response(200)
    assert html =~ "Sign in with Pocket ID"
    refute html =~ ~s(action="/sign_in")
    build_conn() |> post("/sign_in", %{"email" => ann.email}) |> refused("Sign in with Pocket ID.")
    refute_received {:email, %{subject: "Your Wxnderlist code: " <> _}}

    # The apps hear there are no email codes, and ask for one from another device.
    assert %{"email_codes" => false} = build_conn() |> get("/api/sign_in/options") |> json_response(200)
    assert %{"sent" => false} = build_conn() |> post("/api/sign_in", %{email: ann.email}) |> json_response(200)
    refute_received {:email, %{subject: "Your Wxnderlist code: " <> _}}

    # Signed in on the web with the provider: Add a Device's code signs the app in.
    web = idp |> sign_in_as(claims("ann-sub", ann.email)) |> signed_in()
    {:ok, %{code: code}} = Wx.SignIn.for_device(web)
    assert %{"token" => _} = build_conn() |> post("/api/sign_in/verify", %{email: ann.email, code: code}) |> json_response(200)
    # And its link, another time.
    {:ok, %{link: link}} = Wx.SignIn.for_device(web)
    assert %{"token" => _} = build_conn() |> post("/api/sign_in/link", %{token: link |> String.split("/") |> List.last()}) |> json_response(200)
  end

  test "deleting the account forgets the provider's account: signing in again doesn't find it", %{idp: idp} do
    ann = user!("ann")
    idp |> sign_in_as(claims("ann-sub", ann.email)) |> signed_in()
    :ok = Wx.Accounts.delete_account(Repo.get!(User, ann.id))
    assert %{oidc_sub: nil, oidc_issuer: nil} = Repo.get!(User, ann.id)
    idp |> sign_in_as(claims("ann-sub", ann.email)) |> refused("no account here for you")
  end
end
