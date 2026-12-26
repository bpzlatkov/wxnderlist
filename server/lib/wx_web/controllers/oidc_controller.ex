defmodule WxWeb.OIDCController do
  @moduledoc """
  Signing in with the server's identity provider (Wx.OIDC). `start` sends the browser there,
  with what to check it by in this browser's session; `callback` is where it comes back,
  and signs in like any other way (WxWeb.Auth.sign_in/4). A 404 when it's off.
  """
  use WxWeb, :controller

  def start(conn, _params), do: go(conn, nil)

  @doc "Someone signed in links their own account at the provider: it then signs in to theirs."
  def link(conn, _params) do
    case conn.assigns[:current_user] do
      %Wx.User{kind: "person", id: id} -> go(conn, id)
      _ -> redirect(conn, to: "/sign_in")
    end
  end

  defp go(conn, link_user_id) do
    if Wx.OIDC.on?() do
      case Wx.OIDC.start(link_user_id) do
        {:ok, url, pending} -> conn |> put_session(:oidc, pending) |> redirect(external: url)
        {:error, reason} -> failed(conn, reason)
      end
    else
      conn |> put_status(404) |> text("This server doesn't sign in that way.")
    end
  end

  def callback(conn, params) do
    pending = get_session(conn, :oidc) || %{}
    # Linking from Settings, by someone still signed in: they go back there, whatever happens.
    linking? = is_binary(pending["link"]) and conn.assigns[:current_user] != nil
    # Used once, whatever happens.
    conn = delete_session(conn, :oidc)

    cond do
      not Wx.OIDC.on?() ->
        conn |> put_status(404) |> text("This server doesn't sign in that way.")

      true ->
        case Wx.OIDC.finish(params, pending, device: WxWeb.Browser.name(conn), signed_in: conn.assigns[:current_user]) do
          {:ok, :linked} -> conn |> put_flash(:info, "Your #{Wx.OIDC.name()} account signs in to this one now.") |> redirect(to: "/app/settings/account")
          {:error, reason} when linking? -> conn |> put_flash(:error, Wx.OIDC.message(reason) || "Not linked.") |> redirect(to: "/app/settings/account")
          {:ok, %{token: token, new_account: guessed?, new_user: new?}} -> WxWeb.Auth.sign_in(conn, token, nil, new_account: guessed?, new_user: new?)
          {:error, reason} -> failed(conn, reason)
        end
    end
  end

  defp failed(conn, reason), do: WxWeb.SessionController.render_form(conn, %{step: :email, error: Wx.OIDC.message(reason)})
end
