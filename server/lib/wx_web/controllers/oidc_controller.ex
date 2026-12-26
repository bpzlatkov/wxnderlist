defmodule WxWeb.OIDCController do
  @moduledoc """
  Signing in with the server's identity provider (Wx.OIDC). `start` sends the browser there,
  with what to check it by in this browser's session; `callback` is where it comes back,
  and signs in like any other way (WxWeb.Auth.sign_in/4). A 404 when it's off.
  """
  use WxWeb, :controller

  def start(conn, _params) do
    if Wx.OIDC.on?() do
      case Wx.OIDC.start() do
        {:ok, url, pending} -> conn |> put_session(:oidc, pending) |> redirect(external: url)
        {:error, reason} -> failed(conn, reason)
      end
    else
      conn |> put_status(404) |> text("This server doesn't sign in that way.")
    end
  end

  def callback(conn, params) do
    pending = get_session(conn, :oidc) || %{}
    # Used once, whatever happens.
    conn = delete_session(conn, :oidc)

    cond do
      not Wx.OIDC.on?() ->
        conn |> put_status(404) |> text("This server doesn't sign in that way.")

      true ->
        case Wx.OIDC.finish(params, pending, device: WxWeb.Browser.name(conn)) do
          {:ok, %{token: token, new_account: guessed?, new_user: new?}} -> WxWeb.Auth.sign_in(conn, token, nil, new_account: guessed?, new_user: new?)
          {:error, reason} -> failed(conn, reason)
        end
    end
  end

  defp failed(conn, reason), do: WxWeb.SessionController.render_form(conn, %{step: :email, error: Wx.OIDC.message(reason)})
end
