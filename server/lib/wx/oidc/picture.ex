defmodule Wx.OIDC.Picture do
  @moduledoc """
  The profile picture the identity provider says (the `picture` claim), taken when someone signs
  in with it: Pocket ID's, for one, which can come from LDAP's jpegPhoto.

  It's used unless the person chose their own: it's set when they have no picture, or still have
  the one taken from the provider last time, and their bytes differ from that one's. A picture
  they upload is never replaced; removing it brings the provider's back at the next sign-in.

  The server fetches only from the provider's own address (the scheme, host and port of
  `OIDC_ISSUER`), follows no redirects, takes at most a profile picture's size, and keeps only
  JPEG, PNG, WebP and GIF. A failure is logged by its kind, never the address.
  """

  require Logger
  import Ecto.Query
  alias Wx.{Repo, User}

  @doc "Takes it in the background, after signing in: nothing waits for the provider."
  def later(%User{id: id}, claims, config) do
    with url when is_binary(url) and url != "" <- claims["picture"],
         true <- config[:picture] != false do
      Task.Supervisor.start_child(Wx.RequestSupervisor, fn -> take(id, url, config.issuer) end)
    end

    :ok
  end

  @doc "Takes it now: `:ok`, `:unchanged`, `:chosen` (they have their own) or `{:error, reason}`."
  def take(user_id, url, issuer) do
    with {:ok, uri} <- providers(url, issuer),
         %User{} = user <- Repo.get(User, user_id) || {:error, :no_account},
         true <- providers?(user) || :chosen,
         {:ok, bytes, type} <- fetch(uri),
         hash = :crypto.hash(:sha256, bytes) |> Base.encode16(case: :lower),
         true <- not (hash == user.oidc_picture and user.avatar_key != nil) || :unchanged,
         {:ok, key} <- store(user, bytes, type),
         {:ok, _} <- saved(Wx.Api.Router.request("PUT", "users/#{user.id}", %{"revision" => user.revision, "avatar_key" => key}, user)) do
      Repo.update_all(where(User, id: ^user.id), set: [oidc_picture: hash, oidc_avatar_key: key])
      :ok
    else
      result when result in [:chosen, :unchanged] ->
        result

      {:error, reason} = error ->
        Logger.warning("OIDC picture not taken: #{reason(reason)}")
        error

      other ->
        Logger.warning("OIDC picture not taken: #{reason(other)}")
        {:error, other}
    end
  end

  # Through the API, as the person's own change: it's synced and every device hears.
  defp saved({:ok, body}), do: {:ok, body}
  defp saved({:error, status, _body}), do: {:error, {:status_here, status}}

  # No picture, or still the provider's.
  defp providers?(%User{avatar_key: nil}), do: true
  defp providers?(%User{avatar_key: key, oidc_avatar_key: key}), do: true
  defp providers?(_user), do: false

  # Only at the provider's own address, as http(s), with nobody's password in it.
  defp providers(url, issuer) do
    with %URI{scheme: scheme, host: host, port: port, userinfo: nil} = uri when scheme in ["http", "https"] and is_binary(host) <- URI.parse(url),
         %URI{scheme: ^scheme, port: ^port, host: issuer_host} when is_binary(issuer_host) <- URI.parse(issuer),
         true <- String.downcase(host) == String.downcase(issuer_host) do
      {:ok, uri}
    else
      _ -> {:error, :not_the_providers_address}
    end
  end

  defp fetch(uri) do
    max = Wx.Accounts.avatar_bytes()

    # The bytes so far, kept on the response; more than a picture can be stops it.
    into = fn {:data, data}, {req, resp} ->
      bytes = Req.Response.get_private(resp, :bytes, "") <> data

      if byte_size(bytes) > max,
        do: {:halt, {req, Req.Response.put_private(resp, :too_big, true)}},
        else: {:cont, {req, Req.Response.put_private(resp, :bytes, bytes)}}
    end

    case Req.get(uri, into: into, redirect: false, retry: false, decode_body: false, receive_timeout: 10_000, connect_options: [timeout: 5_000]) do
      {:ok, %Req.Response{status: 200} = resp} ->
        bytes = Req.Response.get_private(resp, :bytes, "")

        cond do
          Req.Response.get_private(resp, :too_big) -> {:error, :too_big}
          type = image_type(bytes) -> {:ok, bytes, type}
          true -> {:error, :not_an_image}
        end

      {:ok, %Req.Response{status: status}} ->
        {:error, {:status, status}}

      {:error, exception} ->
        {:error, {:unreachable, exception.__struct__}}
    end
  end

  # What the bytes are, whatever the provider says they are.
  defp image_type(<<0xFF, 0xD8, 0xFF, _::binary>>), do: "image/jpeg"
  defp image_type(<<0x89, "PNG", 0x0D, 0x0A, 0x1A, 0x0A, _::binary>>), do: "image/png"
  defp image_type(<<"RIFF", _size::binary-size(4), "WEBP", _::binary>>), do: "image/webp"
  defp image_type(<<"GIF8", _::binary>>), do: "image/gif"
  defp image_type(_), do: nil

  # Stored as an uploaded picture is, at a key of its own.
  defp store(user, bytes, type) do
    key = "avatars/#{user.id}/#{Wx.UUIDv7.generate()}"
    path = Path.join(System.tmp_dir!(), "wx-upload-picture-#{System.unique_integer([:positive])}")

    try do
      with :ok <- File.write(path, bytes),
           :ok <- Wx.Storage.check_running(),
           :ok <- Wx.Storage.adapter().upload_from(key, path, type) do
        {:ok, key}
      else
        {:error, reason} -> {:error, {:storage, reason}}
      end
    after
      File.rm(path)
    end
  end

  defp reason(:not_the_providers_address), do: "its address isn't at OIDC_ISSUER's scheme, host and port"
  defp reason(:no_account), do: "the account is gone"
  defp reason(:too_big), do: "it's over #{div(Wx.Accounts.avatar_bytes(), 1_000_000)} MB"
  defp reason(:not_an_image), do: "it isn't a JPEG, PNG, WebP or GIF"
  defp reason({:status, status}), do: "the provider answered #{status}"
  defp reason({:unreachable, kind}), do: "the provider couldn't be reached (#{inspect(kind)})"
  defp reason({:storage, _}), do: "storage couldn't take it"
  defp reason({:status_here, status}), do: "saving it answered #{status}"
  defp reason(other) when is_atom(other), do: to_string(other)
  defp reason({kind, _}) when is_atom(kind), do: to_string(kind)
  defp reason(_), do: "unknown"
end
