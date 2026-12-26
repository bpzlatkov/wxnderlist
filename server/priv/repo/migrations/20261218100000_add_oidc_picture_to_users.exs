defmodule Wx.Repo.Migrations.AddOidcPictureToUsers do
  use Ecto.Migration

  # The picture last taken from the identity provider (Wx.OIDC.Picture): a hash of its bytes,
  # and the avatar_key it was stored at, so a picture the person chose is never replaced.
  def change do
    alter table(:users) do
      add :oidc_picture, :string
      add :oidc_avatar_key, :string
    end
  end
end
