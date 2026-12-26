defmodule Wx.Repo.Migrations.AddOidcToUsers do
  use Ecto.Migration

  # Signing in with the server's own identity provider (Wx.OIDC): which account there is this one.
  def change do
    alter table(:users) do
      add :oidc_issuer, :string
      add :oidc_sub, :string
    end

    create unique_index(:users, [:oidc_issuer, :oidc_sub], where: "oidc_sub IS NOT NULL")
  end
end
