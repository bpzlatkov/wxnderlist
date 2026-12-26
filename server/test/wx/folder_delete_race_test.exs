defmodule Wx.FolderDeleteRaceTest do
  @moduledoc """
  Deleting a shared folder while a list moves into it, on two real connections (the usual
  test sandbox shares one). It commits, so it empties the test database after.
  """
  use ExUnit.Case, async: false

  import Wx.SyncHelpers
  alias Ecto.Adapters.SQL.Sandbox
  alias Wx.{Folders, Repo, UUIDv7}

  setup do
    on_exit(fn ->
      true = Repo.config()[:database] =~ "test"
      Sandbox.unboxed_run(Repo, fn -> Repo.query!("TRUNCATE users, roots, lists, shared_folders CASCADE") end)
    end)
  end

  # Moving a list in bumps the folder, so the delete that found its lists before is stale: it's
  # refused (the app merges and sends it again), rather than leaving the list where nobody can open it.
  test "a list moved in while its folder is deleted: the delete is refused as stale, nothing is lost" do
    Sandbox.unboxed_run(Repo, fn ->
      ann = user!("ann")
      {:ok, %{value: folder}} = Folders.create_shared(ann, %{"id" => UUIDv7.generate(), "title" => "Home"})
      inside = list!(ann, "Inside")
      {:ok, _} = Folders.move_list(ann, inside.id, %{"shared_folder_id" => folder.id})
      moving = list!(ann, "Moving")
      folder = Repo.get!(Wx.SharedFolder, folder.id)
      test = self()

      # A move that has the folder locked and hasn't committed yet.
      mover =
        Elixir.Task.async(fn ->
          Sandbox.unboxed_run(Repo, fn ->
            Repo.transaction(fn ->
              {:ok, _} = Folders.move_list(ann, moving.id, %{"shared_folder_id" => folder.id})
              send(test, :moved)
              receive do: (:commit -> :ok)
            end)
          end)
        end)

      assert_receive :moved, 5_000

      # The delete finds only "Inside", then waits for the folder.
      deleter = Elixir.Task.async(fn -> Sandbox.unboxed_run(Repo, fn -> Folders.delete_shared(ann, folder.id, %{"revision" => folder.revision}) end) end)

      Process.sleep(300)
      send(mover.pid, :commit)
      {:ok, _} = Elixir.Task.await(mover)
      assert {:error, {:conflict, %Wx.SharedFolder{} = now}} = Elixir.Task.await(deleter)
      refute Repo.get!(Wx.SharedFolder, folder.id).deleted_at

      # Sent again with the folder as it is now, everything in it goes.
      assert {:ok, _} = Folders.delete_shared(ann, folder.id, %{"revision" => now.revision})
      assert Repo.get!(Wx.List, inside.id).deleted_at
      assert Repo.get!(Wx.List, moving.id).deleted_at
    end)
  end
end
