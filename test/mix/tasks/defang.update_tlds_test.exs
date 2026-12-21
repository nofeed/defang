defmodule Mix.Tasks.Defang.UpdateTldsTest do
  use ExUnit.Case, async: true

  alias Mix.Tasks.Defang.UpdateTlds

  test "takes no arguments" do
    for args <- [["x"], ["--force"], ["-f"]] do
      assert_raise Mix.Error, ~r/Usage: mix defang.update_tlds/, fn -> UpdateTlds.run(args) end
    end
  end

  test "refuses a list that is too short" do
    list = fn size -> "# Version 1\n" <> String.duplicate("COM\n", size) end
    assert UpdateTlds.check!(list.(1000)) == list.(1000)
    assert_raise Mix.Error, ~r/999/, fn -> UpdateTlds.check!(list.(999)) end
  end

  test "the list is found from any directory, and the task is not in the package" do
    assert Path.type(Defang.TLD.path()) == :absolute
    assert File.exists?(Defang.TLD.path())

    files = Mix.Project.config()[:package][:files]
    assert "lib/defang.ex" in files and "lib/defang" in files
    refute Enum.any?(files, &(&1 in ["lib", "lib/mix"]))
  end
end
