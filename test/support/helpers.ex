defmodule Defang.Helpers do
  @moduledoc false

  @doc "The matches as {type, value} pairs, after checking their positions."
  def found(text, opts \\ []) do
    for match <- Defang.extract(text, opts) do
      true = binary_part(text, match.start, match.length) == match.raw
      {match.type, match.value}
    end
  end

  def fixture(name), do: File.read!(Path.join("test/fixtures", name))
end
