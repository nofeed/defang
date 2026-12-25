defmodule Defang.Type.MAC do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.Type

  @impl true
  def types, do: [:mac]

  # 00:15:5d:01:ca:05, 00-15-5D-01-CA-05 or 0015.5d01.ca05, but not a longer run of
  # pairs, such as a fingerprint. The value is in lower case, with colons. Dotted ones
  # without a letter have low confidence: they are also numbers, such as 2023.1105.1200.
  @impl true
  def matches(text, _defanged?) do
    ~r/(?<![A-Za-z0-9_:.-])(?:[0-9A-Fa-f]{2}([:-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})(?![A-Za-z0-9_]|[:.-][0-9A-Fa-f])/
    |> Regex.scan(text, return: :index, capture: :first)
    |> List.flatten()
    |> Type.parse_all(text, &parse/2)
  end

  defp parse(candidate, _before) do
    digits =
      for <<char <- String.downcase(candidate, :ascii)>>, char not in ~c":-.",
        into: "",
        do: <<char>>

    value = for(<<pair::binary-2 <- digits>>, do: pair) |> Enum.join(":")

    confidence =
      if candidate |> String.to_charlist() |> Enum.all?(&(&1 in ~c"0123456789.")),
        do: :low,
        else: :high

    {:mac, value, byte_size(candidate), confidence: confidence}
  end
end
