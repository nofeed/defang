defmodule Defang.Type.Hash do
  @moduledoc false
  @behaviour Defang.Type

  # How far before a hash its label can be, in bytes.
  @label_distance 64

  @impl true
  def types, do: [:md5, :sha1, :sha256, :sha512]

  # Whole words, so a hash inside a longer run of digits is not a candidate.
  @impl true
  def candidates(text) do
    ~r/(?<![A-Za-z0-9_])[A-Za-z0-9_]{32,128}+(?![A-Za-z0-9_])/
    |> Regex.scan(text, return: :index)
    |> List.flatten()
  end

  @impl true
  def parse(candidate, before) do
    with {:ok, type} <- type(byte_size(candidate)), true <- hex?(candidate) do
      {type, String.downcase(candidate, :ascii), confidence: confidence(label(before), type)}
    else
      _ -> :error
    end
  end

  defp type(32), do: {:ok, :md5}
  defp type(40), do: {:ok, :sha1}
  defp type(64), do: {:ok, :sha256}
  defp type(128), do: {:ok, :sha512}
  defp type(_size), do: :error

  defp hex?(<<char, rest::binary>>) when char in ?0..?9 or char in ?a..?f or char in ?A..?F,
    do: hex?(rest)

  defp hex?(rest), do: rest == ""

  # The nearest label on the same line.
  defp label(before) do
    nearby = binary_part(before, byte_size(before), -min(byte_size(before), @label_distance))
    line = nearby |> :binary.split(["\n", "\r"], [:global]) |> List.last()

    ~r/md-?5|sha[-_ ]?(?:1|256|512)(?![0-9])|hash|checksum|digest/i
    |> Regex.scan(line)
    |> List.last([""])
    |> hd()
    |> String.downcase(:ascii)
    |> String.replace(["-", "_", " "], "")
  end

  defp confidence("", _type), do: :low
  defp confidence(label, _type) when label in ~w(hash checksum digest), do: :high
  defp confidence(label, type), do: if(label == Atom.to_string(type), do: :high, else: :low)
end
