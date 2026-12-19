defmodule Defang.Type.IPv4 do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.IP

  @impl true
  def types, do: [:ipv4, :ipv4_cidr]

  # A network is also a candidate address, for when only addresses are wanted or
  # what follows the slash is not a prefix length.
  @impl true
  def candidates(text) do
    ~r/(?<![A-Za-z0-9_%])(?<![A-Za-z0-9_]\.)([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?!\.?[A-Za-z0-9_])(?:\/[0-9]{1,2}(?!\.?[A-Za-z0-9_]|\/))?/
    |> Regex.scan(text, return: :index)
    |> Enum.flat_map(&Enum.uniq/1)
  end

  @impl true
  def parse(candidate, before) do
    with false <- version?(before),
         {kind, value, tags} <- IP.parse(candidate, 32),
         # A leading zero means octal to some software and nothing to other.
         true <- value == candidate do
      {type(kind), value, tags: tags}
    else
      _ -> :error
    end
  end

  defp type(:address), do: :ipv4
  defp type(:network), do: :ipv4_cidr

  # "version 1.2.3.4", "ver. 1.2.3.4". The 16 bytes are the longest label with its
  # blanks, and the character before it.
  defp version?(before) do
    before
    |> binary_part(byte_size(before), -min(byte_size(before), 16))
    |> String.match?(~r/(?<![A-Za-z0-9])ver(?:sion)?[.:]?[ \t]{0,7}\z/i)
  end
end
