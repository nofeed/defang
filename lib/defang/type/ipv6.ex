defmodule Defang.Type.IPv6 do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.{IP, Type}

  # IPv4-mapped addresses are IPv4.
  @impl true
  def types, do: [:ipv4, :ipv4_cidr, :ipv6, :ipv6_cidr]

  # The second way to start is after a label: "src:fe80::1". A group has at most
  # four hexadecimal digits, so any other word before a colon is a label. The first
  # condition only rules out most words fast.
  @regex ~r/(?=[0-9a-f]{0,4}+:|[0-9a-f]{5})(?:(?<![A-Za-z0-9_:.])|(?<=[g-z_]:|[g-z_][a-z0-9_]:|[g-z_][a-z0-9_]{2}:|[g-z_][a-z0-9_]{3}:|[a-z0-9_]{5}:))(?=[0-9a-f]*:[0-9a-f]*:)([0-9a-f:.]++)(?:\/[0-9]{1,3}(?![A-Za-z0-9_\/]|\.[0-9]))?/iE

  @impl true
  def matches(text, _defanged?) do
    @regex
    |> Regex.scan(text, return: :index)
    |> Enum.flat_map(fn [whole, address] -> Enum.uniq([whole, trim(text, address)]) end)
    |> Type.parse_all(text, &parse/2)
  end

  # Punctuation after the address: "from fe80::1." or "fe80::1:", but not "fe80::".
  defp trim(text, {start, length}) do
    case binary_part(text, start + length, -min(length, 2)) do
      <<_, ?.>> -> trim(text, {start, length - 1})
      <<char, ?:>> when char != ?: -> {start, length - 1}
      _ -> {start, length}
    end
  end

  # Without digits it is more likely code: "a::b", "::".
  defp parse(candidate, _before),
    do: if(digit?(candidate), do: parse_value(candidate), else: :error)

  @doc """
  Parses an address or network that is all of `value`, which needs no digit: alone, `::`
  is not code.
  """
  @spec parse_value(binary()) :: Type.parsed() | :error
  def parse_value(value) do
    with false <- eui64?(value),
         true <- Regex.match?(~r/\A[0-9a-f.]*+:[0-9a-f:.]*+(?:\/[0-9]{1,3})?\z/i, value),
         {type, normal, tags} <- IP.parse(value) do
      {type, normal, byte_size(value), tags: tags}
    else
      _ -> :error
    end
  end

  # Eight pairs of digits are an EUI-64 or a key fingerprint.
  defp eui64?(
         <<_::16, ?:, _::16, ?:, _::16, ?:, _::16, ?:, _::16, ?:, _::16, ?:, _::16, ?:, _::16>>
       ),
       do: true

  defp eui64?(_candidate), do: false

  defp digit?(<<char, _::binary>>) when char in ?0..?9, do: true
  defp digit?(<<char, rest::binary>>) when char != ?/, do: digit?(rest)
  defp digit?(_rest), do: false
end
