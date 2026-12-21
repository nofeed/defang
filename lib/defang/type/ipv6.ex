defmodule Defang.Type.IPv6 do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.{IP, Type}

  @impl true
  def types, do: [:ipv6, :ipv6_cidr]

  # The second way to start is after a label: "src:fe80::1". A group has at most
  # four hexadecimal digits, so any other word before a colon is a label.
  @impl true
  def matches(text) do
    ~r/(?:(?<![A-Za-z0-9_:.])|(?<=[g-z_]:|[g-z_][a-z0-9_]:|[g-z_][a-z0-9_]{2}:|[g-z_][a-z0-9_]{3}:|[a-z0-9_]{5}:))(?=[0-9a-f]*:[0-9a-f]*:)([0-9a-f:.]++)(?:\/[0-9]{1,3}(?![A-Za-z0-9_\/]|\.[0-9]))?/i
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

  defp parse(candidate, _before) do
    with true <- address_like?(candidate),
         {kind, value, tags} <- IP.parse(candidate, 128) do
      {type(kind), value, byte_size(candidate), tags: tags}
    else
      _ -> :error
    end
  end

  defp type(:address), do: :ipv6
  defp type(:network), do: :ipv6_cidr

  # Eight pairs of digits are an EUI-64 or a key fingerprint.
  defp address_like?(
         <<_::16, ?:, _::16, ?:, _::16, ?:, _::16, ?:, _::16, ?:, _::16, ?:, _::16, ?:, _::16>>
       ),
       do: false

  defp address_like?(candidate), do: digit?(candidate)

  # Without digits it is more likely code: "a::b", "::".
  defp digit?(<<char, _::binary>>) when char in ?0..?9, do: true
  defp digit?(<<char, rest::binary>>) when char != ?/, do: digit?(rest)
  defp digit?(_rest), do: false
end
