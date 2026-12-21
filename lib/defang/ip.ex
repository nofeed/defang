defmodule Defang.IP do
  @moduledoc false
  # What IPv4 and IPv6 have in common: parsing with an optional prefix length, and
  # tags for addresses that are not on the public internet.

  alias Defang.Match

  @doc "Parses `address` or `address/prefix`, returning the normalised text."
  @spec parse(binary(), 32 | 128) ::
          {:address | :network, String.t(), [Match.tag()]} | :error
  def parse(text, max_prefix) do
    case :binary.split(text, "/") do
      [address] ->
        with {value, tags} <- parse_address(address), do: {:address, value, tags}

      [address, prefix] ->
        with {value, tags} <- parse_address(address),
             bits when bits <= max_prefix <- String.to_integer(prefix) do
          {:network, "#{value}/#{bits}", tags}
        else
          _ -> :error
        end
    end
  end

  defp parse_address(text) do
    case text |> String.to_charlist() |> :inet.parse_strict_address() do
      {:ok, address} -> {format(address), classify(address)}
      {:error, :einval} -> :error
    end
  end

  defp format({a, b, c, d}), do: "#{a}.#{b}.#{c}.#{d}"

  # RFC 5952. `:inet.ntoa/1` writes other addresses that start with zeros as if they
  # had an IPv4 address too.
  defp format({0, 0, 0, 0, 0, 0xFFFF, high, low}),
    do: "::ffff:" <> format(embedded_ipv4(high, low))

  defp format(address) do
    groups = Tuple.to_list(address)

    # The first of the longest runs of zeros.
    {start, size} =
      0..7
      |> Enum.map(&{&1, groups |> Enum.drop(&1) |> Enum.take_while(fn group -> group == 0 end)})
      |> Enum.map(fn {start, zeros} -> {start, length(zeros)} end)
      |> Enum.max_by(&elem(&1, 1))

    if size > 1,
      do: "#{hex(Enum.take(groups, start))}::#{hex(Enum.drop(groups, start + size))}",
      else: hex(groups)
  end

  defp hex(groups),
    do: Enum.map_join(groups, ":", &(&1 |> Integer.to_string(16) |> String.downcase(:ascii)))

  defp embedded_ipv4(high, low),
    do: {div(high, 256), rem(high, 256), div(low, 256), rem(low, 256)}

  @doc "Tags an address by the special-purpose block it belongs to."
  @spec classify(:inet.ip_address()) :: [Match.tag()]
  def classify({10, _, _, _}), do: [:private]
  def classify({172, b, _, _}) when b in 16..31, do: [:private]
  def classify({192, 168, _, _}), do: [:private]
  def classify({127, _, _, _}), do: [:loopback]
  def classify({169, 254, _, _}), do: [:link_local]
  def classify({192, 0, 2, _}), do: [:documentation]
  def classify({198, 51, 100, _}), do: [:documentation]
  def classify({203, 0, 113, _}), do: [:documentation]
  def classify({a, _, _, _}) when a in 224..239, do: [:multicast]
  # This network, carrier-grade NAT, protocol assignments, 6to4 relays, benchmarks,
  # future use.
  def classify({0, _, _, _}), do: [:reserved]
  def classify({100, b, _, _}) when b in 64..127, do: [:reserved]
  def classify({192, 0, 0, _}), do: [:reserved]
  def classify({192, 88, 99, _}), do: [:reserved]
  def classify({198, b, _, _}) when b in 18..19, do: [:reserved]
  def classify({a, _, _, _}) when a in 240..255, do: [:reserved]
  def classify({_, _, _, _}), do: []

  def classify({0, 0, 0, 0, 0, 0, 0, 1}), do: [:loopback]
  def classify({0, 0, 0, 0, 0, 0, 0, 0}), do: [:reserved]
  # IPv4-mapped, NAT64 and the deprecated IPv4-compatible addresses.
  def classify({0, 0, 0, 0, 0, 0xFFFF, high, low}), do: classify(embedded_ipv4(high, low))
  def classify({0x64, 0xFF9B, 0, 0, 0, 0, high, low}), do: classify(embedded_ipv4(high, low))
  def classify({0, 0, 0, 0, 0, 0, _, _}), do: [:reserved]

  def classify({a, _, _, _, _, _, _, _}) when a in 0xFC00..0xFDFF, do: [:private]
  def classify({a, _, _, _, _, _, _, _}) when a in 0xFE80..0xFEBF, do: [:link_local]
  def classify({a, _, _, _, _, _, _, _}) when a in 0xFF00..0xFFFF, do: [:multicast]
  # Benchmarks.
  def classify({0x2001, 2, 0, _, _, _, _, _}), do: [:reserved]
  def classify({0x2001, 0xDB8, _, _, _, _, _, _}), do: [:documentation]
  def classify({0x3FFF, b, _, _, _, _, _, _}) when b in 0..0xFFF, do: [:documentation]
  def classify({0x100, 0, 0, 0, _, _, _, _}), do: [:reserved]
  def classify({_, _, _, _, _, _, _, _}), do: []
end
