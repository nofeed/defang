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
      {:ok, address} -> {address |> :inet.ntoa() |> List.to_string(), classify(address)}
      {:error, :einval} -> :error
    end
  end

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
  # This network, carrier-grade NAT, protocol assignments, benchmarks, future use.
  def classify({0, _, _, _}), do: [:reserved]
  def classify({100, b, _, _}) when b in 64..127, do: [:reserved]
  def classify({192, 0, 0, _}), do: [:reserved]
  def classify({198, b, _, _}) when b in 18..19, do: [:reserved]
  def classify({a, _, _, _}) when a in 240..255, do: [:reserved]
  def classify({_, _, _, _}), do: []

  def classify({0, 0, 0, 0, 0, 0, 0, 1}), do: [:loopback]
  def classify({0, 0, 0, 0, 0, 0, 0, 0}), do: [:reserved]
  # IPv4-mapped.
  def classify({0, 0, 0, 0, 0, 0xFFFF, high, low}),
    do: classify({div(high, 256), rem(high, 256), div(low, 256), rem(low, 256)})

  def classify({a, _, _, _, _, _, _, _}) when a in 0xFC00..0xFDFF, do: [:private]
  def classify({a, _, _, _, _, _, _, _}) when a in 0xFE80..0xFEBF, do: [:link_local]
  def classify({a, _, _, _, _, _, _, _}) when a in 0xFF00..0xFFFF, do: [:multicast]
  def classify({0x2001, 0xDB8, _, _, _, _, _, _}), do: [:documentation]
  def classify({0x3FFF, b, _, _, _, _, _, _}) when b in 0..0xFFF, do: [:documentation]
  def classify({0x100, 0, 0, 0, _, _, _, _}), do: [:reserved]
  def classify({_, _, _, _, _, _, _, _}), do: []
end
