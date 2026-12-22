defmodule Defang.IP do
  @moduledoc false
  # What IPv4 and IPv6 have in common: parsing with an optional prefix length, and
  # tags for addresses that are not on the public internet.

  alias Defang.Match

  @doc """
  Parses `address` or `address/prefix`. A network is returned without host bits. An
  IPv4-mapped address, or network of a prefix of 96 or more, is IPv4.
  """
  @spec parse(binary()) :: {Match.type(), String.t(), [Match.tag()]} | :error
  def parse(text) do
    case :binary.split(text, "/") do
      [address] ->
        with {:ok, ip} <- read(address), do: ip |> unmap(bits(ip)) |> address()

      [address, prefix] ->
        with {:ok, ip} <- read(address),
             size = String.to_integer(prefix),
             true <- size <= bits(ip) do
          ip |> unmap(size) |> network()
        else
          _ -> :error
        end
    end
  end

  @doc "Parses the address in brackets that is the host of a URL. It stays as written."
  @spec host(binary()) :: {String.t(), [Match.tag()]} | :error
  def host(text) do
    with {:ok, ip} <- read(text), do: {format(ip), classify(ip)}
  end

  defp read(text) do
    case text |> String.to_charlist() |> :inet.parse_strict_address() do
      {:ok, ip} -> {:ok, ip}
      {:error, :einval} -> :error
    end
  end

  defp unmap({0, 0, 0, 0, 0, 0xFFFF, high, low}, size) when size >= 96,
    do: {embedded_ipv4(high, low), size - 96}

  defp unmap(ip, size), do: {ip, size}

  defp address({ip, _size}) when tuple_size(ip) == 4, do: {:ipv4, format(ip), classify(ip)}
  defp address({ip, _size}), do: {:ipv6, format(ip), classify(ip)}

  defp network({ip, size}) do
    network = mask(ip, size)
    host_bits = if network == ip, do: [], else: [:host_bits]
    type = if tuple_size(ip) == 4, do: :ipv4_cidr, else: :ipv6_cidr
    {type, "#{format(network)}/#{size}", tags(network, size) ++ host_bits}
  end

  defp bits(ip) when tuple_size(ip) == 4, do: 32
  defp bits(_ip), do: 128

  # The address with every bit after the first `size` set to zero.
  defp mask(ip, size) do
    part = div(bits(ip), tuple_size(ip))
    address = for n <- Tuple.to_list(ip), into: <<>>, do: <<n::size(part)>>
    <<network::bitstring-size(^size), _::bitstring>> = address
    padded = <<network::bitstring, 0::size(bits(ip) - size)>>
    List.to_tuple(for <<n::size(^part) <- padded>>, do: n)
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
  def classify(ip), do: tags(ip, bits(ip))

  # The tag of the special-purpose block that holds every address of the network: the
  # network address is in it, and its prefix is at least as long. Only the blocks in ::/96
  # hold others, so they come first.
  defp tags({10, _, _, _}, size) when size >= 8, do: [:private]
  defp tags({172, b, _, _}, size) when b in 16..31 and size >= 12, do: [:private]
  defp tags({192, 168, _, _}, size) when size >= 16, do: [:private]
  defp tags({127, _, _, _}, size) when size >= 8, do: [:loopback]
  defp tags({169, 254, _, _}, size) when size >= 16, do: [:link_local]
  defp tags({192, 0, 2, _}, size) when size >= 24, do: [:documentation]
  defp tags({198, 51, 100, _}, size) when size >= 24, do: [:documentation]
  defp tags({203, 0, 113, _}, size) when size >= 24, do: [:documentation]
  defp tags({a, _, _, _}, size) when a in 224..239 and size >= 4, do: [:multicast]
  # This network, carrier-grade NAT, protocol assignments, 6to4 relays, benchmarks,
  # future use.
  defp tags({0, _, _, _}, size) when size >= 8, do: [:reserved]
  defp tags({100, b, _, _}, size) when b in 64..127 and size >= 10, do: [:reserved]
  defp tags({192, 0, 0, _}, size) when size >= 24, do: [:reserved]
  defp tags({192, 88, 99, _}, size) when size >= 24, do: [:reserved]
  defp tags({198, b, _, _}, size) when b in 18..19 and size >= 15, do: [:reserved]
  defp tags({a, _, _, _}, size) when a in 240..255 and size >= 4, do: [:reserved]

  defp tags({0, 0, 0, 0, 0, 0, 0, 1}, 128), do: [:loopback]
  defp tags({0, 0, 0, 0, 0, 0, 0, 0}, 128), do: [:reserved]
  # IPv4-mapped, NAT64 and the deprecated IPv4-compatible addresses.
  defp tags({0, 0, 0, 0, 0, 0xFFFF, high, low}, size) when size >= 96,
    do: tags(embedded_ipv4(high, low), size - 96)

  defp tags({0x64, 0xFF9B, 0, 0, 0, 0, high, low}, size) when size >= 96,
    do: tags(embedded_ipv4(high, low), size - 96)

  defp tags({0, 0, 0, 0, 0, 0, _, _}, size) when size >= 96, do: [:reserved]

  defp tags({a, _, _, _, _, _, _, _}, size) when a in 0xFC00..0xFDFF and size >= 7,
    do: [:private]

  defp tags({a, _, _, _, _, _, _, _}, size) when a in 0xFE80..0xFEBF and size >= 10,
    do: [:link_local]

  defp tags({a, _, _, _, _, _, _, _}, size) when a in 0xFF00..0xFFFF and size >= 8,
    do: [:multicast]

  # Benchmarks.
  defp tags({0x2001, 2, 0, _, _, _, _, _}, size) when size >= 48, do: [:reserved]
  defp tags({0x2001, 0xDB8, _, _, _, _, _, _}, size) when size >= 32, do: [:documentation]

  defp tags({0x3FFF, b, _, _, _, _, _, _}, size) when b in 0..0xFFF and size >= 20,
    do: [:documentation]

  defp tags({0x100, 0, 0, 0, _, _, _, _}, size) when size >= 64, do: [:reserved]
  defp tags(_ip, _size), do: []
end
