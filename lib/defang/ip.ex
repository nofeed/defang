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

  @doc """
  Whether `inner`, an address or a network, lies in `network`. Both are values that
  `parse/1` gave.
  """
  @spec within?(String.t(), String.t()) :: boolean()
  def within?(inner, network) do
    {ip, size} = prefixed(inner)
    {base, prefix} = prefixed(network)
    tuple_size(ip) == tuple_size(base) and size >= prefix and mask(ip, prefix) == base
  end

  defp prefixed(value) do
    [address | prefix] = :binary.split(value, "/")
    {:ok, ip} = read(address)
    {ip, Enum.reduce(prefix, bits(ip), fn size, _bits -> String.to_integer(size) end)}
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

    {type, "#{format(network)}/#{size}",
     tags(network, size) ++ overlaps(network, size) ++ host_bits}
  end

  defp bits(ip) when tuple_size(ip) == 4, do: 32
  defp bits(_ip), do: 128

  # The address with every bit after the first `size` set to zero.
  defp mask(ip, size) do
    part = div(bits(ip), tuple_size(ip))

    ip
    |> Tuple.to_list()
    |> Enum.with_index(fn n, index ->
      kept = (size - index * part) |> max(0) |> min(part)
      Bitwise.band(n, 2 ** part - 2 ** (part - kept))
    end)
    |> List.to_tuple()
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

  # The special-purpose blocks: address, prefix and tag. The first that holds an address
  # tags it, so the blocks inside others come first. An IPv4-mapped or NAT64 address has
  # the tags of the IPv4 address inside it, and a network of them is reserved, as all of
  # IPv6 outside 2000::/3 is. ::/96 holds the deprecated IPv4-compatible addresses.
  # Benchmarks, carrier-grade NAT, 6to4 relays and the like are :reserved.
  ipv4_blocks = [
    {{10, 0, 0, 0}, 8, :private},
    {{172, 16, 0, 0}, 12, :private},
    {{192, 168, 0, 0}, 16, :private},
    {{127, 0, 0, 0}, 8, :loopback},
    {{169, 254, 0, 0}, 16, :link_local},
    {{192, 0, 2, 0}, 24, :documentation},
    {{198, 51, 100, 0}, 24, :documentation},
    {{203, 0, 113, 0}, 24, :documentation},
    {{224, 0, 0, 0}, 4, :multicast},
    {{0, 0, 0, 0}, 8, :reserved},
    {{100, 64, 0, 0}, 10, :reserved},
    {{192, 0, 0, 0}, 24, :reserved},
    {{192, 88, 99, 0}, 24, :reserved},
    {{198, 18, 0, 0}, 15, :reserved},
    {{240, 0, 0, 0}, 4, :reserved}
  ]

  ipv6_blocks = [
    {{0, 0, 0, 0, 0, 0, 0, 1}, 128, :loopback},
    {{0, 0, 0, 0, 0, 0, 0, 0}, 128, :reserved},
    {{0, 0, 0, 0, 0, 0xFFFF, 0, 0}, 96, :ipv4},
    {{0x64, 0xFF9B, 0, 0, 0, 0, 0, 0}, 96, :ipv4},
    {{0, 0, 0, 0, 0, 0, 0, 0}, 96, :reserved},
    {{0xFC00, 0, 0, 0, 0, 0, 0, 0}, 7, :private},
    {{0xFE80, 0, 0, 0, 0, 0, 0, 0}, 10, :link_local},
    {{0xFF00, 0, 0, 0, 0, 0, 0, 0}, 8, :multicast},
    {{0x2001, 2, 0, 0, 0, 0, 0, 0}, 48, :reserved},
    {{0x2001, 0xDB8, 0, 0, 0, 0, 0, 0}, 32, :documentation},
    {{0x3FFF, 0, 0, 0, 0, 0, 0, 0}, 20, :documentation},
    {{0x100, 0, 0, 0, 0, 0, 0, 0}, 64, :reserved},
    # Outside 2000::/3, nothing is global unicast.
    {{0, 0, 0, 0, 0, 0, 0, 0}, 3, :reserved},
    {{0x4000, 0, 0, 0, 0, 0, 0, 0}, 2, :reserved},
    {{0x8000, 0, 0, 0, 0, 0, 0, 0}, 1, :reserved}
  ]

  ipv4_tags = ipv4_blocks |> Enum.map(&elem(&1, 2)) |> Enum.uniq()
  overlaps = &:"overlaps_#{&1}"

  # With the overlaps_ tags of a network that holds part of the block. A network that
  # holds part of the IPv4 addresses inside IPv6 ones can hold any IPv4 block.
  @blocks (for {base, prefix, tag} <- ipv4_blocks ++ ipv6_blocks do
             tags = if tag == :ipv4, do: Enum.map(ipv4_tags, overlaps), else: [overlaps.(tag)]
             {base, prefix, tag, tags}
           end)

  # A clause for each block that holds every address of the network: the network address
  # is in it, and its prefix is at least as long. The parts before the one that the prefix
  # ends in are fixed, and that one is in a range.
  for {base, prefix, tag} <- ipv4_blocks ++ ipv6_blocks do
    width = if tuple_size(base) == 4, do: 8, else: 16
    count = div(prefix + width - 1, width)
    {fixed, [first | rest]} = base |> Tuple.to_list() |> Enum.split(count - 1)
    last = first + 2 ** (count * width - prefix) - 1
    [part, high, low, size] = Enum.map([:part, :high, :low, :size], &Macro.var(&1, nil))

    {free, body, least} =
      if tag == :ipv4,
        do: {[high, low], quote(do: classify(embedded_ipv4(unquote(high), unquote(low)))), 128},
        else: {Enum.map(rest, fn _ -> Macro.var(:_, nil) end), [tag], prefix}

    defp tags({unquote_splicing(fixed), unquote(part), unquote_splicing(free)}, unquote(size))
         when unquote(part) in unquote(first)..unquote(last)//1 and
                unquote(size) >= unquote(least),
         do: unquote(body)
  end

  defp tags(_ip, _size), do: []

  # The overlaps_ tags of the blocks that the network, with no host bits, holds part of
  # without being inside them: those inside it.
  defp overlaps(ip, size) do
    for {base, _prefix, _tag, _tags} = block <- @blocks,
        tuple_size(base) == tuple_size(ip),
        overlap <- held(ip, size, block),
        uniq: true,
        do: overlap
  end

  # Inside a block of IPv4 addresses, the network holds part of the IPv4 blocks in it.
  defp held({_, _, _, _, _, _, high, low} = ip, size, {base, prefix, :ipv4, _tags})
       when size >= prefix,
       do:
         if(mask(ip, prefix) == base, do: overlaps(embedded_ipv4(high, low), size - 96), else: [])

  defp held(_ip, size, {_base, prefix, _tag, _tags}) when size >= prefix, do: []

  defp held(ip, size, {base, _prefix, _tag, tags}),
    do: if(mask(base, size) == ip, do: tags, else: [])
end
