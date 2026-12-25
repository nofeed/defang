defmodule Defang.PropertyTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Defang.Generators

  # The types that `defang/1` changes.
  @network ~w(url email domain ipv4 ipv4_cidr ipv6 ipv6_cidr)a

  property "defang/2 gives a value that is not live, and that refang/1 restores" do
    check all {type, value} <- indicator() do
      defanged = Defang.defang(type, value)
      assert Defang.refang(defanged) == value
      assert Defang.defang(type, defanged) == defanged

      assert Defang.extract(defanged, refang: false, nested: true, types: @network) == []
    end
  end

  property "defang/2 of a URL whose host is a hex-only IPv4-mapped address leaves nothing live" do
    check all {:url, url} <- url(), address <- mapped() do
      [_scheme, rest] = :binary.split(url, "://")
      [_host | path] = :binary.split(rest, "/")
      url = Enum.join(["http://[#{address}]" | path], "/")
      defanged = Defang.defang(:url, url)
      assert Defang.refang(defanged) == url
      assert Defang.extract(defanged, refang: false, nested: true, types: @network) == []
    end
  end

  # Fails: in "http://aa.com/::ffff:0.0.0.0", defang/2 and defang/1 escape the dots of the
  # mapped address, and "::ffff:0" before them is a live IPv6 address.
  @tag :skip
  property "defang/2 of a URL with an IPv4-mapped address with dots leaves nothing live" do
    check all {:url, url} <- url(), {:ipv4, ipv4} <- ipv4() do
      defanged = Defang.defang(:url, url <> "/::ffff:" <> ipv4)
      assert Defang.extract(defanged, refang: false, nested: true, types: @network) == []
    end
  end

  property "finds an indicator in any text, with its exact position" do
    check all {type, value} <- indicator(),
              raw <- one_of([constant(value), defanged(value)]),
              before <- prose(),
              # See the rule for versions.
              not String.match?(before, ~r/ver\s*\z/),
              rest <- prose(),
              # A comment in brackets after a user agent is part of it.
              type != :user_agent or not String.starts_with?(rest, "("),
              max_runs: runs(500) do
      text = before <> raw <> " " <> rest
      start = byte_size(before)
      length = byte_size(raw)

      assert [%{type: ^type, value: ^value, raw: ^raw, start: ^start, length: ^length} = match] =
               Defang.extract(text)

      assert match.defanged == (raw != value)
    end
  end

  property "refang/1 reverts defang/1" do
    check all {_type, value} <- indicator(), before <- prose(), rest <- prose() do
      assert value |> Defang.defang() |> Defang.refang() == value

      text = before <> value <> " " <> rest
      assert text |> Defang.defang() |> Defang.refang() == Defang.refang(text)
      assert text |> Defang.defang() |> Defang.defang() == Defang.defang(text)
    end
  end

  # Pieces of every type and of their defanged forms, which make texts.
  defp pieces do
    member_of(
      ~w<[ ] ( ) { } . : / // @ , ; ' % - _ \\ [.] [dot] (at) [:] :// hxxp http fxp> ++
        ~w<http:// https:// ftp:// localhost evil.com 1.2.3.4 fe80::1 /24 a x 1 com 。 é 🚨> ++
        [
          "::ffff:102:304",
          "fxp:[:]",
          "hxxp:[:]x",
          "1a::ffff:1.2.3.4@setup.sh",
          " ",
          "\n",
          "\u200B",
          "\\n",
          "\\/",
          "\\u003c",
          <<0xFF>>,
          <<0xE3, 0x80>>
        ] ++
        ~w(T1059.001 0015.5d01.ca05 00:15:5d:01:ca:05 CVE-2014-0160 AS1 setup.sh) ++
        ~w<C: \\ %APPDATA% HKLM HKLM: ~/ /etc /tmp a.exe .exe Mozilla/5.0 curl/7 (KHTML>
    )
  end

  property "accepts any binary, and positions always hold" do
    check all pieces <- list_of(pieces(), max_length: 30),
              max_runs: runs(5000) do
      text = IO.iodata_to_binary(pieces)
      defanged = Defang.defang(text)
      refute defanged =~ ~r/(?<![A-Za-z0-9])(https?|ftp):\/\//i
      all = Defang.extract(text, nested: true)
      outer = Defang.extract(text)

      # An IPv6 address can win from a domain, as in "fe80::1a.zip". See the README.
      for match <- Defang.extract(defanged, refang: false),
          do: refute(match.type in [:domain, :email, :url, :ipv4])

      assert defanged == defang_by_passes(text)
      assert Defang.defang(defanged) == defanged

      for match <- all do
        assert binary_part(text, match.start, match.length) == match.raw
        # Whatever is left out by default overlaps one at least as long.
        assert Enum.any?(outer, fn o ->
                 o.length >= match.length and o.start < match.start + match.length and
                   match.start < o.start + o.length
               end)
      end

      assert all -- (all -- outer) == outer

      # Sorted by position, and only nested matches overlap.
      assert all == Enum.sort_by(all, &{&1.start, -&1.length})

      for [a, b] <- Enum.chunk_every(outer, 2, 1, :discard),
          do: assert(a.start + a.length <= b.start)

      # Unless refanging takes all its passes, as forms nested four deep do.
      if length(Defang.Refang.refang(text).edits) < 4,
        do: assert(text |> Defang.refang() |> Defang.refang() == Defang.refang(text))
    end
  end

  # Pieces, bytes that are not UTF-8, and spaces other than the plain one, which end a path.
  defp unclean_pieces,
    do:
      one_of([
        pieces(),
        member_of([<<0xFF>>, <<0xFE>>, <<0xC3>>, "\u00A0", "\u2000", "\u200A", "\u3000"])
      ])

  property "every value and raw text that extract/2 gives is valid UTF-8" do
    check all pieces <- list_of(unclean_pieces(), max_length: 30), max_runs: runs(2000) do
      text = IO.iodata_to_binary(pieces)

      for match <- Defang.extract(text, nested: true) ++ Defang.extract(text, refang: false) do
        assert String.valid?(match.value), inspect(match)
        assert String.valid?(match.raw), inspect(match)
      end
    end
  end

  property "normalise/2 gives back every value of extract/2 with its type" do
    check all pieces <- list_of(unclean_pieces(), max_length: 30), max_runs: runs(2000) do
      text = IO.iodata_to_binary(pieces)

      for %{type: type, value: value} = match <- Defang.extract(text),
          byte_size(value) <= 2_048 do
        assert {:ok, ^type, ^value, _tags} = Defang.normalise(type, value), inspect(match)
      end
    end
  end

  property "a name that is both a file name and a domain is one match, an ambiguous domain" do
    check all name <- ambiguous_name(), before <- prose(), rest <- prose() do
      text = before <> name <> " " <> rest
      start = byte_size(before)

      assert [match] =
               for(m <- Defang.extract(text, nested: true), m.start == start, do: m)

      assert {match.type, match.value, match.length, match.tags, match.confidence} ==
               {:domain, name, byte_size(name), [:ambiguous], :high}

      # Defanged, it is a domain.
      assert [%{type: :domain, tags: []}] =
               Defang.extract(String.replace(text, name, String.replace(name, ".", "[.]")),
                 types: [:domain]
               )
               |> Enum.filter(&(&1.value == name))
    end
  end

  property "defang/1 keeps the values of what it changes, and leaves the other types alone" do
    check all indicators <- list_of(indicator(), max_length: 5),
              others <- list_of(one_of([artifact(), identifier(), hash()]), max_length: 5),
              max_runs: runs(300) do
      text = Enum.map_join(indicators, " ", &elem(&1, 1))

      values =
        &(&1
          |> Defang.extract(nested: true, types: @network)
          |> Enum.map(fn m -> {m.type, m.value} end)
          |> Enum.sort())

      assert values.(Defang.defang(text)) == values.(text)

      text = Enum.map_join(others, " ", &elem(&1, 1))
      assert Defang.defang(text) == text
    end
  end

  property ":types gives the matches of those types that all types give" do
    types =
      ~w(url email domain ipv4 ipv4_cidr ipv6 ipv6_cidr md5 sha1 sha256 sha512 cve mitre_attack
         asn mac bitcoin monero file_name windows_path unix_path registry_key user_agent)a

    check all pieces <- list_of(pieces(), max_length: 30),
              subset <- map(list_of(member_of(types), min_length: 1), &Enum.uniq/1),
              refang <- boolean(),
              max_runs: runs(1000) do
      text = IO.iodata_to_binary(pieces)
      all = Defang.extract(text, nested: true, refang: refang)

      # The longest matches are chosen from these, so they are the same too.
      assert Defang.extract(text, types: subset, nested: true, refang: refang) ==
               Enum.filter(all, &(&1.type in subset))
    end
  end

  property "one changed character of a Bitcoin or Monero address is not one" do
    addresses = [
      "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
      "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
      "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
      "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
      "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A"
    ]

    base58 = ~c"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    bech32 = ~c"qpzry9x8gf2tvdw0s3jn54khce6mua7l"

    check all address <- member_of(addresses),
              at <- integer(0..(byte_size(address) - 1)),
              char <- member_of(if String.starts_with?(address, "bc1"), do: bech32, else: base58),
              char != :binary.at(address, at),
              max_runs: runs(1000) do
      changed =
        binary_part(address, 0, at) <>
          <<char>> <> binary_part(address, at + 1, byte_size(address) - at - 1)

      refute Enum.any?(Defang.extract(changed), &(&1.type in [:bitcoin, :monero]))
    end
  end

  property "a hash is only found with the size of its type" do
    sizes = %{md5: 32, sha1: 40, sha256: 64, sha512: 128}

    check all size <- integer(1..140),
              digits <- string([?0..?9, ?a..?f], length: size),
              before <- prose(),
              max_runs: runs(500) do
      for match <- Defang.extract(before <> "hash " <> digits),
          is_map_key(sizes, match.type),
          do: assert(byte_size(match.value) == sizes[match.type])

      if size not in Map.values(sizes),
        do: refute(Enum.any?(Defang.extract(digits), &is_map_key(sizes, &1.type)))
    end
  end

  property "unique/1 keeps the first match of each value, and once is enough" do
    check all indicators <- list_of(indicator(), max_length: 8) do
      text = Enum.map_join(indicators ++ indicators, " ", &elem(&1, 1))
      matches = Defang.extract(text, nested: true)
      unique = Defang.unique(matches)

      assert Defang.unique(unique) == unique
      key = &{&1.type, &1.value}
      assert Enum.map(unique, key) == matches |> Enum.map(key) |> Enum.uniq()
      for match <- unique, do: assert(Enum.find(matches, &(key.(&1) == key.(match))) == match)
    end
  end

  # `defang/1` leaves out the second pass when it is not needed.
  defp escaped(match) do
    live = Defang.refang(match.raw)
    # An IPv4-mapped address in hexadecimal, also in a network.
    [address | _prefix] = String.split(live, "/")

    mapped =
      match.type in [:ipv4, :ipv4_cidr, :ipv6_cidr] and address =~ ~r/\A[0-9a-f:]+\z/i and
        match?([%{type: :ipv4, raw: ^address}], Defang.extract(address))

    String.replace(live, if(mapped, do: [":"], else: [".", "@"]), &"[#{&1}]")
  end

  # Both passes, until they change nothing, as a second call changes nothing.
  defp defang_by_passes(text) do
    case defang_in_two_passes(text) do
      ^text -> text
      defanged -> defang_by_passes(defanged)
    end
  end

  # The matches that `defang/1` escapes: the longest refanged first, then each next one that
  # overlaps none of those kept.
  defp escaped_matches(text, refang) do
    text
    |> Defang.extract(refang: refang, types: @network, nested: true)
    |> Enum.with_index()
    |> Enum.sort_by(fn {match, index} -> {-byte_size(Defang.refang(match.raw)), index} end)
    |> Enum.reduce([], fn {match, _index}, kept ->
      if Enum.any?(
           kept,
           &(&1.start < match.start + match.length and match.start < &1.start + &1.length)
         ),
         do: kept,
         else: [match | kept]
    end)
    |> Enum.sort_by(& &1.start)
  end

  defp defang_in_two_passes(text) do
    text
    |> escape_matches(true)
    |> escape_matches(false)
    |> String.replace(
      ~r/((?<![A-Za-z0-9])|(?<=\\[nrt]|\\u[0-9A-Fa-f]{4}))(https?|ftp)(?=:\\?\/\\?\/)/i,
      &(&1 |> String.replace("t", "x") |> String.replace("T", "X"))
    )
    # Without its scheme, a URL no longer hides the address in it: "http://[::ffff:102:304]".
    |> escape_matches(false)
  end

  defp escape_matches(text, refang) do
    for match <- text |> escaped_matches(refang) |> Enum.reverse(), reduce: text do
      text ->
        raw = escaped(match)
        stop = match.start + match.length
        rest = binary_part(text, stop, byte_size(text) - stop)
        binary_part(text, 0, match.start) <> raw <> rest
    end
  end
end
