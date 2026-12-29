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

  property "accepts any binary, and positions always hold" do
    check all pieces <- list_of(pieces(), max_length: 30),
              max_runs: runs(5000) do
      text = IO.iodata_to_binary(pieces)
      all = Defang.extract(text, nested: true)
      outer = Defang.extract(text)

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

  property "defang/1 leaves nothing live, once is enough, and refang/1 restores the text" do
    check all pieces <- list_of(unclean_pieces(), max_length: 30), max_runs: runs(5000) do
      text = IO.iodata_to_binary(pieces)
      defanged = Defang.defang(text)
      assert Defang.defang(defanged) == defanged

      # Each type alone, since a match can hide those of other types.
      for types <- [@network | Enum.map(@network -- [:ipv6, :ipv6_cidr], &[&1])],
          match <- Defang.extract(defanged, refang: false, types: types),
          do: assert(match.type in [:ipv6, :ipv6_cidr], inspect(match))

      refute defanged =~ ~r/(?<![A-Za-z0-9])(https?|ftp):\/\//i
      schemes = &length(Regex.scan(~r/(https?|ftp):\/\//i, &1))
      assert schemes.(defanged) <= schemes.(text)

      assert Regex.scan(~r/\s/, defanged) == Regex.scan(~r/\s/, text)

      # Unless refanging takes all its passes, as forms nested four deep do.
      if length(Defang.Refang.refang(text).edits) < 4,
        do: assert(Defang.refang(defanged) == Defang.refang(text))
    end
  end

  # Pieces, bytes that are not UTF-8, spaces other than the plain one and control characters,
  # which end a path, and format, private use and unassigned characters, which are part of it.
  defp unclean_pieces,
    do:
      one_of([
        pieces(),
        member_of([<<0xFF>>, <<0xFE>>, <<0xC3>>, "\u00A0", "\u2000", "\u200A", "\u3000"]),
        member_of([
          "\u200D",
          "\u200E",
          "\u202C",
          "\u202E",
          "\uE000",
          "\u0378",
          "\u0085",
          "\u009F"
        ])
      ])

  property "defang/1 leaves no domain live in Chinese, Japanese and Korean without spaces" do
    words = member_of(~w<攻撃 を見た サーバー に接続 恶意软件 连接 公司 악성코드 을 。 、 . .cn .jp>)

    check all parts <-
                list_of(tuple({words, one_of([domain(), url(), email(), ipv4()])}), max_length: 6),
              rest <- words,
              max_runs: runs(300) do
      text = Enum.map_join(parts, fn {word, {_type, value}} -> word <> value end) <> rest
      defanged = Defang.defang(text)
      assert Defang.extract(defanged, refang: false, nested: true, types: @network) == []
      assert Defang.refang(defanged) == Defang.refang(text)
      assert Defang.defang(defanged) == defanged
    end
  end

  property "normalise/2 gives back every path and key of extract/2 with invisible characters" do
    parts =
      member_of(
        ["a", "b", ".", " ", "\\", "é", "🚨", ")", "(", ".exe", "\n"] ++
          [
            "\u200B",
            "\u200D",
            "\u200E",
            "\u202C",
            "\u202E",
            "\uE000",
            "\u0378",
            "\u0080",
            "\u0000"
          ]
      )

    check all start <- member_of(["C:\\", "\\\\server\\", "%TEMP%\\", "HKLM\\", "HKCU:\\"]),
              parts <- list_of(parts, min_length: 1, max_length: 12),
              max_runs: runs(5000) do
      for %{type: type, value: value} <- Defang.extract(Enum.join([start | parts])),
          type in [:windows_path, :registry_key],
          do: assert(Defang.normalise(type, value) == {:ok, type, value, []}, inspect(value))
    end
  end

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
end
