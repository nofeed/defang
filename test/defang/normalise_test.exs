defmodule Defang.NormaliseTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Bitwise
  import Defang.Generators

  alias Defang.Type

  @types ~w(ipv4 ipv4_cidr ipv6 ipv6_cidr domain url email md5 sha1 sha256 sha512 cve
            mitre_attack asn mac bitcoin monero file_name windows_path unix_path registry_key
            user_agent)a

  property "gives the type, value and tags of every match of extract/2 on text as it is" do
    check all indicators <- list_of(indicator(), min_length: 1, max_length: 4),
              words <- list_of(prose(), length: length(indicators)),
              max_runs: runs(500) do
      text =
        indicators
        |> Enum.zip(words)
        |> Enum.map_join(" ", fn {{_type, value}, words} -> words <> " " <> value end)

      for match <- Defang.extract(text, refang: false, nested: true) do
        assert Defang.normalise(match.type, match.raw) ==
                 {:ok, match.type, match.value, match.tags -- [:ambiguous]},
               match.raw
      end
    end
  end

  # Pieces of values, valid and not.
  @pieces ~w<[ ] ( ) . : / @ , % - _ \\ [.] evil.com 1.2.3.4 fe80::1 ::ffff:102:304 /24 /8 a com
             zz xn--p1ai http:// HKLM C: Mozilla/5.0 (X11) AS1 T1059 0015.5d01.ca05 é 🚨> ++
            [" ", "\t", "\n", "\u0000", "\u200B", <<0xFF>>]

  # In the order of `normalise/1`.
  @modules [Type.IPv4, Type.IPv6, Type.Domain, Type.URL, Type.Email, Type.Hash, Type.CVE] ++
             [Type.Attack, Type.ASN, Type.MAC, Type.Bitcoin, Type.Monero, Type.FileName] ++
             [Type.FilePath, Type.RegistryKey, Type.UserAgent]

  property "skips only the types that can't read a value" do
    check all {_type, value} <- indicator(),
              value <- one_of([constant(value), defanged(value)]),
              value <- member_of([value, String.upcase(value), String.downcase(value)]),
              value <- one_of([constant(value), changed(value), string(:printable), short()]),
              max_runs: runs(1000) do
      assert Defang.normalise(value) == read(value, @modules, fn _type -> true end)

      for type <- @types do
        type? = &(&1 == type or {type, &1} in [ipv6: :ipv4, ipv6_cidr: :ipv4_cidr])

        modules = Enum.filter(@modules, &(type in &1.types()))

        expected =
          with {:ok, type, normal, tags} <- read(value, modules, type?),
               do: {:ok, type, normal, tags -- [:ambiguous]}

        assert {type, Defang.normalise(type, value)} == {type, expected}
      end
    end
  end

  # One character changed, added or removed.
  defp changed(value) do
    gen all at <- integer(0..String.length(value)),
            removed <- integer(0..1),
            added <-
              one_of([
                member_of(["", "\u202E", "\u200B", "\uE000"]),
                string(:ascii, length: 1),
                string(:printable, length: 1)
              ]) do
      {before, rest} = String.split_at(value, at)
      before <> added <> String.slice(rest, removed..-1//1)
    end
  end

  # Short words of the characters that values have, which are often almost one.
  defp short, do: string(~c"aftzATGSMHNx0138.:/-_@~%\\ ", max_length: 9)

  # Only paths and registry keys hold format, private use and unassigned characters.
  defp readable(value, modules) do
    cond do
      not String.valid?(value) or byte_size(value) > 4_096 -> []
      not (value =~ ~r/[^\S ]|\p{C}/u) -> modules
      value =~ ~r/[^\S ]|\p{Cc}|[!-~][\x{200B}-\x{200D}\x{AD}\x{2060}\x{FEFF}]/u -> []
      true -> Enum.filter(modules, &(&1 in [Type.FilePath, Type.RegistryKey]))
    end
  end

  # Reads a value as every module in turn.
  defp read(value, modules, type?) do
    size = byte_size(value)

    modules = readable(value, modules)

    whole =
      for module <- modules,
          {0, {_, _, ^size, _} = parsed} <- module.matches(value, fn _, _, _ -> false end),
          do: parsed

    alone =
      for module <- modules,
          module in [Type.IPv4, Type.IPv6, Type.Domain, Type.URL, Type.Email],
          {_, _, _, _} = parsed <- [module.parse_value(value)],
          do: parsed

    case Enum.find(whole ++ alone, &type?.(elem(&1, 0))) do
      {type, normal, _size, extra} -> {:ok, type, normal, extra[:tags] || []}
      _none -> {:error, :invalid}
    end
  end

  property "never raises, and a value it gives is valid again" do
    pieces = member_of(@pieces)

    check all value <- map(list_of(pieces, max_length: 8), &Enum.join/1),
              type <- member_of(@types),
              max_runs: runs(2000) do
      for result <- [Defang.normalise(type, value), Defang.normalise(value)] do
        case result do
          {:ok, type, normal, tags} ->
            assert is_list(tags)
            assert {:ok, ^type, ^normal, _tags} = Defang.normalise(type, normal)

          {:error, :invalid} ->
            :ok
        end
      end
    end
  end

  describe "normalise_endpoint/1" do
    test "an IPv4 address and a port" do
      assert Defang.normalise_endpoint("1.2.3.4:80") == {:ok, :ipv4, "1.2.3.4", [], 80}
    end

    test "leading zeros of the port are left out" do
      assert Defang.normalise_endpoint("10.0.0.1:0443") ==
               {:ok, :ipv4, "10.0.0.1", [:private], 443}
    end

    test "an IPv6 address in brackets, with the tags of normalise/2" do
      {:ok, :ipv6, "2001:db8::1", tags} = Defang.normalise(:ipv6, "2001:DB8::1")

      assert Defang.normalise_endpoint("[2001:DB8::1]:443") ==
               {:ok, :ipv6, "2001:db8::1", tags, 443}
    end

    test "an IPv4-mapped address is IPv4" do
      assert Defang.normalise_endpoint("[::ffff:1.2.3.4]:80") == {:ok, :ipv4, "1.2.3.4", [], 80}
    end

    test "an IPv6 address without brackets is invalid" do
      assert Defang.normalise_endpoint("2001:db8::1:443") == {:error, :invalid}
    end

    test "no port, a port out of range, text after it, a domain or a network is invalid" do
      for value <-
            ["1.2.3.4", "1.2.3.4:", "1.2.3.4:0", "1.2.3.4:65536", "1.2.3.4:80 "] ++
              ["evil.com:80", "1.2.3.0/24:80"] do
        assert Defang.normalise_endpoint(value) == {:error, :invalid}, value
      end
    end

    test "the address is read as normalise/2 reads it, and nothing is refanged" do
      for value <-
            ["01.2.3.4:80", "[1.2.3.4]:80", "1[.]2.3.4:80", "[2001:db8::1:443"] ++
              ["1.2.3.4:+80", "1.2.3.4:8 0", "1.2.3.4:80\n", ":80", "[]:80"] do
        assert Defang.normalise_endpoint(value) == {:error, :invalid}, value
      end
    end

    test "a value of more than 4,096 bytes is invalid" do
      port = String.duplicate("0", 4_097 - byte_size("1.2.3.4:80")) <> "80"
      assert Defang.normalise_endpoint("1.2.3.4:" <> port) == {:error, :invalid}

      assert Defang.normalise_endpoint("1.2.3.4:" <> binary_part(port, 1, byte_size(port) - 1)) ==
               {:ok, :ipv4, "1.2.3.4", [], 80}
    end

    property "agrees with normalise/2, for every port from 1 to 65,535" do
      check all {type, address} <-
                  one_of([ipv4(), ipv6(), map(ipv4(), &{:ipv6, "::ffff:" <> elem(&1, 1)})]),
                port <- integer(1..65_535),
                zeros <- string([?0], max_length: 3) do
        written = if type == :ipv4, do: address, else: "[#{address}]"
        {:ok, found, normal, tags} = Defang.normalise(type, address)

        assert Defang.normalise_endpoint("#{written}:#{zeros}#{port}") ==
                 {:ok, found, normal, tags, port}

        for bad <- ["0", "#{65_536 + port}", "", "#{port} ", "#{port}/", "#{port}a"],
            do: assert(Defang.normalise_endpoint("#{written}:#{bad}") == {:error, :invalid}, bad)

        if type == :ipv6,
          do: assert(Defang.normalise_endpoint("#{address}:#{port}") == {:error, :invalid})
      end
    end

    property "never raises" do
      pieces = member_of(@pieces ++ ~w<[ ] 0 1 8 9 443 65535 :80 [::1] [2001:db8::1]>)

      check all value <-
                  one_of([
                    map(list_of(pieces, max_length: 12), &Enum.join/1),
                    binary(max_length: 4_200)
                  ]),
                max_runs: runs(2000) do
        assert match?({:ok, _, _, _, _}, Defang.normalise_endpoint(value)) or
                 Defang.normalise_endpoint(value) == {:error, :invalid}
      end
    end
  end

  test "nothing is refanged" do
    for {type, value} <- [domain: "evil[.]com", url: "hxxp://evil.com/", email: "bob[@]evil.com"] do
      assert Defang.normalise(type, value) == {:error, :invalid}, value
    end
  end

  test "all of the value is one indicator of the type" do
    for {type, value} <- [
          domain: "evil.com/",
          ipv4: "1.2.3.4/24",
          ipv4_cidr: "1.2.3.4",
          ipv4: "01.2.3.4",
          ipv6: "fe80::1/64",
          md5: "d41d8cd98f00b204e9800998ecf8427",
          file_name: "setup.sh",
          domain: "invoice.exe.com.x"
        ] do
      assert Defang.normalise(type, value) == {:error, :invalid}, value
    end
  end

  test "no context: a bare hash is a hash, a version is an address, a name is not ambiguous" do
    assert {:ok, :md5, _value, []} = Defang.normalise(:md5, "d41d8cd98f00b204e9800998ecf8427e")
    assert Defang.normalise(:ipv4, "1.2.3.4") == {:ok, :ipv4, "1.2.3.4", []}
    assert Defang.normalise(:domain, "setup.sh") == {:ok, :domain, "setup.sh", []}
    assert Defang.normalise(:mitre_attack, "G0007") == {:ok, :mitre_attack, "G0007", []}
  end

  test "control characters, line breaks and other spaces than the plain one make a value invalid" do
    for type <- @types,
        value <- ["a\tb", "a\nb", "a\rb", "a\u0000b", "a\u00A0b", "a\u2028b", "a\u200Bb"] do
      assert Defang.normalise(type, value) == {:error, :invalid}, inspect({type, value})
    end

    assert Defang.normalise(:domain, <<"evil.com", 0xFF>>) == {:error, :invalid}

    # Values that are valid without the character.
    for {type, value} <- [
          user_agent: "Mozilla/5.0 (X11\u200B)",
          windows_path: "C:\\Program Files\\x\u200B.exe",
          registry_key: "HKLM\\My\u00A0Key\\Run",
          registry_key: "HKLM\\My\u2028Key\\Run"
        ] do
      assert Defang.normalise(type, value) == {:error, :invalid}, inspect(value)
    end
  end

  test "paths and keys hold format, private use and unassigned characters" do
    for char <- ["\u202E", "\u200E", "🚨\u200D🚨", "\uE000", "\u0378"] do
      for {type, value} <- [
            windows_path: "C:\\Temp\\a#{char}b.exe",
            registry_key: "HKEY_CURRENT_USER\\My#{char}Key\\Run"
          ] do
        assert Defang.normalise(type, value) == {:ok, type, value, []}, inspect(value)
        assert Defang.normalise(value) == {:ok, type, value, []}, inspect(value)
      end

      for {type, value} <- [
            unix_path: "/etc/a#{char}b",
            file_name: "a#{char}b.exe",
            url: "http://evil.com/a#{char}b",
            user_agent: "Mozilla/5.0 (a#{char}b)"
          ] do
        assert Defang.normalise(type, value) == {:error, :invalid}, inspect(value)
      end
    end

    spaced = "C:\\a \u200Bb\\c"
    assert Defang.normalise(spaced) == {:ok, :windows_path, spaced, []}

    # The others are control characters, and one after an ASCII character that extract/2 removes.
    for char <- ["\u0000", "\u007F", "\u0080", "\u009F", "\u200B", "\u200D", "\uFEFF", "\u00AD"] do
      assert Defang.normalise(:windows_path, "C:\\a#{char}é") == {:error, :invalid}, inspect(char)
      assert Defang.normalise(:registry_key, "HKLM\\a#{char}é") == {:error, :invalid}
    end

    assert Defang.normalise(:windows_path, "C:\\x.exe\u202C") == {:error, :invalid}
  end

  test "a short word without digits is a MAC address or nothing" do
    assert Defang.normalise("aa-bb-cc-dd-ee-ff") == {:ok, :mac, "aa:bb:cc:dd:ee:ff", []}
    assert Defang.normalise("abcdefabcdefabcd") == {:error, :invalid}
  end

  test "plain spaces only inside user agents, file names, paths and registry keys, one at a time" do
    for {type, value} <- [
          domain: "evil .com",
          url: "http://evil.com/a b",
          email: "bob @evil.com",
          ipv4: "1.2.3.4 ",
          md5: " d41d8cd98f00b204e9800998ecf8427e"
        ] do
      assert Defang.normalise(type, value) == {:error, :invalid}, value
    end

    for {type, value} <- [
          user_agent: "Mozilla/5.0 (X11)",
          windows_path: ~S"C:\Program Files\x.exe",
          registry_key: ~S"HKEY_CURRENT_USER\My Key\Run"
        ] do
      assert {:ok, ^type, ^value, _tags} = Defang.normalise(type, value), value
    end

    assert Defang.normalise(:asn, "ASN 13335") == {:ok, :asn, "AS13335", []}

    for {type, value} <- [
          user_agent: " Mozilla/5.0 (X11)",
          user_agent: "Mozilla/5.0  (X11)",
          windows_path: ~S"C:\Temp\x.exe "
        ] do
      assert Defang.normalise(type, value) == {:error, :invalid}, value
    end
  end

  test "a URL alone keeps after its host any character but spaces, which in a text end it" do
    for value <- [
          "http://a.com/!",
          "http://1.2.3.4/x|y",
          "http://a.com/a^b",
          "http://a.com/a{b}",
          ~S(http://a.com/a"b),
          "http://a.com/a<b>",
          "http://a.com/a`b",
          ~S(http://evil.com/a,"b"),
          "http://a.com?|",
          "http://u@a.com/^",
          "http://evil.com/a.",
          "http://evil.com/a)",
          "http://1.2.3.4/a)"
        ] do
      assert Defang.normalise(:url, value) == {:ok, :url, value, []}, value
      assert Defang.normalise(value) == {:ok, :url, value, []}, value
    end

    assert Defang.normalise(:url, "HTTP://A.com:080/x|Y") ==
             {:ok, :url, "http://a.com:80/x|Y", []}

    # Not in the host or port, not with spaces, and not after a host that is cut.
    for value <- [
          "http://a.com|b/x",
          "http://a.com:99999/x|",
          "http://a.com/a b|",
          "http://a.com/|" <> String.duplicate("a", 2_035)
        ] do
      assert Defang.normalise(:url, value) == {:error, :invalid}, value
    end

    assert {:ok, :url, _, []} =
             Defang.normalise(:url, "http://a.com/|" <> String.duplicate("a", 2_034))
  end

  test "an email address alone takes every character of an RFC 5322 atom in its local part" do
    for local <- ["a=b", "=1+1", "!#$%&*/=?^_`{|}~-", "a.b=c"] do
      value = local <> "@evil.com"
      assert Defang.normalise(:email, value) == {:ok, :email, value, []}, value
      assert Defang.normalise(value) == {:ok, :email, value, []}, value
    end

    assert Defang.normalise(:email, "A=B@Evil.com") == {:ok, :email, "a=b@evil.com", []}

    for value <- ["a..b@evil.com", ".a@evil.com", "a.@evil.com", "a@b@evil.com", "a=b@evil.c0m"] do
      assert Defang.normalise(:email, value) == {:error, :invalid}, value
    end
  end

  test "the host of a URL and the domain of an email address alone are read by form" do
    for {type, value} <- [
          url: "http://evil.zz/",
          url: "http://dc01.internal/a",
          email: "bob@evil.zz",
          email: "bob@dc01.internal"
        ] do
      assert Defang.normalise(type, value) == {:ok, type, value, [:unknown_tld]}, value
      assert Defang.normalise(value) == {:ok, type, value, [:unknown_tld]}, value
    end

    assert Defang.normalise(:url, "http://abc.onion/") == {:ok, :url, "http://abc.onion/", []}

    for {type, value} <- [url: "http://evil.c0m/", email: "bob@evil.c0m", email: "bob@a.b"] do
      assert Defang.normalise(type, value) == {:error, :invalid}, value
    end

    # In a text, only the scheme tells that a name under an unknown top-level domain is one.
    assert [%{type: :url, value: "http://evil.zz/"}] =
             Defang.extract("mail bob@evil.zz at http://evil.zz/")
  end

  test "a value of more than 4,096 bytes is invalid before it is read" do
    value = String.duplicate("10.0.0.0/7 ", 95_000)

    {time, results} =
      :timer.tc(fn ->
        [
          Defang.normalise(:ipv4_cidr, value),
          Defang.normalise(value),
          Defang.within?(value, "10.0.0.0/8")
        ]
      end)

    assert results == [{:error, :invalid}, {:error, :invalid}, false]
    assert time < 50_000
    assert_raise ArgumentError, fn -> Defang.within?("10.0.0.1", value) end

    assert Defang.normalise(:md5, String.duplicate("a", 4_097)) == {:error, :invalid}
  end

  test "a domain alone can end with the dot of the root" do
    assert Defang.normalise(:domain, "a-b.org.") == {:ok, :domain, "a-b.org", []}

    assert Defang.normalise(:domain, "Evil.Example.COM.") ==
             {:ok, :domain, "evil.example.com", []}

    assert Defang.normalise(:url, "http://evil.com./a") == {:ok, :url, "http://evil.com/a", []}
    assert Defang.normalise(:email, "bob@evil.com.") == {:ok, :email, "bob@evil.com", []}

    for {type, value} <- [url: "http://evil.com../a", email: "bob@evil.com.."] do
      assert Defang.normalise(type, value) == {:error, :invalid}, value
    end

    assert Defang.normalise(:domain, "Evil.ZZ.") == {:ok, :domain, "evil.zz", [:unknown_tld]}
    assert Defang.normalise("a-b.org.") == {:ok, :domain, "a-b.org", []}

    for value <- ["a-b.org..", ".", "a-b..org"] do
      assert Defang.normalise(:domain, value) == {:error, :invalid}, value
    end
  end

  # One of the ways to write the groups of an IPv6 address: any run of zeros as "::", zeros
  # before a group, capitals, and the last two groups as IPv4.
  defp spelling(groups) do
    runs =
      for start <- 0..7,
          stop <- start..7,
          Enum.all?(Enum.slice(groups, start..stop), &(&1 == 0)),
          do: {start, stop}

    gen all run <- member_of([nil | runs]),
            dotted? <- boolean(),
            widths <- list_of(integer(1..4), length: 8),
            up? <- boolean() do
      written =
        for {group, width} <- Enum.zip(groups, widths),
            do: group |> Integer.to_string(16) |> String.pad_leading(width, "0")

      [high, low] = Enum.take(groups, -2)
      ipv4 = "#{high >>> 8}.#{high &&& 255}.#{low >>> 8}.#{low &&& 255}"

      text =
        case run do
          nil when dotted? ->
            Enum.join(Enum.take(written, 6) ++ [ipv4], ":")

          nil ->
            Enum.join(written, ":")

          {start, stop} when dotted? and stop < 6 ->
            compressed(Enum.take(written, 6) ++ [ipv4], start, stop)

          {start, stop} ->
            compressed(written, start, stop)
        end

      if up?, do: String.upcase(text), else: String.downcase(text)
    end
  end

  defp compressed(parts, start, stop),
    do:
      Enum.join(Enum.take(parts, start), ":") <>
        "::" <> Enum.join(Enum.drop(parts, stop + 1), ":")

  # RFC 5952: the first of the longest runs of two zeros or more is "::".
  defp canonical(groups) do
    parts = Enum.map(groups, &(&1 |> Integer.to_string(16) |> String.downcase()))

    runs =
      for size <- 8..2//-1,
          start <- 0..(8 - size),
          Enum.slice(groups, start, size) |> Enum.all?(&(&1 == 0)),
          do: {start, start + size - 1}

    case runs do
      [] -> Enum.join(parts, ":")
      [{start, stop} | _] -> compressed(parts, start, stop)
    end
  end

  property "every spelling of an IPv6 address gives its RFC 5952 form" do
    check all groups <- list_of(frequency([{3, constant(0)}, {2, integer(0..0xFFFF)}]), length: 8),
              not match?([0, 0, 0, 0, 0, 0xFFFF, _, _], groups),
              text <- spelling(groups),
              # Eight pairs of digits are a hardware address.
              not String.match?(text, ~r/\A(?:..:){7}..\z/),
              max_runs: runs(1000) do
      expected = canonical(groups)
      assert {:ok, :ipv6, ^expected, _tags} = Defang.normalise(:ipv6, text), text
    end
  end

  property "an IPv4-mapped address or network is its IPv4 one, however it is written" do
    check all {:ipv4, ipv4} <- ipv4(),
              prefix <- integer(0..32),
              [a, b, c, d] = ipv4 |> String.split(".") |> Enum.map(&String.to_integer/1),
              text <- spelling([0, 0, 0, 0, 0, 0xFFFF, a <<< 8 ||| b, c <<< 8 ||| d]),
              max_runs: runs(500) do
      assert Defang.normalise(:ipv6, text) == Defang.normalise(:ipv4, ipv4), text

      assert Defang.normalise(:ipv6_cidr, "#{text}/#{96 + prefix}") ==
               Defang.normalise(:ipv4_cidr, "#{ipv4}/#{prefix}"),
             text
    end
  end

  property "case doesn't matter in domains, schemes, hosts, email addresses and hashes" do
    check all {type, value} <- one_of([domain(), url(), email(), hash()]),
              up <- list_of(boolean(), length: byte_size(value)) do
      # The path and query of a URL keep their case.
      size =
        case Regex.run(~r/\A[a-z]+:\/\/[^\/?]+/, value) do
          [origin] when type == :url -> byte_size(origin)
          _whole -> byte_size(value)
        end

      <<insensitive::binary-size(^size), rest::binary>> = value

      written =
        insensitive
        |> String.graphemes()
        |> Enum.zip(up)
        |> Enum.map_join(fn {char, up?} -> if up?, do: String.upcase(char), else: char end)

      assert Defang.normalise(type, written <> rest) == Defang.normalise(type, value)
      assert {:ok, ^type, ^value, _tags} = Defang.normalise(type, value)
    end
  end

  property "a network loses its host bits and keeps its prefix" do
    check all {bits, network, prefix} <- network(),
              host <- integer(0..((1 <<< (bits - prefix)) - 1)) do
      type = if bits == 32, do: :ipv4_cidr, else: :ipv6_cidr
      {:ok, _type, address, _tags} = Defang.normalise(text(bits, network))
      expected = "#{address}/#{prefix}"

      assert {:ok, ^type, ^expected, tags} =
               Defang.normalise(type, "#{text(bits, network ||| host)}/#{prefix}")

      assert :host_bits in tags == (host != 0)
    end
  end

  test "IPv4 text is not IPv6" do
    assert Defang.normalise(:ipv6, "8.8.8.8") == {:error, :invalid}
    assert Defang.normalise(:ipv6_cidr, "8.8.8.0/24") == {:error, :invalid}
    assert Defang.normalise(:ipv6, "::ffff:8.8.8.8") == {:ok, :ipv4, "8.8.8.8", []}
  end

  test "a prefix length may have leading zeros, an address may not" do
    assert Defang.normalise(:ipv4_cidr, "10.0.0.0/08") ==
             {:ok, :ipv4_cidr, "10.0.0.0/8", [:private]}

    assert Defang.normalise(:ipv4_cidr, "1.2.3.4/032") == {:ok, :ipv4_cidr, "1.2.3.4/32", []}
    assert Defang.normalise(:ipv4_cidr, "0.0.0.0/00") == Defang.normalise(:ipv4_cidr, "0.0.0.0/0")
    assert Defang.normalise("10.0.0.0/08") == {:ok, :ipv4_cidr, "10.0.0.0/8", [:private]}

    assert {:ok, :ipv6_cidr, "2001:db8::/32", _tags} =
             Defang.normalise(:ipv6_cidr, "2001:db8::/032")

    assert Defang.within?("10.1.2.3", "10.0.0.0/08")

    for value <- [
          "10.0.0.0/033",
          "010.0.0.0/8",
          "10.0.0.00/08",
          "10.0.0.0/0008",
          "10.0.0.0/",
          "10.0.0.0/8/8"
        ] do
      assert Defang.normalise(:ipv4_cidr, value) == {:error, :invalid}, value
      assert Defang.normalise(value) == {:error, :invalid}, value
    end

    assert Defang.normalise(:ipv4, "10.0.0.1/032") == {:error, :invalid}
    assert [%{type: :ipv4, value: "10.0.0.0"}] = Defang.extract("10.0.0.0/08")
  end

  test "URLs: http, https and ftp, ports from 1 to 65535 without leading zeros, 2,048 bytes" do
    assert Defang.normalise(:url, "HTTP://evil.com:080/a") ==
             {:ok, :url, "http://evil.com:80/a", []}

    for value <- [
          "gopher://evil.com/",
          "http://evil.com:0/",
          "http://evil.com:65536/",
          "http://evil.com/" <> String.duplicate("a", 2_033)
        ] do
      assert Defang.normalise(:url, value) == {:error, :invalid}, value
    end

    assert {:ok, :url, _, []} =
             Defang.normalise(:url, "http://evil.com/" <> String.duplicate("a", 2_032))
  end

  test "a domain is checked by its form only, and tagged :unknown_tld under a new TLD" do
    for {value, tags} <- [
          {"dc01.internal", [:unknown_tld]},
          {"host.corp", [:unknown_tld]},
          {"abc.onion", []},
          {"_dmarc.evil.zz", [:unknown_tld]},
          {"a_b.com", []}
        ] do
      assert Defang.normalise(:domain, value) == {:ok, :domain, value, tags}, value
    end

    label = String.duplicate("a", 63)
    name = Enum.join([label, label, label, String.duplicate("a", 58), "zz"], ".")
    assert {:ok, :domain, ^name, [:unknown_tld]} = Defang.normalise(:domain, name)
    assert Defang.normalise(:domain, "a" <> name) == {:error, :invalid}
    assert {:ok, :domain, _, [:unknown_tld]} = Defang.normalise(:domain, "#{label}.zz")
    assert Defang.normalise(:domain, "a#{label}.zz") == {:error, :invalid}

    for {value, normal} <- [
          {"evil.zz", "evil.zz"},
          {"Mail.Evil.NEWTLD", "mail.evil.newtld"},
          {"evil.xn--abc1d", "evil.xn--abc1d"}
        ] do
      assert Defang.normalise(:domain, value) == {:ok, :domain, normal, [:unknown_tld]}, value
    end

    for value <- ["evil.c0m", "evil.z", "evil.a_b", "evil.123", "evil", "a..zz", "-evil.zz"] do
      assert Defang.normalise(:domain, value) == {:error, :invalid}, value
    end

    # Also the hosts of URLs and the domains of email addresses.
    assert Defang.normalise(:url, "http://evil.zz/") ==
             {:ok, :url, "http://evil.zz/", [:unknown_tld]}

    assert Defang.normalise(:email, "bob@evil.zz") == {:ok, :email, "bob@evil.zz", [:unknown_tld]}
  end

  test "the type changes only as in extract/2" do
    assert Defang.normalise(:ipv6, "::ffff:1.2.3.4") == {:ok, :ipv4, "1.2.3.4", []}
    assert Defang.normalise(:ipv4, "::ffff:102:304") == {:ok, :ipv4, "1.2.3.4", []}

    assert Defang.normalise(:ipv6_cidr, "::ffff:10.0.0.0/104") ==
             {:ok, :ipv4_cidr, "10.0.0.0/8", [:private]}

    assert Defang.normalise(:ipv6, "::ffff:1") == {:ok, :ipv6, "::ffff:1", [:reserved]}
    assert Defang.normalise(:ipv4, "::ffff:1") == {:error, :invalid}
    assert Defang.normalise(:domain, "1.2.3.4") == {:error, :invalid}
  end

  test "an IPv6 address alone needs no digit, which in a text it does" do
    assert Defang.normalise(:ipv6, "::") == {:ok, :ipv6, "::", [:reserved]}
    assert Defang.normalise(:ipv6, "a::b") == {:ok, :ipv6, "a::b", [:reserved]}

    assert Defang.normalise("::/24") ==
             {:ok, :ipv6_cidr, "::/24",
              [
                :reserved,
                :overlaps_loopback,
                :overlaps_reserved,
                :overlaps_private,
                :overlaps_link_local,
                :overlaps_documentation,
                :overlaps_multicast
              ]}

    assert Defang.normalise("ffff::") == {:ok, :ipv6, "ffff::", [:multicast]}
    assert Defang.extract("a::b") == []
    assert Defang.normalise(:ipv6, "00:11:22:33:44:55:66:77") == {:error, :invalid}
  end

  test "networks have no host bits, and tags for the blocks they are in or overlap" do
    assert Defang.normalise(:ipv4_cidr, "10.1.2.3/8") ==
             {:ok, :ipv4_cidr, "10.0.0.0/8", [:private, :host_bits]}

    assert Defang.normalise(:ipv4_cidr, "10.0.0.0/7") ==
             {:ok, :ipv4_cidr, "10.0.0.0/7", [:overlaps_private]}
  end

  test "without a type, the first of the types in order" do
    for {value, result} <- [
          {"1.2.3.4", {:ok, :ipv4, "1.2.3.4", []}},
          {"::ffff:1.2.3.4", {:ok, :ipv4, "1.2.3.4", []}},
          {"10.0.0.0/8", {:ok, :ipv4_cidr, "10.0.0.0/8", [:private]}},
          {"http://evil.com/", {:ok, :url, "http://evil.com/", []}},
          {"Bob@Evil.com", {:ok, :email, "bob@evil.com", []}},
          {"setup.sh", {:ok, :domain, "setup.sh", [:ambiguous]}},
          {"d41d8cd98f00b204e9800998ecf8427e",
           {:ok, :md5, "d41d8cd98f00b204e9800998ecf8427e", []}},
          {"CVE-2014-0160", {:ok, :cve, "CVE-2014-0160", []}},
          {"invoice.exe", {:ok, :file_name, "invoice.exe", []}},
          {"report.pdf", {:ok, :file_name, "report.pdf", []}},
          {"evil.zz", {:ok, :domain, "evil.zz", [:unknown_tld]}},
          {"/etc/passwd", {:ok, :unix_path, "/etc/passwd", []}},
          {"evil[.]com", {:error, :invalid}},
          {"", {:error, :invalid}}
        ] do
      assert Defang.normalise(value) == result, value
    end
  end

  test "never raises, whatever it is given" do
    assert Defang.normalise(:nope, "evil.com") == {:error, :invalid}
    assert Defang.normalise("domain", "evil.com") == {:error, :invalid}
    assert Defang.normalise(:domain, ~c"evil.com") == {:error, :invalid}
    assert Defang.normalise(nil) == {:error, :invalid}
    refute Defang.within?(nil, "10.0.0.0/8")
  end

  describe "within?/2" do
    property "an address or a narrower network inside a network is within it" do
      check all {bits, network, prefix} <- network(),
                size <- integer(prefix..bits),
                host <- integer(0..((1 <<< (bits - prefix)) - 1)) do
        inner = network ||| (host &&& bnot((1 <<< (bits - size)) - 1))
        inner = if size == bits, do: text(bits, inner), else: "#{text(bits, inner)}/#{size}"
        assert Defang.within?(inner, "#{text(bits, network)}/#{prefix}"), inner
        assert Defang.within?(inner, inner), inner
      end
    end

    property "agrees with a comparison of numbers" do
      check all {bits, a, a_prefix} <- network(),
                {_, b, b_prefix} <- network(bits),
                max_runs: runs(500) do
        shift = bits - b_prefix
        expected = a_prefix >= b_prefix and a >>> shift == b >>> shift

        assert Defang.within?("#{text(bits, a)}/#{a_prefix}", "#{text(bits, b)}/#{b_prefix}") ==
                 expected
      end
    end

    property "an IPv4-mapped address is its IPv4 address, and other families never match" do
      check all {32, network, prefix} <- network(32),
                address <- integer(0..0xFFFFFFFF) do
        ipv4 = text(32, address)
        within = Defang.within?(ipv4, "#{text(32, network)}/#{prefix}")
        assert Defang.within?("::ffff:" <> ipv4, "#{text(32, network)}/#{prefix}") == within
        refute Defang.within?(ipv4, "2001:db8::/32")
        refute Defang.within?("2001:db8::1", "#{text(32, network)}/#{prefix}")
      end
    end

    test "an address as the network holds itself, as a trusted proxy listed alone does" do
      assert Defang.within?("10.0.0.1", "10.0.0.1")
      assert Defang.within?("::ffff:10.0.0.1", "10.0.0.1")
      assert Defang.within?("10.0.0.1", "::ffff:10.0.0.1")
      assert Defang.within?("2001:db8::1", "2001:DB8:0::1")
      refute Defang.within?("10.0.0.2", "10.0.0.1")
      refute Defang.within?("10.0.0.0/8", "10.0.0.1")
      assert Defang.within?("10.0.0.0/8", "10.0.0.0/8")
      assert Defang.within?("10.1.2.3", "10.9.9.9/8")
    end

    test "a first argument that is not an address or a network is not within" do
      refute Defang.within?("evil.com", "10.0.0.0/8")
      refute Defang.within?("10[.]0.0.1", "10.0.0.0/8")
      refute Defang.within?(<<0xFF>>, "10.0.0.0/8")
    end

    test "a network that is not an address or a network raises, instead of matching nothing" do
      for network <- ["evil.com", "10.0.0.0/33", "", "10[.]0.0.0/8", nil] do
        assert_raise ArgumentError, fn -> Defang.within?("10.0.0.1", network) end
      end
    end
  end

  # A network as a number, with its size in bits and its prefix. IPv6 ones are in 2001::/16,
  # away from IPv4-mapped addresses, which are IPv4, and from ::/0, which has no digit.
  defp network, do: one_of([network(32), network(128)])

  defp network(32) do
    gen all number <- integer(0..0xFFFFFFFF), prefix <- integer(0..32) do
      {32, number &&& bnot((1 <<< (32 - prefix)) - 1), prefix}
    end
  end

  defp network(128) do
    gen all number <- integer(0..((1 <<< 112) - 1)), prefix <- integer(16..128) do
      {128, (0x2001 <<< 112 ||| number) &&& bnot((1 <<< (128 - prefix)) - 1), prefix}
    end
  end

  defp text(bits, number) do
    size = div(bits, if(bits == 32, do: 4, else: 8))

    for(<<(part::size(^size) <- <<number::size(bits)>>)>>, do: part)
    |> List.to_tuple()
    |> :inet.ntoa()
    |> List.to_string()
  end
end
