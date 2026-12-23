defmodule Defang.NormaliseTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Bitwise
  import Defang.Generators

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

  property "never raises, and a value it gives is valid again" do
    pieces =
      member_of(
        ~w<[ ] ( ) . : / @ , % - _ \\ [.] evil.com 1.2.3.4 fe80::1 ::ffff:102:304 /24 /8 a com
           zz xn--p1ai http:// HKLM C: Mozilla/5.0 (X11) AS1 T1059 0015.5d01.ca05 é 🚨> ++
          [" ", "\t", "\n", "\u0000", "\u200B", <<0xFF>>]
      )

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

  test "nothing is refanged" do
    for {type, value} <- [domain: "evil[.]com", url: "hxxp://evil.com/", email: "bob[@]evil.com"] do
      assert Defang.normalise(type, value) == {:error, :invalid}, value
    end
  end

  test "all of the value is one indicator of the type" do
    for {type, value} <- [
          domain: "evil.com.",
          domain: "evil.com/",
          url: "http://evil.com/a.",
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

    # Only domains.
    assert Defang.normalise(:url, "http://evil.zz/") == {:error, :invalid}
    assert Defang.normalise(:email, "bob@evil.zz") == {:error, :invalid}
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
