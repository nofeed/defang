defmodule Defang.Type.IPTest do
  use ExUnit.Case, async: true

  # Every IPv4 block, which 0.0.0.0/0 holds part of.
  @overlaps_ipv4 [
    :overlaps_private,
    :overlaps_loopback,
    :overlaps_link_local,
    :overlaps_documentation,
    :overlaps_multicast,
    :overlaps_reserved
  ]

  import Defang.Helpers

  defp tags(text), do: hd(Defang.extract(text)).tags

  test "IPv4 boundaries" do
    for text <- [
          "1.2.3.4",
          "1.2.3.4.",
          "(1.2.3.4)",
          "1.2.3.4:80",
          "ip=1.2.3.4;",
          "...1.2.3.4",
          "<1.2.3.4>",
          "1.2.3.4/x"
        ] do
      assert found(text) == [ipv4: "1.2.3.4"], text
    end

    assert found("1.2.3.4-1.2.3.9") == [ipv4: "1.2.3.4", ipv4: "1.2.3.9"]
  end

  test "what is not an IPv4 address" do
    for text <- [
          "1.2.3",
          "1.2.3.4.5",
          "256.1.1.1",
          "1.2.3.400",
          "a1.2.3.4",
          "1.2.3.4a",
          "1.2.3.4_",
          "v1.2.3.4",
          "010.1.1.1",
          "1.2.3.04",
          "1,2,3,4",
          "%201.2.3.4"
        ] do
      assert found(text) == [], text
    end
  end

  test "four numbers after the word version are a version" do
    for label <- ["version ", "version:       ", "Version: ", "ver. ", "VER "] do
      assert found("#{label}1.2.3.4") == [], label
    end

    aligned = for blanks <- 1..20, do: "Server:" <> String.duplicate(" ", blanks)

    for label <- aligned ++ ["server ", "conversion ", "version\n", "versions "] do
      assert found("#{label}1.2.3.4") == [ipv4: "1.2.3.4"], label
    end
  end

  test "four numbers after a product and a slash are a version, as in user agents" do
    for text <- ["Chrome/120.0.0.0", "(KHTML, like Gecko) Chrome/120.0.0.0 Safari", "Edg/1.2.3.4"] do
      assert found(text, types: [:ipv4]) == [], text
    end

    for text <- [
          "http://1.2.3.4",
          "evil.com/1.2.3.4",
          "/api/1.2.3.4",
          "a//1.2.3.4",
          "C:\\x/1.2.3.4"
        ] do
      assert found(text, types: [:ipv4], nested: true) == [ipv4: "1.2.3.4"], text
    end
  end

  test "IPv4 networks" do
    assert found("1.2.3.0/24, 0.0.0.0/0.") == [ipv4_cidr: "1.2.3.0/24", ipv4_cidr: "0.0.0.0/0"]
    # Not a prefix length, but still an address.
    for text <- ["1.2.3.4/33", "1.2.3.4/24/x", "1.2.3.4/24.5", "1.2.3.4/240"] do
      assert found(text) == [ipv4: "1.2.3.4"], text
    end
  end

  test "IPv6 forms" do
    for {text, value} <- [
          {"2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
          {"2001:db8::1.", "2001:db8::1"},
          {"2001:db8::1:", "2001:db8::1"},
          {"[fe80::1]:443", "fe80::1"},
          {"fe80::1%eth0", "fe80::1"},
          {"2001:db8::", "2001:db8::"},
          {"::1", "::1"},
          {"src:fe80::1", "fe80::1"},
          {"IP:2001:db8::1", "2001:db8::1"},
          {"interface:fe80::1", "fe80::1"}
        ] do
      assert found(text) == [ipv6: value], text
    end

    assert found("2001:DB8::/32") == [ipv6_cidr: "2001:db8::/32"]
    assert found("2001:db8::/129") == [ipv6: "2001:db8::"]
  end

  test "what is not an IPv6 address" do
    for text <- [
          "12:34:56",
          "2026-12-19T10:20:30",
          "00:11:22:33:44:55",
          "00:11:22:33:44:55:66:77",
          "std::dead",
          "Foo::A1::B2",
          "a::b",
          "::",
          "1:2:3:4:5:6:7:8:9",
          "1::2::3",
          "g::1x",
          "%20::1"
        ] do
      assert found(text, types: [:ipv6, :ipv6_cidr]) == [], text
    end
  end

  test "a service name after an IPv6 address, as tcpdump writes it" do
    for text <- ["2001:db8::1.https > ", "2001:db8::1:https", "2001:db8::1.Then"],
        do: assert(found(text) == [ipv6: "2001:db8::1"])
  end

  test "tags" do
    for {tag, addresses} <- [
          private: ~w(10.1.1.1 172.16.0.1 172.31.0.1 192.168.1.1 fc00::1 fd12::1),
          loopback: ~w(127.0.0.1 ::1 ::ffff:127.0.0.1),
          link_local: ~w(169.254.1.1 fe80::1 febf::1),
          documentation: ~w(192.0.2.1 198.51.100.1 203.0.113.1 2001:db8::1 3fff::1),
          multicast: ~w(224.0.0.1 239.255.255.255 ff02::1),
          reserved:
            ~w(0.0.0.0 100.64.0.1 100.127.0.1 192.0.0.1 198.18.0.1 198.19.0.1 240.0.0.1 255.255.255.255 100::1)
        ],
        address <- addresses do
      assert tags(address) == [tag], address
    end

    for address <-
          ~w(8.8.8.8 172.15.0.1 172.32.0.1 100.128.0.1 2606:4700::1111 3fff:1000::1 ::ffff:8.8.8.8) do
      assert tags(address) == [], address
    end

    assert Defang.IP.classify({0, 0, 0, 0, 0, 0, 0, 0}) == [:reserved]
    assert tags("10.0.0.0/8") == [:private]
  end

  test "IPv6 addresses are written as in RFC 5952" do
    for {text, value} <- [
          # Sections 1, 2 and 4.
          {"2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"},
          {"2001:0db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"},
          {"2001:db8::1:0:0:1", "2001:db8::1:0:0:1"},
          {"2001:db8::0:1:0:0:1", "2001:db8::1:0:0:1"},
          {"2001:0db8::1:0:0:1", "2001:db8::1:0:0:1"},
          {"2001:db8:0:0:1::1", "2001:db8::1:0:0:1"},
          {"2001:db8:0000:0:1::1", "2001:db8::1:0:0:1"},
          {"2001:DB8:0:0:1::1", "2001:db8::1:0:0:1"},
          {"2001:db8:aaaa:bbbb:cccc:dddd:eeee:0001", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:1"},
          {"2001:db8:aaaa:bbbb:cccc:dddd::1", "2001:db8:aaaa:bbbb:cccc:dddd:0:1"},
          {"2001:db8:0:0:0::1", "2001:db8::1"},
          {"2001:db8:0:0::1", "2001:db8::1"},
          {"2001:db8:0::1", "2001:db8::1"},
          {"2001:db8::aaaa:0:0:1", "2001:db8::aaaa:0:0:1"},
          {"2001:db8:0:0:aaaa::1", "2001:db8::aaaa:0:0:1"},
          {"2001:db8:aaaa:bbbb:cccc:dddd:eeee:AAAA", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:aaaa"},
          {"2001:db8::0:1", "2001:db8::1"},
          {"2001:db8:0:0:0:0:2:1", "2001:db8::2:1"},
          {"2001:db8::1:1:1:1:1", "2001:db8:0:1:1:1:1:1"},
          {"2001:0:0:1:0:0:0:1", "2001:0:0:1::1"},
          # Zeros at either end, and addresses that are not IPv4-mapped.
          {"1:0:0:0:0:0:0:0", "1::"},
          {"::1:2", "::1:2"},
          {"::102:304", "::102:304"},
          {"::1.2.3.4", "::102:304"},
          {"::ffff:1", "::ffff:1"},
          {"64:ff9b::1.2.3.4", "64:ff9b::102:304"}
        ] do
      assert found(text) == [ipv6: value], text
    end

    # Section 5. IPv4-mapped addresses are IPv4, but the host of a URL stays as written.
    for {text, value} <- [
          {"::ffff:192.0.2.1", "::ffff:192.0.2.1"},
          {"0:0:0:0:0:ffff:192.0.2.1", "::ffff:192.0.2.1"},
          {"::ffff:c000:0201", "::ffff:192.0.2.1"},
          {"::ffff:0:1", "::ffff:0.0.0.1"}
        ] do
      assert found("http://[#{text}]/") == [url: "http://[#{value}]/"], text
    end

    assert found("::1:0/112") == [ipv6_cidr: "::1:0/112"]
  end

  test "tags of addresses that embed another, and of other special blocks" do
    for {address, tags} <- [
          {"64:ff9b::10.0.0.1", [:private]},
          {"64:ff9b::7f00:1", [:loopback]},
          {"64:ff9b::8.8.8.8", []},
          {"64:ff9b:1::1", [:reserved]},
          {"::1:2", [:reserved]},
          {"::ffff:1", [:reserved]},
          {"2001:2::1", [:reserved]},
          {"2001:2:1::1", []},
          {"192.88.99.1", [:reserved]},
          {"192.88.98.1", []},
          {"100.64.0.1", [:reserved]}
        ] do
      assert tags(address) == tags, address
    end
  end

  test "an IPv4 address before a dot and a word" do
    assert [%{type: :ipv4, value: "1.2.3.4", raw: "1.2.3.4", confidence: :low}] =
             Defang.extract("1.2.3.4.Then")

    assert [%{confidence: :high}] = Defang.extract("1.2.3.4. Then")

    for text <- [
          "1.2.3.4.5",
          "1.2.3.4.5.Then",
          "1.2.3.4._x",
          "256.1.1.1.Then",
          "version 1.2.3.4.Then"
        ] do
      assert found(text) == [], text
    end
  end

  test "a network is returned without host bits, which are tagged" do
    for {text, type, value, tags} <- [
          {"10.1.2.3/8", :ipv4_cidr, "10.0.0.0/8", [:private, :host_bits]},
          {"172.15.0.1/12", :ipv4_cidr, "172.0.0.0/12", [:host_bits]},
          {"1.2.3.4/0", :ipv4_cidr, "0.0.0.0/0", @overlaps_ipv4 ++ [:host_bits]},
          {"2001:DB8::1/32", :ipv6_cidr, "2001:db8::/32", [:documentation, :host_bits]},
          {"10.0.0.0/8", :ipv4_cidr, "10.0.0.0/8", [:private]},
          {"2001:db8::/32", :ipv6_cidr, "2001:db8::/32", [:documentation]}
        ] do
      length = byte_size(text)

      assert [%{type: ^type, value: ^value, tags: ^tags, raw: ^text, start: 0, length: ^length}] =
               Defang.extract(text),
             text
    end

    assert [%{value: "10.0.0.0/8", raw: "10[.]1.2.3/8", defanged: true}] =
             Defang.extract("10[.]1.2.3/8")

    # The address before the slash is still there.
    assert found("10.1.2.3/8", types: [:ipv4]) == [ipv4: "10.1.2.3"]
    assert found("10.1.2.3/8", nested: true) == [ipv4_cidr: "10.0.0.0/8", ipv4: "10.1.2.3"]
  end

  test "a network is tagged only if all of it is in one special-purpose block" do
    for {network, tags} <- [
          {"10.0.0.0/8", [:private]},
          {"10.1.0.0/16", [:private]},
          {"10.0.0.0/7", [:overlaps_private]},
          {"0.0.0.0/0", @overlaps_ipv4},
          {"0::/0",
           [
             :overlaps_loopback,
             :overlaps_reserved,
             :overlaps_private,
             :overlaps_link_local,
             :overlaps_documentation,
             :overlaps_multicast
           ]},
          {"0::/96", [:reserved, :overlaps_loopback, :overlaps_reserved]},
          {"224.0.0.0/3", [:overlaps_multicast, :overlaps_reserved]},
          {"fe80::/10", [:link_local]},
          {"fe80::/9", [:reserved, :overlaps_link_local]},
          {"64:ff9b::a00:0/104", [:reserved]},
          {"64:ff9b::/64", [:reserved | @overlaps_ipv4]}
        ] do
      assert tags(network) == tags, network
    end
  end

  test "IPv4-mapped IPv6 addresses are IPv4" do
    for text <- ["::ffff:1.2.3.4", "::FFFF:1.2.3.4", "0:0:0:0:0:ffff:1.2.3.4", "::ffff:102:304"] do
      length = byte_size(text)

      assert [
               %{
                 type: :ipv4,
                 value: "1.2.3.4",
                 raw: ^text,
                 start: 0,
                 length: ^length,
                 confidence: :high
               }
             ] = Defang.extract(text),
             text
    end

    assert tags("::ffff:10.0.0.1") == [:private]

    # The address inside is returned too, so the value is there twice.
    assert [%{raw: "::ffff:1.2.3.4"}, %{raw: "1.2.3.4"}] =
             Defang.extract("::ffff:1.2.3.4", nested: true)

    assert found("::ffff:102:304", types: [:ipv4]) == [ipv4: "1.2.3.4"]
    assert found("::ffff:102:304", types: [:ipv6, :ipv6_cidr]) == []

    # Not IPv4-mapped.
    for {text, value, tags} <- [
          {"::ffff:1", "::ffff:1", [:reserved]},
          {"::1.2.3.4", "::102:304", [:reserved]},
          {"64:ff9b::10.0.0.1", "64:ff9b::a00:1", [:private]}
        ] do
      assert [%{type: :ipv6, value: ^value, tags: ^tags}] = Defang.extract(text), text
    end
  end

  test "IPv4-mapped networks of a prefix of 96 or more are IPv4" do
    for {text, type, value, tags} <- [
          {"::ffff:1.2.3.0/120", :ipv4_cidr, "1.2.3.0/24", []},
          {"::ffff:1.2.3.4/120", :ipv4_cidr, "1.2.3.0/24", [:host_bits]},
          {"::ffff:0:0/96", :ipv4_cidr, "0.0.0.0/0", @overlaps_ipv4},
          {"::ffff:10.0.0.0/104", :ipv4_cidr, "10.0.0.0/8", [:private]},
          {"::ffff:1.2.3.4/64", :ipv6_cidr, "::/64",
           [:reserved, :overlaps_loopback, :overlaps_reserved] ++
             (@overlaps_ipv4 -- [:overlaps_loopback, :overlaps_reserved]) ++ [:host_bits]}
        ] do
      assert [%{type: ^type, value: ^value, tags: ^tags, raw: ^text}] = Defang.extract(text), text
    end
  end
end
