defmodule Defang.Type.URLTest do
  use ExUnit.Case, async: true

  import Defang.Helpers

  test "the scheme and host are normalised, and nothing else" do
    for {text, value} <- [
          {"HTTP://Evil.COM/Path?Q=A#F", "http://evil.com/Path?Q=A#F"},
          {"https://Bob:Pw@evil.com:8443/", "https://Bob:Pw@evil.com:8443/"},
          {"ftp://1.2.3.4/a", "ftp://1.2.3.4/a"},
          {"http://[2001:DB8:0::1]:80/a", "http://[2001:db8::1]:80/a"},
          {"http://[abcd::ef]/", "http://[abcd::ef]/"},
          {"http://a@google.com@evil.com/x", "http://a@google.com@evil.com/x"},
          {"http://user:p@ss@Evil.com", "http://user:p@ss@evil.com"},
          {"http://evil.com./a", "http://evil.com/a"},
          {"http://evil.com?a=b", "http://evil.com?a=b"},
          {"http://evil.com/пример/x", "http://evil.com/пример/x"}
        ] do
      assert found(text) == [url: value], text
    end
  end

  test "punctuation around it is not part of it" do
    for {before, rest} <- [
          {"", "."},
          {"", ","},
          {"(", ")"},
          {"(see ", ")."},
          {"<", ">"},
          {"\"", "\","},
          {"'", "',"},
          {"“", "”"},
          {"[", "]"},
          {"", "!?"},
          {"**", "**"},
          {"<", "|label>"},
          {"[text](", ")"},
          {"", "，"},
          {"", "。 "},
          {"", " x"},
          {"", "\nx"},
          {"", "\\n"}
        ],
        url <- [
          "http://evil.com",
          "http://evil.com/a",
          "http://evil.com/a_(b)",
          "http://1.2.3.4/a"
        ] do
      assert found(before <> url <> rest) == [url: url], before <> url <> rest
    end
  end

  test "lists and Markdown links" do
    urls = [url: "http://a.com/x", url: "https://b.com/y"]

    for text <- [
          "http://a.com/x,https://b.com/y",
          "http://a.com/x;https://b.com/y",
          "http://a.com/x,HTTPS://b.com/y",
          "hxxp://a.com/x,hXXps://b.com/y",
          "'http://a.com/x','https://b.com/y'",
          "[http://a.com/x](https://b.com/y)",
          "http://a.com/x|https://b.com/y"
        ] do
      assert found(text) == urls, text
    end
  end

  test "the tags are those of the IP address" do
    for {host, tags} <- [
          {"10.0.0.1:80", [:private]},
          {"[::1]", [:loopback]},
          {"[fe80::1]:80", [:link_local]},
          {"8.8.8.8", []},
          {"evil.com", []},
          {"evil.zip", []}
        ] do
      assert [%{type: :url, tags: ^tags}] = Defang.extract("http://#{host}/a")
    end
  end

  test "a URL inside another is part of it" do
    text = "https://archive.org/web/http://evil.com/a"
    assert found(text) == [url: text]
    assert found(text, types: [:domain]) == [domain: "archive.org", domain: "evil.com"]
  end

  test "the host can be under any top-level domain, and is tagged :unknown_tld" do
    for {text, value} <- [
          {"http://evil.zz/a.com", "http://evil.zz/a.com"},
          {"hxxp://evil[.]zz/a.com", "http://evil.zz/a.com"},
          {"http://dc01.internal:8080/x", "http://dc01.internal:8080/x"},
          {"(see http://Evil.ZZ.)", "http://evil.zz"},
          {"http://evil.zz/a,8.8.8.8", "http://evil.zz/a,8.8.8.8"},
          {"http://u@evil.zz/", "http://u@evil.zz/"},
          {"hxxp://evil[.]com[.]zz/a", "http://evil.com.zz/a"}
        ] do
      assert [%{type: :url, value: ^value, tags: [:unknown_tld], confidence: :high}] =
               Defang.extract(text)
    end

    for text <- ["http://localhost/x", "http://dc01/x", "http://evil.c0m/", "http://evil.z/"],
        do: assert(found(text) == [], text)
  end

  test "a host with the form of a domain that cannot exist is read as one" do
    for text <- [
          "http://red.onion/a.com",
          "http://red.onion",
          "http://evil.com.onion/a.com",
          "http://a_b.com/x.net"
        ] do
      assert found(text) == [url: text]
      assert {:ok, :url, ^text, []} = Defang.normalise(:url, text)
    end
  end

  test "a host that starts with a known domain is whole only if the URL goes on" do
    for {rest, normal} <- [
          {"/a", "/a"},
          {":8080/a", ":8080/a"},
          {":8080", ":8080"},
          {":/a", "/a"},
          {"./a", "/a"},
          {"?x", "?x"},
          {"#x", "#x"}
        ],
        host <- ["evil.com.zz", "1.2.3.4.zz"] do
      raw = "http://#{host}#{rest}"
      value = "http://#{host}#{normal}"

      assert [%{type: :url, value: ^value, raw: ^raw, tags: [:unknown_tld], confidence: :high}] =
               Defang.extract(raw)
    end

    # A space can be missing.
    for text <- [
          "see http://evil.com.Then it ran",
          "http://evil.com.zz",
          "http://evil.com.zz.",
          "(http://evil.com.zz)",
          "http://evil.com.zz: x",
          "http://evil.com.zz:99999/a"
        ] do
      assert [%{type: :url, value: "http://evil.com", confidence: :low, tags: []}] =
               Defang.extract(text)
    end
  end

  test "a URL inside an invalid one is found" do
    assert found("http://proxy/http://evil.com/a") == [url: "http://evil.com/a"]

    text = "http://proxy.local/http://evil.com/a"
    assert found(text) == [url: text]
  end

  test "what is not a URL" do
    for text <- [
          "http://",
          "http://localhost/",
          "xhttp://1.2.3",
          "http://[::g]/",
          "http://[1::2::3]/",
          "http://256.1.1.1/"
        ] do
      assert found(text) == [], text
    end

    assert found("http://evil.notatld/") == [url: "http://evil.notatld/"]

    # The at sign is encoded, so the host is not good.com.
    assert found("http://good.com%40evil.com/") == [domain: "good.com"]
    assert found("http://1.2.3.4:80%40evil.com/") == [ipv4: "1.2.3.4"]
    assert found("http://good.com.%40evil.com/") == [domain: "good.com"]
    assert found("http://evil.com:65535/") == [url: "http://evil.com:65535/"]
    assert found("http://evil.com:65536/") == [domain: "evil.com"]
    assert found("http://evil.com:99999/") == [domain: "evil.com"]
    assert found("gopher://evil.com/") == [domain: "evil.com"]
  end

  test "what follows the host does not hide it" do
    for {text, value} <- [
          {"http://evil.com.Then", "http://evil.com"},
          {"http://bob@evil.com.badtld", "http://bob@evil.com"},
          {"http://evil.com.x?http://a.com", "http://evil.com"}
        ] do
      assert [%{type: :url, value: ^value, start: 1} = match | _] = Defang.extract("(" <> text)
      assert match.length == byte_size(value)
    end

    assert found("http://evil.com.x/http://a.com/b") ==
             [url: "http://evil.com", url: "http://a.com/b"]
  end

  test "an empty port" do
    for rest <- ["/path", "?a=b", "#c"], host <- ["evil.com", "1.2.3.4", "[fe80::1]"] do
      raw = "http://#{host}:#{rest}"
      value = "http://#{host}#{rest}"
      assert [%{type: :url, raw: ^raw, value: ^value}] = Defang.extract(raw)
    end

    # Here the colon is punctuation.
    assert [%{raw: "http://evil.com"}] = Defang.extract("at http://evil.com: it")
    assert [%{raw: "http://evil.com"}] = Defang.extract("http://evil.com:")
  end

  test "a port is not 0, and is written without leading zeros" do
    assert found("http://evil.com:080/a") == [url: "http://evil.com:80/a"]

    for port <- ["0", "00"] do
      assert found("http://evil.com:#{port}/a") == [domain: "evil.com"], port
    end
  end

  test "a URL of more than 2,048 bytes is reported only by its host" do
    path = "/" <> String.duplicate("a", 2_032)
    assert found("http://evil.com" <> path) == [url: "http://evil.com" <> path]
    assert found("http://evil.com/a" <> path) == [domain: "evil.com"]

    # Nor by a URL inside it.
    assert found("http://evil.com/a" <> path <> "?u=http://x.com/") == [
             domain: "evil.com",
             domain: "x.com"
           ]
  end

  test "an IPv4-mapped host stays IPv6, with the tags of the IPv4 address" do
    assert [%{type: :url, value: "http://[::ffff:10.0.0.1]/", tags: [:private]}] =
             Defang.extract("http://[::ffff:10.0.0.1]/")
  end

  test "IPv6 hosts are written as IPv6 addresses are" do
    assert found("http://[::1:2]/") == [url: "http://[::1:2]/"]
    assert found("http://[0:0:0:0:0:FFFF:0102:0304]/") == [url: "http://[::ffff:1.2.3.4]/"]
  end

  test "confidence is low if the host was cut" do
    for {text, raw, value, tags} <- [
          {"hxxp://evil[.]com[.]x/gate", "hxxp://evil[.]com", "http://evil.com", []},
          {"http://1.2.3.4.x/gate", "http://1.2.3.4", "http://1.2.3.4", []},
          {"http://10.2.3.4.x:80/", "http://10.2.3.4", "http://10.2.3.4", [:private]},
          {"hxxp://1[.]2[.]3[.]4[.]x/gate", "hxxp://1[.]2[.]3[.]4", "http://1.2.3.4", []}
        ] do
      assert [%{type: :url, raw: ^raw, value: ^value, tags: ^tags, confidence: :low}] =
               Defang.extract(text)
    end

    assert [%{confidence: :high}] = Defang.extract("http://1.2.3.4./gate")
    assert found("http://1.2.3.4.5/") == []
    assert found("http://1.2.3.4.5.x/") == []
    assert Defang.defang("http://1.2.3.4.x/gate") == "hxxp://1[.]2[.]3[.]4.x/gate"
  end
end
