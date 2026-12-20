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

  test "a URL inside an invalid one is found" do
    assert found("http://proxy.local/http://evil.com/a") == [url: "http://evil.com/a"]
  end

  test "what is not a URL" do
    for text <- [
          "http://",
          "http://localhost/",
          "http://evil.notatld/",
          "xhttp://1.2.3",
          "http://[::g]/",
          "http://[1::2::3]/",
          "http://256.1.1.1/"
        ] do
      assert found(text) == [], text
    end

    # The at sign is encoded, so the host is not good.com.
    assert found("http://good.com%40evil.com/") == [domain: "good.com"]
    assert found("http://1.2.3.4:80%40evil.com/") == [ipv4: "1.2.3.4"]
    assert found("http://good.com.%40evil.com/") == [domain: "good.com"]
    assert found("http://evil.com:65535/") == [url: "http://evil.com:65535/"]
    assert found("http://evil.com:65536/") == [domain: "evil.com"]
    assert found("http://evil.com:99999/") == [domain: "evil.com"]
    assert found("gopher://evil.com/") == [domain: "evil.com"]
  end
end
