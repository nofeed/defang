defmodule Defang.Type.DomainTest do
  use ExUnit.Case, async: true

  import Defang.Helpers

  test "domains" do
    for {text, value} <- [
          {"Evil.COM", "evil.com"},
          {"a.b.evil.co.uk.", "a.b.evil.co.uk"},
          {"_dmarc.evil.com", "_dmarc.evil.com"},
          {"*.evil.com", "evil.com"},
          {"-evil.com", "evil.com"},
          {"evil.com-", "evil.com"},
          {"wait...evil.com...", "evil.com"},
          {"\"evil.com\",", "evil.com"},
          {"<evil.com>", "evil.com"},
          {"evil.com:443", "evil.com"},
          {"evil.com/path", "evil.com"},
          {"1.2.3.4.com", "1.2.3.4.com"},
          {"xn--e1afmkfd.xn--p1ai", "xn--e1afmkfd.xn--p1ai"}
        ] do
      assert found(text) == [domain: value], text
    end
  end

  test "what is not a domain" do
    long_label = String.duplicate("z", 64)
    long_name = String.duplicate("abcdefg.", 32) <> "com"

    for text <- [
          "invoice.pdf",
          "setup.exe",
          "e.g",
          "com",
          "evil.notatld",
          "evil..com",
          "evil_x.com",
          "evil.com_",
          "http%3A%2F%2Fevil.com",
          "evil-.com",
          "#{long_label}.com",
          long_name
        ] do
      assert found(text) == [], text
    end
  end

  test "the longest names" do
    label = String.duplicate("z", 63)

    name = fn last ->
      Enum.join([label, label, label, String.duplicate("y", last), "com"], ".")
    end

    assert byte_size(name.(57)) == 253
    assert found(name.(57)) == [domain: name.(57)]
    assert found(name.(58)) == []
  end

  test "onion services" do
    for size <- [16, 56] do
      name = String.duplicate("ab2z7xyq", div(size, 8)) <> ".onion"

      for {text, value} <- [
            {name, name},
            {String.upcase(name), name},
            {"www." <> name, "www." <> name},
            {String.replace(name, ".", "[.]"), name}
          ] do
        assert found(text) == [domain: value], text
      end

      assert found("http://#{name}/a") == [url: "http://#{name}/a"]
      assert found("a" <> name) == []
      assert found(String.replace(name, "2", "1")) == []
    end

    for text <- [
          "#{String.duplicate("ab2z7xyq", 3)}.onion",
          "ab2z7xy8ab2z7xyq.onion",
          "red.onion",
          "server.local",
          "http://localhost/"
        ],
        do: assert(found(text) == [])
  end

  test "every TLD treated as a file extension is a TLD" do
    for tld <- ~w(cab inc md mov pm ps pub py rs sh so zip) do
      assert Defang.TLD.valid?(tld) and Defang.TLD.file_extension?(tld), tld
    end

    for tld <- ~w(com app cc pl), do: refute(Defang.TLD.file_extension?(tld))
  end

  test "what follows a domain does not hide it" do
    for {text, value} <- [
          {"Contacted evil.com.Then it exited", "evil.com"},
          {"www.evil.com.badtld", "www.evil.com"},
          {"evil.com.x.y.z", "evil.com"},
          # The longest one, not the first.
          {"evil.com.x.evil.net.Then", "evil.com.x.evil.net"},
          {"evil.com.a_b.com", "evil.com"},
          {"evil.com.xé", "evil.com"},
          {"evil.com." <> String.duplicate("z", 64) <> ".com", "evil.com"},
          {"evil.com." <> String.duplicate("abcdefg.", 32) <> "com", "evil.com"}
        ] do
      assert [%{type: :domain, value: ^value} = match] = Defang.extract(text)
      assert {match.raw, match.length} == {value, byte_size(value)}
    end

    assert [%{raw: "evil[.]com", start: 4, length: 10}] = Defang.extract("see evil[.]com[.]Then")
    assert Defang.defang("evil.com.Then") == "evil[.]com.Then"
    assert found("1.2.3.4.5") == []
  end
end
