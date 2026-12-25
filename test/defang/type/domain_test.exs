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
      assert found(text, types: [:domain]) == [], text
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

    assert [%{raw: "evil[.]com[.]Then", start: 4, length: 17}] =
             Defang.extract("see evil[.]com[.]Then")

    assert Defang.defang("evil.com.Then") == "evil[.]com.Then"
    assert found("1.2.3.4.5") == []
  end

  test "a defanged dot before an unknown top-level domain tells that it is a domain" do
    for {text, value, raw, confidence} <- [
          {"evil[.]zz in a sentence", "evil.zz", "evil[.]zz", :high},
          {"see evil[.]com[.]zz now", "evil.com.zz", "evil[.]com[.]zz", :high},
          {"evil.com[.]zz", "evil.com.zz", "evil.com[.]zz", :high},
          {"dc01 (dot) internal", "dc01.internal", "dc01 (dot) internal", :high},
          {"evil[.]com[.]zz.Then", "evil.com.zz", "evil[.]com[.]zz", :low},
          {"arr[.]length", "arr.length", "arr[.]length", :high}
        ] do
      assert [%{type: :domain, value: ^value, raw: ^raw, tags: [:unknown_tld]} = match] =
               Defang.extract(text)

      assert {match.confidence, match.defanged} == {confidence, true}
    end

    for text <- ["evil[.]com.Then it ran", "see evil.com.zz now"] do
      assert [%{value: "evil.com", confidence: :low, tags: []}] = Defang.extract(text)
    end

    for text <- ["see foo.zz now", "a[.]b", "x[.]y[.]z", "v1[.]2", "list[0].name", "evil。zz"],
        do: assert(found(text) == [], text)
  end

  test "what is another type, code or part of an address is not under an unknown TLD" do
    assert found("file[.]exe") == [file_name: "file.exe"]
    assert found("aabb[.]ccdd[.]eeff") == [mac: "aa:bb:cc:dd:ee:ff"]

    for text <- [
          "file[.]exe",
          "my[.]bad[.]exe",
          "aabb[.]ccdd[.]eeff",
          ~S|C:\Users\nick\.ssh|,
          ~S|/foo\.bar_\w+\.zz/|,
          "evil[.]foo\u200Bbar"
        ],
        do: assert(found(text, types: [:domain]) == [], text)

    assert found("john[.]smith[@]evil[.]com", types: [:domain]) == [domain: "evil.com"]
  end

  test "a domain at the start of a sentence is shortened" do
    for {text, value} <- [{"Evil.com.Then", "evil.com"}, {"Evil.co.uk.Then", "evil.co.uk"}] do
      assert [%{type: :domain, value: ^value, confidence: :low}] = Defang.extract(text)
    end

    assert Defang.defang("Evil.com.Then he left") == "Evil[.]com.Then he left"
    assert found("Evil.com.x") == [domain: "evil.com"]

    # Only the first label, and only in title case, unlike names in code.
    for text <- ["EviL.com.Then", "Evil.Com.Then", "Evil.COM.Then", "Microsoft.Win32.Registry"] do
      assert found(text) == [], text
    end
  end

  test "code and internal names are not shortened to a domain" do
    for text <- [
          "New-Object System.Net.WebClient",
          "[System.IO.File]::ReadAllBytes",
          "System.Management.Automation.PowerShell",
          "user CORP.AD.LOCAL\\bob",
          "srv01.eu.contoso.local",
          "com.android.vending.billing",
          "org.apache.commons.io.FileUtils",
          "java.util.io.File",
          "user@java.util.io.File"
        ] do
      assert found(text) == [], text
    end

    assert found("http://printer.company.local/") == [url: "http://printer.company.local/"]

    for suffix <- ~w(local localdomain lan internal intranet corp home LAN),
        text <- ["evil.com.#{suffix}", "evil.com.#{suffix}.x"] do
      assert found(text) == [], text
    end

    for root <- ~w(com org net edu gov io java javax android COM) do
      assert found("#{root}.evil.com.x") == [], root
      # Only shortened names are held to these rules.
      assert found("#{root}.evil.com") == [domain: "#{String.downcase(root)}.evil.com"]
    end

    assert found("Www.Evil.com") == [domain: "www.evil.com"]
  end

  test "a shortened name has low confidence" do
    for {text, value} <- [
          {"Contacted evil.com.Then it exited", "evil.com"},
          {"www.evil.com.badtld", "www.evil.com"},
          {"EVIL-1.com.Then", "evil-1.com"}
        ] do
      assert [%{value: ^value, confidence: :low}] = Defang.extract(text)
      assert [%{value: ^value, confidence: :high}] = Defang.extract(value)
    end

    assert [%{raw: "evil[.]com[.]Then", defanged: true, confidence: :high}] =
             Defang.extract("see evil[.]com[.]Then")

    assert [%{raw: "evil.com[.]Then", defanged: true}] = Defang.extract("evil.com[.]Then")
    assert [%{value: "setup.sh", tags: [:ambiguous]}] = Defang.extract("setup.sh.Then")
  end
end
