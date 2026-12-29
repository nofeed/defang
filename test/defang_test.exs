defmodule DefangTest do
  use ExUnit.Case, async: true

  import Defang.Helpers

  doctest Defang

  @sha256 String.duplicate("ab12", 16)

  describe "extract/2 options" do
    test "are validated" do
      for opts <- [
            [unknown: 1],
            [types: [:onion]],
            [types: :ipv4],
            [refang: nil],
            [nested: "yes"],
            [lists: nil]
          ] do
        assert_raise ArgumentError, fn -> Defang.extract("", opts) end
      end
    end

    test "types selects among the matches" do
      text = "http://evil.com 10.0.0.0/8 bob@evil.net"
      assert found(text, types: [:domain]) == [domain: "evil.com", domain: "evil.net"]
      assert found(text, types: [:ipv4]) == [ipv4: "10.0.0.0"]
      assert found(text, types: [:ipv4, :ipv4]) == [ipv4: "10.0.0.0"]
      assert found(text, types: []) == []
    end

    test "refang: false takes the text as it is" do
      assert found("evil[.]com evil.net", refang: false) == [domain: "evil.net"]
      assert [%{defanged: false}] = Defang.extract("evil.net", refang: false)
    end
  end

  describe "overlaps" do
    test "only the longest match is returned" do
      assert found("http://evil.com/a") == [url: "http://evil.com/a"]
      assert found("http://1.2.3.4/a") == [url: "http://1.2.3.4/a"]
      assert found("bob@evil.com") == [email: "bob@evil.com"]
      assert found("1.2.3.0/24") == [ipv4_cidr: "1.2.3.0/24"]
      assert found("::ffff:1.2.3.4") == [ipv4: "1.2.3.4"]
      assert found(@sha256) == [sha256: @sha256]
      assert found("http://evil.com/#{@sha256}") == [url: "http://evil.com/#{@sha256}"]
    end

    test "nested: true also returns the inner ones, after the outer one" do
      assert found("http://bob@evil.com/#{@sha256}", nested: true) == [
               url: "http://bob@evil.com/#{@sha256}",
               email: "bob@evil.com",
               domain: "evil.com",
               sha256: @sha256
             ]

      assert found(@sha256, nested: true) == [sha256: @sha256]
    end
  end

  test "of two that start together, the longest is first" do
    assert [{:email, _}, {:domain, "evil.com"}, _] = found("evil.com@evil.net", nested: true)
    assert [{:ipv6_cidr, _}, {:ipv6, _}] = found("fe80::/10", nested: true)
  end

  test "the longest of two that overlap in part is returned" do
    assert found("fe80::1@evil.com") == [email: "1@evil.com"]
    assert found("2001:db8::1@a.com") == [ipv6: "2001:db8::1", domain: "a.com"]
    # The network overlaps the email address, but the address inside it does not.
    assert found("1.2.3.4/24(at)evil.com") == [ipv4: "1.2.3.4", email: "24@evil.com"]
    assert [{:ipv6, _}, {:email, _}, {:domain, _}] = found("fe80::1@evil.com", nested: true)
  end

  describe "the :ambiguous tag" do
    defp tags(text, opts \\ []), do: for(m <- Defang.extract(text, opts), do: {m.value, m.tags})

    test "marks names that may be files" do
      assert tags("run setup.sh, main.py and evil.com") ==
               [{"setup.sh", [:ambiguous]}, {"main.py", [:ambiguous]}, {"evil.com", []}]
    end

    test "is not on defanged names" do
      assert tags("setup[.]sh") == [{"setup.sh", []}]
    end

    test "is not on the host of a URL, even if URLs are not requested" do
      text = "http://setup.zip/x/install.sh then setup.zip"

      assert tags(text, types: [:domain]) ==
               [{"setup.zip", []}, {"install.sh", [:ambiguous]}, {"setup.zip", [:ambiguous]}]
    end
  end

  describe "positions" do
    test "are byte offsets into the original text" do
      text = "é🚨 hxxp[:]//evil [.] com/x, 1[.]2[.]3[.]4"

      assert [
               %{raw: "hxxp[:]//evil [.] com/x", start: 7, length: 23, defanged: true},
               %{raw: "1[.]2[.]3[.]4", start: 32, length: 13, defanged: true}
             ] = Defang.extract(text)
    end

    test "exclude zero-width characters around an indicator" do
      assert [%{raw: "ev\u200Bil.com", value: "evil.com", start: 4, defanged: false}] =
               Defang.extract(" \u200Bev\u200Bil.com\u200B")
    end
  end

  describe "escaped JSON" do
    test "line breaks, tabs and punctuation separate words" do
      for escape <- [
            "\\n",
            "\\r",
            "\\t",
            "\\r\\n",
            "\\u003c",
            "\\u0027",
            "\\u003E",
            "\\u0040"
          ],
          {type, value} <- [
            domain: "evil.com",
            ipv4: "1.2.3.4",
            ipv6: "fe80::1",
            email: "bob@evil.com",
            url: "http://evil.com/a",
            md5: String.duplicate("ab", 16)
          ] do
        text = "see" <> escape <> value <> escape <> "x"
        assert [%{type: ^type, value: ^value, raw: ^value} = match] = Defang.extract(text)
        assert match.start == 3 + byte_size(escape)
        assert found(text, refang: false) == [{type, value}]
      end
    end

    test "slashes" do
      text = ~S({"url":"https:\/\/evil.com\/a\/b.php"})

      assert [%{value: "https://evil.com/a/b.php", raw: ~S(https:\/\/evil.com\/a\/b.php)} = match] =
               Defang.extract(text)

      refute match.defanged
      assert found(~S(hxxp:\/\/evil[.]com\/a)) == [url: "http://evil.com/a"]
    end

    test "ampersands and equals signs are part of a URL" do
      for equals <- ["\\u003d", "\\u003D"] do
        raw = "http://evil.com/?a#{equals}1\\u0026b=2"
        value = "http://evil.com/?a=1&b=2"

        assert [%{value: ^value, raw: ^raw, start: 6, defanged: false}] =
                 Defang.extract(~s({"u":"#{raw}"}))

        assert Defang.refang(raw) == value
      end

      assert found("a.com\\u0026b.com\\u003d1.2.3.4\\u0026fe80::1") ==
               [domain: "a.com", domain: "b.com", ipv4: "1.2.3.4", ipv6: "fe80::1"]

      assert found("\\u0026evil.com\\u0026x", refang: false) == [domain: "evil.com"]
      assert Defang.defang("\\u0026http://localhost") == "\\u0026hxxp://localhost"
    end

    test "network paths keep the first letter of the host" do
      assert found(~S(\\nas.evil.com\share), types: [:domain]) == [domain: "nas.evil.com"]
    end

    test "defanging leaves no live link, and is reverted" do
      for {text, defanged} <- [
            {~S(a\nhttp://evil.com), ~S(a\nhxxp://evil[.]com)},
            {~S(a\u003chttp://localhost), ~S(a\u003chxxp://localhost)},
            {~S(http:\/\/localhost\/), ~S(hxxp:\/\/localhost\/)}
          ] do
        assert Defang.defang(text) == defanged
        assert Defang.refang(defanged) == Defang.refang(text)
      end
    end

    test "other characters, which many encoders escape, separate words" do
      for escape <- ["\\u201c", "\\u00A0", "\\u2022", "\\ud83d\\udea8"],
          value <- ["evil.com", "1.2.3.4", "bob@evil.com", "http://evil.com/a"] do
        assert [{_, ^value}] = found(escape <> value <> escape)
      end

      assert found("caf\\u00e9.com") == []
      assert Defang.defang("\\u201chttp://localhost") == "\\u201chxxp://localhost"
    end
  end

  test "a percent sign that encodes nothing separates indicators" do
    for value <- ["evil.com", "1.2.3.4", "::1"] do
      assert [{_, ^value}] = found("LIKE '%#{value}%'")
      assert found("%2F#{value}") == []
    end

    assert found("LIKE '%http://evil.com%'") == [url: "http://evil.com"]
  end

  test "invalid UTF-8 separates indicators" do
    assert found(<<0xFF, "evil.com", 0xFE, 0xE2, "1.2.3.4", 0xC3>>) ==
             [domain: "evil.com", ipv4: "1.2.3.4"]
  end

  test "Chinese, Japanese and Korean need no space around a value" do
    hash = String.duplicate("ab", 16)

    for {text, values} <- [
          {"evil.comを見た。次", [domain: "evil.com"]},
          {"evil.com을 차단", [domain: "evil.com"]},
          {"evil.comサーバー", [domain: "evil.com"]},
          {"evil[.]comに接続", [domain: "evil.com"]},
          {"1.2.3.4を遮断", [ipv4: "1.2.3.4"]},
          {"#{hash}を検出", [md5: hash]},
          {"CVE-2021-44228を悪用", [cve: "CVE-2021-44228"]},
          {"访问http://evil.com，下载", [url: "http://evil.com"]},
          {"http://evil.comに接続", [url: "http://evil.com"]},
          {"http://evil.com/aを", [url: "http://evil.com/aを"]},
          {"恶意软件连接1.2.3.4和2001:db8::1下载", [ipv4: "1.2.3.4", ipv6: "2001:db8::1"]},
          {"악성코드CVE-2021-44228취약점", [cve: "CVE-2021-44228"]},
          {"检测到#{hash}文件", [md5: hash]},
          {"evil.comとbad.comを遮断", [domain: "evil.com", domain: "bad.com"]},
          {"联系bob@evil.com举报", [email: "bob@evil.com"]}
        ] do
      assert found(text) == values, text
    end

    for {text, confidences} <- [
          {"攻evil.com", [:low]},
          {"サーバーevil.com", [:low]},
          {"联系bob@evil.com", [:low]},
          {"攻 evil.com", [:high]},
          {"evil.comとbad.comを", [:high, :low]},
          {"攻http://evil.com/a", [:high]},
          {"攻1.2.3.4", [:high]},
          {"攻CVE-2021-44228", [:high]},
          {"/etc/a文件", [:low]},
          {"/etc/a/文件", [:low]},
          {"/etc/a.を", [:low]},
          {"~/aを", [:low]},
          {"/etc/a 文件", [:high]},
          {"/etc/a。文件", [:high]},
          {"攻/etc/a", [:high]}
        ] do
      assert Enum.map(Defang.extract(text), & &1.confidence) == confidences, text
    end
  end

  test "a name that goes on after Chinese, Japanese or Korean is not cut, and defang/1 escapes it" do
    for {text, defanged} <- [
          {"evil.com公司.cn", "evil[.]com公司.cn"},
          {"evil.comサーバー.jp", "evil[.]comサーバー.jp"},
          {"evil.com公司.中国", "evil[.]com公司.中国"},
          {"http://evil.com公司.cn/a", "hxxp://evil[.]com公司.cn/a"},
          {"bob@evil.com公司.cn", "bob[@]evil[.]com公司.cn"},
          {"1.2.3.4公司.cn", "1[.]2[.]3[.]4公司.cn"}
        ] do
      assert found(text) == [], text
      assert Defang.defang(text) == defanged
    end

    assert found("evil[.]com公司[.]cn") == []
    assert found("evil.com公司. 次") == [domain: "evil.com"]
    assert Defang.defang("攻evil.comを") == "攻evil[.]comを"
  end

  # U+0323 is a mark of Latin letters that Chinese, Japanese and Korean also use.
  test "a mark of a Latin letter is glued to it" do
    assert found("evil.com\u0323") == []
  end

  test "indicators are not glued to other scripts" do
    for text <- [
          "𝒳evil.com",
          "éevil.com",
          "evil.comé",
          "пevil.com",
          "evil.comп",
          "é1.2.3.4"
        ] do
      assert found(text) == [], text
    end

    for text <- [
          "“evil.com”",
          "evil.com…",
          "、evil.com、",
          "🚨evil.com🚨",
          "—evil.com—",
          "evil.com،",
          "evil.com।",
          "evil.com×"
        ] do
      assert found(text) == [domain: "evil.com"], text
    end
  end

  test "the prefix of an IPv6 network is not the start of an IPv4 address" do
    for text <- ["fe80::1/1.2.3.4", ~S(fe80::1\/1.2.3.4)] do
      assert found(text) == [ipv6: "fe80::1", ipv4: "1.2.3.4"]
      assert Defang.defang(text) =~ "1[.]2[.]3[.]4"
    end

    assert found("fe80::/10.") == [ipv6_cidr: "fe80::/10"]
  end

  test "the port of a URL is not the start of an IPv4 address" do
    assert found("http://evil.com:1.2.3.4") == [url: "http://evil.com", ipv4: "1.2.3.4"]
    assert Defang.defang("http://evil.com:1.2.3.4") == "hxxp://evil[.]com:1[.]2[.]3[.]4"
    assert found("http://evil.com:8080. Then") == [url: "http://evil.com:8080"]
  end

  test "a match is returned unless a longer one that is returned overlaps it" do
    # A Unix path, inside a Windows path that a longer user agent overlaps.
    text = ~S"~/%APPDATA%\u003cMozilla/5.0evil.comhttp"

    assert Enum.map(Defang.extract(text), &{&1.type, &1.start}) == [
             unix_path: 0,
             user_agent: 17
           ]
  end

  test "unique/1 tells types apart" do
    matches = Defang.extract("evil.com http://evil.com evil[.]com HTTP://EVIL.COM", nested: true)
    assert [%{type: :domain, start: 0}, %{type: :url, start: 9}] = Defang.unique(matches)
  end

  describe "defang/2" do
    test "defangs values that extract/2 would not find" do
      for {type, value, defanged} <- [
            {:domain, "evil.zz", "evil[.]zz"},
            {:domain, "evil.local", "evil[.]local"},
            {:domain, "report.pdf", "report[.]pdf"},
            {:url, "http://evil.local/a.php?b=c.d", "hxxp://evil[.]local/a[.]php?b=c[.]d"},
            {:url, "FTP://bob@evil.zz/", "FXP://bob[@]evil[.]zz/"},
            {:email, "bob.smith@evil.zz", "bob[.]smith[@]evil[.]zz"},
            {:ipv4, "1.2.3.4", "1[.]2[.]3[.]4"},
            {:ipv4_cidr, "1.2.3.0/24", "1[.]2[.]3[.]0/24"},
            {:ipv6, "2001:db8::1", "2001[:]db8[:][:]1"},
            {:ipv6, "::ffff:1.2.3.4", "[:][:]ffff[:]1[.]2[.]3[.]4"},
            {:ipv6_cidr, "2001:db8::/32", "2001[:]db8[:][:]/32"}
          ] do
        assert Defang.defang(type, value) == defanged
        assert Defang.defang(type, defanged) == defanged
        assert Defang.refang(defanged) == value
      end
    end

    test "defangs what is inside file names, paths, registry keys and user agents" do
      for {type, value, defanged} <- [
            {:windows_path, ~S|C:\Temp\evil.com\x.exe|, ~S|C:\Temp\evil[.]com\x.exe|},
            {:unix_path, "/tmp/evil.com/x", "/tmp/evil[.]com/x"},
            {:registry_key, ~S|HKEY_CURRENT_USER\Software\evil.com|,
             ~S|HKEY_CURRENT_USER\Software\evil[.]com|},
            {:user_agent, "Mozilla/5.0 (evil.com)", "Mozilla/5.0 (evil[.]com)"},
            {:file_name, "invoice.pdf.exe", "invoice.pdf.exe"}
          ] do
        assert Defang.defang(type, value) == defanged
        assert Defang.defang(type, value) == Defang.defang(value)
        assert Defang.refang(defanged) == value
      end
    end

    test "a URL with a hex-only IPv4-mapped address in its path is not live" do
      defanged = Defang.defang(:url, "http://evil.com/::ffff:102:304")
      assert defanged == "hxxp://evil[.]com/[:][:]ffff[:]102[:]304"
      assert Defang.extract(defanged, refang: false) == []
      assert Defang.refang(defanged) == "http://evil.com/::ffff:102:304"
    end

    test "a URL with a hex-only IPv4-mapped address in its query is not live" do
      defanged = Defang.defang(:url, "http://evil.com/x?ip=::ffff:102:304")
      assert defanged == "hxxp://evil[.]com/x?ip=[:][:]ffff[:]102[:]304"
      assert Defang.extract(defanged, refang: false) == []
    end

    test "a URL with a hex-only IPv4-mapped address as its host is not live" do
      defanged = Defang.defang(:url, "http://[::ffff:102:304]/a")
      assert defanged == "hxxp://[[:][:]ffff[:]102[:]304]/a"
      assert Defang.extract(defanged, refang: false) == []
      assert Defang.refang(defanged) == "http://[::ffff:102:304]/a"
    end

    test "a URL gets the form of defang/1, which leaves plain IPv6 addresses alone" do
      for url <- [
            "http://evil.com/::ffff:102:304",
            "http://evil.com/x?ip=::ffff:102:304#::ffff:102:304",
            "http://[::ffff:102:304]/a",
            "http://[2001:db8::1]/a",
            "http://evil.com/2001:db8::1"
          ] do
        assert Defang.defang(:url, url) == Defang.defang(url), url
      end

      assert Defang.defang(:url, "http://[2001:db8::1]/a") == "hxxp://[2001:db8::1]/a"
    end

    test "leaves the other types as they are" do
      for {type, value} <- [
            md5: "d41d8cd98f00b204e9800998ecf8427e",
            cve: "CVE-2014-0160",
            mitre_attack: "T1059.001",
            asn: "AS13335",
            mac: "00:15:5d:01:ca:05",
            bitcoin: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
          ] do
        assert Defang.defang(type, value) == value
      end
    end
  end

  describe "defang/1" do
    test "covers every type" do
      for {text, defanged} <- [
            {"HTTPS://evil.com:80/a.b?c=d.e", "HXXPS://evil[.]com:80/a[.]b?c=d[.]e"},
            {"ftp://bob@1.2.3.4", "fxp://bob[@]1[.]2[.]3[.]4"},
            {"a.b@evil.com", "a[.]b[@]evil[.]com"},
            {"1.2.3.0/24", "1[.]2[.]3[.]0/24"},
            {"2001:db8::1", "2001:db8::1"},
            {"fxp.evil.com hxxpserver.com", "fxp[.]evil[.]com hxxpserver[.]com"},
            {"::ffff:1.2.3.4", "[:][:]ffff[:]1[.]2[.]3[.]4"},
            {@sha256, @sha256},
            {"No indicators. None.", "No indicators. None."}
          ] do
        assert Defang.defang(text) == defanged
        assert Defang.refang(defanged) == text
      end
    end

    test "an IPv4-mapped address in hexadecimal gets its colons escaped" do
      for {text, defanged} <- [
            {"::ffff:102:304", "[:][:]ffff[:]102[:]304"},
            {"::ffff:102:304/120", "[:][:]ffff[:]102[:]304/120"}
          ] do
        assert Defang.defang(text) == defanged
        assert Defang.refang(defanged) == text
        assert Defang.defang(defanged) == defanged
        assert Defang.extract(defanged, refang: false) == []
      end
    end

    test "an IPv4-mapped address in hexadecimal gets its colons escaped in an IPv6 network" do
      text = "::ffff:102:304/24"
      defanged = "[:][:]ffff[:]102[:]304/24"
      assert Defang.defang(text) == defanged
      assert Defang.refang(defanged) == text
      assert Defang.extract(defanged, refang: false, nested: true) == []

      assert Defang.defang("::ffff:1.2.3.4/24") == "[:][:]ffff[:]1[.]2[.]3[.]4/24"

      # Other IPv6 networks keep their colons.
      assert Defang.defang("2001:db8::/32") == "2001:db8::/32"
    end

    test "is the same when called again, also when refanging shows an indicator" do
      text = "1a::ffff:1.2.3.4@setup.sh"
      defanged = Defang.defang(text)
      assert Defang.defang(defanged) == defanged
      assert defanged == "1a::ffff:1[.]2[.]3[.]4[@]setup[.]sh"
    end

    test "escapes what escaping shows, such as a domain glued to an address" do
      for {text, defanged} <- [
            {"::ffff:102:304-setup.sh", "[:][:]ffff[:]102[:]304-setup[.]sh"},
            {"::ffff:102:304a.exeevil.com", "[:][:]ffff[:]102[:]304a[.]exeevil[.]com"},
            {"http://[::1]/::ffff:102:304", "hxxp://[::1]/[:][:]ffff[:]102[:]304"},
            {"http://[::ffff:102:304]", "hxxp://[[:][:]ffff[:]102[:]304]"}
          ] do
        assert Defang.defang(text) == defanged
        assert Defang.refang(defanged) == text
        assert Defang.extract(defanged, refang: false, types: [:domain, :ipv4]) == []
      end

      # Refanged, then escaped again.
      defanged = "hxxp://[::1]/[:][:]ffff[:]102[:]304"
      assert Defang.defang(defanged) == defanged
    end

    test "leaves no live link, whatever its host" do
      for {text, defanged} <- [
            {"http://a.com/?u=https://evil.com/x", "hxxp://a[.]com/?u=hxxps://evil[.]com/x"},
            {"http://localhost/x", "hxxp://localhost/x"},
            {"FTP://3232235777/", "FXP://3232235777/"},
            {"http://пример.com/x", "hxxp://пример.com/x"},
            {"xhttp://localhost", "xhttp://localhost"},
            {"http://evil%2ecom/", "hxxp://evil%2ecom/"}
          ] do
        assert Defang.defang(text) == defanged
        assert Defang.refang(defanged) == text
      end
    end

    test "leaves no domain live that is only there as the text is" do
      # Without the zero-width space, the words are glued.
      text = "evil.com\u200Bhttp://evil.com"
      assert Defang.defang(text) == "evil[.]com\u200Bhxxp://evil[.]com"
      assert text |> Defang.defang() |> Defang.refang() == Defang.refang(text)

      # Refanging glues words without removing anything: hxxp.1.2.3.4 is one name.
      assert Defang.defang("hxxp[.]1.2.3.4") == "hxxp[.]1[.]2[.]3[.]4"
    end

    test "covers names under unknown top-level domains" do
      for {text, defanged} <- [
            {"http://evil.zz/a", "hxxp://evil[.]zz/a"},
            {"http://evil.com.zz/a", "hxxp://evil[.]com[.]zz/a"},
            {"see http://evil.com.zz now", "see hxxp://evil[.]com.zz now"},
            {"see evil.com[.]zz now", "see evil[.]com[.]zz now"},
            {"bob[@]evil.zz", "bob[@]evil[.]zz"},
            {"h**p://evil.zz", "hxxp://evil[.]zz"},
            # Its host is only a name by the scheme, and only as the text is.
            {"http://a.exe[.]fe80::1", "hxxp://a[.]exe[.]fe80::1"},
            {"evil.zz, evil\\.zz", "evil.zz, evil\\.zz"}
          ] do
        assert Defang.defang(text) == defanged
        assert Defang.defang(defanged) == defanged
        assert Defang.refang(defanged) == Defang.refang(text)
      end
    end

    test "is the same when called again, with characters that refanging cleans up" do
      for text <- [
            "1a::ffff:1.2.3.4@setup.sh\u200Bhttp",
            "1a::ffff:1.2.3.4@setup.sh\u200B1.2.3.4。hxxps://",
            "http。com[dot]http"
          ] do
        defanged = Defang.defang(text)
        assert Defang.defang(defanged) == defanged, text
        assert Defang.refang(defanged) == Defang.refang(text), text
      end
    end

    test "is the same when called again, also when a name is only one once defanged" do
      for {text, defanged} <- [
            {~S"setup.exe\/h**p://MD5:xbob[@]evil.zzevil.com_C:[];\ioThenevil.zz",
             ~S"setup.exe\/hxxp://MD5:xbob[@]evil[.]zzevil.com_C:[];\ioThenevil.zz"},
            {"a Bob@Evil.com[[[.]]]Evil.comhttp://x b",
             "a Bob[@]Evil[.]com[.]Evil[.]comhxxp://x b"},
            {~S"x \\server@evil[.]com[.]zzHKLMa.exe y",
             ~S"x \\server[@]evil[.]com[.]zzHKLMa[.]exe y"}
          ] do
        assert Defang.defang(text) == defanged
        assert Defang.defang(defanged) == defanged
        assert Defang.refang(defanged) == Defang.refang(text)
      end
    end

    test "keeps whitespace" do
      for {text, defanged} <- [
            {"see hxxp://evil[.]com/p@ now", "see hxxp://evil[.]com/p@ now"},
            {"see http://evil.com/p@\tnow", "see hxxp://evil[.]com/p@\tnow"},
            {"bob (at) evil [.] com", "bob (at) evil [.] com"},
            {"bob@evil [dot] com", "bob[@]evil [dot] com"}
          ] do
        assert Defang.defang(text) == defanged
        assert Defang.defang(defanged) == defanged
        assert Defang.refang(defanged) == Defang.refang(text)
      end
    end

    test "never writes back a scheme that was defanged" do
      for {text, defanged} <- [
            {"http://evil.com/ahxxp://x[.]com/p", "hxxp://evil[.]com/ahxxp://x[.]com/p"},
            {"xhxxps://evil.com", "xhxxps://evil[.]com"},
            {"sftp://evil.com", "sftp://evil[.]com"}
          ] do
        assert Defang.defang(text) == defanged
        assert Defang.defang(defanged) == defanged
      end
    end

    test "defangs what a match of another type hides" do
      for {text, defanged} <- [
            {"Net, fe80::1.zip%é", "Net, fe80::1[.]zip%é"},
            {"2001:db8::1-evil.com", "2001:db8::1-evil[.]com"},
            {"8::ffff:102:304-evil.com", "8::ffff:102:304-evil[.]com"},
            {"fe80[:][:]1", "fe80[:][:]1"}
          ] do
        assert Defang.defang(text) == defanged
        assert Defang.extract(defanged, refang: false, types: [:domain]) == []
      end
    end

    test "escapes the colons of an IPv4-mapped address with dots" do
      for {text, defanged} <- [
            {"x ::ffff:1.2.3.4 y", "x [:][:]ffff[:]1[.]2[.]3[.]4 y"},
            {"http://[::ffff:1.2.3.4]/a", "hxxp://[[:][:]ffff[:]1[.]2[.]3[.]4]/a"},
            {"http://a.com/::ffff:1.2.3.4", "hxxp://a[.]com/[:][:]ffff[:]1[.]2[.]3[.]4"}
          ] do
        assert Defang.defang(text) == defanged
        assert Defang.refang(defanged) == text
        assert Defang.extract(defanged, refang: false, nested: true) == []
      end

      assert Defang.defang(:url, "http://a.com/::ffff:1.2.3.4") ==
               "hxxp://a[.]com/[:][:]ffff[:]1[.]2[.]3[.]4"
    end

    test "completes and normalises what was already defanged" do
      assert Defang.defang("hxxp://evil.com evil(dot)com") == "hxxp://evil[.]com evil[.]com"
    end
  end
end
