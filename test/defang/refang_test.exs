defmodule Defang.RefangTest do
  use ExUnit.Case, async: true

  import Defang.Helpers

  test "every form of a dot" do
    for dot <- [
          "[.]",
          "(.)",
          "{.}",
          "[dot]",
          "(dot)",
          "{dot}",
          "[DOT]",
          "(DOT)",
          "[Dot]",
          "[ dot ]",
          "[ . ]",
          " [.] ",
          " [.]",
          "[.] ",
          "  (dot)\t",
          "\\.",
          "[.",
          ".]"
        ] do
      assert Defang.refang("evil#{dot}com") == "evil.com", dot
      assert [%{defanged: true, raw: raw}] = Defang.extract("x: evil#{dot}com.")
      assert raw == "evil#{dot}com"
      assert found("1#{dot}2#{dot}3#{dot}4") == [ipv4: "1.2.3.4"], dot
    end
  end

  test "every form of an at sign" do
    for at <- ["[@]", "(@)", "{@}", "[at]", "(at)", "[AT]", "(AT)", "[ at ]", " [at] ", " (At) "] do
      assert found("bob#{at}evil[.]com") == [email: "bob@evil.com"], at
    end
  end

  test "every form of a scheme" do
    for {scheme, refanged} <- [
          {"hxxp", "http"},
          {"hXXp", "hTTp"},
          {"HXXP", "HTTP"},
          {"hxxps", "https"},
          {"HXXPS", "HTTPS"},
          {"hxtp", "http"},
          {"htxps", "https"},
          {"fxp", "ftp"},
          {"FXP", "FTP"},
          {"h**p", "http"},
          {"h**ps", "https"},
          {"H**P", "HTTP"},
          {"H**ps", "HTTps"}
        ],
        separator <- ["://", "[://]", "[:]//", ":[//]", "[:][//]", ":[/][/]"] do
      text = "#{scheme}#{separator}evil.com/a"
      assert Defang.refang(text) == "#{refanged}://evil.com/a"
      assert found(text) == [url: "#{String.downcase(refanged)}://evil.com/a"]
    end
  end

  test "a scheme only before what refangs to ://" do
    for {text, refanged} <- [
          {"fxp:[:]", "fxp::"},
          {"hxxp:[:]x", "hxxp::x"},
          {"hxxp[:]x", "hxxp:x"},
          {"hxxps:[/]x", "hxxps:/x"},
          {"fxp:\\x", "fxp:\\x"},
          {"hxxp:\\/\\/evil.com", "http://evil.com"},
          {"hxxp[:][/][/]evil.com", "http://evil.com"},
          {"hxxp[://]evil.com", "http://evil.com"}
        ] do
      assert Defang.refang(text) == refanged, text
    end

    assert Defang.refang(Defang.defang("fxp:::ffff:102:304")) == "fxp:::ffff:102:304"
  end

  test "a path separator" do
    assert found("hxxp://evil[.]com[/]a") == [url: "http://evil.com/a"]
  end

  test "IPv6" do
    assert found("2001[:]db8[:]0[:]0[:]0[:]0[:]0[:]1") == [ipv6: "2001:db8::1"]
  end

  test "full-width dots and zero-width characters" do
    for dot <- ["．", "。", "｡"], do: assert(found("evil#{dot}com") == [domain: "evil.com"])

    for char <- ["\u200B", "\u200C", "\u200D", "\u2060", "\uFEFF", "\u00AD"] do
      assert [%{value: "evil.com", defanged: false, tags: []}] =
               Defang.extract("e#{char}vil#{char}#{char}.com")
    end
  end

  test "refangs what a first pass leaves defanged, so refanging again does nothing" do
    for {text, refanged} <- [
          {"evil[[.]]com", "evil.com"},
          {"[[.]][", ".["},
          {"hxxp[[.]hxxp", "hxxp.hxxp"},
          {~S(\[.]), "."},
          {~S(\\/), "/"},
          {~S(\\.), "."},
          {~S(evil\[.]com), "evil.com"},
          {"\\\u200B[.]", "."}
        ] do
      assert Defang.refang(text) == refanged, text
      assert Defang.refang(refanged) == refanged, text
    end
  end

  test "refangs nested forms four deep at most, so that time stays linear" do
    assert Defang.refang("evil[[[[.]]]]com") == "evil.com"
    assert Defang.refang("evil[[[[[.]]]]]com") == "evil[.]com"
  end

  test "leaves other text alone" do
    for text <- [
          "",
          "http ftp hash foo",
          "fxp0: link up",
          "fxp: 3 ports, hxxp:8080",
          "fxp.evil.com hxxp.com hxxps.com",
          "http://evil.com/3HXTPs6/hxxp/9fxp:",
          "list[0], f(x), {a, b}",
          "h**p, h**p:8080, 2**p://x",
          "Ends here [1].",
          "你好。世界。",
          "👩‍💻 می‌خواهم",
          "a  b \t c",
          <<"x", 0xFF, 0xC3>>
        ] do
      assert Defang.refang(text) == text
    end
  end
end
