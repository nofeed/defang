defmodule Defang.MatchTest do
  use ExUnit.Case, async: true

  doctest Defang.Match

  test "char_range/2 agrees with UTF-16" do
    text = "é 🚨 攻撃 e\u200Bvil.com 🚨"
    [match] = Defang.extract(text)
    {start, length} = Defang.Match.char_range(match, text)
    utf16 = :unicode.characters_to_binary(text, :utf8, :utf16)

    assert utf16 |> binary_part(start * 2, length * 2) |> :unicode.characters_to_binary(:utf16) ==
             match.raw
  end

  test "char_range/2 counts an invalid byte as one unit" do
    text = <<0xFF, " evil.com">>
    [match] = Defang.extract(text)
    assert Defang.Match.char_range(match, text) == {2, 8}
  end
end
