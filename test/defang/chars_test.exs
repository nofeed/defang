defmodule Defang.CharsTest do
  use ExUnit.Case, async: true

  test "word?/1 agrees with the Unicode classes" do
    for char <- Enum.concat(0..0xD7FF, 0xE000..0x10FFFF) do
      expected = char == ?_ or <<char::utf8>> =~ ~r/[\p{L}\p{N}\p{M}]/u
      if Defang.Chars.word?(char) != expected, do: flunk("U+#{Integer.to_string(char, 16)}")
    end
  end
end
