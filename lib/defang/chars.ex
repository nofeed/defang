defmodule Defang.Chars do
  @moduledoc false
  # Character classes, shared by the refang pass and the boundary checks.

  defguard is_alnum(char) when char in ?a..?z or char in ?0..?9 or char in ?A..?Z

  @doc "Tells whether a character is a letter, digit, mark or underscore, in any script."
  @spec word?(char()) :: boolean()
  def word?(char) when is_alnum(char) or char == ?_, do: true
  def word?(char) when char < 0x80, do: false

  # One clause for each range of characters. Matching a regular expression on every
  # character is slow, and `:unicode.category/1` needs OTP 29.
  characters =
    for char <- Enum.concat(0x80..0xD7FF, 0xE000..0x10FFFF), into: "", do: <<char::utf8>>

  for [<<first::utf8, _::binary>> = range] <- Regex.scan(~r/[\p{L}\p{N}\p{M}]++/u, characters) do
    last = first + length(String.to_charlist(range)) - 1
    def word?(char) when char in unquote(first)..unquote(last), do: true
  end

  def word?(_char), do: false

  @doc """
  Tells whether the span touches a word character on either side, or starts inside a
  percent-encoded one: "%2Fevil.com" is not 2Fevil.com.
  """
  @spec glued?(binary(), non_neg_integer(), pos_integer()) :: boolean()
  def glued?(text, start, length) do
    <<before::binary-size(^start), span::binary-size(^length), rest::binary>> = text
    # A UTF-8 character takes at most 4 bytes.
    tail = min(start, 4)

    starts_with_word?(rest) or ends_with_word?(binary_part(before, start, -tail)) or
      (String.ends_with?(before, "%") and span =~ ~r/\A[0-9A-F]{2}/i)
  end

  defp starts_with_word?(<<char::utf8, _::binary>>), do: word?(char)
  defp starts_with_word?(_text), do: false

  defp ends_with_word?(<<char::utf8>>), do: word?(char)
  defp ends_with_word?(<<_, rest::binary>>), do: ends_with_word?(rest)
  defp ends_with_word?(<<>>), do: false
end
