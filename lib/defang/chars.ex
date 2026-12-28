defmodule Defang.Chars do
  @moduledoc false
  # Character classes, shared by the refang pass and the boundary checks.

  defguard is_alnum(char) when char in ?a..?z or char in ?0..?9 or char in ?A..?Z
  defguard is_hex(char) when char in ?0..?9 or char in ?a..?f or char in ?A..?F

  @doc """
  A regular expression of the spaces of Unicode that are not ASCII, as `\\s` finds them with
  the `u` flag, but in UTF-8, so that a text with other bytes can be read.
  """
  @spec wide_space() :: String.t()
  def wide_space,
    do:
      ~S"\xC2[\x85\xA0]|\xE1(?:\x9A\x80|\xA0\x8E)|\xE2(?:\x80[\x80-\x8A\xA8\xA9\xAF]|\x81\x9F)|\xE3\x80\x80"

  # The ranges of letters, digits and marks. Matching a regular expression on every
  # character is slow, and `:unicode.category/1` needs OTP 29.
  characters =
    for char <- Enum.concat(0x80..0xD7FF, 0xE000..0x10FFFF), into: "", do: <<char::utf8>>

  ranges =
    for [<<first::utf8, _::binary>> = range] <- Regex.scan(~r/[\p{L}\p{N}\p{M}]++/u, characters),
        do: {first, first + length(String.to_charlist(range)) - 1}

  # Nested conditions that halve the ranges, down to one.
  search = fn
    _search, [{first, last}] ->
      quote do: var!(char) in unquote(first)..unquote(last)

    search, ranges ->
      {low, [{middle, _} | _] = high} = Enum.split(ranges, div(length(ranges), 2))

      quote do
        if var!(char) < unquote(middle),
          do: unquote(search.(search, low)),
          else: unquote(search.(search, high))
      end
  end

  @doc "Tells whether a character is a letter, digit, mark or underscore, in any script."
  @spec word?(char()) :: boolean()
  def word?(char) when is_alnum(char) or char == ?_, do: true
  def word?(char) when char < 0x80, do: false
  def word?(char), do: unquote(search.(search, ranges))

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
      (starts_with_hex?(span) and String.ends_with?(before, "%"))
  end

  defp starts_with_word?(<<char::utf8, _::binary>>), do: word?(char)
  defp starts_with_word?(_text), do: false

  defp ends_with_word?(<<char::utf8>>), do: word?(char)
  defp ends_with_word?(<<_, rest::binary>>), do: ends_with_word?(rest)
  defp ends_with_word?(<<>>), do: false

  defp starts_with_hex?(<<a, b, _::binary>>), do: is_hex(a) and is_hex(b)
  defp starts_with_hex?(_span), do: false
end
