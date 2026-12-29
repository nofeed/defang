defmodule Defang.Chars do
  @moduledoc false
  # Character classes, shared by the refang pass and the boundary checks.

  defguard is_alnum(char) when char in ?a..?z or char in ?0..?9 or char in ?A..?Z
  defguard is_hex(char) when char in ?0..?9 or char in ?a..?f or char in ?A..?F

  # The soft hyphen, 0xAD, is only visible at the end of a line.
  defguard is_zero_width(char)
           when char in 0x200B..0x200D or char in [0xAD, 0x2060, 0xFEFF]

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

  ranges = fn regex ->
    for [<<first::utf8, _::binary>> = range] <- Regex.scan(regex, characters),
        do: {first, first + length(String.to_charlist(range)) - 1}
  end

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
  def word?(char), do: unquote(search.(search, ranges.(~r/[\p{L}\p{N}\p{M}]++/u)))

  # The scripts of Chinese, Japanese and Korean, which put no space between a value and the
  # words around it. Marks of Latin letters, which these scripts also use, are left out.
  spaceless =
    ~r/(?:(?=[\p{L}\p{N}\p{M}])(?![\x{300}-\x{36F}])[\p{Han}\p{Hiragana}\p{Katakana}\p{Hangul}])++/u

  @doc "Tells whether a character is a letter, digit or mark of Han, Hiragana, Katakana or Hangul."
  @spec spaceless?(char()) :: boolean()
  def spaceless?(char) when char < 0x80, do: false
  def spaceless?(char), do: unquote(search.(search, ranges.(spaceless)))

  @doc """
  Tells whether the span touches a word character on either side, but for those of
  `spaceless?/1`, or starts inside a percent-encoded one: "%2Fevil.com" is not 2Fevil.com.
  """
  @spec glued?(binary(), non_neg_integer(), pos_integer()) :: boolean()
  def glued?(text, start, length) do
    <<before::binary-size(^start), span::binary-size(^length), rest::binary>> = text

    glue?(first(rest)) or glue?(last_before(text, start)) or
      (starts_with_hex?(span) and String.ends_with?(before, "%"))
  end

  @doc "Tells whether the character before `start` is one of `spaceless?/1`."
  @spec after_spaceless?(binary(), non_neg_integer()) :: boolean()
  def after_spaceless?(text, start), do: spaceless?(last_before(text, start))

  @doc """
  Tells whether the name that ends at `stop` goes on with letters of `spaceless?/1`, an ASCII
  dot and another label, as evil.com does in "evil.com公司.cn".
  """
  @spec goes_on?(binary(), non_neg_integer()) :: boolean()
  def goes_on?(text, stop) do
    <<_::binary-size(^stop), rest::binary>> = text
    spaceless?(first(rest)) and label_follows?(rest)
  end

  defp label_follows?(<<?., rest::binary>>), do: word?(first(rest))

  defp label_follows?(<<char::utf8, rest::binary>>),
    do: spaceless?(char) and label_follows?(rest)

  defp label_follows?(_text), do: false

  @doc """
  Tells whether the path that ends at `stop` goes on with a letter of `spaceless?/1`, right
  after it or after separators and dots, as /etc/a does in "/etc/a/文件".
  """
  @spec path_goes_on?(binary(), non_neg_integer()) :: boolean()
  def path_goes_on?(text, stop) do
    <<_::binary-size(^stop), rest::binary>> = text
    path_rest?(rest)
  end

  defp path_rest?(<<char, rest::binary>>) when char in ~c"./", do: path_rest?(rest)
  defp path_rest?(rest), do: spaceless?(first(rest))

  defp glue?(char), do: word?(char) and not spaceless?(char)

  # A character, or 0 if there is none or it is not UTF-8.
  defp first(<<char::utf8, _::binary>>), do: char
  defp first(_text), do: 0

  # A UTF-8 character takes at most 4 bytes.
  defp last_before(text, stop), do: text |> binary_part(stop, -min(stop, 4)) |> last()

  defp last(<<char::utf8>>), do: char
  defp last(<<_, rest::binary>>), do: last(rest)
  defp last(<<>>), do: 0

  defp starts_with_hex?(<<a, b, _::binary>>), do: is_hex(a) and is_hex(b)
  defp starts_with_hex?(_span), do: false
end
