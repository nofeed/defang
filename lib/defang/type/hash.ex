defmodule Defang.Type.Hash do
  @moduledoc false
  @behaviour Defang.Type

  import Defang.Chars, only: [is_alnum: 1, is_hex: 1]

  alias Defang.Type

  # How far before a hash its label can be, in bytes.
  @label_distance 64

  # Of the longest labels, "sha-2 256" and "checksums", and the character after it.
  @label_size 10

  defguardp is_separator(char) when char in ~c"-_ "

  @impl true
  def types, do: [:md5, :sha1, :sha256, :sha512]

  # Whole words, so a hash inside a longer run of digits is not a candidate.
  @impl true
  def matches(text, _defanged?) do
    ~r/(?<![A-Za-z0-9_])[A-Za-z0-9_]{32,128}+(?![A-Za-z0-9_])/
    |> Regex.scan(text, return: :index)
    |> List.flatten()
    |> Type.parse_all(text, &parse/2)
  end

  defp parse(candidate, before) do
    size = byte_size(candidate)

    with {:ok, type} <- type(size), true <- hex?(candidate) do
      confidence = if label(before) in [type, :any], do: :high, else: :low
      {type, String.downcase(candidate, :ascii), size, confidence: confidence}
    else
      _ -> :error
    end
  end

  defp type(32), do: {:ok, :md5}
  defp type(40), do: {:ok, :sha1}
  defp type(64), do: {:ok, :sha256}
  defp type(128), do: {:ok, :sha512}
  defp type(_size), do: :error

  defp hex?(<<char, rest::binary>>) when is_hex(char), do: hex?(rest)
  defp hex?(rest), do: rest == ""

  # The nearest label on the same line: a type, or `:any` if it names no algorithm.
  defp label(before) when byte_size(before) > @label_distance do
    <<prev, nearby::binary>> =
      binary_part(before, byte_size(before), -@label_distance - 1)

    label(nearby, prev, nil)
  end

  defp label(before), do: label(before, ?\n, nil)

  defp label(<<char, rest::binary>>, _prev, _label) when char in ~c"\r\n",
    do: label(rest, char, nil)

  defp label(<<char, rest::binary>> = text, prev, label) do
    found =
      if word_start?(prev, char),
        do:
          text
          |> binary_part(0, min(byte_size(text), @label_size))
          |> String.downcase(:ascii)
          |> word()

    label(rest, char, found || label)
  end

  defp label(<<>>, _prev, label), do: label

  # A capital after a small letter also starts a word: InitiatingProcessSHA1, fileHash.
  # The letters are those that labels start with.
  defp word_start?(prev, char) when char in ~c"MSHCDI" and prev in ?a..?z, do: true
  defp word_start?(prev, char), do: char in ~c"mshcdiMSHCDI" and not is_alnum(prev)

  defp word(<<"md5", _::binary>>), do: :md5
  defp word(<<"md-5", _::binary>>), do: :md5
  defp word(<<"imphash", _::binary>>), do: :md5
  defp word(<<"hashes", rest::binary>>), do: any(rest)
  defp word(<<"checksums", rest::binary>>), do: any(rest)
  defp word(<<"digests", rest::binary>>), do: any(rest)
  defp word(<<"hash", rest::binary>>), do: any(rest)
  defp word(<<"checksum", rest::binary>>), do: any(rest)
  defp word(<<"digest", rest::binary>>), do: any(rest)
  defp word(<<"sha", rest::binary>>), do: rest |> skip_separator() |> sha()
  defp word(_text), do: nil

  defp any(<<char, _::binary>>) when char in ?a..?z, do: nil
  defp any(_rest), do: :any

  # SHA-1, SHA256, SHA2-256
  defp sha(<<"2", char, rest::binary>>) when is_separator(char), do: sha2(rest)
  defp sha(<<"1", rest::binary>>), do: unless_digit(rest, :sha1)
  defp sha(rest), do: sha2(rest)

  defp sha2(<<"256", rest::binary>>), do: unless_digit(rest, :sha256)
  defp sha2(<<"512", rest::binary>>), do: unless_digit(rest, :sha512)
  defp sha2(_rest), do: nil

  defp unless_digit(<<char, _::binary>>, _label) when char in ?0..?9, do: nil
  defp unless_digit(_rest, label), do: label

  defp skip_separator(<<char, rest::binary>>) when is_separator(char), do: rest
  defp skip_separator(rest), do: rest
end
