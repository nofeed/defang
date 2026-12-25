defmodule Defang.Type.IPv4 do
  @moduledoc false
  @behaviour Defang.Type

  import Defang.Chars, only: [is_alnum: 1]

  alias Defang.{IP, Type}

  @impl true
  def types, do: [:ipv4, :ipv4_cidr]

  # A network is also a candidate address, for when only addresses are wanted or
  # what follows the slash is not a prefix length. A candidate has a dot at the end if a
  # letter follows it.
  @impl true
  def matches(text, _defanged?) do
    ~r/(?<![A-Za-z0-9_])(?<![A-Za-z0-9_]\.)([0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:\.(?=[A-Za-z])|(?!\.?[A-Za-z0-9_])))(?:\/[0-9]{1,2}(?!\.?[A-Za-z0-9_]|\/))?/
    |> Regex.scan(text, return: :index)
    |> Enum.flat_map(&Enum.uniq/1)
    |> Type.parse_all(text, &parse/2)
  end

  defp parse(candidate, before) do
    address = String.replace_suffix(candidate, ".", "")

    with false <- version?(before),
         false <- leading_zero?(address),
         {type, value, tags} <- IP.parse(address) do
      confidence = if address == candidate, do: :high, else: :low
      {type, value, byte_size(address), tags: tags, confidence: confidence}
    else
      _ -> :error
    end
  end

  @doc """
  Parses an address or network that is all of `value`. As in an IPv6 network, its prefix
  length may have leading zeros, which are not ambiguous; `IP.parse/1` refuses them in
  the address.
  """
  @spec parse_value(binary()) :: Type.parsed() | :error
  def parse_value(value) do
    with true <- Regex.match?(~r/\A[0-9.]++(?:\/[0-9]{1,3})?\z/, value),
         {type, normal, tags} <- IP.parse(value) do
      {type, normal, byte_size(value), tags: tags}
    else
      _ -> :error
    end
  end

  # A leading zero means octal to some software and nothing to other.
  defp leading_zero?(address) do
    address
    |> :binary.split([".", "/"], [:global])
    |> Enum.any?(&match?("0" <> <<_, _::binary>>, &1))
  end

  # "version 1.2.3.4", "ver. 1.2.3.4", and a product in a user agent, "Chrome/1.2.3.4".
  # The 16 bytes are the longest label with its blanks, and the character before it.
  # They are read from the end.
  defp version?(before) do
    before
    |> binary_part(byte_size(before), -min(byte_size(before), 16))
    |> String.downcase(:ascii)
    |> :binary.bin_to_list()
    |> Enum.reverse()
    |> version_label?(7)
  end

  defp version_label?([char | rest], blanks) when char in ~c" \t" and blanks > 0,
    do: version_label?(rest, blanks - 1)

  defp version_label?([char | rest], _blanks) when char in ~c".:", do: version_word?(rest)
  defp version_label?([?/ | rest], _blanks), do: product?(rest)
  defp version_label?(rest, _blanks), do: version_word?(rest)

  defp version_word?(~c"noisrev" ++ rest), do: word_start?(rest)
  defp version_word?(~c"rev" ++ rest), do: word_start?(rest)
  defp version_word?(_rest), do: false

  # A name that starts with a letter, not after a dot or a slash: not evil.com/1.2.3.4.
  defp product?(rest) do
    {name, rest} = Enum.split_while(rest, &(is_alnum(&1) or &1 in ~c"_-"))
    List.last(name) in ?a..?z and not match?([char | _] when char in ~c"./:\\", rest)
  end

  defp word_start?([char | _]) when is_alnum(char), do: false
  defp word_start?(_rest), do: true
end
