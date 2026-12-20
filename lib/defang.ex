defmodule Defang do
  @moduledoc """
  Finds indicators of compromise in text, defanged or not.

      iex> text = "Beacons to hxxps://evil[.]com/gate and 203.0.113[.]7."
      iex> for match <- Defang.extract(text), do: {match.type, match.value}
      [url: "https://evil.com/gate", ipv4: "203.0.113.7"]

  Every function is pure and accepts any binary. Bytes that are not valid UTF-8
  are never part of an indicator.

  The README lists the rules that avoid false positives.
  """

  alias Defang.{Chars, Match, Refang, Type}

  @type option ::
          {:types, [Match.type()]}
          | {:refang, boolean()}
          | {:nested, boolean()}

  # Escape sequences of JSON strings, such as \n and \u201c, which separate words.
  @escape ~S"\\[nrt]|\\u[0-9A-Fa-f]{4}"

  @doc """
  Finds every indicator in `text`, in the order of the input.

  ## Options

    * `:types` - the types to return. All by default.
    * `:refang` - whether to recognise defanged indicators, full-width dots,
      zero-width characters and the `\\/`, `\\u0026` and `\\u003d` of JSON. Defaults to `true`.
    * `:nested` - whether to also return indicators inside longer ones, such as
      the domain of a URL. Defaults to `false`, which returns only the longest
      of the requested types.

  Raises `ArgumentError` if an option is not valid.

  ## Examples

      iex> [match] = Defang.extract("Contact: admin[at]evil[.]com")
      iex> {match.type, match.value, match.raw, match.start, match.length, match.defanged}
      {:email, "admin@evil.com", "admin[at]evil[.]com", 9, 19, true}

      iex> text = "http://10.0.0.1/a"
      iex> for match <- Defang.extract(text, nested: true), do: {match.value, match.tags}
      [{"http://10.0.0.1/a", [:private]}, {"10.0.0.1", [:private]}]
      iex> for match <- Defang.extract(text, types: [:ipv4]), do: match.value
      ["10.0.0.1"]
  """
  @spec extract(binary(), [option()]) :: [Match.t()]
  def extract(text, opts \\ []) when is_binary(text) do
    opts = validate!(opts)
    source = if opts[:refang], do: Refang.refang(text), else: Refang.identity(text)
    # Blanked without changing positions. After another backslash it is something else,
    # such as the network path \\nas.
    blank = &String.duplicate("\n", byte_size(&1))
    words = Regex.replace(~r/(?<!\\)(?:#{@escape})/, source.text, blank)

    matches =
      for module <- Type.modules(),
          {start, length} <- module.candidates(words),
          not Chars.glued?(words, start, length),
          <<before::binary-size(^start), candidate::binary-size(^length), _::binary>> =
            words,
          {type, value, extra} <- [module.parse(candidate, before)] do
        {start, length, defanged} = Refang.locate(source, start, length)
        raw = binary_part(text, start, length)

        struct!(
          %Match{
            type: type,
            value: value,
            raw: raw,
            start: start,
            length: length,
            defanged: defanged
          },
          extra
        )
      end

    matches
    |> Enum.sort_by(&{&1.start, -&1.length})
    |> resolve_ambiguous({0, nil})
    |> Enum.filter(&(&1.type in opts[:types]))
    |> select(opts[:nested])
  end

  defp validate!(opts) do
    opts = Keyword.validate!(opts, types: Type.types(), refang: true, nested: false)

    for key <- [:refang, :nested], not is_boolean(opts[key]) do
      raise ArgumentError, "expected #{inspect(key)} to be a boolean, got: #{inspect(opts[key])}"
    end

    if not is_list(opts[:types]) or Enum.any?(opts[:types], &(&1 not in Type.types())) do
      raise ArgumentError,
            "expected :types to be a list of #{inspect(Type.types())}, got: #{inspect(opts[:types])}"
    end

    opts
  end

  # A name that was defanged, or is the host of a URL, is not a file name. `url` is
  # the {end, host} of the last URL.
  defp resolve_ambiguous([%Match{type: :url} = match | matches], _url),
    do: [
      match
      | resolve_ambiguous(matches, {match.start + match.length, Type.URL.host(match.value)})
    ]

  defp resolve_ambiguous([%Match{tags: [:ambiguous]} = match | matches], {url_end, host} = url) do
    host? = match.start < url_end and match.value == host
    tags = if match.defanged or host?, do: [], else: match.tags
    [%{match | tags: tags} | resolve_ambiguous(matches, url)]
  end

  defp resolve_ambiguous([match | matches], url), do: [match | resolve_ambiguous(matches, url)]
  defp resolve_ambiguous([], _url), do: []

  defp select(matches, true), do: matches
  defp select(matches, false), do: longest(matches)

  # Most overlaps are a match inside another, but "fe80::1@evil.com" has an IPv6
  # address and an email address that share a character.
  defp longest([match | matches]) do
    {overlapping, others} = Enum.split_while(matches, &overlap?(&1, match))

    case Enum.max_by([match | overlapping], & &1.length) do
      ^match ->
        [match | longest(others)]

      longer ->
        kept = Enum.filter([match | overlapping], &(&1 == longer or not overlap?(&1, longer)))
        longest(kept ++ others)
    end
  end

  defp longest([]), do: []

  defp overlap?(a, b), do: a.start < b.start + b.length and b.start < a.start + a.length

  @doc """
  Keeps the first match of each type and value.

      iex> matches = Defang.extract("evil.com, EVIL[.]com")
      iex> for match <- Defang.unique(matches), do: match.raw
      ["evil.com"]

  The result is a list of ordinary matches. To get every position of an
  indicator, group the list that `extract/2` returns instead:
  `Enum.group_by(matches, &{&1.type, &1.value})`.
  """
  @spec unique([Match.t()]) :: [Match.t()]
  def unique(matches), do: Enum.uniq_by(matches, &{&1.type, &1.value})

  @doc """
  Undoes the defanging in a text.

      iex> Defang.refang("hxxps[://]evil[.]com, admin (at) evil [dot] com")
      "https://evil.com, admin@evil.com"

  This replaces defanged punctuation wherever it is, not only in indicators.
  Between ASCII characters it also replaces full-width dots and removes
  zero-width characters. In JSON, `\\/`, `\\u0026` and
  `\\u003d` become `/`, `&` and `=`.
  """
  @spec refang(binary()) :: binary()
  def refang(text) when is_binary(text), do: Refang.refang(text).text

  @doc """
  Defangs the URLs, domains, email addresses and IP addresses in a text.

      iex> Defang.defang("See http://evil.com/a.php or mail bob@evil.com")
      "See hxxp://evil[.]com/a[.]php or mail bob[@]evil[.]com"

  Every dot and at sign of an indicator changes, also in the path of a URL, which can
  contain other domains. So does every `http`, `https` and `ftp` scheme, also in URLs
  that `extract/2` does not return. IPv6 addresses have no defanged form unless they
  end in an IPv4 address. Indicators that were already defanged get this form too, and
  `refang/1` restores the text.
  """
  @spec defang(binary()) :: binary()
  def defang(text) when is_binary(text) do
    {parts, position} =
      text
      |> extract()
      |> Enum.map_reduce(0, fn match, position ->
        between = binary_part(text, position, match.start - position)
        raw = match.raw |> refang() |> String.replace([".", "@"], &"[#{&1}]")
        {[between, raw], match.start + match.length}
      end)

    defanged = [parts, binary_part(text, position, byte_size(text) - position)]

    Regex.replace(
      ~r/(?:(?<![A-Za-z0-9])|(?<=#{@escape}))(?:https?|ftp)(?=:\\?\/\\?\/)/i,
      IO.iodata_to_binary(defanged),
      &(&1 |> String.replace("t", "x") |> String.replace("T", "X"))
    )
  end
end
