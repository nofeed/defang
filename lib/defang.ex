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

  alias Defang.{Chars, IP, Match, Refang, Type}

  # The types that `defang/1` changes.
  @network [Type.URL, Type.Email, Type.Domain, Type.IPv4, Type.IPv6]
  # The types that can hold network addresses, which `defang/2` defangs inside them.
  @artifacts [Type.FileName, Type.FilePath, Type.RegistryKey, Type.UserAgent]
  @modules @network ++
             [Type.Hash, Type.CVE, Type.Attack, Type.ASN, Type.MAC, Type.Bitcoin, Type.Monero] ++
             @artifacts

  # Paths and registry keys are read before escape sequences are blanked: in C:\temp,
  # \t is a separator and a letter.
  @raw [Type.FilePath, Type.RegistryKey]
  @types @modules |> Enum.flat_map(& &1.types()) |> Enum.uniq()
  @network_types @network |> Enum.flat_map(& &1.types()) |> Enum.uniq()
  @artifact_types Enum.flat_map(@artifacts, & &1.types())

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

  Dense input is several times slower than ordinary text, so limit the size of untrusted
  input and run this with a timeout.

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
    # The host of a URL is a domain that is not ambiguous, so domains need URLs.
    needed = if :domain in opts[:types], do: [:url | opts[:types]], else: opts[:types]
    modules = Enum.filter(@modules, fn module -> Enum.any?(module.types(), &(&1 in needed)) end)

    text
    |> find(source, modules)
    |> Enum.filter(&(&1.type in opts[:types]))
    |> select(opts[:nested])
  end

  # Every match of the modules, also those inside others. `source` is the text,
  # refanged or not.
  defp find(text, source, modules) do
    # Blanked without changing positions. After another backslash it is something else,
    # such as the network path \\nas.
    blank = &String.duplicate("\n", byte_size(&1))
    words = Regex.replace(~r/(?<!\\)(?:#{@escape})/, source.text, blank)

    matches =
      for module <- modules,
          {start, {type, value, length, extra}} <-
            module.matches(if module in @raw, do: source.text, else: words),
          not Chars.glued?(words, start, length) do
        {start, length, defanged} = Refang.locate(source, start, length)

        match = %Match{
          type: type,
          value: value,
          raw: binary_part(text, start, length),
          start: start,
          length: length,
          defanged: defanged,
          confidence: Keyword.get(extra, :confidence, :high),
          tags: Keyword.get(extra, :tags, [])
        }

        {match, extra[:host]}
      end

    matches
    |> Enum.sort_by(fn {match, _host} -> {match.start, -match.length} end)
    |> resolve_ambiguous({0, nil})
  end

  defp validate!(opts) do
    opts = Keyword.validate!(opts, types: @types, refang: true, nested: false)

    for key <- [:refang, :nested], not is_boolean(opts[key]) do
      raise ArgumentError, "expected #{inspect(key)} to be a boolean, got: #{inspect(opts[key])}"
    end

    if not is_list(opts[:types]) or Enum.any?(opts[:types], &(&1 not in @types)) do
      raise ArgumentError,
            "expected :types to be a list of #{inspect(@types)}, got: #{inspect(opts[:types])}"
    end

    opts
  end

  # A name that was defanged, or is the host of a URL, is not a file name. Only URLs
  # come with a host. `url` is the {end, host} of the last one.
  defp resolve_ambiguous([{match, nil} | matches], {url_end, host} = url) do
    domain? = match.defanged or (match.start < url_end and match.value == host)

    match =
      if :ambiguous in match.tags and domain?,
        do: %{match | tags: List.delete(match.tags, :ambiguous)},
        else: match

    [match | resolve_ambiguous(matches, url)]
  end

  defp resolve_ambiguous([{match, host} | matches], _url),
    do: [match | resolve_ambiguous(matches, {match.start + match.length, host})]

  defp resolve_ambiguous([], _url), do: []

  defp select(matches, true), do: matches
  defp select(matches, false), do: longest(matches, & &1.length)

  # The longest by `size` first, the earlier of two as long, then each next longest that
  # overlaps none of those kept. Most overlaps are a match inside another, but
  # "fe80::1@evil.com" has an IPv6 address and an email address that share a character.
  # The kept matches are a tree by position, so a match is checked against its two
  # neighbours.
  defp longest(matches, size) do
    matches
    |> Enum.with_index()
    |> Enum.sort_by(fn {match, index} -> {-size.(match), index} end)
    |> Enum.reduce(:gb_trees.empty(), fn {match, _index}, kept ->
      if free?(kept, match), do: :gb_trees.insert(match.start, match, kept), else: kept
    end)
    |> :gb_trees.values()
  end

  defp free?(kept, %Match{start: start, length: length}) do
    case {:gb_trees.smaller(start + 1, kept), :gb_trees.larger(start, kept)} do
      {{_start, before}, _next} when before.start + before.length > start -> false
      {_before, {next, _match}} when next < start + length -> false
      _neighbours -> true
    end
  end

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
  end in an IPv4 address. IPv4-mapped addresses in hexadecimal, such as `::ffff:102:304`,
  are IPv4 addresses, and get every colon in brackets. Indicators that were already
  defanged get this form too, and `refang/1` restores the text.
  """
  @spec defang(binary()) :: binary()
  def defang(text) when is_binary(text) do
    source = Refang.refang(text)

    case pass(text, source) do
      # Read as it is, the text is the same, so nothing is hidden.
      ^text when source.edits == [] -> text
      escaped -> settle(escaped)
    end
  end

  # Escaping can show what was hidden: without a zero-width space after it, a domain can
  # be glued to the next word, "::ffff:102:304-setup.sh" is a domain once the address
  # before it is escaped, and the path of "hxxp://[::1]/::ffff:102:304" is no longer
  # part of a URL. A pass only escapes, so this ends.
  defp settle(text) do
    case pass(text, Refang.identity(text)) do
      ^text -> text
      escaped -> settle(escaped)
    end
  end

  defp pass(text, source), do: text |> escape(source) |> hxxp()

  @doc """
  Defangs one value of a known type, such as a value that `extract/2` returned before
  and that was stored. Unlike `defang/1`, it does not check the value: a domain is
  defanged whatever its top-level domain.

      iex> Defang.defang(:domain, "evil.zz")
      "evil[.]zz"
      iex> Defang.defang(:url, "https://evil.local/a.php")
      "hxxps://evil[.]local/a[.]php"
      iex> Defang.defang(:ipv6_cidr, "2001:db8::/32")
      "2001[:]db8[:][:]/32"
      iex> Defang.defang(:windows_path, ~S"C:\\Temp\\evil.com\\x.exe")
      ~S"C:\\Temp\\evil[.]com\\x.exe"
      iex> Defang.defang(:sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709")
      "da39a3ee5e6b4b0d3255bfef95601890afd80709"

  URLs, domains, email addresses and IPv4 addresses and networks get the form of
  `defang/1`. IPv6 addresses and networks have every colon in brackets, and every dot
  of an IPv4 address at their end. File names, paths, registry keys and user agents get
  `defang/1` of the value, which defangs the domains and addresses inside them. Hashes,
  CVEs, ATT&CK identifiers, autonomous systems, MAC addresses and cryptocurrency
  addresses come back as they are. A value that was already defanged gets the same
  form, and `refang/1` restores the value, except a backslash before a dot in a path,
  which it reads as a defanged dot: `C:\\Users\\.ssh` gives `C:\\Users.ssh`.
  """
  @spec defang(Match.type(), binary()) :: binary()
  def defang(type, value) when type in [:ipv6, :ipv6_cidr] and is_binary(value),
    do: value |> refang() |> String.replace([".", ":"], &"[#{&1}]")

  def defang(type, value) when type in @network_types and is_binary(value),
    do: value |> refang() |> String.replace([".", "@"], &"[#{&1}]") |> hxxp()

  def defang(type, value) when type in @artifact_types and is_binary(value), do: defang(value)
  def defang(type, value) when type in @types and is_binary(value), do: value

  # Every `http`, `https` and `ftp` scheme.
  defp hxxp(text) do
    Regex.replace(
      ~r/(?:(?<![A-Za-z0-9])|(?<=#{@escape}))(?:https?|ftp)(?=:\\?\/\\?\/)/i,
      text,
      &(&1 |> String.replace("t", "x") |> String.replace("T", "X"))
    )
  end

  defp escape(text, source) do
    {parts, position} =
      text
      |> find(source, @network)
      # By their refanged size, which escaping does not change, so that a second call
      # chooses the same: escaped, the email address in "1a::ffff:1.2.3.4@setup.sh" is
      # longer than the IPv6 address, which is as long refanged and comes first.
      |> longest(&byte_size(refang(&1.raw)))
      |> Enum.map_reduce(0, fn match, position ->
        between = binary_part(text, position, match.start - position)
        live = refang(match.raw)

        # An IPv4-mapped address written in hexadecimal has no dots: its colons are
        # escaped, as `defang/2` does for IPv6, also in a network of a shorter prefix.
        marks = if mapped_hex?(match.type, live), do: [":"], else: [".", "@"]

        raw = String.replace(live, marks, &"[#{&1}]")
        {[between, raw], match.start + match.length}
      end)

    IO.iodata_to_binary([parts, binary_part(text, position, byte_size(text) - position)])
  end

  defp mapped_hex?(type, live) when type in [:ipv4, :ipv4_cidr, :ipv6_cidr] do
    [address | _prefix] = :binary.split(live, "/")
    not String.contains?(address, ".") and match?({:ipv4, _, _}, IP.parse(address))
  end

  defp mapped_hex?(_type, _live), do: false
end
