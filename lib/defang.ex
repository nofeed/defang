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

  import Bitwise
  import Defang.Chars, only: [is_alnum: 1, is_hex: 1, is_zero_width: 1]

  alias Defang.{Chars, IP, Match, Refang, Type}

  # The types that `defang/1` changes.
  @names [Type.Domain, Type.URL, Type.Email]
  @network [Type.IPv4, Type.IPv6 | @names]
  # The types that can hold network addresses, which `defang/2` defangs inside them.
  @artifacts [Type.FileName, Type.FilePath, Type.RegistryKey, Type.UserAgent]
  # `normalise/1` gives a value that is more than one the first of these.
  @modules @network ++
             [Type.Hash, Type.CVE, Type.Attack, Type.ASN, Type.MAC, Type.Bitcoin, Type.Monero] ++
             @artifacts

  # The kinds of characters in a value, one bit each.
  @digit 1
  @hex_letter 2
  @other_letter 4
  @dot 8
  @colon 16
  @slash 32
  @backslash 64
  @hyphen 128
  @underscore 256
  @at 512
  @space 1024
  @other 2048

  @letter @hex_letter ||| @other_letter
  @name @digit ||| @letter ||| @dot ||| @hyphen ||| @underscore

  # Paths and registry keys are read before escape sequences are blanked: in C:\temp,
  # \t is a separator and a letter.
  @raw [Type.FilePath, Type.RegistryKey]
  @types @modules |> Enum.flat_map(& &1.types()) |> Enum.uniq()
  @network_types @network |> Enum.flat_map(& &1.types()) |> Enum.uniq()
  @artifact_types Enum.flat_map(@artifacts, & &1.types())

  @ip_types [:ipv4, :ipv4_cidr, :ipv6, :ipv6_cidr]

  # The longest value that `normalise` reads. Values come from feeds, and so from anyone;
  # no indicator is this long.
  @max_value 4_096

  @type option ::
          {:types, [Match.type()]}
          | {:refang, boolean()}
          | {:nested, boolean()}
          | {:lists, boolean()}

  # Escape sequences of JSON strings, such as \n and \u201c, which separate words.
  @escape ~S"\\[nrt]|\\u[0-9A-Fa-f]{4}"
  @escapes ~r/(?<!\\)(?:#{@escape})/E

  @scheme "(?:https?|ftp)(?=:\\\\?\\/\\\\?\\/)"
  @any_scheme ~r/#{@scheme}/iE
  # Not the end of a longer word, as in sftp://.
  @word_scheme ~r/(?:(?<![A-Za-z0-9])|(?<=#{@escape}))#{@scheme}/iE

  @wide_space ~r/#{Chars.wide_space()}/E

  # What no value has: control and format characters, and whitespace but the plain space.
  @unclean ~r/[^\S ]|\p{C}/uE

  # What no path or key has. Refanging removes a zero-width character after an ASCII one, so
  # with it one path would have two values.
  @zero_width for char <- 0..0xFFFF, is_zero_width(char), into: "", do: <<char::utf8>>
  @unclean_path ~r/[^\S ]|\p{Cc}|[!-~][#{@zero_width}]/uE

  @doc """
  Finds every indicator in `text`, in the order of the input.

  Letters of Chinese, Japanese and Korean end a value, as punctuation does, unless the name
  goes on after them: `evil.comを` gives `evil.com`, and `evil.com公司.cn` does not. A domain or an
  email address right after one has `:low` confidence. Letters of other scripts are part of the
  word, so there is no indicator next to them.

  ## Options

    * `:types` - the types to return. All by default. Overlaps are resolved among these
      types, so a match that one of another type hides is returned: the domain in
      `2001:db8::1-evil.com`.
    * `:refang` - whether to recognise defanged indicators, full-width dots,
      zero-width characters and the `\\/`, `\\u0026` and `\\u003d` of JSON. Defaults to `true`.
    * `:nested` - whether to also return indicators inside longer ones, such as
      the domain of a URL. Defaults to `false`, which returns only the longest
      of the requested types.
    * `:lists` - whether to read a line that is only a list of values as such. Each word
      of the line, between commas and ASCII whitespace, must be one whole value of a
      requested type, as `normalise/1` reads it once refanged. Then each is a match, also a
      domain under a top-level domain that is not in the list, unless it is part of a longer
      match, such as a URL with a comma. With `nested: true`, matches inside a word are also
      returned, such as `evil.com` in `evil.com.zz`. Defaults to `false`.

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
      iex> for match <- Defang.extract("2001:db8::1-evil.com"), do: match.value
      ["2001:db8::1"]
      iex> for match <- Defang.extract("2001:db8::1-evil.com", types: [:domain]), do: match.value
      ["1-evil.com"]

      iex> text = "evil.zz, 8.8.8.8\\nsee foo.zz"
      iex> for match <- Defang.extract(text, lists: true), do: {match.value, match.tags}
      [{"evil.zz", [:unknown_tld]}, {"8.8.8.8", []}]
  """
  @spec extract(binary(), [option()]) :: [Match.t()]
  def extract(text, opts \\ []) when is_binary(text) do
    opts = validate!(opts)
    source = if opts[:refang], do: Refang.refang(text), else: Refang.identity(text)
    # The host of a URL is a domain that is not ambiguous, so domains need URLs.
    needed = if :domain in opts[:types], do: [:url | opts[:types]], else: opts[:types]
    modules = Enum.filter(@modules, fn module -> Enum.any?(module.types(), &(&1 in needed)) end)

    matches = text |> find(source, modules) |> Enum.filter(&(&1.type in opts[:types]))
    listed = if opts[:lists], do: listed(text, source, matches, opts[:types]), else: []

    (matches ++ listed) |> Enum.sort_by(&{&1.start, -&1.length}) |> select(opts[:nested])
  end

  # A line is a list until its first word that is not a value, so prose costs one word a line.
  defp listed(text, source, matches, types) do
    whole = MapSet.new(matches, &{&1.start, &1.length})

    {lines, line} =
      ~r/[^\s,]++|\n/
      |> Regex.scan(source.text, return: :index)
      |> Enum.reduce({[], []}, fn [{start, length}], {lines, line} ->
        case binary_part(source.text, start, length) do
          "\n" when line in [[], :prose] -> {lines, []}
          "\n" -> {[line | lines], []}
          _word when line == :prose -> {lines, line}
          word -> {lines, list(word, start, line, {text, source, whole, types})}
        end
      end)

    if line == :prose, do: List.flatten(lines), else: List.flatten([line | lines])
  end

  # A value without a dot or a colon is already a match, and checking for them is much
  # faster than `normalise/1`.
  defp list(word, start, line, {text, source, whole, types}) do
    {at, size, _defanged} = Refang.locate(source, start, byte_size(word))

    with false <- {at, size} in whole,
         true <- String.contains?(word, [".", ":"]),
         {:ok, type, value, tags} <- normalise(word),
         true <- type in types do
      [match(text, source, start, {type, value, byte_size(word), tags: tags}) | line]
    else
      true -> line
      _no_value -> :prose
    end
  end

  # Every match of the modules, also those inside others. `source` is the text,
  # refanged or not.
  defp find(text, source, modules) do
    text
    |> spans(source, modules)
    |> Enum.reject(fn {start, {_type, _value, length, _extra}} ->
      Chars.goes_on?(source.text, start + length)
    end)
    |> Enum.map(fn {start, {type, value, length, extra}} ->
      # "攻evil.com" can be a domain of its own, and "/etc/a" of "/etc/a文件" a part of a path.
      low? =
        (type in [:domain, :email] and Chars.after_spaceless?(source.text, start)) or
          (type == :unix_path and Chars.path_goes_on?(source.text, start + length))

      extra = if low?, do: Keyword.put(extra, :confidence, :low), else: extra

      {match(text, source, start, {type, value, length, extra}), extra[:host]}
    end)
    |> Enum.sort_by(fn {match, _host} -> {match.start, -match.length} end)
    |> resolve_ambiguous({0, nil})
  end

  # What the modules find, by its position in the refanged text.
  defp spans(text, source, modules) do
    # Blanked without changing positions. After another backslash it is something else,
    # such as the network path \\nas.
    blank = &String.duplicate("\n", byte_size(&1))
    words = Regex.replace(@escapes, source.text, blank)

    # A backslash before a dot is also how paths and regular expressions are written:
    # C:\Users\nick\.ssh. A label that is shorter refanged had a zero-width character in
    # it, which can be all that is between two words.
    defanged? = fn at, label, size ->
      {start, length, defanged} = Refang.locate(source, at, 1)

      defanged and binary_part(text, start, length) != "\\." and
        match?({_start, ^size, _defanged}, Refang.locate(source, label, size))
    end

    for module <- modules,
        {start, {_type, _value, length, _extra}} = found <-
          module.matches(if(module in @raw, do: source.text, else: words), defanged?),
        not Chars.glued?(words, start, length),
        do: found
  end

  # `start` and the length are positions in the refanged text.
  defp match(text, source, start, {type, value, length, extra}) do
    {start, length, defanged} = Refang.locate(source, start, length)

    %Match{
      type: type,
      value: value,
      raw: binary_part(text, start, length),
      start: start,
      length: length,
      defanged: defanged,
      confidence: Keyword.get(extra, :confidence, :high),
      tags: Keyword.get(extra, :tags, [])
    }
  end

  defp validate!(opts) do
    opts = Keyword.validate!(opts, types: @types, refang: true, nested: false, lists: false)

    for key <- [:refang, :nested, :lists], not is_boolean(opts[key]) do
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
  defp select(matches, false), do: longest(matches)

  # The longest first, the earlier of two as long, then each next longest that
  # overlaps none of those kept. Most overlaps are a match inside another, but
  # "fe80::1@evil.com" has an IPv6 address and an email address that share a character.
  # The kept matches are a tree by position, so a match is checked against its two
  # neighbours. Most matches overlap no other, and need no tree.
  defp longest(matches) do
    matches
    |> Enum.chunk_while({[], 0}, &overlapping/2, fn {group, _stop} -> {:cont, group, nil} end)
    |> Enum.flat_map(fn
      [_, _ | _] = group -> longest_of(Enum.reverse(group))
      alone -> alone
    end)
  end

  defp overlapping(match, {group, stop}) do
    match_stop = match.start + match.length

    if match.start < stop,
      do: {:cont, {[match | group], max(stop, match_stop)}},
      else: {:cont, group, {[match], match_stop}}
  end

  defp longest_of(matches) do
    matches
    |> Enum.with_index()
    |> Enum.sort_by(fn {match, index} -> {-match.length, index} end)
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
  Gives the type, value and tags that `extract/2` gives for `value`, if all of it is one
  indicator of `type`. Otherwise `{:error, :invalid}`.

  It is for values that are already alone, such as the entries of a feed. Nothing is
  refanged. Bytes that are not UTF-8, control and format characters, line breaks and
  spaces other than the plain one make a value invalid. Only Windows paths and registry
  keys can hold format, private use and unassigned characters, which they keep. Such a
  value can look like another one, so escape these characters before showing it. A
  zero-width character after an ASCII one, which `extract/2` removes, and a format
  character at the end stay invalid. Plain spaces are only part of user agents, Windows
  paths, registry keys and ASNs, one at a time and inside. There is no context: a hash
  without a label is a hash, an IPv6 address needs no digit, and nothing is tagged
  `:ambiguous`. A domain is checked by its form only: one under a top-level domain that
  is not in the list, such as `dc01.internal`, is tagged `:unknown_tld`, and a final dot
  is left out. So are the host of a URL and the domain of an email address. A URL keeps
  every character but spaces after its host and port, and the local part of an email
  address can hold any character of an RFC 5322 atom, as feeds give them. The prefix
  length of a network may have leading zeros, which are left out, but an address may
  not. A value of more than 4,096 bytes is invalid before it is read, as values from
  feeds can come from anyone. The type changes as in `extract/2`: IPv4-mapped addresses
  and networks are IPv4, and IPv4 text is not IPv6.

      iex> Defang.normalise(:ipv4, "203.0.113.7")
      {:ok, :ipv4, "203.0.113.7", [:documentation]}
      iex> Defang.normalise(:ipv4_cidr, "10.1.2.3/8")
      {:ok, :ipv4_cidr, "10.0.0.0/8", [:private, :host_bits]}
      iex> Defang.normalise(:ipv4_cidr, "10.0.0.0/7")
      {:ok, :ipv4_cidr, "10.0.0.0/7", [:overlaps_private]}
      iex> Defang.normalise(:ipv6, "2001:DB8:0::1")
      {:ok, :ipv6, "2001:db8::1", [:documentation]}
      iex> Defang.normalise(:ipv6, "::ffff:1.2.3.4")
      {:ok, :ipv4, "1.2.3.4", []}
      iex> Defang.normalise(:ipv6_cidr, "2001:db8::/32")
      {:ok, :ipv6_cidr, "2001:db8::/32", [:documentation]}
      iex> Defang.normalise(:domain, "Evil.COM")
      {:ok, :domain, "evil.com", []}
      iex> Defang.normalise(:domain, "evil.zz")
      {:ok, :domain, "evil.zz", [:unknown_tld]}
      iex> Defang.normalise(:domain, "evil[.]com")
      {:error, :invalid}
      iex> Defang.normalise(:url, "HTTP://Evil.com/A")
      {:ok, :url, "http://evil.com/A", []}
      iex> Defang.normalise(:url, "http://evil.com/a|b")
      {:ok, :url, "http://evil.com/a|b", []}
      iex> Defang.normalise(:email, "Evil@Example.com")
      {:ok, :email, "evil@example.com", []}
      iex> Defang.normalise(:email, "a=b@evil.com")
      {:ok, :email, "a=b@evil.com", []}
      iex> Defang.normalise(:md5, "D41D8CD98F00B204E9800998ECF8427E")
      {:ok, :md5, "d41d8cd98f00b204e9800998ecf8427e", []}
      iex> Defang.normalise(:sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709")
      {:ok, :sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709", []}
      iex> {:ok, :sha256, _, []} = Defang.normalise(:sha256, String.duplicate("ab", 32))
      iex> {:ok, :sha512, _, []} = Defang.normalise(:sha512, String.duplicate("ab", 64))
      iex> Defang.normalise(:cve, "cve-2014-0160")
      {:ok, :cve, "CVE-2014-0160", []}
      iex> Defang.normalise(:mitre_attack, "T1059.001")
      {:ok, :mitre_attack, "T1059.001", []}
      iex> Defang.normalise(:asn, "ASN64512")
      {:ok, :asn, "AS64512", [:private]}
      iex> Defang.normalise(:mac, "00-15-5D-01-CA-05")
      {:ok, :mac, "00:15:5d:01:ca:05", []}
      iex> Defang.normalise(:bitcoin, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
      {:ok, :bitcoin, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", []}
      iex> monero = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A"
      iex> Defang.normalise(:monero, monero)
      {:ok, :monero, monero, []}
      iex> Defang.normalise(:file_name, "invoice.exe")
      {:ok, :file_name, "invoice.exe", []}
      iex> Defang.normalise(:windows_path, ~S"C:\\Program Files\\x.exe")
      {:ok, :windows_path, ~S"C:\\Program Files\\x.exe", []}
      iex> Defang.normalise(:unix_path, "/etc/passwd")
      {:ok, :unix_path, "/etc/passwd", []}
      iex> Defang.normalise(:registry_key, ~S"HKLM\\Software\\Run")
      {:ok, :registry_key, ~S"HKEY_LOCAL_MACHINE\\Software\\Run", []}
      iex> Defang.normalise(:user_agent, "Mozilla/5.0 (Windows NT 10.0)")
      {:ok, :user_agent, "Mozilla/5.0 (Windows NT 10.0)", []}
      iex> Defang.normalise(:domain, " evil.com")
      {:error, :invalid}
  """
  @spec normalise(Match.type(), binary()) ::
          {:ok, Match.type(), String.t(), [Match.tag()]} | {:error, :invalid}
  def normalise(type, value) do
    modules = Enum.filter(@modules, &(type in &1.types()))

    # The type changes only as in `extract/2`: IPv4-mapped addresses are IPv4.
    type? = &(&1 == type or {type, &1} in [ipv6: :ipv4, ipv6_cidr: :ipv4_cidr])

    case parse(modules, value, type?) do
      {:ok, type, normal, tags} -> {:ok, type, normal, List.delete(tags, :ambiguous)}
      error -> error
    end
  end

  @doc """
  Gives the type, value and tags of `value`, if all of it is one indicator of some type, as
  `normalise/2` does. A value that can be more than one is the first of: an IPv4 and an IPv6
  address, an IPv4 and an IPv6 network, a domain, a URL, an email address, a hash, then the
  other types in the order of `t:Defang.Match.type/0`. Here a domain needs a known top-level
  domain, and is tagged `:ambiguous` as in `extract/2`. A domain by its form only comes
  last, so that `report.pdf` is a file name.

      iex> Defang.normalise("::ffff:10.0.0.1")
      {:ok, :ipv4, "10.0.0.1", [:private]}
      iex> Defang.normalise("setup.sh")
      {:ok, :domain, "setup.sh", [:ambiguous]}
      iex> Defang.normalise("report.pdf")
      {:ok, :file_name, "report.pdf", []}
      iex> Defang.normalise("evil.zz")
      {:ok, :domain, "evil.zz", [:unknown_tld]}
      iex> Defang.normalise("not an indicator")
      {:error, :invalid}
  """
  @spec normalise(binary()) ::
          {:ok, Match.type(), String.t(), [Match.tag()]} | {:error, :invalid}
  def normalise(value), do: parse(@modules, value, fn _type -> true end)

  @doc """
  Reads a list of values that a person typed or pasted, such as the entries of an allowlist.
  Gives the matches, and the words that are not one, as they were written, to show them back.

  Words are separated by whitespace and commas. Each is refanged and read as `normalise/1`
  reads it, so it can be a domain by its form only, and has the same limit of 4,096 bytes. A
  word with commas inside is first read whole, since a URL can have them:
  `http://evil.com/a,b` is one value, and so is `http://evil.com/a,8.8.8.8`.

  `:types` are the types to return, all by default. A word of another type is invalid too. The
  `raw` text of a match is the whole word, its confidence is `:high`, and duplicates are kept.

      iex> {matches, []} = Defang.read_list("evil[.]zz, 8.8.8.8")
      iex> for match <- matches, do: {match.type, match.value, match.tags}
      [{:domain, "evil.zz", [:unknown_tld]}, {:ipv4, "8.8.8.8", []}]
      iex> {matches, invalid} = Defang.read_list("evil.com nope 10.0.0.0/8")
      iex> for match <- matches, do: {match.type, match.value, match.tags}
      [{:domain, "evil.com", []}, {:ipv4_cidr, "10.0.0.0/8", [:private]}]
      iex> invalid
      ["nope"]
  """
  @spec read_list(binary(), types: [Match.type()]) :: {[Match.t()], invalid :: [String.t()]}
  def read_list(text, opts \\ []) when is_binary(text) do
    types = (opts |> Keyword.validate!([:types]) |> validate!())[:types]

    spaced = Regex.replace(@wide_space, text, &String.duplicate(" ", byte_size(&1)))

    read =
      for [span] <- Regex.scan(~r/[^\s,]++(?:,++[^\s,]++)*+/, spaced, return: :index),
          result <- read_word(text, span, types),
          do: result

    {for(%Match{} = match <- read, do: match), for(word when is_binary(word) <- read, do: word)}
  end

  defp read_word(text, {start, length}, types) do
    word = binary_part(text, start, length)
    refanged = refang(word)

    case {normalise(refanged), String.contains?(word, ",")} do
      {{:ok, type, value, tags}, _comma?} ->
        match = %Match{
          type: type,
          value: value,
          raw: word,
          start: start,
          length: length,
          defanged: refanged != word,
          confidence: :high,
          tags: tags
        }

        [if(type in types, do: match, else: word)]

      {_invalid, false} ->
        [word]

      {_invalid, true} ->
        ~r/[^,]++/
        |> Regex.scan(word, return: :index)
        |> Enum.flat_map(fn [{at, size}] -> read_word(text, {start + at, size}, types) end)
    end
  end

  @doc """
  Normalises an address with a port, as feeds give them: `1.2.3.4:80`, or
  `[2001:db8::1]:443` for IPv6, where the brackets tell the port from the address. The
  address is read as `normalise/2` reads it, with the same tags, so an IPv4-mapped
  address is IPv4. The port is 1 to 65,535, in digits, and its leading zeros are left
  out, as in URLs. Domains and networks are invalid, and nothing is refanged.

      iex> Defang.normalise_endpoint("1.2.3.4:80")
      {:ok, :ipv4, "1.2.3.4", [], 80}
      iex> Defang.normalise_endpoint("10.0.0.1:0443")
      {:ok, :ipv4, "10.0.0.1", [:private], 443}
      iex> Defang.normalise_endpoint("[2001:DB8::1]:443")
      {:ok, :ipv6, "2001:db8::1", [:documentation], 443}
      iex> Defang.normalise_endpoint("[::ffff:1.2.3.4]:80")
      {:ok, :ipv4, "1.2.3.4", [], 80}
  """
  @spec normalise_endpoint(binary()) ::
          {:ok, :ipv4 | :ipv6, String.t(), [Match.tag()], 1..65_535} | {:error, :invalid}
  def normalise_endpoint(value) when is_binary(value) do
    with true <- clean?(value, @unclean),
         [_, ipv6, ipv4, digits] <-
           Regex.run(~r/\A(?:\[([^\]]++)\]|([^:\[\]]++)):([0-9]++)\z/, value),
         {:ok, type, address, tags} <-
           if(ipv4 == "", do: normalise(:ipv6, ipv6), else: normalise(:ipv4, ipv4)),
         port when is_integer(port) <- Type.URL.port(digits) do
      {:ok, type, address, tags, port}
    else
      _invalid -> {:error, :invalid}
    end
  end

  defp parse(modules, value, type?) when is_binary(value) do
    with [_ | _] = readable <- readable(value, modules),
         kinds = kinds(value, 0),
         [_ | _] = modules <- Enum.filter(readable, &can_be?(&1, value, kinds)),
         {type, normal, _size, extra} <- parse_as_any(modules, value, type?) do
      {:ok, type, normal, Keyword.get(extra, :tags, [])}
    else
      _invalid -> {:error, :invalid}
    end
  end

  defp parse(_modules, _value, _type?), do: {:error, :invalid}

  # A domain by its form only comes last: `report.pdf` is a file name first.
  defp parse_as_any(modules, value, type?) do
    case Type.Domain.parse_only(value) do
      :error ->
        first(modules, &whole(&1, value), type?) || first(modules, &alone(&1, value), type?)

      domain ->
        if type?.(:domain), do: domain
    end
  end

  defp first(modules, read, type?),
    do: Enum.find_value(modules, fn module -> Enum.find(read.(module), &type?.(elem(&1, 0))) end)

  defp whole(module, value) do
    size = byte_size(value)

    for {0, {_type, _normal, ^size, _extra} = parsed} <-
          module.matches(value, fn _at, _label, _size -> false end),
        do: parsed
  end

  # What only a value alone can be: a prefix length with leading zeros, an IPv6 address
  # without digits, which in a text is more likely code, a URL or email address with
  # characters that end one in a text, and a domain by its form only.
  defp alone(module, value) when module in @network,
    do: for({_, _, _, _} = parsed <- [module.parse_value(value)], do: parsed)

  defp alone(_module, _value), do: []

  # Whether a module can accept a value, by what all its values have. Reading the value as
  # every type is slow, and most words of a text are no value.
  defguardp has(kinds, needed) when (kinds &&& needed) == needed
  defguardp only(kinds, allowed) when (kinds &&& bnot(allowed)) == 0

  defp can_be?(Type.IPv4, value, kinds),
    do:
      byte_size(value) >= 7 and has(kinds, @digit ||| @dot) and
        only(kinds, @digit ||| @dot ||| @slash)

  defp can_be?(Type.IPv6, value, kinds),
    do:
      has(kinds, @colon) and
        only(kinds, @digit ||| @hex_letter ||| @colon ||| @dot ||| @slash) and
        match?([_, _, _ | _], :binary.split(value, ":", [:global]))

  defp can_be?(Type.Domain, value, kinds),
    do:
      byte_size(value) >= 4 and has(kinds, @dot) and (kinds &&& @letter) != 0 and
        only(kinds, @name)

  defp can_be?(Type.URL, _value, kinds), do: has(kinds, @colon ||| @slash ||| @other_letter)
  defp can_be?(Type.Email, _value, kinds), do: has(kinds, @at ||| @dot)

  defp can_be?(Type.Hash, value, kinds),
    do: byte_size(value) in [32, 40, 64, 128] and only(kinds, @digit ||| @hex_letter)

  defp can_be?(Type.CVE, value, kinds),
    do:
      byte_size(value) >= 13 and has(kinds, @digit ||| @letter ||| @hyphen) and
        only(kinds, @digit ||| @letter ||| @hyphen)

  defp can_be?(Type.Attack, value, kinds),
    do:
      byte_size(value) in [5, 6, 9] and has(kinds, @digit ||| @other_letter) and
        only(kinds, @digit ||| @letter ||| @dot)

  defp can_be?(Type.ASN, value, kinds),
    do:
      byte_size(value) in 3..14 and has(kinds, @digit ||| @letter) and
        only(kinds, @digit ||| @letter ||| @colon ||| @space)

  defp can_be?(Type.MAC, value, kinds),
    do:
      byte_size(value) in [14, 17] and
        only(kinds, @digit ||| @hex_letter ||| @colon ||| @hyphen ||| @dot)

  defp can_be?(Type.Bitcoin, value, kinds),
    do: byte_size(value) in 9..90 and has(kinds, @digit) and only(kinds, @digit ||| @letter)

  defp can_be?(Type.Monero, value, kinds),
    do: byte_size(value) in [95, 106] and only(kinds, @digit ||| @letter)

  defp can_be?(Type.FileName, value, kinds),
    do: byte_size(value) >= 4 and has(kinds, @dot) and only(kinds, @name)

  defp can_be?(Type.FilePath, value, kinds),
    do: has(kinds, @backslash) or String.starts_with?(value, ["/", "~/"])

  defp can_be?(Type.RegistryKey, value, kinds),
    do: has(kinds, @backslash) and String.starts_with?(value, ["H", "h"])

  defp can_be?(Type.UserAgent, _value, kinds),
    do: has(kinds, @digit ||| @slash) and (kinds &&& @letter) != 0

  defp kinds(<<char, rest::binary>>, kinds), do: kinds(rest, kinds ||| kind(char))
  defp kinds(<<>>, kinds), do: kinds

  defp kind(char) when char in ?0..?9, do: @digit
  defp kind(char) when is_hex(char), do: @hex_letter
  defp kind(char) when is_alnum(char), do: @other_letter
  defp kind(?.), do: @dot
  defp kind(?:), do: @colon
  defp kind(?/), do: @slash
  defp kind(?\\), do: @backslash
  defp kind(?-), do: @hyphen
  defp kind(?_), do: @underscore
  defp kind(?@), do: @at
  defp kind(?\s), do: @space
  defp kind(_char), do: @other

  # The modules that can read the value. Only paths and keys hold format, private use and
  # unassigned characters.
  defp readable(value, modules) do
    cond do
      clean?(value, @unclean) -> modules
      clean?(value, @unclean_path) -> Enum.filter(modules, &(&1 in @raw))
      true -> []
    end
  end

  # Only the parsers of user agents, Windows paths, registry keys and ASNs take plain spaces,
  # one at a time and inside.
  defp clean?(value, unclean),
    do:
      byte_size(value) <= @max_value and
        (printable?(value) or
           (String.valid?(value) and not Regex.match?(unclean, value)))

  defp printable?(<<char, rest::binary>>) when char in ?\s..?~, do: printable?(rest)
  defp printable?(rest), do: rest == ""

  @doc """
  Whether an address, or a network, lies in a network: all its addresses are in it. An
  address as the network is a /32 or /128, so it holds itself. Both are read as
  `normalise/1` reads them, so an IPv4-mapped address is its IPv4 address. A first argument
  that is not an address or a network gives `false`.

  Raises `ArgumentError` if the network is not an address or a network: a list of networks
  that must never be blocked fails loudly, instead of matching nothing.

      iex> Defang.within?("10.1.2.3", "10.0.0.0/8")
      true
      iex> Defang.within?("10.1.0.0/16", "10.0.0.0/8")
      true
      iex> Defang.within?("::ffff:10.1.2.3", "10.0.0.0/8")
      true
      iex> Defang.within?("10.1.2.3", "10.1.2.3")
      true
      iex> Defang.within?("10.0.0.0/7", "10.0.0.0/8")
      false
      iex> Defang.within?("evil.com", "10.0.0.0/8")
      false
  """
  @spec within?(binary(), binary()) :: boolean()
  def within?(address, network) do
    case {normalise(network), normalise(address)} do
      {{:ok, type, network, _tags}, {:ok, inner_type, inner, _}}
      when type in @ip_types and inner_type in @ip_types ->
        IP.within?(inner, network)

      {{:ok, type, _network, _tags}, _address} when type in @ip_types ->
        false

      _other ->
        raise ArgumentError, "expected an address or a network, got: #{inspect(network)}"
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
  that `extract/2` does not return. An indicator that another match hides is defanged too,
  such as the domain in `2001:db8::1-evil.com`. IPv6 addresses stay as they are, but for the
  dots of an IPv4 address at their end. IPv4-mapped addresses, such as `::ffff:1.2.3.4` and
  `::ffff:102:304`, are IPv4 addresses, and get every colon in brackets.

  Indicators that were already defanged get this form too, except for marks written with
  blanks, such as ` [dot] `, which stay as they are: whitespace is never added or removed.
  So does an at sign before whitespace, as in `http://evil.com/p@`, since `refang/1` would
  remove the space after `[@]`. `refang/1` restores the text, and a second call changes
  nothing.
  """
  @spec defang(binary()) :: binary()
  def defang(text) when is_binary(text) do
    source = Refang.refang(text)

    case escape(text, source) do
      # Read as it is, the text is the same, so nothing is hidden.
      ^text when source.edits == [] -> hxxp(text)
      escaped -> escaped |> settle() |> repeat()
    end
  end

  # What was escaped can be part of a longer name once refanged: in "a@setup.sh。zz", the at
  # sign that is now defanged tells that all of it is an address. IP addresses do not depend
  # on what was defanged.
  defp repeat(text) do
    source = Refang.refang(text)

    case escape(text, source, marked(text, source, @names)) do
      ^text -> text
      escaped -> escaped |> settle() |> repeat()
    end
  end

  # Escaping can show what was hidden: without a zero-width space after it, a domain can
  # be glued to the next word. Schemes come last, since a host such as evil.zz is only
  # found after one. Each step only escapes, so this ends.
  defp settle(text) do
    case escape(text, Refang.identity(text)) do
      ^text -> hxxp(text)
      escaped -> settle(escaped)
    end
  end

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
    do: value |> refang() |> escape_all() |> settle()

  def defang(type, value) when type in @artifact_types and is_binary(value), do: defang(value)
  def defang(type, value) when type in @types and is_binary(value), do: value

  # Every `http`, `https` and `ftp` scheme.
  defp hxxp(text, scheme \\ @word_scheme) do
    Regex.replace(
      scheme,
      text,
      &(&1 |> String.replace("t", "x") |> String.replace("T", "X"))
    )
  end

  defp escape(text, source), do: escape(text, source, marked(text, source, @network))

  # Every dot and at sign of a refanged value, also outside the matches in it.
  defp escape_all(value) do
    source = Refang.identity(value)
    all = {0, byte_size(value), marks(value, 0, [".", "@"])}
    escape(value, source, [all | marked(value, source, @network)])
  end

  # The matches overlap, and the marks of each are escaped: "fe80::1.zip" is an address,
  # and also has the domain 1.zip.
  defp marked(text, source, modules) do
    for {start, {type, _value, length, _extra}} <- spans(text, source, modules),
        live = binary_part(source.text, start, length),
        [_ | _] = marks <- [marks(live, start, characters(type, live))],
        do: {start, start + length, marks}
  end

  defp marks(live, start, characters),
    do: for({at, 1} <- :binary.matches(live, characters), do: start + at)

  # The colons of an IPv4-mapped address are escaped too, as `defang/2` does for IPv6, also
  # in a network of a shorter prefix: "::ffff:1" is an address.
  defp characters(type, live) when type in @ip_types do
    [address | _prefix] = :binary.split(live, "/")

    if String.contains?(address, ":") and match?({:ipv4, _, _}, IP.parse(address)),
      do: [".", ":"],
      else: ["."]
  end

  defp characters(_type, _live), do: [".", "@"]

  # `spans` are the {start, end, marks} to escape, in the refanged text.
  defp escape(text, source, spans) do
    # Of the same size, so positions stay.
    hxxp = hxxp(source.text, @any_scheme)

    {parts, position} =
      spans
      |> Enum.sort()
      |> merge()
      |> Enum.map_reduce(0, fn {from, to, marks}, position ->
        {start, length, _defanged} = Refang.locate(source, from, to - from)
        between = binary_part(text, position, start - position)
        written = binary_part(text, start, length)
        colons = if String.contains?(written, "[:]"), do: colons(source, from, to), else: []

        # Refanging removes the blanks around a defanged mark, so one with blanks is kept.
        mark =
          if String.contains?(written, [" ", "\t"]),
            do: &(blank(text, source, &1) || mark(source.text, &1)),
            else: &mark(source.text, &1)

        {[between, region(hxxp, {from, to, Enum.sort(colons ++ marks)}, mark)], start + length}
      end)

    IO.iodata_to_binary([parts, binary_part(text, position, byte_size(text) - position)])
  end

  defp merge([{from, to, marks}, {next, stop, more} | spans]) when next < to,
    do: merge([{from, max(to, stop), [marks | more]} | spans])

  defp merge([{from, to, marks} | spans]),
    do: [{from, to, List.flatten(marks)} | merge(spans)]

  defp merge([]), do: []

  # A colon that was defanged stays so, but for the one of a scheme: it can be part of an
  # address that is only there as the text is.
  defp colons(source, from, to) do
    for at <- marks(binary_part(source.text, from, to - from), from, [":"]),
        not match?(<<_::binary-size(^at), "://", _::binary>>, source.text),
        {_start, _length, true} <- [Refang.locate(source, at, 1)],
        do: at
  end

  defp region(hxxp, {from, to, marks}, mark) do
    {parts, position} =
      marks
      |> Enum.dedup()
      |> Enum.map_reduce(from, fn at, position ->
        {[binary_part(hxxp, position, at - position), mark.(at)], at + 1}
      end)

    [parts, binary_part(hxxp, position, to - position)]
  end

  defp blank(text, source, at) do
    {start, length, _defanged} = Refang.locate(source, at, 1)
    written = binary_part(text, start, length)
    if String.contains?(written, [" ", "\t"]), do: written
  end

  # An at sign before whitespace stays as it is: refanging would remove the blanks after it.
  defp mark(live, at) do
    case live do
      <<_::binary-size(^at), ?@, next, _::binary>> when next in ~c" \t\r\n" -> "@"
      <<_::binary-size(^at), char, _::binary>> -> <<?[, char, ?]>>
    end
  end
end
