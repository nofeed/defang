if Code.ensure_loaded?(Stix.V21.IPv4Addr) do
  defmodule Defang.Stix do
    @moduledoc """
    Turns matches into STIX 2.1 cyber-observables and patterns, with the
    [stix](https://hex.pm/packages/stix) library. It is only compiled when the
    project depends on stix:

        {:stix, "~> 0.3"}

    A project that adds stix after defang was compiled has to compile defang
    again, with `mix deps.compile defang --force`.

    | `match.type` | STIX object |
    |---|---|
    | `:ipv4`, `:ipv4_cidr` | `ipv4-addr` |
    | `:ipv6`, `:ipv6_cidr` | `ipv6-addr` |
    | `:domain` | `domain-name` |
    | `:url` | `url` |
    | `:email` | `email-addr` |
    | `:md5`, `:sha1`, `:sha256`, `:sha512` | `file`, with one entry in `hashes` |
    | `:file_name` | `file`, with its `name` |
    | `:cve` | `vulnerability`, with `vulnerability/1` |
    | `:cve`, `:mitre_attack` | an external reference, with `external_reference/1` |

    stix has no objects yet for autonomous systems, MAC addresses, paths (`directory`)
    and registry keys (`windows-registry-key`). STIX has none for cryptocurrency
    addresses and user agents, which go in the headers of `network-traffic`, an object
    stix does not have yet. For these types, and for CVEs and ATT&CK
    identifiers, which are not observables, `observable/1` and `pattern/1` return
    `{:error, {:unsupported, type}}`. `vulnerability/1` and `external_reference/1`
    return the same error for any type they don't build.

    Objects are built from the refanged `value`, never `raw`, so a defanged
    indicator gets the same identifier as the live one. Their identifiers are
    computed from that value (STIX section 2.9), and `defanged` is not set,
    since the value is live. A URL is percent-encoded first where RFC 3986 asks,
    which stix checks: each byte that is not ASCII, as in `http://evil.com/%C3%A9`,
    and each `%` that two hexadecimal digits do not follow, as in `%25TEMP%25`. Its
    identifier comes from the encoded value, and `match.value` stays as it was found.
    Each hash is a file of its own: a text rarely shows
    that two hashes are of the same file. Tags, confidence and relationships
    between objects are not mapped.
    """

    alias Defang.Match

    alias Stix.V21.{
      DomainName,
      EmailAddr,
      ExternalReference,
      File,
      IPv4Addr,
      IPv6Addr,
      URL,
      Vulnerability
    }

    @type observable ::
            IPv4Addr.t() | IPv6Addr.t() | DomainName.t() | URL.t() | EmailAddr.t() | File.t()

    @type error :: Stix.Error.t() | {:unsupported, Match.type()}

    @hashes %{md5: "MD5", sha1: "SHA-1", sha256: "SHA-256", sha512: "SHA-512"}
    @sources %{cve: "cve", mitre_attack: "mitre-attack"}

    # The UUIDv5 of "https://github.com/nofeed/defang" in the URL namespace (RFC 9562).
    @namespace <<0x57B7C98A37645DC58ABFAAB4706BFB97::128>>

    @modules %{
      ipv4: IPv4Addr,
      ipv4_cidr: IPv4Addr,
      ipv6: IPv6Addr,
      ipv6_cidr: IPv6Addr,
      domain: DomainName,
      url: URL,
      email: EmailAddr
    }

    @doc """
    Builds the STIX object of a match.

        iex> [match] = Defang.extract("198[.]51[.]100[.]3")
        iex> {:ok, address} = Defang.Stix.observable(match)
        iex> {address.value, address.id}
        {"198.51.100.3", "ipv4-addr--28bb3599-77cd-5a82-a950-b5bc3caf07c4"}

    It is an error if stix refuses the value. The value is not changed to pass
    stix's checks.
    """
    @spec observable(Match.t()) :: {:ok, observable()} | {:error, error()}
    def observable(%Match{type: type, value: value}) when is_map_key(@hashes, type),
      do: File.new(hashes: %{@hashes[type] => value})

    def observable(%Match{type: :file_name, value: value}), do: File.new(name: value)

    def observable(%Match{type: :url, value: value}),
      do: URL.new(value: Regex.replace(~r/[^\x00-\x7F]|%(?![0-9A-Fa-f]{2})/, value, &escape/1))

    def observable(%Match{type: type, value: value}) when is_map_key(@modules, type),
      do: @modules[type].new(value: value)

    def observable(%Match{type: type}), do: {:error, {:unsupported, type}}

    defp escape(byte), do: "%" <> Base.encode16(byte)

    @doc """
    Builds the STIX objects of several matches, and lists those stix refuses.

    Matches with the same object give it once, in the place of the first.

        iex> text = "C2 at evil[.]com, 198.51.100.3 and evil.com, sha256 #{String.duplicate("a", 64)}"
        iex> {objects, []} = text |> Defang.extract() |> Defang.Stix.observables()
        iex> Enum.map(objects, & &1.type)
        ["domain-name", "ipv4-addr", "file"]
    """
    @spec observables([Match.t()]) :: {[observable()], [{Match.t(), error()}]}
    def observables(matches) do
      # The same type and value always give the same object, or the same error.
      built = Map.new(Defang.unique(matches), &{{&1.type, &1.value}, observable(&1)})
      results = Enum.map(matches, &{&1, built[{&1.type, &1.value}]})
      objects = for {_match, {:ok, object}} <- results, do: object

      {Enum.uniq_by(objects, & &1.id),
       for({match, {:error, error}} <- results, do: {match, error})}
    end

    @doc """
    Builds a STIX pattern that matches any of the indicators, with one observation
    for each distinct value:

        iex> matches = Defang.extract("198.51.100.3 and evil[.]com")
        iex> {:ok, pattern} = Defang.Stix.pattern(matches)
        iex> Stix.Pattern.encode(pattern)
        "[ipv4-addr:value = '198.51.100.3'] OR [domain-name:value = 'evil.com']"

    A network is an error, `{:unsupported, :cidr}`: `=` would only match an object
    with that network as its value, not the addresses in it. So is a match whose
    object stix refuses, as `observable/1` returns it. With several matches, the
    first error is returned: filter the matches first, or see which fail with
    `observables/1`. An empty list is the error `:empty`.

    It does not build an indicator, which needs a producer, a start date and a
    policy for what is worth indicating.
    """
    @spec pattern(Match.t() | [Match.t()]) ::
            {:ok, Stix.Pattern.t()} | {:error, error() | {:unsupported, :cidr} | :empty}
    def pattern(%Match{} = match), do: pattern([match])
    def pattern([]), do: {:error, :empty}

    def pattern(matches) do
      with {:ok, comparisons} <- comparisons(Defang.unique(matches)) do
        [first | rest] = comparisons |> Enum.reverse() |> Enum.map(&{:observation, &1})

        {:ok, Enum.reduce(rest, first, &{:or, &2, &1})}
      end
    end

    @doc """
    Like `pattern/1`, as text. stix 0.4 and later check the pattern of an
    indicator when building it, and accept this text.

        iex> [match] = Defang.extract("hxxp://evil[.]com/it's")
        iex> Defang.Stix.pattern_text(match)
        {:ok, "[url:value = 'http://evil.com/it\\\\'s']"}
    """
    @spec pattern_text(Match.t() | [Match.t()]) ::
            {:ok, String.t()} | {:error, error() | {:unsupported, :cidr} | :empty}
    def pattern_text(matches) do
      with {:ok, pattern} <- pattern(matches), do: {:ok, Stix.Pattern.encode(pattern)}
    end

    @doc """
    Builds the vulnerability of a CVE, named by its identifier.

        iex> [match] = Defang.extract("Heartbleed, cve-2014-0160")
        iex> {:ok, vulnerability} = Defang.Stix.vulnerability(match)
        iex> {vulnerability.id, vulnerability.name}
        {"vulnerability--200dadae-1349-5a84-bfb0-af99f45f9be6", "CVE-2014-0160"}

    STIX gives vulnerabilities random identifiers. This one is the same for the same
    CVE, whatever text it comes from: the UUIDv5 of the CVE identifier in the
    namespace `57b7c98a-3764-5dc5-8abf-aab4706bfb97`. That is defang's convention,
    not STIX's. `created` and `modified` are when it is built.
    """
    @spec vulnerability(Match.t()) :: {:ok, Vulnerability.t()} | {:error, error()}
    def vulnerability(%Match{type: :cve, value: id} = match) do
      with {:ok, reference} <- external_reference(match) do
        Vulnerability.new(
          id: "vulnerability--" <> uuid5(id),
          name: id,
          external_references: [reference]
        )
      end
    end

    def vulnerability(%Match{type: type}), do: {:error, {:unsupported, type}}

    @doc """
    Builds the external reference of a CVE or a MITRE ATT&CK identifier, for the
    caller to add to an object.

        iex> [match] = Defang.extract("MITRE ATT&CK T1059.001")
        iex> {:ok, reference} = Defang.Stix.external_reference(match)
        iex> {reference.source_name, reference.external_id}
        {"mitre-attack", "T1059.001"}
    """
    @spec external_reference(Match.t()) :: {:ok, ExternalReference.t()} | {:error, error()}
    def external_reference(%Match{type: type, value: value}) when is_map_key(@sources, type),
      do: ExternalReference.new(source_name: @sources[type], external_id: value)

    def external_reference(%Match{type: type}), do: {:error, {:unsupported, type}}

    # RFC 9562: version 5 from SHA-1.
    defp uuid5(name) do
      <<a::48, _::4, b::12, _::2, c::62, _::binary>> = :crypto.hash(:sha, @namespace <> name)
      <<p1::32, p2::16, p3::16, p4::16, p5::48>> = <<a::48, 5::4, b::12, 2::2, c::62>>

      [<<p1::32>>, <<p2::16>>, <<p3::16>>, <<p4::16>>, <<p5::48>>]
      |> Enum.map_join("-", &Base.encode16(&1, case: :lower))
    end

    defp comparisons(matches) do
      Enum.reduce_while(matches, {:ok, []}, fn match, {:ok, comparisons} ->
        case comparison(match) do
          {:ok, comparison} -> {:cont, {:ok, [comparison | comparisons]}}
          error -> {:halt, error}
        end
      end)
    end

    defp comparison(%Match{type: type}) when type in [:ipv4_cidr, :ipv6_cidr],
      do: {:error, {:unsupported, :cidr}}

    defp comparison(match) do
      with {:ok, object} <- observable(match), do: {:ok, compare(object)}
    end

    defp compare(%File{hashes: nil, name: name}), do: {:compare, {"file", ["name"]}, :eq, name}

    defp compare(%File{hashes: hashes}) do
      [{name, value}] = Map.to_list(hashes)
      {:compare, {"file", ["hashes", name]}, :eq, value}
    end

    defp compare(object), do: {:compare, {object.type, ["value"]}, :eq, object.value}
  end
end
