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

    Objects are built from the refanged `value`, never `raw`, so a defanged
    indicator gets the same identifier as the live one. Their identifiers are
    computed from that value (STIX section 2.9), and `defanged` is not set,
    since the value is live. Each hash is a file of its own: a text rarely shows
    that two hashes are of the same file. Tags, confidence and relationships
    between objects are not mapped.
    """

    alias Defang.Match
    alias Stix.V21.{DomainName, EmailAddr, File, IPv4Addr, IPv6Addr, URL}

    @type observable ::
            IPv4Addr.t() | IPv6Addr.t() | DomainName.t() | URL.t() | EmailAddr.t() | File.t()

    @hashes %{md5: "MD5", sha1: "SHA-1", sha256: "SHA-256", sha512: "SHA-512"}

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
    @spec observable(Match.t()) :: {:ok, observable()} | {:error, Stix.Error.t()}
    def observable(%Match{type: type, value: value}) when is_map_key(@hashes, type),
      do: File.new(hashes: %{@hashes[type] => value})

    def observable(%Match{type: type, value: value}), do: @modules[type].new(value: value)

    @doc """
    Builds the STIX objects of several matches, and lists those stix refuses.

    Matches with the same object give it once, in the place of the first.

        iex> text = "C2 at evil[.]com, 198.51.100.3 and evil.com, sha256 #{String.duplicate("a", 64)}"
        iex> {objects, []} = text |> Defang.extract() |> Defang.Stix.observables()
        iex> Enum.map(objects, & &1.type)
        ["domain-name", "ipv4-addr", "file"]
    """
    @spec observables([Match.t()]) :: {[observable()], [{Match.t(), Stix.Error.t()}]}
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
            {:ok, Stix.Pattern.t()} | {:error, Stix.Error.t() | {:unsupported, :cidr} | :empty}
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
            {:ok, String.t()} | {:error, Stix.Error.t() | {:unsupported, :cidr} | :empty}
    def pattern_text(matches) do
      with {:ok, pattern} <- pattern(matches), do: {:ok, Stix.Pattern.encode(pattern)}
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

    defp compare(%File{hashes: hashes}) do
      [{name, value}] = Map.to_list(hashes)
      {:compare, {"file", ["hashes", name]}, :eq, value}
    end

    defp compare(object), do: {:compare, {object.type, ["value"]}, :eq, object.value}
  end
end
