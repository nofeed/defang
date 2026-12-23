defmodule Defang.Type.Domain do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.{TLD, Type}

  import Defang.Chars, only: [is_alnum: 1]

  # Top labels of private networks, which are not in the public DNS. `arpa` is, but for
  # reverse lookups.
  @private_suffixes ~w(local localdomain lan internal intranet corp home arpa)

  # The longest label, and the longest name.
  @max_label 63
  @max_name 253

  # What the names of packages start with: org.apache.commons.io
  @package_roots ~w(com org net edu gov io java javax android)

  @impl true
  def types, do: [:domain]

  @doc """
  The regular expression of dotted labels, which also matches IPv4 addresses.

  A name has at most 127 labels. Without a bound, megabytes of them would exceed
  the limits of the regular expression engine.
  """
  @spec source() :: String.t()
  def source do
    label = "[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?+"
    "#{label}(?:\\.#{label}){1,126}+"
  end

  @impl true
  def matches(text) do
    ~r/(?<![A-Za-z0-9_])(?<![A-Za-z0-9_]-)#{source()}/
    |> Regex.scan(text, return: :index)
    |> List.flatten()
    |> Type.parse_all(text, &parse/2)
  end

  # The longest domain that the candidate starts with: evil.com in "evil.com.Then".
  # No prefix with a label that is too long is valid, so the rest is cut first, and
  # each step after that looks at two labels.
  @spec parse(binary(), binary()) :: Type.parsed() | :error
  def parse(candidate, _before) do
    labels = :binary.split(candidate, ".", [:global])
    short = Enum.take_while(labels, &(byte_size(&1) <= @max_label))
    size = Enum.reduce(short, -1, &(byte_size(&1) + 1 + &2))

    with {count, size, tld} <- longest(Enum.reverse(short), length(short), size),
         whole? = size == byte_size(candidate),
         true <- whole? or shortenable?(Enum.split(labels, count)) do
      domain = candidate |> binary_part(0, size) |> String.downcase(:ascii)
      {:domain, domain, size, tags: tags(tld), confidence: if(whole?, do: :high, else: :low)}
    else
      _ -> :error
    end
  end

  @doc """
  Parses a whole name by its form only, under any top-level domain of letters or punycode,
  as feeds give names of private networks and of new TLDs. A TLD that is not in the list is
  tagged `:unknown_tld`. A final dot, of the root, is left out.
  """
  @spec parse_value(binary()) :: Type.parsed() | :error
  def parse_value(value) do
    name = String.replace_suffix(value, ".", "")
    labels = :binary.split(name, ".", [:global])
    tld = labels |> List.last() |> String.downcase(:ascii)

    if Regex.match?(~r/\A#{source()}\z/, name) and byte_size(name) <= @max_name and
         Enum.all?(labels, &(byte_size(&1) <= @max_label)) and TLD.form?(tld),
       do:
         {:domain, String.downcase(name, :ascii), byte_size(value),
          tags: if(TLD.valid?(tld) or tld == "onion", do: [], else: [:unknown_tld])},
       else: :error
  end

  # The number of labels, the size and the TLD. The labels are in reverse.
  defp longest([last, name | labels], count, size) do
    tld = String.downcase(last, :ascii)

    if size <= @max_name and registrable?(name, tld),
      do: {count, size, tld},
      else: longest([name | labels], count - 1, size - byte_size(last) - 1)
  end

  defp longest(_labels, _count, _size), do: :error

  # Dotted names in code and of internal hosts also start with what could be a domain:
  # System.Net.WebClient, com.android.vending, printer.company.local.
  defp shortenable?({[first | _] = kept, removed}) do
    String.downcase(first, :ascii) not in @package_roots and
      (Enum.all?(kept, &single_case?/1) or sentence_start?(kept)) and
      not Enum.any?(removed, &(String.downcase(&1, :ascii) in @private_suffixes))
  end

  defp single_case?(label),
    do: label in [String.downcase(label, :ascii), String.upcase(label, :ascii)]

  # Evil.com.Then: only the first label has a capital, its first letter.
  defp sentence_start?([<<char, rest::binary>> | labels]) when char in ?A..?Z,
    do: Enum.all?([rest | labels], &(&1 == String.downcase(&1, :ascii)))

  defp sentence_start?(_kept), do: false

  # Not in the IANA list, because it is not in the DNS. The name encodes the key of the
  # service in base 32: 56 characters, or 16 in the old version.
  defp registrable?(name, "onion"),
    do: byte_size(name) in [16, 56] and name |> String.downcase(:ascii) |> base32?()

  defp registrable?(name, tld), do: TLD.valid?(tld) and no_underscore?(name)

  defp base32?(<<char, rest::binary>>) when char in ?a..?z or char in ?2..?7, do: base32?(rest)
  defp base32?(rest), do: rest == ""

  # Underscores are only valid in subdomains, such as _dmarc.example.com.
  defp no_underscore?(<<char, rest::binary>>) when is_alnum(char) or char == ?-,
    do: no_underscore?(rest)

  defp no_underscore?(rest), do: rest == ""

  # `Defang` removes the tag when the context shows that it is a domain.
  defp tags(tld), do: if(TLD.file_extension?(tld), do: [:ambiguous], else: [])
end
