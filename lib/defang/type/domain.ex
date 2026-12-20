defmodule Defang.Type.Domain do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.{TLD, Type}

  import Defang.Chars, only: [is_alnum: 1]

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
    labels =
      candidate |> :binary.split(".", [:global]) |> Enum.take_while(&(byte_size(&1) <= 63))

    size = Enum.reduce(labels, -1, &(byte_size(&1) + 1 + &2))
    longest(Enum.reverse(labels), size, candidate)
  end

  defp longest([last, name | labels], size, candidate) do
    tld = String.downcase(last, :ascii)

    if size <= 253 and registrable?(name, tld) do
      domain = candidate |> binary_part(0, size) |> String.downcase(:ascii)
      {:domain, domain, size, tags: tags(tld)}
    else
      longest([name | labels], size - byte_size(last) - 1, candidate)
    end
  end

  defp longest(_labels, _size, _candidate), do: :error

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
