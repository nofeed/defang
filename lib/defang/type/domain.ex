defmodule Defang.Type.Domain do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.TLD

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

  # Not after a percent sign: "%2Fevil.com" is not 2Fevil.com. The same goes for
  # IP addresses.
  @impl true
  def candidates(text) do
    ~r/(?<![A-Za-z0-9_%])(?<![A-Za-z0-9_]-)#{source()}/
    |> Regex.scan(text, return: :index)
    |> List.flatten()
  end

  @impl true
  def parse(candidate, _before) do
    domain = String.downcase(candidate, :ascii)
    [tld, name | subdomains] = domain |> :binary.split(".", [:global]) |> Enum.reverse()

    if byte_size(domain) <= 253 and registrable?(name, tld) and
         Enum.all?([name | subdomains], &(byte_size(&1) <= 63)),
       do: {:domain, domain, tags: tags(tld)},
       else: :error
  end

  # Not in the IANA list, because it is not in the DNS. The name encodes the key of the
  # service in base 32: 56 characters, or 16 in the old version.
  defp registrable?(name, "onion"), do: byte_size(name) in [16, 56] and base32?(name)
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
