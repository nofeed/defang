defmodule Defang.Match do
  @moduledoc """
  An indicator found in a text.

    * `type` - what it is.
    * `value` - refanged and normalised: hosts, hashes, IPv6 addresses, MAC
      addresses and segwit Bitcoin addresses are in lower case, and IPv6 addresses
      are compressed. Networks have every bit after the prefix set to zero, and
      IPv4-mapped IPv6 addresses, such as `::ffff:1.2.3.4`, are IPv4 addresses. CVEs
      are in upper case, autonomous systems are written `AS13335`, and MAC addresses
      `00:15:5d:01:ca:05`. Registry keys have the full name of their hive,
      `HKEY_LOCAL_MACHINE`, and the doubled backslashes of escaped JSON in paths and
      registry keys are halved. Email addresses are in lower case, the local part too, as
      mail providers ignore its case. URL paths, base 58 addresses, file names, paths and
      user agents keep their case, which can matter. Windows paths and registry keys keep
      the format, private use and unassigned characters in them, such as U+202E, which turns
      the text around. Such a value can look like another one, so escape these characters
      before showing it.
    * `raw` - the exact text it was found as.
    * `start`, `length` - the position of `raw`, in bytes:
      `binary_part(text, match.start, match.length) == match.raw`. See
      `char_range/2` for highlighting in a browser.
    * `defanged` - whether `raw` was defanged. Full-width dots and zero-width
      characters are cleaned up in `value`, but do not count as defanging.
    * `confidence` - `:low` for hashes without a label that names the algorithm
      or says "hash", for indicators cut from a longer dotted name, such as
      `evil.com` in `evil.com.Then` and `1.2.3.4` in `1.2.3.4.Then`, and for
      ATT&CK groups, software and mitigations without MITRE or ATT&CK before them
      on the same line, for autonomous systems below 1000, such as `AS2`, for MAC
      addresses written with dots and digits only, for Unix paths outside the usual
      top directories, for user agents without a comment, such as `curl/7.68.0`,
      for domains and email addresses right after a letter of Chinese, Japanese or Korean,
      such as `攻evil.com`, which can be a domain of its own,
      and for file names of JavaScript libraries (`Node.js`) and calls in code
      (`console.log(`). Otherwise `:high`.
    * `tags` - see `t:tag/0`.
  """

  @type type ::
          :ipv4
          | :ipv4_cidr
          | :ipv6
          | :ipv6_cidr
          | :domain
          | :url
          | :email
          | :md5
          | :sha1
          | :sha256
          | :sha512
          | :cve
          | :mitre_attack
          | :asn
          | :mac
          | :bitcoin
          | :monero
          | :file_name
          | :windows_path
          | :unix_path
          | :registry_key
          | :user_agent

  @typedoc """
  IP addresses and networks have at most one of `:private`, `:loopback`,
  `:link_local`, `:documentation`, `:multicast` and `:reserved`. A network has
  one only if all of it is inside that block, so `10.1.0.0/16` is `:private`. A network
  that holds part of a block, without being inside it, has the tag of the block with
  `overlaps_` before it: `10.0.0.0/7` is `:overlaps_private`, and `0.0.0.0/0` has every
  `overlaps_` tag. A URL is tagged by the IP address that is its host. NAT64
  (`64:ff9b::/96`) addresses have the tags of the IPv4 address inside them, and NAT64
  networks are `:reserved`. IPv4-mapped addresses (`::ffff:0:0/96`) are IPv4.

  `:host_bits` is for networks written with bits set after the prefix, as in
  `10.1.2.3/8`, whose value is `10.0.0.0/8`. Such a text can also be an address with
  its netmask.

  Autonomous systems have at most one of `:documentation`, `:private` and
  `:reserved`, by RFC 5398, RFC 6996 and RFC 7300.

  `:reserved` covers the other special blocks, such as carrier-grade NAT
  (`100.64.0.0/10`), benchmarks (`198.18.0.0/15`, `2001:2::/48`), 6to4 relays
  (`192.88.99.0/24`), IPv4-compatible addresses (`::/96`) and all of IPv6 outside
  `2000::/3`, which is not global unicast.

  `:ambiguous` is for domains that may be file names, such as `setup.sh`.

  `:unknown_tld` is for a domain under a top-level domain that is not in the list, and for
  a URL or an email address with one: `dc01.internal`, `http://evil.zz/a`. `Defang.normalise/2`
  and `Defang.normalise/1` check a domain by its form. `Defang.extract/2` finds one only as the
  host of a URL, defanged, or in a list.

  `:ambiguous`, `:unknown_tld` and `:host_bits` describe the value and how it was
  written. They are hints, not special ranges.
  """
  @type tag ::
          :private
          | :loopback
          | :link_local
          | :documentation
          | :multicast
          | :reserved
          | :overlaps_private
          | :overlaps_loopback
          | :overlaps_link_local
          | :overlaps_documentation
          | :overlaps_multicast
          | :overlaps_reserved
          | :host_bits
          | :ambiguous
          | :unknown_tld

  @type confidence :: :high | :low

  @type t :: %__MODULE__{
          type: type(),
          value: String.t(),
          raw: binary(),
          start: non_neg_integer(),
          length: pos_integer(),
          defanged: boolean(),
          confidence: confidence(),
          tags: [tag()]
        }

  @enforce_keys [:type, :value, :raw, :start, :length, :defanged]
  defstruct [:type, :value, :raw, :start, :length, :defanged, confidence: :high, tags: []]

  @doc """
  Converts the position of a match to UTF-16 code units, the unit of JavaScript
  strings. `text` is the text the match was found in.

      iex> text = "🚨 evil[.]com"
      iex> [match] = Defang.extract(text)
      iex> {match.start, match.length}
      {5, 10}
      iex> Defang.Match.char_range(match, text)
      {3, 10}

  In JavaScript, that is `text.slice(start, start + length)`. A byte that is not
  valid UTF-8 counts as one unit.
  """
  @spec char_range(t(), binary()) :: {start :: non_neg_integer(), length :: pos_integer()}
  def char_range(%__MODULE__{start: start, raw: raw}, text),
    do: {utf16_size(binary_part(text, 0, start), 0), utf16_size(raw, 0)}

  defp utf16_size(<<char::utf8, rest::binary>>, size) when char > 0xFFFF,
    do: utf16_size(rest, size + 2)

  defp utf16_size(<<_::utf8, rest::binary>>, size), do: utf16_size(rest, size + 1)
  defp utf16_size(<<_, rest::binary>>, size), do: utf16_size(rest, size + 1)
  defp utf16_size(<<>>, size), do: size
end
