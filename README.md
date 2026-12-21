# Defang

Finds indicators of compromise (IOCs) in any text, defanged or not: phishing emails, alerts,
vendor reports, chat logs. It also refangs and defangs text.

Version 0.4 finds IPv4 and IPv6 addresses and networks, domains, URLs, email addresses, MD5,
SHA-1, SHA-256 and SHA-512 hashes, CVEs, MITRE ATT&CK identifiers, autonomous systems, MAC
addresses, and Bitcoin and Monero addresses. It can turn them into STIX 2.1 objects and patterns.

Requires Elixir 1.20 or later. It has no runtime dependencies: the STIX mapping needs
[stix](https://hex.pm/packages/stix), which is optional. The checksum of Bitcoin addresses needs
OTP's `:crypto` application, which OTP built without OpenSSL lacks.

## Installation

Add `defang` to the dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:defang, "~> 0.4.0"}
  ]
end
```

## Usage

```elixir
text = "Beacons to hxxps://evil[.]com/gate, then runs setup.sh"

Defang.extract(text)
#=> [
#=>   %Defang.Match{
#=>     type: :url,
#=>     value: "https://evil.com/gate",
#=>     raw: "hxxps://evil[.]com/gate",
#=>     start: 11,
#=>     length: 23,
#=>     defanged: true,
#=>     confidence: :high,
#=>     tags: []
#=>   },
#=>   %Defang.Match{type: :domain, value: "setup.sh", tags: [:ambiguous], ...}
#=> ]

Defang.extract(text, types: [:domain])  # evil.com and setup.sh
Defang.extract(text, nested: true)      # the URL, the domain inside it, and setup.sh

Defang.refang("evil[.]com")             #=> "evil.com"
Defang.defang("http://evil.com")        #=> "hxxp://evil[.]com"
Defang.defang(:domain, "evil.zz")       #=> "evil[.]zz", for one stored value
```

`extract/2` returns every occurrence, in order. `Defang.unique/1` keeps the first of each type
and value.

`start` and `length` are bytes of the original text. `Defang.Match.char_range/2` converts them
to UTF-16 code units, for JavaScript.

## STIX

`Defang.Stix` turns matches into STIX 2.1 cyber-observables and patterns. It needs stix, which
defang does not install: add it next to defang.

```elixir
{:stix, "~> 0.3"}
```

`Defang.Stix` is compiled with defang, so a project that adds stix later has to compile defang
again: `mix deps.compile defang --force`.

```elixir
matches = Defang.extract("Beacons to 198.51.100[.]3 and evil[.]com")

{objects, refused} = Defang.Stix.observables(matches)
#=> {[%Stix.V21.IPv4Addr{value: "198.51.100.3", ...}, %Stix.V21.DomainName{value: "evil.com", ...}], []}

Defang.Stix.pattern_text(matches)
#=> {:ok, "[ipv4-addr:value = '198.51.100.3'] OR [domain-name:value = 'evil.com']"}
```

| `type` | STIX object | Pattern path |
|---|---|---|
| `:ipv4`, `:ipv4_cidr` | `ipv4-addr` | `ipv4-addr:value` |
| `:ipv6`, `:ipv6_cidr` | `ipv6-addr` | `ipv6-addr:value` |
| `:domain` | `domain-name` | `domain-name:value` |
| `:url` | `url` | `url:value` |
| `:email` | `email-addr` | `email-addr:value` |
| `:md5`, `:sha1`, `:sha256`, `:sha512` | `file`, with one hash | `file:hashes.MD5`, `file:hashes.'SHA-1'` and so on |
| `:cve` | `vulnerability`, with `Defang.Stix.vulnerability/1` | none |
| `:cve`, `:mitre_attack` | an external reference, with `Defang.Stix.external_reference/1` | none |

stix has no objects yet for autonomous systems and MAC addresses, and STIX has none for Bitcoin and
Monero addresses. For these types, and for CVEs and ATT&CK identifiers, which are not observables,
`observable/1` and `pattern/1` return `{:error, {:unsupported, type}}`. `vulnerability/1` and
`external_reference/1` return the same error for any type they don't build.

- Objects are built from the refanged `value`, so a defanged indicator gets the same identifier as
  the live one. Identifiers are computed from the value, as STIX section 2.9 says.
- Each hash is a file of its own: a text rarely shows that two hashes are of the same file. Tags,
  confidence and relationships between objects are not mapped.
- stix refuses some values that defang finds, such as URLs with `[` or a `%` that does not start an
  escape. They are returned as errors, and values are never changed to pass.
- A pattern has one observation for each value, joined by `OR`. Networks are refused: `=` matches
  only an object whose value is that network, so they wait for `ISSUBSET` in stix 0.7.
- Indicators are not built: they need a producer, a start date and a policy for what is worth
  indicating.
- A vulnerability has the same identifier for the same CVE, from any text: the UUIDv5 of the CVE
  in the namespace `57b7c98a-3764-5dc5-8abf-aab4706bfb97`. STIX gives vulnerabilities random
  identifiers, so this is defang's convention. An ATT&CK identifier becomes only an external
  reference: an attack pattern needs a name, and the text has only the identifier.

## Defanged forms

| For | Forms |
|---|---|
| `.` | `[.]` `(.)` `{.}` `[dot]` `(dot)` `{dot}` `\.` `[.com` `.]com` |
| `@` | `[@]` `(@)` `{@}` `[at]` `(at)` `{at}` |
| `http`, `ftp` | `hxxp` `hxtp` `htxp` `fxp` |
| `://` | `[:]` `[/]` `[//]` `[://]` |

They can be in upper case. The forms in closed brackets for `.` and `@` can have spaces inside
and around them. Full-width dots and zero-width characters inside indicators are also handled.

`defang/1` escapes every dot and at sign of an indicator, also in the path of a URL, and changes
every `http`, `https` and `ftp` scheme, also in URLs that `extract/2` does not return.

`defang/2` takes one value and its type, such as a value that `extract/2` returned and that was
stored, and defangs it without checking it: `evil.zz` and `evil.local` too. IPv6 addresses get
every colon in brackets, `2001[:]db8[:][:]1`, which `refang/1` restores. Types that are not network
addresses come back as they are.

`refang/1` also changes prose: `Meet (at) noon` becomes `Meet@noon`. Use it on indicators, not to
show somebody's text.

In raw JSON, the escape sequences `\n`, `\r`, `\t` and `\u` with four digits, such as `\u201c`,
separate words. Only `\/`, `\u0026` and `\u003d` are decoded, to `/`, `&` and `=`, so URLs are whole.
The cost is that `CORP\nick.com` is read as `ick.com`.

## Rules against false positives

Nothing is dropped for being private, reserved or ambiguous. Such matches are tagged, and the
caller decides.

- **Boundaries.** An indicator next to a letter, digit or underscore, in any script, is not one.
  Punctuation and unbalanced brackets after a URL are not part of it.
- **Overlaps.** Only the longest match is returned, unless `nested: true`.
- **Domains** need a top-level domain from the IANA list, so `invoice.pdf` is not one. If the TLD
  is also a common file extension, as in `setup.sh`, the domain is tagged `:ambiguous`, unless it
  was defanged or is the host of a URL. These TLDs are `cab`, `inc`, `md`, `mov`, `pm`, `ps`,
  `pub`, `py`, `rs`, `sh`, `so` and `zip`.
- **What follows a domain does not hide it.** If dotted words are not a domain as a whole, the longest
  valid start is, with `:low` confidence: `evil.com` in `evil.com.Then`, also in email addresses and
  URLs. Code and internal names look the same, so this needs three things:
  - What is cut has none of the labels `local`, `localdomain`, `lan`, `internal`, `intranet`, `corp`,
    `home` and `arpa`, as in `printer.company.local`.
  - Each label that is kept is in lower case or in upper case, unlike `System.Net.WebClient`. The
    first label can also start with a capital, as at the start of a sentence, if the others are in
    lower case: `Evil.com.Then` gives `evil.com`. Names in any other mix of cases, such as
    `EviL.com.x`, are not cut, on purpose: that is how names in code look.
  - The first label is not one that package names start with: `com`, `org`, `net`, `edu`, `gov`, `io`,
    `java`, `javax` and `android`, as in `org.apache.commons.io.FileUtils`.
- **Onion services** need a name of 56 characters, or 16 in the old version.
- **URLs** need a host that is a valid domain or IP address. As in browsers, it is what follows the
  last `@`: the host of `http://a@google.com@evil.com` is `evil.com`.
  If the host is an IP address, the URL has its tags, such as `:private`.
- **IPv4.** Four numbers right after `version` or `ver` are a version, and so is `v1.2.3.4`. In
  any other place they are an address. Numbers with leading zeros are not, because software
  disagrees on whether they are octal. Before a dot and a letter, as in `1.2.3.4.Then`, the
  confidence is `:low`: it can also be a version, as in `lib-1.2.3.4.jar`, or part of a host name,
  as in `4.3.2.1.in-addr.arpa`, where it is only returned with `nested: true` or `types: [:ipv4]`.
- **IPv6** addresses need a digit, because `a::b` is usually code. Eight pairs of digits are a
  hardware address or a fingerprint.
- **Hashes** are whole runs of hexadecimal digits. Their confidence is `:low` unless the nearest
  label in the 64 bytes before them, on the same line, names the algorithm or says `hash`,
  `checksum` or `digest`, also in the plural. Labels start a word, as in `file_md5` and `fileHash`, so `rehash`,
  `hashtag` and `cmd5` are not labels.
- **CVEs** have a year from 1999 and at least four digits, in either case: `cve-2014-0160` gives
  `CVE-2014-0160`.
- **MITRE ATT&CK** identifiers are techniques (`T1059`, `T1059.001`), tactics (`TA0001`), groups
  (`G0007`), software (`S0154`) and mitigations (`M1036`), in upper case. Groups, software and
  mitigations look like product and model numbers, so their confidence is `:low` unless `MITRE` or
  `ATT&CK` is in the 128 bytes before them, on the same line.
- **Autonomous systems** are `AS` or `ASN` and a number of 32 bits: `AS13335`, `ASN 13335` and
  `ASN:13335` give `AS13335`. Numbers for documentation, private use and reserved ones are tagged.
  Below 1000 their confidence is `:low`: `AS2` is also a protocol and `AS400` a computer, and
  `ASN1`, as in ASN.1, is read as `AS1`.
- **MAC addresses** are six pairs of hexadecimal digits separated by colons or by hyphens, or three
  groups of four separated by dots. A longer run of pairs, such as a fingerprint, is not one. The
  dotted form with digits only, such as `2023.1105.1200`, has confidence `:low`.
- **Bitcoin and Monero addresses** of the main network are found only with a valid checksum.

## Limitations

- Domains with non-ASCII letters are not found. Their `xn--` form is.
- Hosts outside the public DNS, such as `.local` and `localhost`, are not found.
- A URL inside another valid one is not returned on its own, not even with `nested: true`. Its domain is.
- URLs whose host is a number, such as `http://3232235777/`, or has percent-encoding are not found.
- HTML entities and percent-encoding are not decoded.
- `fe80::1a.zip` is read as the address `fe80::1a`, and `defang/1` leaves `1a.zip` as it is.
- Bitcoin and Monero addresses of test networks are not found.
- `defang/1` changes only URLs, domains, email addresses and IP addresses.

## Performance

| 1 MB of | `extract/1` | `defang/1` |
|---|---|---|
| prose, without indicators | 0.19 s | 0.14 s |
| mixed text, with 16,434 indicators | 0.33 s | 0.46 s |
| `a.b `, repeated: 250,000 invalid domains | 0.44 s | 0.39 s |
| `hxxp://a.sh `, repeated: 83,333 URLs | 0.89 s | 1.22 s |

`Defang.Stix.observables/1` takes 7 ms for the 16,434 indicators of the mixed text: each type and
value is built once.

These are medians on an Apple M2 with Elixir 1.20.5 and OTP 29, and vary by machine. Run
`mix run bench/extract.exs` to measure them. Time grows in proportion to the size of the text, also
for text made to be slow. `defang/1` reads the text twice if it has anything defanged.

Densely packed URLs are the worst case. They take about 2.7 times as long as mixed text in
`extract/1`, and 1 MB of them also takes 190 MB of memory. Strings made to look like Monero
addresses, which each need a Keccak-256 hash, take about as long as mixed text. For untrusted input, limit the size and run
the extraction with a timeout.

## Roadmap

Extraction stays pure and without dependencies, and STIX stays optional. Behaviour changes are
listed first in the changelog.

- **0.9**: release candidate. The API is frozen, including what `confidence: :low` means, and
  fuzzing runs nightly in CI against a corpus of real pastes.
- **1.0**: stable, with stix 1.0.

After 1.0, new types and features come when a user needs them. Candidates are file names, paths,
registry keys and user agents, internationalised domains, allow and deny lists, streaming
extraction, and STIX patterns for networks once stix supports `ISSUBSET`.

## Development

[devenv](https://devenv.sh) provides Elixir and Erlang. `devenv shell` enters the environment (or
use direnv), `mix deps.get` fetches dependencies, and `devenv test` runs every check, as CI does.
Each check is also a command: `check-format`, `check-credo`, `check-dialyzer`, `check-tests` and
`check-docs`.

`mix defang.update_tlds` refreshes the list of top-level domains.

## License

Copyright 2026 Nicholas Wieland. Licensed under the Apache License 2.0; see
[LICENSE](LICENSE).
