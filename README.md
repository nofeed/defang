# Defang

Finds indicators of compromise (IOCs) in any text, defanged or not: phishing emails, alerts,
vendor reports, chat logs. It also refangs and defangs text.

Version 0.1 finds IPv4 and IPv6 addresses and networks, domains, URLs, email addresses, and
MD5, SHA-1, SHA-256 and SHA-512 hashes.

Requires Elixir 1.20 or later. It has no runtime dependencies.

## Installation

Add `defang` to the dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:defang, "~> 0.1.0"}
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
```

`extract/2` returns every occurrence, in order. `Defang.unique/1` keeps the first of each type
and value.

`start` and `length` are bytes of the original text. `Defang.Match.char_range/2` converts them
to UTF-16 code units, for JavaScript.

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
- **Onion services** need a name of 56 characters, or 16 in the old version.
- **URLs** need a host that is a valid domain or IP address. As in browsers, it is what follows the
  last `@`: the host of `http://a@google.com@evil.com` is `evil.com`.
  If the host is an IP address, the URL has its tags, such as `:private`.
- **IPv4.** Four numbers right after `version` or `ver` are a version, and so is `v1.2.3.4`. In
  any other place they are an address. Numbers with leading zeros are not, because software
  disagrees on whether they are octal.
- **IPv6** addresses need a digit, because `a::b` is usually code. Eight pairs of digits are a
  hardware address or a fingerprint.
- **Hashes** are whole runs of hexadecimal digits. Their confidence is `:low` unless the nearest
  label in the 64 bytes before them, on the same line, names the algorithm or says `hash`,
  `checksum` or `digest`.

## Limitations

- Domains with non-ASCII letters are not found. Their `xn--` form is.
- Hosts outside the public DNS, such as `.local` and `localhost`, are not found.
- A URL inside another valid one is not returned on its own, not even with `nested: true`. Its domain is.
- URLs whose host is a number, such as `http://3232235777/`, or has percent-encoding are not found.
- HTML entities and percent-encoding are not decoded.

## Performance

1 MB of mixed text with 15,936 indicators takes 0.35 seconds, and 1 MB of prose without any
0.21 seconds (Apple M2, Elixir 1.20.5, OTP 29). Run `mix run bench/extract.exs` to measure it.
Time grows in proportion to the size of the text, also for text made to be slow.

## Roadmap

- **0.2**: CVE identifiers; optional mapping to STIX objects; autonomous systems, MAC addresses,
  Bitcoin and Monero addresses, MITRE ATT&CK techniques, file names and paths, registry keys and
  user agents; internationalised domains; allow and deny lists supplied by the caller.
- **0.3**: streaming extraction for very large inputs.

## Development

[devenv](https://devenv.sh) provides Elixir and Erlang. `devenv shell` enters the environment (or
use direnv), `mix deps.get` fetches dependencies, and `devenv test` runs every check, as CI does.
Each check is also a command: `check-format`, `check-credo`, `check-dialyzer`, `check-tests` and
`check-docs`.

`mix defang.update_tlds` refreshes the list of top-level domains.

## License

Copyright 2026 Nicholas Wieland. Licensed under the Apache License 2.0; see
[LICENSE](LICENSE).
