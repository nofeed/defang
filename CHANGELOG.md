# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0] - 2026-12-29

### Changed

- Letters of Chinese, Japanese and Korean (Han, Hiragana, Katakana and Hangul) no longer hide the
  value next to them. `evil.comを`, `1.2.3.4を` and a hash or CVE before such a letter are found,
  unless the name goes on after them with a dot and another label, as in `evil.com公司.cn`. So are
  values right after such a letter: a domain or an email address there, as in `攻evil.com`, has `:low`
  confidence. `defang/1` escapes all of these, also `evil.com` in `evil.com公司.cn`. Paths of URLs keep
  these letters, as before, and letters of other scripts still hide a value.
- A Unix path that such a letter cuts, as in `/etc/a文件` and `/etc/a/文件`, has `:low` confidence.
- `normalise/1` and `normalise/2` accept format, private use and unassigned characters, such as
  U+200E and U+202E, inside Windows paths and registry keys, where `extract/2` finds them. The value
  keeps them, so it can look like another one: escape these characters before showing it.
- `extract/2` ends a path or registry key before the control characters U+0080 to U+009F, as before
  the others, and leaves out format characters at its end.
- `read_list/2`, `normalise/1`, `normalise/2` and `extract/2` with `lists: true` read a word only as
  the types that can have its characters and its size. In `read_list/2`, words that are no value,
  such as `a.b`, and prose are 3 to 30 times as fast, and file names twice. Results are the same.

## [0.7.2] - 2026-12-29

### Fixed

- `extract/2` took quadratic time on a Windows path, Unix path or registry key that ends in many
  dots, closing brackets or separators: `C:\a` and 40 kB of `).` took over a minute. The time is now
  linear. `normalise/1`, `normalise/2` and `read_list/2` took up to half a second for one such value
  of 4 kB. `defang/1` and `defang/2` were not affected. Results are the same.
- `extract/2` also took quadratic time on many CVEs or registry keys in a text that has the first
  letter of their names only as a capital: 1.9 MB of `HKLM\a ` took 13 s, and now takes 2 s.

### Changed

- `read_list/2`, `normalise/1` and `extract/2` with `lists: true` are up to twice as fast on words
  that are no value, and on file names. Results are the same.

## [0.7.1] - 2026-12-28

### Fixed

- `defang/1` gives the same when called again on every text. It never writes back a scheme that was
  defanged, as in `http://evil.com/ahxxp://x[.]com`, and never adds or removes whitespace: marks
  written with blanks stay as they are, `evil [dot] com`, and so does an at sign before whitespace,
  `http://evil.com/p@ now`, where `refang/1` removed the space.
- `defang/1` defangs a domain, URL or email address that another match hides, such as the domain in
  `2001:db8::1-evil.com`. Colons that were already in brackets keep them.
- `defang/1` and `defang/2` put the colons of an IPv4-mapped address with dots in brackets, as those
  of one in hexadecimal: `::ffff:1.2.3.4` gives `[:][:]ffff[:]1[.]2[.]3[.]4`. `::ffff:1` was left,
  which is an address.
- `extract/2` gives no Windows path that `normalise/2` refuses: `\\server\\share`, with every
  backslash doubled, is not a path, and a path or registry key ends before a control character.
- A URL whose host has the form of a domain but cannot be one, such as `http://red.onion/a.com`, is
  a URL, as for `normalise/2`. Parts of its path were found instead.
- `extract/2` with `lists: true` is about five times faster on names under unknown top-level domains.

### Added

- `read_list/2` reads a list of values that a person typed, and gives the matches and the words that
  are not one.

### Changed

- `normalise/1` is about seven times faster for a domain under an unknown top-level domain, and
  three times for a word that is no value. `extract/2` is faster on texts with many matches.
  Results are the same.

## [0.7.0] - 2026-12-25

### Behaviour changes

- A URL whose host is under a top-level domain that is not in the list is a URL, tagged
  `:unknown_tld`: `http://evil.zz/a.com` and `http://dc01.internal:8080/x`. Parts of its path were
  found instead, such as the domain `a.com`. A host of one label is still not read. A host that
  starts with a known domain is whole if a path, port, query or fragment follows:
  `http://evil.com.zz/a` gave `http://evil.com`, which `http://evil.com.Then` still does.
- A domain is found under any top-level domain if the dot before it is defanged, and is tagged
  `:unknown_tld`: `evil[.]zz` was not found, and `evil[.]com[.]zz` gave `evil.com`. So is an email
  address with that dot defanged, or with its at sign defanged if no known top-level domain is in
  its domain: `bob@evil[.]zz`, `bob[@]evil.zz`. `\.` doesn't count, since paths and regular
  expressions have it, and names of files, such as `run[.]exe`, are not domains.
- `defang/1` defangs these: `http://evil.zz/a` gives `hxxp://evil[.]zz/a`, where its dot was
  left live.
- `h**p://` and `h**ps://` are read as `http://` and `https://`, by `extract/2`, `refang/1` and
  `defang/1`.

### Added

- `extract/2` has the option `lists: true`, which reads a line where every word is one whole
  value of the requested types as a list of them, so that `evil.zz, 8.8.8.8` gives both.

### Changed

- `normalise/1` is about seven times faster for a domain under an unknown top-level domain, and
  `extract/2` is faster on short texts: regular expressions are compiled with the library, and each
  type is tried once. Results are the same.

## [0.6.3] - 2026-12-23

### Added

- `Defang.normalise_endpoint/1` reads an address with a port, as feeds give them:
  `1.2.3.4:80` and `[2001:db8::1]:443` give `{:ok, type, address, tags, port}`. The address is
  read as `normalise/2` reads it, and the port is 1 to 65,535, without its leading zeros.

### Fixed

- A Windows path or registry key ends before a byte that is not valid UTF-8, and before a
  space other than the plain one, such as U+3000: `extract/2` gave values that were not UTF-8.
- A path or registry key loses a final separator, as in `/etc/x/.`, which gives `/etc/x`, and
  is not found if only its drive, share, variable or hive is left, as in `C:\)`. `normalise/2`
  now gives back every value that `extract/2` gives, with its type.
- `defang(:url, value)` puts in brackets the colons of an IPv4-mapped address written in
  hexadecimal, anywhere in the URL, as `defang/1` does: `::ffff:102:304` was left live.

### CI

- The job with stix 0.3.0 runs the whole suite. The requirement stays `~> 0.3`, and both
  ends of it are tested: 0.3.0, and the newest, 0.5.4, now in the lock. `Defang.Stix` gives the
  same results on 0.5.3 and 0.5.4.

## [0.6.2] - 2026-12-23

### Changed

- The lock has stix 0.5.3, the newest, instead of 0.4.0, so the CI job that runs every check,
  Dialyzer and the docs included, runs on it. `Defang.Stix` gives the same observables,
  patterns, vulnerabilities, references and `Stix.Error` reasons on 0.4.0 and 0.5.3. The
  requirement stays `~> 0.3`: CI also tests stix 0.3.0, the oldest it allows, and the newest
  it allows.

### Fixed

- `Defang.normalise/2` and `normalise/1` take leading zeros in the prefix length of an IPv4
  network, as they do for IPv6, and leave them out: `10.0.0.0/08` gives `10.0.0.0/8`, and
  `1.2.3.4/032` gives `1.2.3.4/32`. The prefix has at most three digits and is within 0–32.
  Leading zeros in the address are still invalid. `extract/2` doesn't change.

## [0.6.1] - 2026-12-23

### Fixed

- `Defang.normalise/2` and `normalise/1` read values as feeds give them:
  - the host of a URL and the domain of an email address are read by form, as domains are:
    `http://dc01.internal/a` and `bob@evil.zz` are valid, tagged `:unknown_tld`;
  - a domain, the host of a URL and the domain of an email address can end with the dot of
    the root: `a-b.org.` gives `a-b.org`, and `http://evil.com./a` gives `http://evil.com/a`;
  - a URL keeps every character after its host and port but spaces: `http://a.com/x|y`,
    `http://a.com/!`, `http://evil.com/a)`, `http://evil.com/a.`. At most 2,048 bytes, as
    before;
  - the local part of an email address can hold every character of an RFC 5322 atom:
    `a=b@evil.com`.

  `extract/2` doesn't change: in a text, those characters still end a URL or an address.
- `Defang.normalise/2` and `normalise/1` refuse a value of more than 4,096 bytes before they read
  it. A 1 MB value of networks took seconds; values from feeds can come from anyone. `within?/2`
  goes through `normalise`, so such a first argument gives `false`, and a second one raises.
- The comment of a user agent holds printable ASCII only, as user agents do. `extract/2` found
  `Mozilla/5.0 (X11;\tLinux)` whole, with a tab that `normalise` refuses; it now finds
  `Mozilla/5.0`. A comment with a line break, another space, a format character or a byte
  outside ASCII ends the user agent the same way.
- `Defang.normalise(:ipv6, "8.8.8.8")` and `normalise(:ipv6_cidr, "8.8.8.0/24")` gave IPv4.
  They are invalid: IPv4 text is not IPv6. Mapped addresses are IPv4, as before.

## [0.6.0] - 2026-12-23

### Behaviour changes

- **Breaking:** email addresses are in lower case, the local part too: `Evil@Example.com` gives
  `evil@example.com`, where 0.5 kept `Evil`. Mail providers ignore the case of the local part,
  so `Evil@` and `evil@` are one value. `raw` keeps the text as written. `Defang.Stix` builds the
  object from the new value, so the identifier of an address with capitals changes.
- A network that holds part of a special block, without being inside it, has the tag of the block
  with `overlaps_` before it: `10.0.0.0/7` is `:overlaps_private`, and `0.0.0.0/0` has every
  `overlaps_` tag. Tags for the blocks a network is inside don't change.
- An IPv6 address or network outside `2000::/3` without another tag is `:reserved`, since none
  of it is global unicast: `1::1` and `a::b` had no tag, and `fe80::/9` is
  `[:reserved, :overlaps_link_local]`. A NAT64 address keeps the tags of the IPv4 address inside
  it, but a NAT64 network is `:reserved`: `64:ff9b::a00:0/104` was `:private`.
- URLs: a port is written without leading zeros (`:080` gives `:80`), port 0 is refused, and a
  URL of more than 2,048 bytes is reported only by its host and the domains in it, not as a URL.

### Added

- `Defang.normalise/2` gives the type, value and tags that `extract/2` gives for a value that is
  all one indicator of a type, or `{:error, :invalid}`. It refangs nothing, refuses control
  characters, line breaks and spaces (except single plain spaces inside user agents, Windows paths,
  registry keys and ASNs), and has no context rules. It checks a domain by its form only: `dc01.internal`
  and `evil.zz` are domains tagged `:unknown_tld`. `extract/2` and `normalise/2` share every
  parser.
- `Defang.normalise/1` finds the type, in the order IPv4, IPv6, IPv4 network, IPv6 network,
  domain, URL, email, hash, then the others. A domain needs a known top-level domain there, and
  keeps `:ambiguous`, except as the last try: `report.pdf` is a file name.
- `Defang.within?/2` tells whether an address or a network lies in a network. An address as the
  network holds itself, a mapped address is its IPv4 address, and a network that is not an
  address or a network raises `ArgumentError`.
- The tags `:overlaps_private`, `:overlaps_loopback`, `:overlaps_link_local`,
  `:overlaps_documentation`, `:overlaps_multicast`, `:overlaps_reserved` and `:unknown_tld`.

## [0.5.1] - 2026-12-22

### Behaviour changes

- `defang/1` brackets every colon of an IPv4-mapped address written in hexadecimal also inside an
  IPv6 network, whose prefix is below 96: `::ffff:102:304/24` gave itself, with the IPv4 address
  `1.2.3.4` live in it, and gives `[:][:]ffff[:]102[:]304/24` now. Other IPv6 networks keep their
  colons.
- `refang/1` refangs `hxxp`, `fxp` and the other schemes only where what follows refangs to `://`:
  `fxp:[:]` gave `ftp::` and gives `fxp::` now, and `hxxp:[:]x` gives `hxxp::x`. So
  `refang(defang("fxp:::ffff:102:304"))` is the text again. Every form that gave `://` still works.
- Calling `defang/1` again changes nothing, also when refanging shows an indicator. Of two
  indicators that overlap, `defang/1` escapes the longer one once refanged, which escaping does not
  change, where it took the longer one as written. `1a::ffff:1.2.3.4@setup.sh` still gives
  `1a::ffff:1[.]2[.]3[.]4@setup[.]sh`, but a second call escaped the `@` of the email address,
  which the escaped dots had made the longer one, and keeps the text now. This costs a refang of
  each indicator: `hxxp://a.sh ` repeated takes 2.5 s against 1.8 s in 0.5.0, and 1 MB of the
  mixed text 0.57 s against 0.53 s.

### Performance

- `defang/1` returns text with nothing to escape and nothing defanged after one pass: 1 MB of
  prose takes 0.14 s against 0.26 s in 0.5.0.

## [0.5.0] - 2026-12-22

### Behaviour changes

- Networks are returned without host bits, so the same network written two ways is one value:
  `10.1.2.3/8` gives `10.0.0.0/8` and `2001:db8::1/32` gives `2001:db8::/32`. A network written
  with host bits is tagged `:host_bits`, since the text can also be an address with its netmask.
  `raw` and the position stay as written, and the address before the slash is still returned
  with `nested: true` or `types: [:ipv4]`. A network gets a tag such as `:private` only if all of
  it is in that block: `10.0.0.0/7`, which also holds `11.0.0.0/8`, and `0.0.0.0/0` were tagged and
  are not now. `Defang.Stix` builds the object from the new value, so the identifier of a network
  written with host bits changes. `defang/1` and `defang/2` do not change.
- IPv4-mapped IPv6 addresses are IPv4: `::ffff:1.2.3.4` and `::ffff:102:304` give the `:ipv4`
  `1.2.3.4`, with the whole text as `raw`, so `types: [:ipv4]` returns them and `types: [:ipv6]`
  no longer does. Mapped networks of a prefix of 96 or more are IPv4 networks:
  `::ffff:1.2.3.4/120` gives `1.2.3.0/24`. With `nested: true` the IPv4 address inside is returned
  too. `::ffff:1`, IPv4-compatible and NAT64 addresses stay IPv6, and a URL keeps its host as
  written. `Defang.Stix` gives an `ipv4-addr` object and pattern for them, with a new identifier.
  `defang/1` brackets the colons of a mapped address written in hexadecimal:
  `[:][:]ffff[:]102[:]304`. It then escapes again what that shows, until nothing changes:
  `::ffff:102:304-setup.sh` gives `[:][:]ffff[:]102[:]304-setup[.]sh`.

## [0.4.1] - 2026-12-22

### Behaviour changes

- A user agent ends before a product named `Mozilla`, which starts another one, and only a name,
  a capital and small letters, can come before a product, as in `Mobile Safari/604.1`. Two user
  agents one after the other were one match, and so were `Jan/2024 and Q3/2023`, which are now
  two matches of low confidence.
- `defang/2` gives file names, paths, registry keys and user agents `defang/1` of the value, so
  the domains and addresses inside them are defanged, as the README said:
  `C:\Temp\evil.com\x.exe` gives `C:\Temp\evil[.]com\x.exe`.
- `Defang.Stix` percent-encodes URLs where RFC 3986 asks before building their objects and
  patterns: bytes that are not ASCII, and a `%` without two hexadecimal digits after it.
  `http://evil.com/xé` and `http://evil.com/a%zz`, which stix refused, give objects now, with
  identifiers from the encoded value. `match.value` stays as found.

### Fixed

- Without `nested: true`, a match could be left out because a longer one overlapped it, which a
  third, longer still, then replaced, although the third did not overlap it. The longest matches
  are now taken first, then each next one that overlaps none of them. This was in 0.4.0 too.

### Performance

- `:types` runs only the modules of the types it asks for. With the types of 0.3, 1 MB of prose
  takes 0.20 s, as in 0.3.1, and 1 MB of mixed text 0.40 s, against 0.35 s in 0.3.1.
- 0.4.0 said `extract/1` takes about 1.5 times as long as 0.3.1. On prose it took 1.8 times as
  long, 0.36 s against 0.20 s, and on mixed text 1.7 times, 0.59 s against 0.35 s.

## [0.4.0] - 2026-12-22

### Changed

- `extract/2` finds file names, paths, registry keys and user agents by default, so it returns more
  matches, and a path or a user agent can now be the longest match where a domain or an address
  inside it was: `C:\\Temp\\setup.zip` in JSON is a Windows path, and `setup.zip` is only returned
  with `nested: true`. Pass `:types` to keep the earlier ones only.
- `extract/1` takes about 1.5 times as long, as each new type reads the text: 0.51 s for 1 MB of
  mixed text, and 1.27 s for the worst case, dense URLs.
- `refang/1`, and the refanging of `extract/2`, repeat until nothing changes, four times at most:
  `evil[[.]]com` gives `evil.com`, and refanging twice gives what refanging once does, for forms
  nested less than five deep.
- Four numbers after a product and a slash are a version, not an IPv4 address: `Chrome/120.0.0.0`,
  in every Chrome user agent, gave the address `120.0.0.0`, and `defang/1` changed it.

### Added

- The types `:file_name`, `:windows_path`, `:unix_path`, `:registry_key` and `:user_agent`, with
  the confidence rules in the README. A name that is both a file name and a domain, such as
  `setup.sh`, stays one match, an ambiguous domain.
- File names map to STIX `file` objects with a `name`, and to `file:name` patterns.
- `Defang.defang/2` defangs one value of a known type, without checking it: `evil.zz` gives
  `evil[.]zz`, although `defang/1` leaves it live. IPv6 addresses get every colon in brackets,
  `2001[:]db8[:][:]1`, which `refang/1` already restores. Other types come back as they are.
- `DEFANG_MAX_RUNS` raises the runs of the property tests, for CI or nightly runs.

## [0.3.1] - 2026-12-21

### Changed

- MITRE ATT&CK identifiers need 0 or 1 as their first digit, as all of ATT&CK's have: `T4600`,
  `G5000` and `M2020` are no longer found, so `extract/2` can return fewer matches.

### Fixed

- Keccak-256, for the checksum of Monero addresses, is about 25 times as fast. 1 MB of strings
  made to look like Monero addresses took 2.2 s in `extract/1`, more than any other input, and
  now takes 0.34 s.
- Autonomous systems, ATT&CK identifiers and MAC addresses no longer compile a regular expression
  for each candidate.
- The README says that Bitcoin addresses need OTP's `:crypto`, and that `ASN1` is read as `AS1`.

## [0.3.0] - 2026-12-21

### Changed

- `extract/2` finds the new types below by default, so it returns more matches. Pass `:types` to
  keep the earlier ones only. `00:15:5d:01:ca:05`, for example, is now found as a MAC address.
- `Defang.Stix.observable/1`, `observables/1` and `pattern/1` return `{:error, {:unsupported, type}}`
  for the new types, which have no observable in stix.
- Works with stix 0.4, with no change in behaviour. An indicator built from the text of
  `Defang.Stix.pattern_text/1` passes the pattern check that stix 0.4 added.

### Added

- CVEs (`:cve`), MITRE ATT&CK techniques, tactics, groups, software and mitigations
  (`:mitre_attack`), autonomous systems (`:asn`), MAC addresses (`:mac`), and Bitcoin
  (`:bitcoin`) and Monero (`:monero`) addresses, which are checked by their checksum.
- `Defang.Stix.vulnerability/1`, which gives a CVE the same identifier from any text, and
  `Defang.Stix.external_reference/1`, for CVEs and ATT&CK identifiers.
- defang uses `:crypto` from OTP, for the checksum of Bitcoin addresses.

### Fixed

- The port of a URL took the start of an IPv4 address: `http://evil.com:1.2.3.4` gave the URL
  `http://evil.com:1`, and `defang/1` left `1.2.3.4` live. It now gives the URL and the address.

## [0.2.1] - 2026-12-21

### Changed

- A domain at the start of a sentence, followed by a dot and a word, is found: `Evil.com.Then`
  gives `evil.com` with `:low` confidence, and `defang/1` defangs it. Only the first label can
  start with a capital, so names in code, such as `System.Net.WebClient`, still give nothing.

### Fixed

- The prefix of an IPv6 network took the start of an IPv4 address: `fe80::1/1.2.3.4` gave the
  network `fe80::1/1`, and `defang/1` left `1.2.3.4` live. It now gives both addresses.
- `Defang.Stix.observables/1` and `Defang.Stix.pattern/1` build each type and value once.
  `observables/1` takes 6 ms instead of 280 ms for the mixed text of the benchmark.
- `Defang.Stix.pattern/1` and `pattern_text/1` return `{:error, :empty}` for an empty list. They raised
  `FunctionClauseError`.

## [0.2.0] - 2026-12-21

Extraction, values, tags and confidence are the same as in 0.1.1.

### Added

- `Defang.Stix` turns matches into STIX 2.1 cyber-observables and patterns, with the optional
  dependency `stix` 0.3 or later. Without stix, defang has no runtime dependencies, as before.

## [0.1.1] - 2026-12-21

Values, tags and confidence can differ from 0.1.0. The entries say where.

### Fixed

- A domain followed by a dot and another word was lost, and `defang/1` left it live: `evil.com.Then`
  and `www.evil.com.badtld` gave nothing. The longest valid start is now found, also in email addresses
  and URLs, with `:low` confidence. Names that look like code or internal hosts, such as
  `System.Net.WebClient` and `printer.company.local`, still give nothing. The README has the rule.
- An IPv4 address followed by a dot and a word was lost in the same way. `1.2.3.4.Then` and
  `http://1.2.3.4.x/` now give the address and the URL, with `:low` confidence. With `nested: true` or
  `types: [:ipv4]`, so do host names such as `1.2.3.4.example.com`.
- `defang/1` left a domain live if a zero-width character was all that separated it from the next word.
  It now reads the text a second time if it has anything defanged, which takes about 40% longer than
  0.1.0 for mixed text. Other text takes as long as before.
- IPv6 values have the form of RFC 5952: `::1:2` had the value `::0.1.0.2`. Only IPv4-mapped addresses
  are written with an IPv4 address.
- Hash labels are whole words. `#hashtag`, `rehash` and `cmd5` no longer give `:high` confidence.
  Plurals, such as `hashes`, still do.
- URLs with an empty port, such as `http://evil.com:/path`, are whole. The value leaves out the colon.
- `mix defang.update_tlds` is no longer in the package, where it wrote to the project that used it. It
  also refuses arguments and lists that are too short.
- The local part of an email address has at most 64 bytes.

### Changed

- NAT64 addresses, `64:ff9b::/96`, have the tags of the IPv4 address inside them.
- `::/96`, `2001:2::/48` and `192.88.99.0/24` have the tag `:reserved`.
- `SHA2-256`, `SHA-2 256` and similar labels give `:high` confidence.
- `extract/2` takes half the time for text full of URLs, and 15% less for mixed text.

## [0.1.0] - 2026-12-20

### Added

- Extraction of IPv4 and IPv6 addresses and networks, domains, URLs, email addresses, and MD5,
  SHA-1, SHA-256 and SHA-512 hashes, with their positions in the text.
- Recognition of defanged indicators, full-width dots and zero-width characters.
- Onion service names.
- Support for escape sequences of raw JSON.
- Tags for special-purpose IP addresses, also as the host of a URL, and for domains that may be file names, and a
  confidence for hashes.
- `Defang.refang/1` and `Defang.defang/1`.
- `mix defang.update_tlds`, which refreshes the list of top-level domains.

[Unreleased]: https://github.com/nofeed/defang/compare/v0.6.3...HEAD
[0.6.3]: https://github.com/nofeed/defang/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/nofeed/defang/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/nofeed/defang/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/nofeed/defang/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/nofeed/defang/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/nofeed/defang/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/nofeed/defang/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/nofeed/defang/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/nofeed/defang/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/nofeed/defang/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/nofeed/defang/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/nofeed/defang/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/nofeed/defang/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/nofeed/defang/releases/tag/v0.1.0
