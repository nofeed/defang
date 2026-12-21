# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Works with stix 0.4, with no change in behaviour. An indicator built from the text of
  `Defang.Stix.pattern_text/1` passes the pattern check that stix 0.4 added.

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

[Unreleased]: https://github.com/nofeed/defang/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/nofeed/defang/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/nofeed/defang/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/nofeed/defang/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/nofeed/defang/releases/tag/v0.1.0
