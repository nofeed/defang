# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/nofeed/defang/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/nofeed/defang/releases/tag/v0.1.0
