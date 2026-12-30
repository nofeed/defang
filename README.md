# Defang

Finds indicators of compromise (IOCs) in any text, defanged or not: phishing emails, alerts,
vendor reports, chat logs. It also refangs and defangs text.

Version 0.8 finds IPv4 and IPv6 addresses and networks, domains, URLs, email addresses, MD5,
SHA-1, SHA-256 and SHA-512 hashes, CVEs, MITRE ATT&CK identifiers, autonomous systems, MAC
addresses, Bitcoin and Monero addresses, file names, Windows and Unix paths, Windows registry keys
and user agents. It normalises one value alone, such as the entry of a feed, tells whether an
address lies in a network, and can turn indicators into STIX 2.1 objects and patterns.

Requires Elixir 1.20 or later. It has no runtime dependencies: the STIX mapping needs
[stix](https://hex.pm/packages/stix), which is optional. The checksum of Bitcoin addresses needs
OTP's `:crypto` application, which OTP built without OpenSSL lacks.

## Installation

Add `defang` to the dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:defang, "~> 0.7.2"}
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
Defang.extract("evil.zz, 8.8.8.8", lists: true)  # evil.zz too, as the line is only values

Defang.extract(~S(Drops %APPDATA%\run.ps1, sets HKCU\Software\Microsoft\Windows\CurrentVersion\Run))
#=> a :windows_path, "%APPDATA%\\run.ps1", and a :registry_key,
#=>   "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"

Defang.refang("evil[.]com")             #=> "evil.com"
Defang.defang("http://evil.com")        #=> "hxxp://evil[.]com"
Defang.defang(:domain, "evil.zz")       #=> "evil[.]zz", for one stored value

Defang.normalise(:email, "Evil@Example.com")  #=> {:ok, :email, "evil@example.com", []}
Defang.normalise("::ffff:10.0.0.1")           #=> {:ok, :ipv4, "10.0.0.1", [:private]}
Defang.normalise(:domain, "evil.zz")          #=> {:ok, :domain, "evil.zz", [:unknown_tld]}
Defang.normalise_endpoint("1.2.3.4:080")      #=> {:ok, :ipv4, "1.2.3.4", [], 80}, as in ip:port feeds
Defang.within?("10.1.2.3", "10.0.0.0/8")      #=> true
```

`extract/2` returns every occurrence, in order. `Defang.unique/1` keeps the first of each type
and value.

With `lists: true`, a line where every word, between commas and ASCII whitespace, is one whole
value of the requested types is read as a list: once refanged, `normalise/1` accepts the word. Each
word is then a match, whole, also a domain under a top-level domain that is not in the list, such as
`dc01.internal`. A word that is already a match keeps its tags and confidence, and a match that
holds a comma or a space, such as `http://evil.com/a,8.8.8.8`, stays whole. A line with any other
word, such as `see foo.zz`, or with a value in quotes or brackets, is read as without the option.
A line ends at `\n` or `\r\n`. With `nested: true` too, what is inside those words is also returned.

`normalise/2` gives the value and tags that `extract/2` gives, for a value that is all one
indicator of the type, and `{:error, :invalid}` otherwise. It refangs nothing. Bytes that are not
UTF-8, control and format characters, line breaks and spaces other than the plain one make a value
invalid. Only Windows paths and registry keys can hold format, private use and unassigned
characters, which `extract/2` keeps there too. Such a value can look like another one: U+202E turns
the text after it around, so that `x` + U+202E + `txt.exe` looks like `xexe.txt`. **Escape these
characters before showing a path or key.** A zero-width character after an ASCII one, which
`extract/2` removes, and a format character at the end of the value make it invalid.
Only user agents, Windows paths, registry keys and ASNs hold plain spaces, one at a time and inside,
where `extract/2` takes them.
There is no context, so a hash without a label is a hash, and nothing is tagged `:ambiguous`.
A domain is checked by its form only, so names of private networks and new top-level domains,
such as `dc01.internal` and `evil.zz`, are tagged `:unknown_tld`, and the final dot of the root is
left out. So are the host of a URL and the domain of an email address: `http://evil.zz/`,
`bob@dc01.internal.`. Values are kept as feeds give them: a URL keeps every character after its
host and port but spaces (`http://a.com/x|y`, `http://a.com/a)`), and the local part of an email
address any character of an RFC 5322 atom (`a=b@evil.com`). In a text, those characters end a URL
or an address, and `extract/2` finds them as before. The prefix length of a network may have
leading zeros, which are left out: `10.0.0.0/08` gives `10.0.0.0/8`. An address may not. A value of more than 4,096 bytes is invalid
before it is read.

`read_list/2` reads a list that a person typed, such as the entries of an allowlist: it gives the
matches, and the words that are no value of the requested `:types`, to show them back. It reads each
word whole, so `http://a.com/,'` is one URL, where `extract/2` leaves out the final punctuation and
gives `http://a.com/`, also with `lists: true`.

`normalise/1` finds the type, trying in order an IPv4 and an IPv6 address, an IPv4 and an IPv6
network, a domain, a URL, an email address and a hash, then the other types. A domain must have
a known top-level domain there, and is tagged `:ambiguous` as in `extract/2`. A domain by its form
only comes last, so `report.pdf` is a file name.

`:unknown_tld` and `:ambiguous` are hints about the value, not special ranges like `:private`.

`within?/2` tells whether an address or a network lies in a network, and an address as the network
holds itself. It raises `ArgumentError` if the network is neither, so that a list of networks to
never block cannot fail silently.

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
| `:file_name` | `file`, with its name | `file:name` |
| `:cve` | `vulnerability`, with `Defang.Stix.vulnerability/1` | none |
| `:cve`, `:mitre_attack` | an external reference, with `Defang.Stix.external_reference/1` | none |

stix has no objects yet for autonomous systems, MAC addresses, paths (`directory`) and registry keys
(`windows-registry-key`). STIX has none for Bitcoin and Monero addresses, and none for user agents,
which go in the HTTP headers of a `network-traffic` object, which stix does not have yet. For these
types, and for CVEs and ATT&CK identifiers, which are not observables,
`observable/1` and `pattern/1` return `{:error, {:unsupported, type}}`. `vulnerability/1` and
`external_reference/1` return the same error for any type they don't build.

- Objects are built from the refanged `value`, so a defanged indicator gets the same identifier as
  the live one. A URL is percent-encoded first where RFC 3986 asks: `http://evil.com/xé` gives
  `http://evil.com/x%C3%A9`, and `%TEMP%` gives `%25TEMP%25`. Identifiers are computed from the value, as STIX section 2.9 says.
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
| `http`, `ftp`, before `://` | `hxxp` `hxtp` `htxp` `h**p` `fxp` |
| `://` | `[:]` `[/]` `[//]` `[://]` |

They can be in upper case. The forms in closed brackets for `.` and `@` can have spaces inside
and around them. Full-width dots and zero-width characters inside indicators are also handled.

`defang/1` escapes every dot and at sign of an indicator, also in the path of a URL, and changes
every `http`, `https` and `ftp` scheme, also in URLs that `extract/2` does not return.

`defang/2` takes one value and its type, such as a value that `extract/2` returned and that was
stored, and defangs it without checking it: `evil.zz` and `evil.local` too. IPv6 addresses get
every colon in brackets, `2001[:]db8[:][:]1`, which `refang/1` restores. So does `defang/1` for an
IPv4-mapped address, `::ffff:1.2.3.4` or `::ffff:102:304`, which is an IPv4 address. Types that are
not network addresses come back as they are.

`defang/1` never adds or removes whitespace: `evil [dot] com` stays as it is, and so does an at sign
before a space, as in `http://evil.com/p@`.

`defang/1` and `defang/2` do not change file names, paths, registry keys or user agents, which are
not links. The domains, URLs and addresses inside them are defanged: `C:\Temp\setup.zip` becomes
`C:\Temp\setup[.]zip`.

`refang/1` also changes prose: `Meet (at) noon` becomes `Meet@noon`. Use it on indicators, not to
show somebody's text.

In raw JSON, the escape sequences `\n`, `\r`, `\t` and `\u` with four digits, such as `\u201c`,
separate words. Only `\/`, `\u0026` and `\u003d` are decoded, to `/`, `&` and `=`, so URLs are whole.
The cost is that `CORP\nick.com` is read as `ick.com`. Paths and registry keys are read
before this, so `C:\Users\nick` keeps its `\n`.

## Rules against false positives

Nothing is dropped for being private, reserved or ambiguous. Such matches are tagged, and the
caller decides.

- **Boundaries.** An indicator next to a letter, digit or underscore is not one, in any script but
  those of the next rule. Punctuation and unbalanced brackets after a URL are not part of it.
- **Chinese, Japanese and Korean** have no space between a value and the words around it, so
  letters of Han, Hiragana, Katakana and Hangul are not part of one:
  - A value ends before them: `evil.comを` gives `evil.com`. If the name goes on after them, with an
    ASCII dot and another label, as in `evil.com公司.cn`, there is no match. `。` ends a sentence:
    `evil.comを見た。次` gives `evil.com`. `defang/1` escapes `evil.com` in all of these.
  - A value can come right after them. The confidence of a domain or an email address is then
    `:low`, since `攻evil.com` can be a domain of its own.
  - A Unix path also ends before them. Its confidence is then `:low`, since the real path is longer:
    `/etc/a` in `/etc/a文件` and in `/etc/a/文件`.
  - The path of a URL keeps them, because real paths have them: `http://evil.com/aを` is one URL.
- **Overlaps.** Only the longest match is returned, unless `nested: true`. So an IPv6 address right
  before a hyphen and a domain gives whichever is longer: `1::2-evil.com` gives `2-evil.com`, and
  `2001:db8::1-evil.com` gives `2001:db8::1`.
- **Domains** need a top-level domain from the IANA list, so `invoice.pdf` is not one. If the TLD
  is also a common file extension, as in `setup.sh`, the domain is tagged `:ambiguous`, unless it
  was defanged or is the host of a URL. These TLDs are `cab`, `inc`, `md`, `mov`, `pm`, `ps`,
  `pub`, `py`, `rs`, `sh`, `so` and `zip`.
- **Unknown top-level domains.** A domain under a top-level domain that is not in the list, such as
  `evil.zz` or `dc01.internal`, is found where the text tells that it is one, and is tagged
  `:unknown_tld`:
  - as the host of a URL: `http://evil.zz/a`. A host of one label, such as `localhost`, is not read.
    One that starts with a known domain is read whole only if a path, port, query or fragment
    follows, as in `http://evil.com.zz/a`: in `http://evil.com.Then`, a space can be missing;
  - if the dot before the top-level domain is defanged: `evil[.]zz`, and `evil.com[.]zz` whole. A
    defanged dot further left is not enough: `evil[.]com.Then` gives `evil.com`. Neither is `\.`,
    which paths and regular expressions also have. Code that is written this way, such as
    `arr[.]length`, is read as a domain;
  - in an email address, also if only the at sign is defanged, `bob[@]evil.zz`, unless its domain
    starts with one under a known top-level domain;
  - in a list, with `lists: true`.

  A name that is also a file name or a MAC address, such as `run[.]exe`, is not a domain.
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
- **URLs** have the scheme `http`, `https` or `ftp`, a port from 1 to 65535, written without
  leading zeros in the value (`:080` gives `:80`), and at most 2,048 bytes. A longer URL is
  reported only by its host, and the domains in it. They need a host that is a valid domain or IP
  address. As in browsers, it is what follows the
  last `@`: the host of `http://a@google.com@evil.com` is `evil.com`.
  If the host is an IP address, the URL has its tags, such as `:private`.
  What is in a URL that is not valid is still found: `http://evil.com:99999/x.net` gives `evil.com`
  and `x.net`.
- **IPv4.** Four numbers right after `version` or `ver` are a version, and so is `v1.2.3.4`. In
  any other place they are an address. Numbers with leading zeros are not, because software
  disagrees on whether they are octal. Before a dot and a letter, as in `1.2.3.4.Then`, the
  confidence is `:low`: it can also be a version, as in `lib-1.2.3.4.jar`, or part of a host name,
  as in `4.3.2.1.in-addr.arpa`, where it is only returned with `nested: true` or `types: [:ipv4]`.
- **IPv6** addresses need a digit, because `a::b` is usually code, except in `normalise/2`.
  Outside `2000::/3`, an address or network without another tag is `:reserved`: none of it is
  global unicast. Eight pairs of digits are a
  hardware address or a fingerprint. IPv4-mapped addresses (`::ffff:0:0/96`), such as
  `::ffff:1.2.3.4`, are IPv4 addresses, with `1.2.3.4` as their value and the whole text as `raw`.
  So are mapped networks of a prefix of 96 or more: `::ffff:1.2.3.0/120` gives `1.2.3.0/24`. NAT64
  (`64:ff9b::/96`) and IPv4-compatible (`::1.2.3.4`) addresses stay IPv6. A NAT64 address has the
  tags of the IPv4 address inside it, and a NAT64 network is `:reserved`.
- **Networks** have every bit after the prefix set to zero: `10.1.2.3/8` gives `10.0.0.0/8`, tagged
  `:host_bits`, since the text can also be an address with its netmask. That address is returned
  with `nested: true` or `types: [:ipv4]`. A network is tagged `:private` and so on only if all of
  it is in that block. A network that holds part of a block has its tag with `overlaps_` before it:
  `10.0.0.0/7` is `:overlaps_private`, and `0.0.0.0/0` has every `overlaps_` tag.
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
- **File names** are a name and one of about a hundred extensions of programs, scripts, documents,
  archives, disk images and keys, such as `invoice.pdf.exe` and `stage2.ps1`. A name inside a
  dotted name is not one: not `b.exe` in `a.b.exe`. Two kinds have `:low` confidence: names of
  JavaScript libraries, a capital and small letters before `.js`, such as `Node.js`, and calls in
  code, a name before an opening bracket, such as `console.log(`.
- **A name that is both a file name and a domain**, such as `setup.sh`, `invoice.zip` and
  `readme.md`, is one match: a domain, tagged `:ambiguous` when its TLD is one of those listed
  above, with the confidence of a domain. The same span is never returned twice, not even with
  `nested: true`. Defanged, as `setup[.]sh`, or the host of a URL, it is a domain without the tag.
  A name whose TLD is not one of those, such as `script.pl`, is a domain without the tag. A name
  that is not a valid domain, such as `my_setup.sh`, is a file name.
- **Windows paths** start with a drive (`C:\`), a network share (`\\server\share`) or an
  environment variable (`%APPDATA%\`), then have at least one component. A component can have
  spaces only if another follows it, as in `C:\Program Files (x86)\x.exe`: a space after the last
  one ends the path, and so does a space before a hive or a variable, so that
  `HKCU\Software\Run and HKLM\Software\Run` are two keys. The backslashes of escaped JSON,
  `C:\\Temp`, are halved in `value`. A final dot, an unbalanced closing bracket and a final
  separator are not part of it, nor of a Unix path or a registry key, and neither are format
  characters at the end, such as U+202C. A byte that is not UTF-8, a control character or a space
  other than the plain one ends it. Their confidence is `:high`: drives, shares and these variables do not occur in prose.
- **Unix paths** start with `/` and have two components at least, as in `/etc/passwd`, or start
  with `~/`. They are not found after a letter, a digit or `:`, so a URL path is not one. Their
  confidence is `:high` if the first directory is a usual one, such as `etc`, `tmp`, `usr`, `home`
  or `Users`, or they start with `~/`, and `:low` otherwise, as for `/r/netsec`.
- **Registry keys** start with a hive, by its name (`HKEY_LOCAL_MACHINE`) or its abbreviation
  (`HKLM`, `HKCU`, `HKCR`, `HKU`, `HKCC`), in any case, with the colon of PowerShell drives
  (`HKLM:\`), then at least one key, with the rule for spaces of Windows paths. `value` has the full
  name of the hive in upper case. Their confidence is `:high`: hive names do not occur in prose.
- **User agents** are products with versions, such as `Chrome/120.0.0.0`, and comments in brackets,
  one space apart. A name, a capital and small letters, can come before a product, as in
  `Mobile Safari/604.1`, but no other word, so `Jan/2024 and Q3/2023` are two. A product named `Mozilla`
  starts another user agent. A comment closes, or the user agent ends before it. Protocols written
  the same way, such as `HTTP/1.1`, are not user agents, and neither are ports, such as `TCP/443`.
  Without a comment, as in `curl/7.68.0`, the confidence is `:low`, because versions of software and
  dates, such as `Jan/2024`, are written that way too.
- **Four numbers after a product and a slash** are a version, as in `Chrome/120.0.0.0`, not an
  IPv4 address.

## Limitations

- Domains with non-ASCII letters are not found. Their `xn--` form is.
- Hosts of one label, such as `localhost`, are not found.
- A URL inside another valid one is not returned on its own, not even with `nested: true`. Its domain is.
- URLs whose host is a number, such as `http://3232235777/`, or has percent-encoding are not found.
- HTML entities and percent-encoding are not decoded.
- `fe80::1a.zip` is read as the address `fe80::1a`. `defang/1` also defangs the domain in it,
  `fe80::1a[.]zip`, and `extract/2` finds it with `types: [:domain]`.
- Bitcoin and Monero addresses of test networks are not found.
- `defang/1` changes only URLs, domains, email addresses and IP addresses.
- Windows paths with forward slashes, such as `C:/Windows`, are not found, and the last component of
  a path or registry key ends at a space.
- A backslash before a dot is a defanged dot, so `C:\Users\.ssh` is read as `C:\Users.ssh`.
- Refanging repeats at most four times, for forms such as `[[.]]` that a first pass leaves
  defanged, so that time stays linear. Forms nested five deep or more stay partly defanged.
- User agents with nested brackets end before them.

## Performance

| 1 MB of | `extract/1` | `defang/1` |
|---|---|---|
| prose, without indicators | 0.29 s | 0.13 s |
| mixed text, with 17,928 indicators | 0.51 s | 0.74 s |
| `a.b `, repeated: 250,000 invalid domains | 0.57 s | 0.36 s |
| `hxxp://a.sh `, repeated: 83,333 URLs | 1.21 s | 2.29 s |
| `/etc/a.sh `, repeated: Unix paths | 1.16 s | 1.25 s |
| `C:\a\b.exe `, repeated: Windows paths | 0.92 s | 0.25 s |
| `Mozilla/5.0 (`, repeated: comments that never close | 0.50 s | 0.19 s |
| `\`, repeated | 0.24 s | 0.11 s |

`Defang.Stix.observables/1` takes 7 ms for the 17,928 indicators of the mixed text: each type and
value is built once.

These are medians on an Apple M2 with Elixir 1.20.5 and OTP 29, and vary by machine. Run
`mix run bench/extract.exs` to measure them. Time grows in proportion to the size of the text, also
for text made to be slow. `defang/1` reads the text once if it has nothing to escape and
nothing defanged. Otherwise it reads the result as it is, and refanged, until nothing changes.

Densely packed URLs are the worst case. They take about 2.5 times as long as mixed text in
`extract/1`, which allocates 520 MB for 1 MB of them in all, and 170 MB for mixed text. Strings
made to look like Monero addresses, which each need a Keccak-256 hash, take less time than mixed
text. For untrusted input, limit the size and run the extraction with a timeout. `:types` runs only
what the types need: with the types of 0.3, prose takes 0.20 s.

## Roadmap

Extraction stays pure and without dependencies, and STIX stays optional. Behaviour changes are
listed first in the changelog.

- **0.5**: networks without host bits, and IPv4-mapped IPv6 addresses as IPv4.
- **0.6**: one value normalised alone, tags for networks that overlap a special block, addresses
  within networks, and email addresses in lower case.
- **0.7**: URLs and defanged domains under top-level domains that are not in the list, and lines
  that are lists of values.
- **0.8**: values next to letters of Chinese, Japanese and Korean, and invisible characters in
  Windows paths and registry keys.
- **0.9**: streaming extraction for very large inputs, in bounded memory, with a single-pass
  scanner and a throughput target that includes the worst case.
- **Later, before 0.10**: internationalised domains as values, and allow and deny lists supplied by
  the caller, which tag matches and never drop them.
- **After stix 0.7**: STIX patterns for networks, with `ISSUBSET`, and objects for paths, registry
  keys, autonomous systems and MAC addresses when stix has them.
- **0.10**: release candidate. The API is frozen, including what `confidence: :low` means, and
  fuzzing runs nightly in CI against a corpus of real pastes.
- **1.0**: stable, with stix 1.0.

## Development

[devenv](https://devenv.sh) provides Elixir and Erlang. `devenv shell` enters the environment (or
use direnv), `mix deps.get` fetches dependencies, and `devenv test` runs every check, as CI does.
Each check is also a command: `check-format`, `check-credo`, `check-dialyzer`, `check-tests` and
`check-docs`.

`mix defang.update_tlds` refreshes the list of top-level domains.

## License

Copyright 2026 Nicholas Wieland. Licensed under the Apache License 2.0; see
[LICENSE](LICENSE).
