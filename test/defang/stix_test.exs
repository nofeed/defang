# Only when stix is there: CI also compiles and tests without it.
if Code.ensure_loaded?(Defang.Stix) do
  defmodule Defang.StixTest do
    use ExUnit.Case, async: true
    use ExUnitProperties

    import Defang.Generators
    import Defang.Helpers

    alias Stix.V21.{
      DomainName,
      EmailAddr,
      ExternalReference,
      File,
      Indicator,
      IPv4Addr,
      IPv6Addr,
      URL,
      Vulnerability
    }

    doctest Defang.Stix

    @sha256 "ceafbfd424be2ca4a5f0402cae090dda2fb0526cf521b60b60077c0f622b285a"

    # The types that have an observable, and those without, in the order of the README.
    @observables ~w(ipv4 ipv4_cidr ipv6 ipv6_cidr domain url email md5 sha1 sha256 sha512
                    file_name)a
    @others ~w(cve mitre_attack asn mac bitcoin monero windows_path unix_path registry_key
               user_agent)a

    defp one(text) do
      [match] = Defang.extract(text)
      match
    end

    defp match(type, value),
      do: %Defang.Match{
        type: type,
        value: value,
        raw: value,
        start: 0,
        length: 1,
        defanged: false
      }

    describe "observable/1" do
      test "maps each type, with the identifier stix gives the value" do
        for {text, type, module, attributes} <- [
              {"198.51.100.3", :ipv4, IPv4Addr, value: "198.51.100.3"},
              {"198.51.100.0/24", :ipv4_cidr, IPv4Addr, value: "198.51.100.0/24"},
              {"2001:DB8::1", :ipv6, IPv6Addr, value: "2001:db8::1"},
              {"2001:db8::/32", :ipv6_cidr, IPv6Addr, value: "2001:db8::/32"},
              {"::ffff:1.2.3.4", :ipv4, IPv4Addr, value: "1.2.3.4"},
              {"Evil.COM", :domain, DomainName, value: "evil.com"},
              {"https://evil.com/Gate", :url, URL, value: "https://evil.com/Gate"},
              {"Anna@evil.com", :email, EmailAddr, value: "anna@evil.com"},
              {"md5 #{String.duplicate("A", 32)}", :md5, File,
               hashes: %{"MD5" => String.duplicate("a", 32)}},
              {"sha1 #{String.duplicate("b", 40)}", :sha1, File,
               hashes: %{"SHA-1" => String.duplicate("b", 40)}},
              {"sha256 #{@sha256}", :sha256, File, hashes: %{"SHA-256" => @sha256}},
              {"sha512 #{String.duplicate("c", 128)}", :sha512, File,
               hashes: %{"SHA-512" => String.duplicate("c", 128)}}
            ] do
          assert %{type: ^type} = match = one(text)
          assert {:ok, %^module{defanged: nil} = object} = Defang.Stix.observable(match)
          assert {:ok, expected} = module.new(attributes)
          assert object == expected
        end
      end

      test "the identifiers of the examples in the STIX specification" do
        for {text, id} <- [
              {"198.51.100.3", "ipv4-addr--28bb3599-77cd-5a82-a950-b5bc3caf07c4"},
              {"198.51.100.0/24", "ipv4-addr--1ea47840-aa39-5aa8-b4a2-cd203eb6662a"},
              {"example.com", "domain-name--bedb4899-d24b-5401-bc86-8f6b4cc18ec7"},
              {"https://example.com/research/index.html",
               "url--47c3cf9a-5027-5bf0-997a-017c7edc7c55"},
              {"john@example.com", "email-addr--7165e2a9-671f-585d-b1e1-ca59c671d934"},
              {"sha256 #{@sha256}", "file--70221dbf-52fd-5377-9619-c0ce6b3ffc8c"}
            ] do
          assert {:ok, %{id: ^id}} = text |> one() |> Defang.Stix.observable()
        end
      end

      test "an IPv4-mapped address is an IPv4 address, and a network has no host bits" do
        for {text, value} <- [{"::ffff:1.2.3.4", "1.2.3.4"}, {"10.1.2.3/8", "10.0.0.0/8"}] do
          assert {:ok, object} = text |> one() |> Defang.Stix.observable()
          assert IPv4Addr.new(value: value) == {:ok, object}
        end

        assert Defang.Stix.pattern_text(one("::ffff:102:304")) ==
                 {:ok, "[ipv4-addr:value = '1.2.3.4']"}
      end

      test "a defanged indicator is the same object as the live one" do
        assert {:ok, %URL{value: "http://evil.com/x"} = object} =
                 "hxxp://evil[.]com/x" |> one() |> Defang.Stix.observable()

        assert Defang.Stix.observable(one("http://evil.com/x")) == {:ok, object}
      end

      test "returns what stix refuses, without changing the value" do
        assert {:error, %Stix.Error{path: ["value"]}} =
                 "https://evil.com/a[b]" |> one() |> Defang.Stix.observable()
      end

      property "objects survive encoding, or stix says why it refuses them" do
        check all {_type, value} <- indicator(), max_runs: runs(300) do
          for match <- Defang.extract(value) do
            case Defang.Stix.observable(match) do
              {:ok, object} -> assert object |> Stix.encode!() |> Stix.decode() == {:ok, object}
              {:error, {:unsupported, type}} -> assert type == match.type and type in @others
              {:error, error} -> assert %Stix.Error{} = error
            end
          end
        end
      end
    end

    describe "observables/1" do
      test "keeps the first of each object, and lists what stix refuses" do
        text = "evil[.]com https://evil.com/a[b] 198.51.100.3 evil.com"
        [domain, url, address, _domain] = matches = Defang.extract(text)

        assert {[%DomainName{value: "evil.com"}, %IPv4Addr{value: "198.51.100.3"}],
                [{^url, %Stix.Error{}}]} = Defang.Stix.observables(matches)

        assert Defang.Stix.observables([]) == {[], []}
        assert {[_, _], []} = Defang.Stix.observables([address, domain])
      end

      test "the same as building each match on its own" do
        texts = [
          "evil.com https://evil.com/a[b] 198.51.100.3 evil[.]com https://evil.com/a[b] 198.51.100.3",
          Enum.map_join(~w(chat.txt edr_alert.json phishing.eml vendor_report.txt), &fixture/1)
        ]

        for text <- texts, opts <- [[], [nested: true]] do
          results =
            for match <- Defang.extract(text, opts), do: {match, Defang.Stix.observable(match)}

          objects = for {_match, {:ok, object}} <- results, do: object
          refused = for {match, {:error, error}} <- results, do: {match, error}

          assert Defang.Stix.observables(Defang.extract(text, opts)) ==
                   {Enum.uniq_by(objects, & &1.id), refused}
        end
      end

      test "stix takes every indicator in the fixtures" do
        for name <- ~w(chat.txt edr_alert.json phishing.eml vendor_report.txt),
            text = fixture(name),
            opts <- [[], [nested: true]] do
          matches = Defang.extract(text, opts)
          {objects, refused} = Defang.Stix.observables(matches)
          supported = for match <- matches, match.type in @observables, do: match

          assert length(objects) == supported |> Defang.unique() |> length()
          assert for({match, _error} <- refused, do: match) == matches -- supported
          assert Enum.all?(refused, &match?({_match, {:unsupported, _type}}, &1))
        end
      end
    end

    describe "the types without observables" do
      @wallets "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa " <>
                 "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A"

      test "are unsupported in observables and patterns" do
        matches =
          Defang.extract(
            "CVE-2014-0160 T1059 AS13335 00:15:5d:01:ca:05 #{@wallets} " <>
              ~S(C:\Temp\a.exe /etc/passwd HKLM\Software\Run curl/7.68.0)
          )

        assert Enum.map(matches, & &1.type) == @others

        for match <- matches do
          assert Defang.Stix.observable(match) == {:error, {:unsupported, match.type}}
          assert Defang.Stix.pattern(match) == {:error, {:unsupported, match.type}}
        end

        assert Defang.Stix.observables(matches) ==
                 {[], Enum.map(matches, &{&1, {:unsupported, &1.type}})}

        domain = one("evil.com")

        for match <- [domain | matches], match.type != :cve do
          assert Defang.Stix.vulnerability(match) == {:error, {:unsupported, match.type}}
        end

        for match <- [domain | matches], match.type not in [:cve, :mitre_attack] do
          assert Defang.Stix.external_reference(match) == {:error, {:unsupported, match.type}}
        end
      end

      test "a CVE is a vulnerability with the same identifier from any text" do
        # The UUIDv5 of the CVE in defang's namespace, as Python's uuid module computes it.
        id = "vulnerability--200dadae-1349-5a84-bfb0-af99f45f9be6"

        for text <- ["CVE-2014-0160", "Heartbleed, cve-2014-0160."] do
          assert {:ok, %Vulnerability{id: ^id, name: "CVE-2014-0160"} = vulnerability} =
                   text |> one() |> Defang.Stix.vulnerability()

          assert [%{source_name: "cve", external_id: "CVE-2014-0160"}] =
                   vulnerability.external_references

          assert vulnerability |> Stix.encode!() |> Stix.decode() == {:ok, vulnerability}
        end

        assert {:ok, %{id: other}} = "CVE-2021-44228" |> one() |> Defang.Stix.vulnerability()
        assert other != id
      end

      test "CVEs and ATT&CK identifiers are external references" do
        for {text, source} <- [
              {"CVE-2014-0160", "cve"},
              {"T1059.001", "mitre-attack"},
              {"MITRE G0007", "mitre-attack"}
            ] do
          match = one(text)

          assert Defang.Stix.external_reference(match) ==
                   ExternalReference.new(source_name: source, external_id: match.value)
        end
      end
    end

    describe "pattern/1 and pattern_text/1" do
      test "the path of each type" do
        for {text, expected} <- [
              {"198.51.100.3", "[ipv4-addr:value = '198.51.100.3']"},
              {"2001:db8::1", "[ipv6-addr:value = '2001:db8::1']"},
              {"evil.com", "[domain-name:value = 'evil.com']"},
              {"http://evil.com/a", "[url:value = 'http://evil.com/a']"},
              {"a@evil.com", "[email-addr:value = 'a@evil.com']"},
              {"md5 #{String.duplicate("a", 32)}",
               "[file:hashes.MD5 = '#{String.duplicate("a", 32)}']"},
              {"sha1 #{String.duplicate("a", 40)}",
               "[file:hashes.'SHA-1' = '#{String.duplicate("a", 40)}']"},
              {"sha256 #{@sha256}", "[file:hashes.'SHA-256' = '#{@sha256}']"},
              {"sha512 #{String.duplicate("a", 128)}",
               "[file:hashes.'SHA-512' = '#{String.duplicate("a", 128)}']"}
            ] do
          match = one(text)
          assert Defang.Stix.pattern_text(match) == {:ok, expected}
          assert Defang.Stix.pattern_text([match]) == {:ok, expected}
        end
      end

      test "one observation for each value, in order, joined by OR" do
        matches = Defang.extract("evil[.]com, sha256 #{@sha256}, 198.51.100.3 and evil.com")

        assert Defang.Stix.pattern(matches) ==
                 {:ok,
                  {:or,
                   {:or, {:observation, {:compare, {"domain-name", ["value"]}, :eq, "evil.com"}},
                    {:observation, {:compare, {"file", ["hashes", "SHA-256"]}, :eq, @sha256}}},
                   {:observation, {:compare, {"ipv4-addr", ["value"]}, :eq, "198.51.100.3"}}}}

        assert Defang.Stix.pattern_text(matches) ==
                 {:ok,
                  "[domain-name:value = 'evil.com'] OR [file:hashes.'SHA-256' = '#{@sha256}'] " <>
                    "OR [ipv4-addr:value = '198.51.100.3']"}
      end

      test "quotes are escaped by stix" do
        assert Defang.Stix.pattern_text(one("hxxp://evil[.]com/it's")) ==
                 {:ok, "[url:value = 'http://evil.com/it\\'s']"}
      end

      test "networks are refused, since = does not match the addresses in them" do
        for text <- ["198.51.100.0/24", "2001:db8::/32", "evil.com 198.51.100.0/24"] do
          matches = Defang.extract(text)
          assert Defang.Stix.pattern(matches) == {:error, {:unsupported, :cidr}}
          assert Defang.Stix.pattern_text(matches) == {:error, {:unsupported, :cidr}}
        end
      end

      test "a value stix refuses as an object is refused, the first error deciding" do
        # Backslashes are not found in URLs, and stix refuses them.
        [domain, cidr] = Defang.extract("evil.com 10.0.0.0/8")

        assert {:error, %Stix.Error{reason: {:expected, :url}}} =
                 Defang.Stix.pattern([domain, match(:url, "http://evil.com/a\\b"), cidr])

        assert {:error, %Stix.Error{}} = Defang.Stix.pattern(match(:url, "http://evil.com/a\\b"))
      end

      test "URLs are percent-encoded where RFC 3986 asks, and keep their value in the match" do
        for {url, encoded} <- [
              {"http://evil.com/a%zz", "http://evil.com/a%25zz"},
              {"http://evil.com/x%TEMP%/a", "http://evil.com/x%25TEMP%25/a"},
              {"http://evil.com/xé", "http://evil.com/x%C3%A9"},
              {"http://evil.com/a%2Fb", "http://evil.com/a%2Fb"}
            ] do
          assert [%{value: ^url} = found] = Defang.extract(url)
          assert {:ok, %URL{value: ^encoded} = object} = Defang.Stix.observable(found)
          assert URL.new(value: encoded) == {:ok, object}
          assert {:ok, pattern} = Defang.Stix.pattern(found)
          assert {:ok, ^pattern} = Defang.Stix.pattern(match(:url, encoded))
        end
      end

      test "an indicator takes the text, which stix 0.4 and later parse" do
        # The fixtures have no SHA-512 hash.
        text =
          Enum.map_join(~w(chat.txt edr_alert.json phishing.eml vendor_report.txt), &fixture/1) <>
            " sha512 #{String.duplicate("a", 128)}"

        matches =
          for match <- Defang.extract(text),
              match.type in (@observables -- [:ipv4_cidr, :ipv6_cidr]),
              do: match

        groups = matches |> Enum.group_by(& &1.type) |> Map.values()

        # With the file names of the fixtures.
        assert length(groups) == 10

        for matches <- [matches | groups] do
          assert {:ok, pattern} = Defang.Stix.pattern_text(matches)

          assert {:ok, _indicator} =
                   Indicator.new(
                     pattern: pattern,
                     pattern_type: "stix",
                     valid_from: ~U[2026-12-21 00:00:00Z],
                     indicator_types: ["malicious-activity"]
                   )
        end
      end

      test "an empty list is an error" do
        assert Defang.Stix.pattern([]) == {:error, :empty}
        assert Defang.Stix.pattern_text([]) == {:error, :empty}
      end

      property "the text reads back as the same pattern, or stix refuses a value" do
        addresses = one_of([ipv4(), ipv6(), domain(), url(), email(), hash(), file_name()])

        check all indicators <- list_of(addresses, min_length: 1, max_length: 5),
                  max_runs: runs(200) do
          text = Enum.map_join(indicators, " ", fn {_type, value} -> value end)
          matches = Defang.extract(text)

          case Defang.Stix.pattern(matches) do
            {:ok, pattern} ->
              assert {:ok, encoded} = Defang.Stix.pattern_text(matches)
              assert Stix.Pattern.parse(encoded) == {:ok, pattern}

            {:error, error} ->
              assert {_objects, [{_match, ^error} | _]} = Defang.Stix.observables(matches)
          end
        end
      end
    end
  end
end
