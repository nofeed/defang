defmodule Defang.Generators do
  @moduledoc false

  import ExUnitProperties
  import StreamData

  @tlds ~w(com net org info io ru cn co.uk xyz)

  @doc "An indicator as {type, value}, in normalised form."
  def indicator do
    one_of([
      ipv4(),
      ipv4_cidr(),
      ipv6(),
      domain(),
      url(),
      email(),
      hash(),
      identifier(),
      artifact()
    ])
  end

  @doc """
  File names, paths, registry keys and user agents. File names have extensions that
  are not TLDs, so that they are not domains.
  """
  def artifact,
    do: one_of([file_name(), windows_path(), unix_path(), registry_key(), user_agent()])

  def file_name do
    gen all name <- name(), extension <- member_of(~w(exe dll ps1 pdf docx xlsm lnk hta vbs jar)) do
      {:file_name, "#{name}.#{extension}"}
    end
  end

  def windows_path do
    gen all start <-
              one_of([
                map(member_of(?A..?Z), &<<&1, ?:>>),
                constant("%APPDATA%"),
                map(name(), &"\\\\#{&1}")
              ]),
            # A component with a space needs another after it.
            spaced <-
              list_of(map(list_of(name(), min_length: 1, max_length: 3), &Enum.join(&1, " ")),
                max_length: 2
              ),
            names <- list_of(name(), max_length: 2),
            {:file_name, file} <- file_name() do
      {:windows_path, Enum.map_join([start | spaced ++ names ++ [file]], "\\", & &1)}
    end
  end

  def unix_path do
    gen all start <- member_of(["/etc", "/tmp", "/usr/bin", "/home/bob", "~"]),
            names <- list_of(name(), min_length: 1, max_length: 3) do
      {:unix_path, Enum.join([start | names], "/")}
    end
  end

  def registry_key do
    gen all hive <-
              member_of(~w(HKEY_LOCAL_MACHINE HKEY_CURRENT_USER HKEY_CLASSES_ROOT HKEY_USERS)),
            keys <-
              list_of(map(list_of(name(), min_length: 1, max_length: 2), &Enum.join(&1, " ")),
                max_length: 3
              ),
            last <- name() do
      {:registry_key, Enum.join([hive | keys] ++ [last], "\\")}
    end
  end

  def user_agent do
    names = ~w(AppleWebKit Chrome Safari Gecko Firefox curl Wget python-requests)

    product = fn names ->
      gen all name <- member_of(names),
              version <- list_of(integer(0..999), min_length: 1, max_length: 4) do
        "#{name}/#{Enum.join(version, ".")}"
      end
    end

    comment =
      map(
        list_of(member_of(["Windows NT 10.0", "Win64", "x64", "KHTML, like Gecko", "rv:121.0"]),
          min_length: 1,
          max_length: 3
        ),
        &"(#{Enum.join(&1, "; ")})"
      )

    # Mozilla starts a user agent, and only the first product can be it.
    later = product.(names)

    gen all first <- product.(["Mozilla" | names]),
            items <-
              list_of(one_of([later, comment, map(later, &"Mobile #{&1}")]), max_length: 5) do
      {:user_agent, Enum.join([first | items], " ")}
    end
  end

  # Letters, digits, underscores and hyphens, from a letter to a letter or a digit: the
  # forms with one bracket, such as a[.exe, need them around the dot.
  defp name do
    gen all first <- string(?a..?z, length: 1),
            middle <- string([?a..?z, ?A..?Z, ?0..?9, ?_, ?-], max_length: 9),
            last <- string([?a..?z, ?0..?9], length: 1) do
      first <> middle <> last
    end
  end

  @doc "CVEs, ATT&CK identifiers, autonomous systems, MAC addresses and wallets."
  def identifier do
    one_of([
      map(integer(1999..2030) |> bind(&tuple({constant(&1), integer(1000..9_999_999)})), fn {year,
                                                                                             n} ->
        {:cve, "CVE-#{year}-#{String.pad_leading("#{n}", 4, "0")}"}
      end),
      map(member_of(~w(T1059 T1059.001 TA0001)), &{:mitre_attack, &1}),
      map(integer(1..4_294_967_295), &{:asn, "AS#{&1}"}),
      map(list_of(integer(0..255), length: 6), fn bytes ->
        {:mac,
         Enum.map_join(
           bytes,
           ":",
           &(&1 |> Integer.to_string(16) |> String.pad_leading(2, "0") |> String.downcase())
         )}
      end),
      member_of(
        bitcoin: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        bitcoin: "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        monero:
          "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A"
      )
    ])
  end

  def ipv4 do
    gen(all octets <- list_of(integer(0..255), length: 4), do: {:ipv4, Enum.join(octets, ".")})
  end

  # Without host bits, which a value never has.
  def ipv4_cidr do
    gen all octets <- list_of(integer(0..255), length: 4), prefix <- integer(0..32) do
      <<network::bitstring-size(^prefix), _::bitstring>> = :binary.list_to_bin(octets)
      <<a, b, c, d>> = <<network::bitstring, 0::size(32 - prefix)>>
      {:ipv4_cidr, "#{a}.#{b}.#{c}.#{d}/#{prefix}"}
    end
  end

  def ipv6 do
    gen all groups <- list_of(one_of([constant(0), integer(0..0xFFFF)]), length: 7) do
      address = List.to_tuple([0x2001 | groups])
      {:ipv6, address |> :inet.ntoa() |> List.to_string()}
    end
  end

  def domain do
    gen all labels <- list_of(label(), min_length: 1, max_length: 3), tld <- member_of(@tlds) do
      {:domain, Enum.join(labels ++ [tld], ".")}
    end
  end

  @doc """
  An IPv4-mapped address in hexadecimal only, as in `::ffff:102:304`. URLs have it in
  their paths and queries only: as a host, `extract/2` writes it with dots, and the form
  with dots, `::ffff:1.2.3.4`, is left live by `defang/2`. Each has a property of its own.
  """
  def mapped do
    gen all a <- integer(0..0xFFFF), b <- integer(0..0xFFFF) do
      "::ffff:#{Integer.to_string(a, 16)}:#{Integer.to_string(b, 16)}"
    end
  end

  def url do
    gen all scheme <- member_of(~w(http https ftp)),
            {_, host} <- one_of([domain(), ipv4()]),
            port <- one_of([constant(""), map(integer(1..65_535), &":#{&1}")]),
            # Paths grow with the square of the size, which grows by one each run: capped at 500,
            # the most runs of a property by default, so `DEFANG_MAX_RUNS` adds examples, not
            # paths of megabytes. stream_data 1.4.0 ignores `max_generation_size`.
            path <-
              scale(
                list_of(
                  frequency([
                    {9, string([?a..?z, ?A..?Z, ?0..?9, ?_, ?%, ?=], min_length: 1)},
                    {1, mapped()}
                  ])
                ),
                &min(&1, 500)
              ),
            query <- frequency([{9, constant("")}, {1, map(mapped(), &"?ip=#{&1}")}]) do
      # The longest URL, of whole segments, so that no address in it is cut.
      url =
        Enum.reduce_while(Enum.map(path, &"/#{&1}") ++ [query], "#{scheme}://#{host}#{port}", fn
          part, url when byte_size(url) + byte_size(part) <= 2_048 -> {:cont, url <> part}
          _part, url -> {:halt, url}
        end)

      {:url, url}
    end
  end

  def email do
    gen all local <- list_of(label(), min_length: 1, max_length: 2), {_, domain} <- domain() do
      {:email, "#{Enum.join(local, ".")}@#{domain}"}
    end
  end

  def hash do
    gen(
      all {type, size} <- member_of(md5: 32, sha1: 40, sha256: 64, sha512: 128),
          digits <- string([?0..?9, ?a..?f], length: size),
          do: {type, digits}
    )
  end

  @doc "Writes an indicator in one of the ways people defang."
  def defanged(text) do
    gen all dot <- member_of(["[.]", "(.)", "{.}", "[dot]", "(DOT)", " [.] ", "\\.", "[.", ".]"]),
            at <- member_of(["[@]", "[at]", "(at)", " [AT] ", "@"]),
            scheme <- member_of([&hxxp/1, &(&1 |> hxxp() |> String.upcase()), & &1]),
            separator <- member_of(["://", "[://]", "[:]//", ":[//]"]) do
      case String.split(text, "://") do
        [scheme_name, rest] ->
          [host | path] = String.split(rest, "/")

          Enum.join(
            [scheme.(scheme_name) <> separator <> String.replace(host, ".", dot) | path],
            "/"
          )

        [text] ->
          text |> String.replace(".", dot) |> String.replace("@", at)
      end
    end
  end

  defp hxxp(scheme), do: String.replace(scheme, "t", "x")

  @doc "Words in several scripts and punctuation, without indicators."
  def prose do
    words =
      one_of([
        string(?a..?z, min_length: 1, max_length: 8),
        member_of([
          "é",
          "пример",
          "攻撃",
          "🚨",
          "👩‍💻",
          "1.2",
          "x::y",
          "(",
          ")",
          "...",
          "<b>",
          <<0xFF>>
        ])
      ])

    gen all words <- list_of(words, max_length: 6),
            separators <- list_of(member_of([" ", "\n", ", ", "\t"]), length: length(words)) do
      words
      |> Enum.zip(separators)
      |> Enum.map_join(fn {word, separator} -> word <> separator end)
    end
  end

  @doc "Pieces of every type and of their defanged forms, which make texts."
  def pieces do
    member_of(
      ~w<[ ] ( ) { } . : / // @ , ; ' % - _ \\ [.] [dot] (at) [:] :// hxxp http fxp> ++
        ~w<http:// https:// ftp:// localhost evil.com 1.2.3.4 fe80::1 /24 a x 1 com 。 é 🚨 攻 を 서> ++
        [
          "::ffff:102:304",
          "fxp:[:]",
          "hxxp:[:]x",
          "1a::ffff:1.2.3.4@setup.sh",
          " ",
          "\n",
          "\u200B",
          "\\n",
          "\\/",
          "\\u003c",
          "[[[.]]]",
          "\\\\server",
          "\\\\server\\\\share",
          "p@ ",
          <<0>>,
          <<0xFF>>,
          <<0xE3, 0x80>>
        ] ++
        ~w(T1059.001 0015.5d01.ca05 00:15:5d:01:ca:05 CVE-2014-0160 AS1 setup.sh) ++
        ~w<h**p:// h**ps:// evil[.]zz bob[@]evil.zz evil[.]com[.]zz> ++
        ~w<C: \\ %APPDATA% HKLM HKLM: ~/ /etc /tmp a.exe .exe Mozilla/5.0 curl/7 (KHTML>
    )
  end

  @doc """
  A name that is both a file name and a domain, such as `setup.sh`: its extension is a
  TLD that `Defang` takes for an extension too.
  """
  def ambiguous_name do
    gen(
      all name <- label(),
          extension <- member_of(~w(cab inc md mov pm ps pub py rs sh so zip)),
          do: "#{name}.#{extension}"
    )
  end

  @doc """
  The runs of a property: the default, or more with `DEFANG_MAX_RUNS`, for CI or nightly
  runs.
  """
  def runs(default),
    do: max(default, String.to_integer(System.get_env("DEFANG_MAX_RUNS", "0")))

  defp label do
    gen(
      all first <- string(?a..?z, length: 1),
          middle <- string([?a..?z, ?0..?9, ?-], max_length: 10),
          last <- string([?a..?z, ?0..?9], length: 1),
          do: first <> middle <> last
    )
  end

  @doc """
  Strings that look like Monero addresses and reach the checksum: the network byte
  of the main network and random bytes, in Monero's base 58. Their checksum is wrong.
  """
  def crafted_monero do
    map(binary(length: 68), fn bytes ->
      data = <<0x12>> <> bytes
      blocks = for <<block::binary-8 <- binary_part(data, 0, 64)>>, do: base58(block, 11)
      Enum.join(blocks) <> base58(binary_part(data, 64, 5), 7)
    end)
  end

  @base58 List.to_tuple(~c"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")

  defp base58(bytes, size) do
    digits = bytes |> :binary.decode_unsigned() |> Integer.digits(58)
    digits |> Enum.map(&elem(@base58, &1)) |> List.to_string() |> String.pad_leading(size, "1")
  end
end
