defmodule Defang.ListsTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Defang.Generators
  import Defang.Helpers

  @types ~w(ipv4 ipv6 ipv4_cidr ipv6_cidr domain url email md5 sha1 sha256 sha512)a

  defp listed(text, opts \\ []), do: found(text, [lists: true, types: @types] ++ opts)

  test "each word of a line of values is a match" do
    for {text, values} <- [
          {"evil.zz, 8.8.8.8", [domain: "evil.zz", ipv4: "8.8.8.8"]},
          {"dc01.internal", [domain: "dc01.internal"]},
          {"evil[.]zz\r\ndc01.internal", [domain: "evil.zz", domain: "dc01.internal"]},
          {"evil.com.zz evil.com", [domain: "evil.com.zz", domain: "evil.com"]},
          {"evil.com.zz", [domain: "evil.com.zz"]},
          {" ,evil.zz,\t,evil.net, ", [domain: "evil.zz", domain: "evil.net"]},
          {"bob@evil.zz", [email: "bob@evil.zz"]},
          {"evil [.] zz dc01.internal", [domain: "evil.zz", domain: "dc01.internal"]},
          {"evil\\.zz", [domain: "evil.zz"]},
          {"see foo.zz\nfoo.zz\nsee foo.zz", [domain: "foo.zz"]}
        ] do
      assert listed(text) == values, text
    end
  end

  test "a line with another word is read as without the option" do
    for text <- [
          "see foo.zz",
          "evil.zz and 8.8.8.8",
          "evil.zz report.pdf 8.8.8.8",
          "\"evil.zz\"",
          "[evil.zz]",
          "<evil.zz>",
          "(evil.zz)",
          "",
          ",\n,"
        ] do
      assert listed(text) == found(text, types: @types), text
    end

    assert listed("evil.zz and 8.8.8.8") == [ipv4: "8.8.8.8"]
    assert listed("\"evil.zz\" [evil.zz] <evil.zz>") == []
  end

  test "a match with a comma or a space in it stays whole" do
    url = "http://evil.com/a,8.8.8.8"
    assert listed(url) == [url: url]
    assert listed("evil.zz #{url}") == [domain: "evil.zz", url: url]
    assert found("curl/7.0 Wget/1.2", lists: true) == [user_agent: "curl/7.0 Wget/1.2"]
  end

  test "a word that is already a match keeps its tags and confidence" do
    assert [%{type: :ipv4_cidr, value: "1.2.3.0/24", tags: [:host_bits]}] =
             Defang.extract("1.2.3.4/24", lists: true, types: @types)

    hash = String.duplicate("ab", 16)
    assert [%{confidence: :low}, _] = Defang.extract("#{hash} evil.zz", lists: true)

    assert [%{tags: [:ambiguous]}, %{tags: [:unknown_tld]}] =
             Defang.extract("setup.sh evil.zz", lists: true)
  end

  test "a new match has the tags of normalise/1, high confidence and its exact position" do
    assert [
             %{raw: "evil.com.zz", start: 0, confidence: :high, defanged: false} = plain,
             %{raw: "evil[.]com.zz", start: 13, defanged: true}
           ] = Defang.extract("evil.com.zz, evil[.]com.zz", lists: true)

    assert plain.tags == [:unknown_tld]
  end

  test "only values of the requested types make a list" do
    assert found("evil.zz 8.8.8.8", lists: true, types: [:domain]) == []
    assert found("evil.zz dc01.internal", lists: true, types: [:domain]) != []
    assert found("evil[.]zz", lists: true, refang: false) == []
    assert found("run.exe", lists: true, types: [:domain]) == []
  end

  # The top-level domain of a URL is not longer than the one it replaces, so that the URL
  # keeps to the longest size.
  defp unknown do
    gen all {type, value} <- one_of([domain(), url(), email()]),
            tld <- member_of(if type == :url, do: ["zz"], else: ~w(zz internal newtld)) do
      known = ~r/\.(?:com|net|org|info|io|ru|cn|co\.uk|xyz)(?=$|[:\/?])/
      {type, String.replace(value, known, ".#{tld}", global: false)}
    end
  end

  property "a line that is one value, plain or defanged, gives exactly that value" do
    check all {type, value} <- one_of([indicator(), unknown()]),
              not String.contains?(value, ","),
              raw <- one_of([constant(value), defanged(value)]),
              ending <- member_of(["", "\n", "\r\n"]),
              max_runs: runs(500) do
      assert [%{type: ^type, value: ^value, raw: ^raw, start: 0}] =
               Defang.extract(raw <> ending, lists: true)
    end
  end

  property "matches never overlap, are in order, and lines that are not lists don't change" do
    words =
      one_of([
        map(one_of([indicator(), unknown()]), &elem(&1, 1)),
        member_of(
          ["a@b.zz,", "http://evil.zz/a,b"] ++
            ~w<see evil.com.zz evil.zz) "a.zz" [.] \\ curl/1 (x)>
        )
      ])

    separators = member_of([" ", ",", ", ", "\n", "\r\n", "\u200B"])

    check all words <- list_of(tuple({words, separators}), max_length: 8),
              max_runs: runs(200) do
      text = Enum.map_join(words, fn {word, separator} -> word <> separator end)
      matches = Defang.extract(text, lists: true)

      for match <- matches,
          do: assert(binary_part(text, match.start, match.length) == match.raw)

      for [a, b] <- Enum.chunk_every(matches, 2, 1, :discard),
          do: assert(a.start + a.length <= b.start)

      line = "\"see\" " <> String.replace(text, ["\r", "\n"], " ")
      assert Defang.extract(line, lists: true) == Defang.extract(line)
    end
  end
end
