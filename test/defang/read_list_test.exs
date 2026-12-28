defmodule Defang.ReadListTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Defang.Generators

  defp read(text, opts \\ []) do
    {matches, invalid} = Defang.read_list(text, opts)
    {Enum.map(matches, &{&1.type, &1.value, &1.tags}), invalid}
  end

  test "gives the values, and the words that are none as they were written" do
    for {text, matches, invalid} <- [
          {"evil[.]zz, 8.8.8.8", [{:domain, "evil.zz", [:unknown_tld]}, {:ipv4, "8.8.8.8", []}],
           []},
          {"evil.com nope 10.0.0.0/8",
           [{:domain, "evil.com", []}, {:ipv4_cidr, "10.0.0.0/8", [:private]}], ["nope"]},
          {"http://evil.com/a,b", [{:url, "http://evil.com/a,b", []}], []},
          {"1.2.3.4/24", [{:ipv4_cidr, "1.2.3.0/24", [:host_bits]}], []},
          {"evil.com,8.8.8.8", [{:domain, "evil.com", []}, {:ipv4, "8.8.8.8", []}], []},
          {"http://a.com/x, evil.com,", [{:url, "http://a.com/x", []}, {:domain, "evil.com", []}],
           []},
          {"evil.com\u30008.8.8.8", [{:domain, "evil.com", []}, {:ipv4, "8.8.8.8", []}], []},
          {"a[.b (8.8.8.8),,x\r\ny", [], ["a[.b", "(8.8.8.8)", "x", "y"]},
          {<<"a.com ", 0xFF, "b.com">>, [{:domain, "a.com", []}], [<<0xFF, "b.com">>]},
          {" ,\n", [], []}
        ] do
      assert read(text) == {matches, invalid}, inspect(text)
    end
  end

  test "a value of a type that is not requested is invalid" do
    assert read("report.pdf", types: [:domain]) == {[], ["report.pdf"]}
    assert read("a.com,1.2.3.4", types: [:ipv4]) == {[{:ipv4, "1.2.3.4", []}], ["a.com"]}

    url = "http://a.com/x,b.com"
    assert read(url, types: [:domain]) == {[], [url]}
  end

  test "a match is the whole word, and duplicates are kept" do
    assert {[first, second], []} = Defang.read_list("evil.com, \tEVIL[.]com", types: [:domain])
    assert %{raw: "evil.com", start: 0, length: 8, defanged: false, confidence: :high} = first

    assert %{raw: "EVIL[.]com", start: 11, length: 10, defanged: true, value: "evil.com"} = second
  end

  test "a word of more than 4,096 bytes is invalid" do
    path = "/etc/" <> String.duplicate("a", 4_091)
    assert read(path) == {[{:unix_path, path, []}], []}
    assert read(path <> "a") == {[], [path <> "a"]}
  end

  test "options are checked" do
    assert_raise ArgumentError, fn -> Defang.read_list("a.com", types: [:nope]) end
    assert_raise ArgumentError, fn -> Defang.read_list("a.com", nested: true) end
  end

  property "gives the values of a list in order, and nothing invalid" do
    # A comma right after a URL can be part of it.
    separators = fn
      :url -> StreamData.member_of([" ", "\n", "\r\n", ", ", ",\n"])
      _type -> StreamData.member_of([" ", "\n", "\r\n", ", ", ",\n", ","])
    end

    word =
      gen all {type, value} <-
                one_of(
                  [ipv4(), ipv4_cidr(), ipv6(), domain(), url(), email(), hash(), file_name()] ++
                    [identifier(), unix_path()]
                ),
              written <- one_of([constant(value), defanged(value)]),
              separator <- separators.(type) do
        {{type, value}, String.replace(written, " ", ""), separator}
      end

    check all words <- list_of(word, max_length: 8), max_runs: runs(500) do
      text = Enum.map_join(words, fn {_value, written, separator} -> written <> separator end)
      {matches, invalid} = Defang.read_list(text)
      assert invalid == []
      assert Enum.map(matches, &{&1.type, &1.value}) == Enum.map(words, &elem(&1, 0))
      for match <- matches, do: assert(binary_part(text, match.start, match.length) == match.raw)
    end
  end
end
