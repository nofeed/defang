defmodule Defang.LinearTimeTest do
  # The text comes from attackers, so no input may take quadratic time. With it,
  # any of these would take minutes. Each takes about 2 s at most on one core. They run
  # alone, after the other tests, and 30 s each leaves room for a busy runner while still
  # catching a quadratic one.
  use ExUnit.Case, async: false
  use ExUnitProperties

  import Defang.Generators

  @size 300_000

  for {name, unit} <- [
        letters: "a",
        labels: "a.",
        hidden_domains: "a.com." <> "x.",
        hidden_domain: "a.com." <> String.duplicate("x.", 125),
        hidden_addresses: "1.2.3.4.x.",
        code: "System.Net.",
        long_labels: String.duplicate("z", 64) <> ".com.",
        invalid_domains: "a.b ",
        empty_ports: "http://a.com:/",
        hyphens: "a-",
        only_hyphens: "-",
        hexadecimal: "ab12",
        colons: "1:",
        dots: ".",
        numbers: "1.",
        schemes: "http://",
        urls: "http://a.com/",
        ats: "a@",
        files: "a.sh,",
        unknown_tlds: "a[.]zz ",
        unknown_labels: "a[.]zz[.]",
        unknown_hosts: "http://a.zz/ ",
        defanged_letters: "a[.]",
        defanged_letters_in_turn: "a[.]b[.]c[.]",
        defanged_letters_in_parentheses: "a(.)b(.)",
        defanged_letters_in_words: "a[dot]b[dot]",
        defanged_extensions: "exe[.]",
        defanged_file_names: "a[.]exe[.]",
        glued_names: "a@b.sh\u200Bzz。",
        partial_overlaps: "fe80::1@a.com ",
        invalid_urls: "http://a.local/",
        mixed_urls: "http://a.com/ http://256.1.1.1/ ",
        mixed_addresses: "1.1.1.1 256.1.1.1 ::1 1::2::3 ",
        letters_of_other_scripts: "攻",
        domains_before_letters: "a.comを",
        domains_that_go_on: "a.com公.",
        format_characters: "\u202E",
        local_part: "a'",
        closing: ")",
        brackets: "[",
        blanks: " ",
        blank_tokens: "a  [",
        zero_width: "\u200B",
        tokens: "[.]",
        escapes: "\\n",
        escaped_slashes: "\\/",
        invalid: <<0xFF>>,
        cves: "CVE-2021-1234 ",
        attack_ids: "G0007 ",
        attack_context: "MITRE G0007 ",
        asns: "AS1 ",
        macs: "00:11:22:33:44:55 ",
        pairs: "00:",
        bitcoin: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa ",
        monero_like: "4" <> String.duplicate("z", 94) <> " ",
        file_names: "a.exe ",
        dotted_names: "a.",
        backslashes: "\\",
        drives: "C:\\",
        windows_paths: "C:\\a\\b ",
        spaced_components: "C:\\a b\\",
        unfinished_spaces: "a ",
        long_spaced: "C:\\" <> String.duplicate("a ", 500),
        shares: "\\\\a",
        variables: "%A%\\",
        slashes: "/",
        unix_paths: "/a/b ",
        registry_keys: "HKLM\\a ",
        products: "a/1 ",
        user_agents: "Mozilla/5.0 (a) ",
        unclosed_comments: "ab/1 (",
        long_comments: "ab/1 (" <> String.duplicate("x", 500),
        open_brackets: "("
      ] do
    @tag timeout: 30_000
    test "many #{name}" do
      unit = unquote(unit)
      repeated = String.duplicate(unit, div(@size, byte_size(unit)))

      for text <- [
            repeated,
            "a" <> repeated,
            "http://evil.com/" <> repeated,
            "http://" <> repeated <> "@evil.com"
          ] do
        assert is_list(Defang.extract(text, nested: true))
        assert is_binary(Defang.defang(text))
      end
    end
  end

  for {name, start} <- [windows_path: "C:\\a", unix_path: "/etc/a", registry_key: "HKLM\\a"] do
    @tag timeout: 30_000
    test "a #{name} with a long end" do
      for ending <- [".", ")", ").", "/", "\\", "\\. b", "\\) b", "\\a b", "\u202E", ".\u202E"] do
        text = unquote(start) <> String.duplicate(ending, div(@size, byte_size(ending)))
        assert is_list(Defang.extract(text, nested: true))
      end
    end
  end

  for {name, unit} <- [
        no_separators: "a",
        commas: ",",
        short_lines: "a\n",
        lines_of_domains: "evil.zz\n",
        words_of_one_line: "evil.zz ",
        defanged_words: "evil[.]zz,"
      ] do
    @tag timeout: 30_000
    test "a megabyte of lists: #{name}" do
      text = String.duplicate(unquote(unit), div(1_000_000, byte_size(unquote(unit))))
      assert is_list(Defang.extract(text, lists: true))
    end
  end

  for {name, unit, words} <- [
        {:commas, ",", 0},
        {:short_words, "a ", 500_000},
        {:one_word, "a", 1},
        {:values, "evil[.]zz,", 100_000},
        {:dots, "a.b ", 250_000},
        {:numbers, "1.2 ", 250_000},
        {:hyphens, "x-y ", 250_000},
        {:slashes, "a/b ", 250_000},
        {:colons, "a:b ", 250_000},
        {:prose, "It's a well-known tool, \"again\". ", 151_515},
        {:file_names, "report.pdf ", 90_909},
        {:private_names, "dc01.internal ", 71_428}
      ] do
    @tag timeout: 30_000
    test "a megabyte for read_list/2: #{name}" do
      text = String.duplicate(unquote(unit), div(1_000_000, byte_size(unquote(unit))))
      {matches, invalid} = Defang.read_list(text)
      assert length(matches) + length(invalid) == unquote(words)
    end
  end

  @tag timeout: 1_800_000
  property "the work grows with the size of a text that repeats any pieces" do
    starts =
      ["", "a", "evil.com", "http://evil.com/", "bob@evil.com", "1.2.3.4", "fe80::1"] ++
        ["C:\\a", "\\\\server\\a", "/etc/a", "HKLM\\a", "Mozilla/5.0 (", "a.exe"]

    check all start <- member_of(starts),
              unit <- map(list_of(pieces(), min_length: 1, max_length: 2), &Enum.join/1),
              ending <- pieces(),
              max_runs: runs(300) do
      assert_linear(start, unit, ending)
    end
  end

  test "the work grows with the size of a text of capitals only" do
    for unit <- ["CVE-2014-0160 ", "HKLM\\A ", "HTTP://A.COM/ ", "BC1Q ", "FE80::1 ", "A.EXE "],
        do: assert_linear("", unit, "")
  end

  # Four times the text takes about 4 times the work, and up to 16 times if the work is
  # quadratic. It can also take 12 times once, if only the longer text has something to
  # defang, but not twice in a row. Every size is over the longest URL and value, also once
  # refanged, as shorter texts can be one value and take less work.
  defp assert_linear(start, unit, ending) do
    text = &(start <> String.duplicate(unit, div(&1, byte_size(unit))) <> ending)

    for {name, function} <- [
          extract: &Defang.extract(&1, nested: true),
          lists: &Defang.extract(&1, lists: true),
          defang: &Defang.defang/1,
          read_list: &Defang.read_list/1
        ] do
      growth = &(reductions(function, text.(4 * &1)) / reductions(function, text.(&1)))

      assert growth.(30_000) < 7 or growth.(120_000) < 7,
             "#{name} is not linear: #{inspect({start, unit, ending})}"
    end
  end

  # The work in reductions, which do not depend on the load of the machine. The heap is large
  # enough to need no garbage collection, which also counts.
  defp reductions(function, text) do
    parent = self()

    count = fn ->
      {:reductions, before} = Process.info(self(), :reductions)
      function.(text)
      {:reductions, later} = Process.info(self(), :reductions)
      send(parent, {:reductions, later - before})
    end

    Process.spawn(count, [:link, min_heap_size: 20_000_000])
    receive do: ({:reductions, reductions} -> reductions)
  end

  # Each level takes one more pass of refanging, until the limit.
  @tag timeout: 30_000
  test "defanged dots nested deep" do
    half = div(@size, 2)
    text = String.duplicate("[", half) <> "." <> String.duplicate("]", half)
    assert is_list(Defang.extract(text, nested: true))
    assert is_binary(Defang.refang(text))
  end

  # Each one reaches Keccak-256.
  @tag timeout: 30_000
  test "many crafted Monero addresses" do
    text = Defang.Generators.crafted_monero() |> Enum.take(div(@size, 96)) |> Enum.join(" ")
    assert Defang.extract(text) == []
  end
end

defmodule Defang.LargeInputTest do
  use ExUnit.Case, async: false

  # The regular expression engine gives up after some millions of steps.
  @tag timeout: 120_000
  test "megabytes of one pattern" do
    ["a.", "1.", "a.sh,", "a'", "@", "a-", "攻"]
    |> Task.async_stream(
      fn unit ->
        text = String.duplicate(unit, div(6_000_000, byte_size(unit)))
        assert is_list(Defang.extract(text))
        assert is_list(Defang.extract("http://" <> text))
      end,
      max_concurrency: 4,
      timeout: 60_000
    )
    |> Stream.run()
  end
end
