defmodule Defang.PropertyTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Defang.Generators

  # The types that `defang/1` changes.
  @network ~w(url email domain ipv4 ipv4_cidr ipv6 ipv6_cidr)a

  property "defang/2 gives a value that is not live, and that refang/1 restores" do
    check all {type, value} <- indicator() do
      defanged = Defang.defang(type, value)
      assert Defang.refang(defanged) == value
      assert Defang.defang(type, defanged) == defanged

      if type in @network,
        do: assert(Defang.extract(defanged, refang: false, nested: true, types: @network) == [])
    end
  end

  property "finds an indicator in any text, with its exact position" do
    check all {type, value} <- indicator(),
              raw <- one_of([constant(value), defanged(value)]),
              before <- prose(),
              # See the rule for versions.
              not String.match?(before, ~r/ver\s*\z/),
              rest <- prose(),
              max_runs: 500 do
      text = before <> raw <> " " <> rest
      start = byte_size(before)
      length = byte_size(raw)

      assert [%{type: ^type, value: ^value, raw: ^raw, start: ^start, length: ^length} = match] =
               Defang.extract(text)

      assert match.defanged == (raw != value)
    end
  end

  property "refang/1 reverts defang/1" do
    check all {_type, value} <- indicator(), before <- prose(), rest <- prose() do
      assert value |> Defang.defang() |> Defang.refang() == value

      text = before <> value <> " " <> rest
      assert text |> Defang.defang() |> Defang.refang() == Defang.refang(text)
      assert text |> Defang.defang() |> Defang.defang() == Defang.defang(text)
    end
  end

  property "accepts any binary, and positions always hold" do
    pieces =
      member_of(
        ~w<[ ] ( ) { } . : / // @ , ; ' % - _ \\ [.] [dot] (at) [:] :// hxxp http fxp> ++
          ~w<http:// https:// ftp:// localhost evil.com 1.2.3.4 fe80::1 /24 a x 1 com 。 é 🚨> ++
          [" ", "\n", "\u200B", "\\n", "\\/", "\\u003c", <<0xFF>>, <<0xE3, 0x80>>] ++
          ~w(T1059.001 0015.5d01.ca05 00:15:5d:01:ca:05 CVE-2014-0160 AS1)
      )

    check all pieces <- list_of(pieces, max_length: 30), max_runs: 5000 do
      text = IO.iodata_to_binary(pieces)
      defanged = Defang.defang(text)
      refute defanged =~ ~r/(?<![A-Za-z0-9])(https?|ftp):\/\//i
      all = Defang.extract(text, nested: true)
      outer = Defang.extract(text)

      # An IPv6 address can win from a domain, as in "fe80::1a.zip". See the README.
      for match <- Defang.extract(defanged, refang: false),
          do: refute(match.type in [:domain, :email, :url, :ipv4])

      assert defanged == defang_in_two_passes(text)

      for match <- all do
        assert binary_part(text, match.start, match.length) == match.raw
        # Whatever is left out by default overlaps one at least as long.
        assert Enum.any?(outer, fn o ->
                 o.length >= match.length and o.start < match.start + match.length and
                   match.start < o.start + o.length
               end)
      end

      assert all -- (all -- outer) == outer
    end
  end

  # `defang/1` leaves out the second pass when it is not needed.
  defp defang_in_two_passes(text) do
    for refang <- [true, false], reduce: text do
      text ->
        for match <- text |> Defang.extract(refang: refang, types: @network) |> Enum.reverse(),
            reduce: text do
          text ->
            raw = match.raw |> Defang.refang() |> String.replace([".", "@"], &"[#{&1}]")
            stop = match.start + match.length
            rest = binary_part(text, stop, byte_size(text) - stop)
            binary_part(text, 0, match.start) <> raw <> rest
        end
    end
    |> String.replace(
      ~r/((?<![A-Za-z0-9])|(?<=\\[nrt]|\\u[0-9A-Fa-f]{4}))(https?|ftp)(?=:\\?\/\\?\/)/i,
      &(&1 |> String.replace("t", "x") |> String.replace("T", "X"))
    )
  end
end
