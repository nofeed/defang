defmodule Defang.PropertyTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Defang.Generators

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
          [" ", "\n", "\u200B", "\\n", "\\/", "\\u003c", <<0xFF>>, <<0xE3, 0x80>>]
      )

    check all pieces <- list_of(pieces, max_length: 30), max_runs: 2000 do
      text = IO.iodata_to_binary(pieces)
      defanged = Defang.defang(text)
      refute defanged =~ ~r/(?<![A-Za-z0-9])(https?|ftp):\/\//i
      all = Defang.extract(text, nested: true)
      outer = Defang.extract(text)

      live = Defang.extract(defanged, types: [:domain, :email, :url], refang: false, nested: true)

      for match <- live,
          do: refute({match.type, match.value} in Enum.map(outer, &{&1.type, &1.value}))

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
end
