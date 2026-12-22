defmodule Defang.KeccakTest.Reference do
  @moduledoc false
  # Keccak-256 as defang 0.3.0 computed it, to check the faster one against.

  import Bitwise

  @rate 136
  @mask 0xFFFFFFFFFFFFFFFF

  @round_constants [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008
  ]

  # The rotation of each lane, at index x + 5 * y.
  @rotations {0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2,
              61, 56, 14}

  @spec hash(binary()) :: <<_::256>>
  def hash(data) do
    fill = @rate - rem(byte_size(data), @rate)
    padding = if fill == 1, do: <<0x81>>, else: <<0x01, 0::size((fill - 2) * 8), 0x80>>

    state =
      for <<block::binary-size(@rate) <- data <> padding>>, reduce: List.duplicate(0, 25) do
        state -> state |> absorb(block) |> permute()
      end

    for lane <- Enum.take(state, 4), into: <<>>, do: <<lane::little-64>>
  end

  defp absorb(state, block) do
    lanes = for <<lane::little-64 <- block>>, do: lane
    {first, rest} = Enum.split(state, length(lanes))
    Enum.zip_with(first, lanes, &bxor/2) ++ rest
  end

  defp permute(state), do: Enum.reduce(@round_constants, state, &round/2)

  defp round(constant, state) do
    a = List.to_tuple(state)
    c = for x <- 0..4, do: Enum.reduce(0..4, 0, &bxor(&2, elem(a, x + 5 * &1)))
    c = List.to_tuple(c)
    d = for x <- 0..4, do: bxor(elem(c, rem(x + 4, 5)), rotate(elem(c, rem(x + 1, 5)), 1))
    d = List.to_tuple(d)

    # Theta, then rho and pi: lane (x, y) moves to (y, 2x + 3y).
    b =
      for i <- 0..24, into: %{} do
        {x, y} = {rem(i, 5), div(i, 5)}
        lane = bxor(elem(a, i), elem(d, x))
        {y + 5 * rem(2 * x + 3 * y, 5), rotate(lane, elem(@rotations, i))}
      end

    [first | rest] =
      for i <- 0..24 do
        {x, y} = {rem(i, 5), div(i, 5)}
        not_next = bxor(b[rem(x + 1, 5) + 5 * y], @mask)
        bxor(b[i], band(not_next, b[rem(x + 2, 5) + 5 * y]))
      end

    [bxor(first, constant) | rest]
  end

  defp rotate(lane, by), do: band(lane <<< by ||| lane >>> (64 - by), @mask)
end

defmodule Defang.KeccakTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias Defang.KeccakTest.Reference

  property "gives the hashes of the reference, over one block and more" do
    check all data <- binary(max_length: 300), max_runs: Defang.Generators.runs(500) do
      assert Defang.Keccak.hash(data) == Reference.hash(data)
    end
  end

  test "every size around a block, where the padding changes" do
    for size <- Enum.concat(130..140, 268..275) do
      data = :binary.copy("a", size)
      assert Defang.Keccak.hash(data) == Reference.hash(data), "#{size} bytes"
    end
  end
end
