defmodule Defang.Keccak do
  @moduledoc false
  # Keccak-256, with the padding of the original Keccak that Monero uses. The SHA-3 of
  # `:crypto` pads differently and gives other hashes.

  import Bitwise

  @rate 136
  @mask 0xFFFFFFFF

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

  # Each lane of 64 bits is kept as two halves of 32, high and low, at indexes i and
  # i + 25 of the state: integers of 64 bits would be big integers on the BEAM.
  @round_constants for constant <- @round_constants, do: {constant >>> 32, constant &&& @mask}

  @spec hash(binary()) :: <<_::256>>
  def hash(data) do
    fill = @rate - rem(byte_size(data), @rate)
    padding = if fill == 1, do: <<0x81>>, else: <<0x01, 0::size((fill - 2) * 8), 0x80>>
    state = absorb(data <> padding, Tuple.duplicate(0, 50))
    for i <- 0..3, into: <<>>, do: <<elem(state, i + 25)::little-32, elem(state, i)::little-32>>
  end

  defp absorb(<<block::binary-size(@rate), rest::binary>>, state) do
    lanes = for <<low::little-32, high::little-32 <- block>>, do: {high, low}

    state =
      lanes
      |> Enum.with_index()
      |> Enum.reduce(state, fn {{high, low}, i}, state ->
        state
        |> put_elem(i, bxor(elem(state, i), high))
        |> put_elem(i + 25, bxor(elem(state, i + 25), low))
      end)

    absorb(rest, Enum.reduce(@round_constants, state, &round/2))
  end

  defp absorb(<<>>, state), do: state

  # One round, generated from the tables, with lane (x, y) at index x + 5 * y in
  # variables: theta, then rho and pi, which move lane (x, y) to (y, 2x + 3y), then chi
  # and iota. Every operation works on both halves of a lane.
  lane = &{Macro.var(:"#{&1}#{&2}_high", __MODULE__), Macro.var(:"#{&1}#{&2}_low", __MODULE__)}

  # A half shifted left, without going past 32 bits.
  shift = &quote(do: (unquote(&1) &&& unquote((1 <<< (32 - &2)) - 1)) <<< unquote(&2))

  # Past 32 bits, the halves swap first.
  rotate = fn
    {high, low}, 0 ->
      {high, low}

    {high, low}, 32 ->
      {low, high}

    {high, low}, by ->
      {high, low, by} = if by < 32, do: {high, low, by}, else: {low, high, by - 32}

      {quote(do: unquote(shift.(high, by)) ||| unquote(low) >>> unquote(32 - by)),
       quote(do: unquote(shift.(low, by)) ||| unquote(high) >>> unquote(32 - by))}
  end

  bind = fn {high, low}, {high_value, low_value} ->
    quote do
      unquote(high) = unquote(high_value)
      unquote(low) = unquote(low_value)
    end
  end

  xor = fn {h1, l1}, {h2, l2} ->
    {quote(do: bxor(unquote(h1), unquote(h2))), quote(do: bxor(unquote(l1), unquote(l2)))}
  end

  theta =
    for x <- 0..4 do
      bind.(lane.(:c, x), 0..4 |> Enum.map(&lane.(:a, x + 5 * &1)) |> Enum.reduce(&xor.(&2, &1)))
    end ++
      for x <- 0..4 do
        bind.(lane.(:d, x), xor.(lane.(:c, rem(x + 4, 5)), rotate.(lane.(:c, rem(x + 1, 5)), 1)))
      end

  rho_pi =
    for i <- 0..24 do
      {x, y} = {rem(i, 5), div(i, 5)}

      quote do
        unquote(bind.(lane.(:e, i), xor.(lane.(:a, i), lane.(:d, x))))

        unquote(
          bind.(
            lane.(:b, y + 5 * rem(2 * x + 3 * y, 5)),
            rotate.(lane.(:e, i), elem(@rotations, i))
          )
        )
      end
    end

  chi =
    for i <- 0..24 do
      {x, y} = {rem(i, 5), div(i, 5)}
      {high, low} = lane.(:b, i)
      {next_high, next_low} = lane.(:b, rem(x + 1, 5) + 5 * y)
      {after_high, after_low} = lane.(:b, rem(x + 2, 5) + 5 * y)

      {quote(do: bxor(unquote(high), band(bxor(unquote(next_high), @mask), unquote(after_high)))),
       quote(do: bxor(unquote(low), band(bxor(unquote(next_low), @mask), unquote(after_low))))}
    end

  [{first_high, first_low} | rest] = chi
  {highs, lows} = Enum.unzip(rest)
  {state_highs, state_lows} = 0..24 |> Enum.map(&lane.(:a, &1)) |> Enum.unzip()

  defp round(
         {constant_high, constant_low},
         {unquote_splicing(state_highs), unquote_splicing(state_lows)}
       ) do
    unquote_splicing(theta)
    unquote_splicing(rho_pi)

    {bxor(unquote(first_high), constant_high), unquote_splicing(highs),
     bxor(unquote(first_low), constant_low), unquote_splicing(lows)}
  end
end
