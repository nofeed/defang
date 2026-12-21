defmodule Defang.Base58 do
  @moduledoc false
  # The base 58 of Bitcoin and Monero, which leaves out 0, O, I and l.

  @alphabet ~c"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
  @digits @alphabet |> Enum.with_index() |> Map.new()

  @doc "The regular expression of a base 58 character."
  @spec char() :: String.t()
  def char, do: "[1-9A-HJ-NP-Za-km-z]"

  @doc "The number that the digits write. The caller has checked them."
  @spec decode(binary()) :: non_neg_integer()
  def decode(digits), do: for(<<digit <- digits>>, reduce: 0, do: (n -> n * 58 + @digits[digit]))
end
