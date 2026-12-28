defmodule Defang.Type.Monero do
  @moduledoc false
  @behaviour Defang.Type

  import Bitwise

  alias Defang.{Base58, Keccak, Type}

  # Monero writes base 58 in blocks of 11 characters for 8 bytes. A last, shorter block
  # has one of these sizes.
  @block_bytes %{2 => 1, 3 => 2, 5 => 3, 6 => 4, 7 => 5, 9 => 6, 10 => 7, 11 => 8}

  # The network byte of addresses on the main network, and their size in characters:
  # standard and subaddresses, or integrated ones with a payment ID.
  @prefixes %{0x12 => 95, 0x2A => 95, 0x13 => 106}

  @regex ~r/(?<![A-Za-z0-9_])[48]#{Base58.char()}{94}(?:#{Base58.char()}{11})?(?![A-Za-z0-9_])/E

  @impl true
  def types, do: [:monero]

  @impl true
  def matches(text, _defanged?) do
    @regex
    |> Regex.scan(text, return: :index)
    |> List.flatten()
    |> Type.parse_all(text, &parse/2)
  end

  defp parse(candidate, _before) do
    size = byte_size(candidate)

    with {:ok, payload} <- decode(candidate, <<>>),
         <<prefix, _::binary>> <- payload,
         ^size <- @prefixes[prefix],
         data_size = byte_size(payload) - 4,
         <<data::binary-size(^data_size), checksum::binary>> = payload,
         <<^checksum::binary-4, _::binary>> <- Keccak.hash(data) do
      {:monero, candidate, size, []}
    else
      _ -> :error
    end
  end

  defp decode(<<block::binary-11, rest::binary>>, bytes) when rest != "",
    do: with({:ok, block} <- block(block), do: decode(rest, bytes <> block))

  defp decode(block, bytes), do: with({:ok, block} <- block(block), do: {:ok, bytes <> block})

  defp block(digits) do
    bits = @block_bytes[byte_size(digits)] * 8
    number = Base58.decode(digits)
    if number < 1 <<< bits, do: {:ok, <<number::size(bits)>>}, else: :error
  end
end
