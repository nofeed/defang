defmodule Defang.Type.Bitcoin do
  @moduledoc false
  @behaviour Defang.Type

  import Bitwise

  alias Defang.{Base58, Type}

  # Bech32 (BIP 173) and bech32m (BIP 350).
  @charset ~c"qpzry9x8gf2tvdw0s3jn54khce6mua7l"
  @values @charset |> Enum.with_index() |> Map.new()
  @generator [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
  @bech32 1
  @bech32m 0x2BC830A3

  @impl true
  def types, do: [:bitcoin]

  # Addresses of the main network: base 58 ones start with 1 or 3, and segwit ones
  # with bc1.
  @impl true
  def matches(text) do
    ~r/(?<![A-Za-z0-9_])(?:[13]#{Base58.char()}{25,34}|(?i:bc1[#{@charset}]{6,87}))(?![A-Za-z0-9_])/
    |> Regex.scan(text, return: :index)
    |> List.flatten()
    |> Type.parse_all(text, &parse/2)
  end

  defp parse(<<b, c, ?1, _::binary>> = candidate, _before) when b in ~c"bB" and c in ~c"cC",
    do: segwit(candidate)

  defp parse(candidate, _before), do: base58(candidate)

  # A version, 20 bytes and 4 of checksum. Each leading 1 is a zero byte.
  defp base58(candidate) do
    digits = String.trim_leading(candidate, "1")
    zeros = byte_size(candidate) - byte_size(digits)

    with <<version, _::binary-20, checksum::binary-4>> = payload <-
           <<0::size(zeros * 8), :binary.encode_unsigned(Base58.decode(digits))::binary>>,
         true <- version in [0, 5],
         <<^checksum::binary-4, _::binary>> <- double_sha256(binary_part(payload, 0, 21)) do
      {:bitcoin, candidate, byte_size(candidate), []}
    else
      _ -> :error
    end
  end

  defp double_sha256(data), do: :crypto.hash(:sha256, :crypto.hash(:sha256, data))

  # Either case, but not both. The value is in lower case.
  defp segwit(candidate) do
    address = String.downcase(candidate, :ascii)

    with true <- candidate in [address, String.upcase(candidate, :ascii)],
         true <- byte_size(address) <= 90,
         "bc1" <> data = address,
         values = for(<<char <- data>>, do: @values[char]),
         {:ok, version, program} <- witness(values),
         true <- polymod([3, 3, 0, 2, 3] ++ values) == constant(version),
         true <- program_size?(version, byte_size(program)) do
      {:bitcoin, address, byte_size(candidate), []}
    else
      _ -> :error
    end
  end

  # Version 0 has the checksum of bech32, and the later ones that of bech32m.
  defp constant(0), do: @bech32
  defp constant(_version), do: @bech32m

  defp program_size?(0, size), do: size in [20, 32]
  defp program_size?(version, size), do: version <= 16 and size in 2..40

  # The version, then the program in groups of 5 bits, then 6 values of checksum.
  defp witness([version | rest]) when length(rest) >= 6 do
    groups = Enum.drop(rest, -6)
    bits = for value <- groups, into: <<>>, do: <<value::5>>
    padding = rem(bit_size(bits), 8)
    size = bit_size(bits) - padding
    <<program::bitstring-size(^size), pad::size(^padding)>> = bits

    if padding < 5 and pad == 0, do: {:ok, version, program}, else: :error
  end

  defp witness(_values), do: :error

  defp polymod(values) do
    Enum.reduce(values, 1, fn value, checksum ->
      top = checksum >>> 25
      checksum = bxor((checksum &&& 0x1FFFFFF) <<< 5, value)

      for {generator, bit} <- Enum.with_index(@generator),
          (top >>> bit &&& 1) == 1,
          reduce: checksum do
        checksum -> bxor(checksum, generator)
      end
    end)
  end
end
