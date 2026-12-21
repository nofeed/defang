defmodule Defang.Type.ASN do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.Type

  @impl true
  def types, do: [:asn]

  # AS13335, ASN13335, ASN 13335 or ASN:13335. The value is AS13335.
  @impl true
  def matches(text) do
    ~r/(?<![A-Za-z0-9_])AS(?:N[ :]?)?(?:0|[1-9][0-9]{0,9})(?![A-Za-z0-9_])/
    |> Regex.scan(text, return: :index)
    |> List.flatten()
    |> Type.parse_all(text, &parse/2)
  end

  defp parse(candidate, _before) do
    [digits] = Regex.run(~r/[0-9]+\z/, candidate)
    number = String.to_integer(digits)

    if number <= 0xFFFFFFFF,
      do: {:asn, "AS#{number}", byte_size(candidate), tags: tags(number)},
      else: :error
  end

  # RFC 5398, RFC 6996 and RFC 7300, and AS_TRANS (RFC 6793).
  defp tags(number) when number in 64_496..64_511 or number in 65_536..65_551,
    do: [:documentation]

  defp tags(number) when number in 64_512..65_534 or number in 4_200_000_000..4_294_967_294,
    do: [:private]

  defp tags(number)
       when number in [0, 23_456, 65_535, 4_294_967_295] or number in 65_552..131_071,
       do: [:reserved]

  defp tags(_number), do: []
end
