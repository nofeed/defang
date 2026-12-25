defmodule Defang.Type.Attack do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.Type

  # How far before an identifier its context can be, in bytes.
  @context 128

  @impl true
  def types, do: [:mitre_attack]

  # Techniques (T1059, T1059.001), tactics (TA0001), groups (G0007), software (S0154)
  # and mitigations (M1036), in upper case. The first digit is 0 or 1 in all of them.
  @impl true
  def matches(text, _defanged?) do
    ~r/(?<![A-Za-z0-9_.-])(?:TA0[01][0-9]{2}|T[01][0-9]{3}(?:\.[0-9]{3})?|[GSM][01][0-9]{3})(?![A-Za-z0-9_]|\.[0-9])/
    |> Regex.scan(text, return: :index)
    |> List.flatten()
    |> Type.parse_all(text, &parse/2)
  end

  # Groups, software and mitigations look like product and model numbers, unless MITRE
  # or ATT&CK is named before them on the same line.
  defp parse(<<"T", _::binary>> = id, _before), do: {:mitre_attack, id, byte_size(id), []}

  defp parse(id, before) do
    nearby = binary_part(before, byte_size(before), -min(byte_size(before), @context))
    line = nearby |> :binary.split("\n", [:global]) |> List.last() |> String.downcase(:ascii)
    confidence = if :binary.match(line, ["mitre", "att&ck"]) == :nomatch, do: :low, else: :high
    {:mitre_attack, id, byte_size(id), confidence: confidence}
  end
end
