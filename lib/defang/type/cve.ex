defmodule Defang.Type.CVE do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.Type

  @impl true
  def types, do: [:cve]

  # The first year is 1999. The value is in upper case: CVE-2014-0160.
  @impl true
  def matches(text, _defanged?) do
    ~r/(?<![A-Za-z0-9_-])CVE-(?:1999|20[0-9]{2})-[0-9]{4,}+(?![A-Za-z0-9_])/i
    |> Regex.scan(text, return: :index)
    |> List.flatten()
    |> Type.parse_all(text, fn id, _before ->
      {:cve, String.upcase(id, :ascii), byte_size(id), []}
    end)
  end
end
