defmodule Defang.Type.CVE do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.Type

  @impl true
  def types, do: [:cve]

  # The first year is 1999. The value is in upper case: CVE-2014-0160.
  #
  # The second alternative never matches. If only C and c could start a match, PCRE would
  # look for each of them alone before every match, up to the end of a text that has only
  # one of them, and the time would be quadratic.
  @impl true
  def matches(text, _defanged?) do
    ~r/(?<![A-Za-z0-9_-])CVE-(?:1999|20[0-9]{2})-[0-9]{4,}+(?![A-Za-z0-9_])|\x00(*FAIL)/i
    |> Regex.scan(text, return: :index)
    |> List.flatten()
    |> Type.parse_all(text, fn id, _before ->
      {:cve, String.upcase(id, :ascii), byte_size(id), []}
    end)
  end
end
