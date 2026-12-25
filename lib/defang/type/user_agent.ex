defmodule Defang.Type.UserAgent do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.Type

  # Protocols written like products: HTTP/1.1, and ports: TCP/443.
  @protocols ~w(http https rtsp sip spdy ssl tls tcp udp icmp)

  # Products with versions, such as Chrome/120.0.0.0, and comments in brackets, one space
  # apart. A name can come before a product: Mobile Safari/604.1. A comment is not
  # nested and closes, or the user agent ends before it. Mozilla starts another one. It
  # holds printable ASCII, as user agents do: no tabs, line breaks or other spaces.
  product = "[A-Za-z][A-Za-z0-9_-]{1,63}+\\/[0-9][A-Za-z0-9._+-]{0,63}+"

  item =
    "(?>\\([\\x20-\\x27\\x2a-\\x7e]{1,511}+\\)|(?:[A-Z][a-z]{1,31}+ )?(?!Mozilla\\/)#{product})"

  @regex ~r/(?<![A-Za-z0-9_.\/\\-])#{product}(?: #{item})*+(?![A-Za-z0-9_])/E

  @impl true
  def types, do: [:user_agent]

  @impl true
  def matches(text, _defanged?) do
    @regex
    |> Regex.scan(text, return: :index)
    |> List.flatten()
    |> Type.parse_all(text, &parse/2)
  end

  # Without a comment, as in curl/7.68.0, it is also how versions and dates are written:
  # Jan/2024.
  defp parse(candidate, _before) do
    [name | _] = :binary.split(candidate, "/")
    agent = String.trim_trailing(candidate, ".")
    confidence = if String.contains?(agent, "("), do: :high, else: :low

    if String.downcase(name, :ascii) in @protocols,
      do: :error,
      else: {:user_agent, agent, byte_size(agent), confidence: confidence}
  end
end
