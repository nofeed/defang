defmodule Defang.Type.URL do
  @moduledoc false
  @behaviour Defang.Type

  import Defang.Chars, only: [is_alnum: 1]

  alias Defang.{Chars, IP}
  alias Defang.Type.{Domain, IPv4}

  @impl true
  def types, do: [:url]

  # What comes before the last at sign is the userinfo, as in browsers.
  @impl true
  def candidates(text) do
    ~r/(?<![A-Za-z0-9_])(?:https?|ftp):\/\/(?:[A-Za-z0-9._~%!$&'()*+,;=:-]*+@){0,8}+(?:\[[0-9A-Fa-f:.]++\]|#{Domain.source()}\.?+)(?::[0-9]++)?+(?!%[0-9A-F]{2})/i
    |> Regex.scan(text, return: :index)
    |> List.flatten()
    |> valid(text)
    |> complete(text, 0)
  end

  # Tail-recursive on purpose. Parsing an invalid IP address raises inside `:inet`,
  # and the runtime may walk the whole stack for the stack trace. `Enum.filter/2`
  # has a frame there for every URL, which makes the time quadratic.
  defp valid(spans, text) do
    spans
    |> Enum.reduce([], fn {start, length} = span, valid ->
      if parse(binary_part(text, start, length), "") == :error, do: valid, else: [span | valid]
    end)
    |> Enum.reverse()
  end

  # Adds what follows the authority. URLs inside the previous one are skipped.
  defp complete([{start, _length} | spans], text, previous_end) when start < previous_end,
    do: complete(spans, text, previous_end)

  defp complete([{start, length} | spans], text, _previous_end) do
    <<_::binary-size(^start), _::binary-size(^length), rest::binary>> = text
    length = length + path_size(rest)
    url = text |> binary_part(start, length) |> trim()
    [{start, byte_size(url)} | complete(spans, text, start + length)]
  end

  defp complete([], _text, _previous_end), do: []

  defp path_size(<<char, _::binary>> = rest) when char in ~c"/?#", do: path_size(rest, 0)
  defp path_size(_rest), do: 0

  # Lists of URLs, with and without quotes, and Markdown links.
  defp path_size(<<separator, scheme::binary-3, _::binary>>, size)
       when separator in ~c",;" and scheme in ~w(htt hTT HTT ftp FTP),
       do: size

  defp path_size(<<?', next, _::binary>>, size) when next in ~c",;)]}>", do: size
  defp path_size(<<"](", _::binary>>, size), do: size

  defp path_size(<<char, rest::binary>>, size)
       when is_alnum(char) or char in ~c"-._~:/?#[]@!$&'()*+,;=%",
       do: path_size(rest, size + 1)

  defp path_size(<<char::utf8, rest::binary>>, size) when char > 0x7F,
    do: if(Chars.word?(char), do: path_size(rest, size + byte_size(<<char::utf8>>)), else: size)

  defp path_size(_rest, size), do: size

  # Removes trailing punctuation, and closing brackets that were not opened in the URL.
  defp trim(url), do: trim(url, excess(url, ")", "("), excess(url, "]", "["))

  defp excess(url, close, open),
    do: length(:binary.matches(url, close)) - length(:binary.matches(url, open))

  defp trim(url, parentheses, brackets) do
    kept = binary_part(url, 0, byte_size(url) - 1)

    case :binary.last(url) do
      char when char in ~c".,:;!?'*" -> trim(kept, parentheses, brackets)
      ?) when parentheses > 0 -> trim(kept, parentheses - 1, brackets)
      ?] when brackets > 0 -> trim(kept, parentheses, brackets - 1)
      _ -> url
    end
  end

  @impl true
  def parse(candidate, _before) do
    {scheme, authority, rest} = split(candidate)
    {userinfo, host, port} = split_authority(authority)

    with {host, tags} <- parse_host(host), true <- port?(port) do
      {:url, "#{String.downcase(scheme, :ascii)}://#{userinfo}#{host}#{port}#{rest}", tags: tags}
    else
      _ -> :error
    end
  end

  @doc "Splits a URL into scheme, authority and the rest, without `://`."
  @spec split(String.t()) :: {String.t(), String.t(), String.t()}
  def split(url) do
    [scheme, rest] = :binary.split(url, "://")

    case :binary.match(rest, ["/", "?", "#"]) do
      {at, 1} ->
        <<authority::binary-size(^at), rest::binary>> = rest
        {scheme, authority, rest}

      :nomatch ->
        {scheme, rest, ""}
    end
  end

  @doc "The host of a URL."
  @spec host(String.t()) :: String.t()
  def host(url) do
    {_scheme, authority, _rest} = split(url)
    {_userinfo, host, _port} = split_authority(authority)
    host
  end

  # The userinfo keeps its "@" and the port its ":".
  defp split_authority(authority) do
    [_, userinfo, host, port] =
      Regex.run(~r/\A(.*@)?(\[[^\]]*\]|[^:]*)(.*)\z/s, authority)

    {userinfo, host, port}
  end

  # The tags are those of an IP address. A domain in a URL is not ambiguous.
  defp parse_host("[" <> host) do
    with {:address, value, tags} <- host |> String.trim_trailing("]") |> IP.parse(128),
         do: {"[#{value}]", tags}
  end

  defp parse_host(host) do
    # The final dot of a fully qualified name.
    host = String.replace_suffix(host, ".", "")

    case Domain.parse(host, "") do
      {:domain, value, _tags} -> {value, []}
      :error -> with {:ipv4, value, tags: tags} <- IPv4.parse(host, ""), do: {value, tags}
    end
  end

  defp port?(""), do: true
  defp port?(":" <> digits), do: String.to_integer(digits) <= 65_535
end
