defmodule Defang.Type.URL do
  @moduledoc false
  @behaviour Defang.Type

  import Defang.Chars, only: [is_alnum: 1]

  alias Defang.{Chars, IP, Type}
  alias Defang.Type.{Domain, IPv4}

  # Longer URLs are rare, and many tools refuse them. The host of one is still a domain or
  # an address.
  @max_size 2_048

  # What comes before the last at sign is the userinfo, as in browsers. The groups
  # are the scheme, the userinfo, the host and the port, which can be empty. A port is
  # not the start of an IPv4 address, as in "http://evil.com:1.2.3.4".
  @regex ~r/(?<![A-Za-z0-9_])(https?|ftp):\/\/((?:[A-Za-z0-9._~%!$&'()*+,;=:-]*+@){0,8}+)(\[[0-9A-Fa-f:.]++\]|#{Domain.source()}\.?+)((?>:[0-9]++(?!\.[0-9])|:(?=[\/?#])|))(?!%[0-9A-F]{2})/iE

  @impl true
  def types, do: [:url]

  @doc """
  Parses a URL that is all of `value`, as feeds give URLs as they were seen. The host is a
  domain by its form only, as `Defang.Type.Domain.parse_value/1` reads one. After the host
  and port, the URL can hold any character but spaces. In a text, quotes, pipes and
  brackets end a URL, and a final dot or bracket ends a sentence.
  """
  @spec parse_value(binary()) :: Type.parsed() | :error
  def parse_value(value) do
    with [{0, {:url, url, size, extra}} | _] <- scan(value, &parse_form/3),
         nil <- extra[:confidence],
         rest = binary_part(value, size, byte_size(value) - size),
         # The rest is a path: it does not go on with the host or port.
         true <-
           rest == "" or String.starts_with?(rest, ["/", "?", "#"]) or
             Regex.match?(~r/\A[^:]++:\/\/[^\/?#]*+[\/?#]/, url),
         true <- not String.contains?(rest, " ") and byte_size(url <> rest) <= @max_size do
      {:url, url <> rest, byte_size(value), extra}
    else
      _ -> :error
    end
  end

  # Tail-recursive on purpose. Parsing an invalid IP address raises inside `:inet`,
  # and the runtime may walk the whole stack for the stack trace. A frame there for
  # every URL would make the time quadratic.
  @impl true
  def matches(text, defanged?), do: scan(text, &parse_host(&1, &2, &3, defanged?))

  defp scan(text, parse_host) do
    @regex
    |> Regex.scan(text, return: :index)
    |> Enum.reduce({[], 0}, fn [{start, _length} | _] = spans, {found, previous_end} ->
      # URLs inside the previous one are skipped, also inside one that is too long.
      with true <- start >= previous_end, {parsed, size} <- parse(spans, text, parse_host) do
        {[{start, parsed} | found], start + size}
      else
        _ -> {found, previous_end}
      end
    end)
    |> elem(0)
    |> Enum.reject(fn {_start, {:url, value, _size, _extra}} -> byte_size(value) > @max_size end)
    |> Enum.reverse()
  end

  # The URL, and the size of the text to skip. A host can be only the start of the
  # labels, and then the URL ends there: "http://evil.com.Then".
  defp parse([{start, length} | groups], text, parse_host) do
    [_scheme, _userinfo, {host_start, _size}, _port] = groups
    [scheme, userinfo, host, port] = for {at, size} <- groups, do: binary_part(text, at, size)
    # The final dot of a fully qualified name.
    host = String.replace_suffix(host, ".", "")

    rest = binary_part(text, start + length, byte_size(text) - start - length)
    origin_port = origin_port(port)
    # Here no space can be missing after the host.
    goes_on? =
      origin_port != :error and (port != "" or String.starts_with?(rest, ["/", "?", "#"]))

    with {value, size, tags} <- parse_host.(host, host_start, goes_on?) do
      origin = "#{String.downcase(scheme, :ascii)}://#{userinfo}#{value}"
      extra = [tags: tags, host: value]

      cond do
        size < byte_size(host) ->
          size = byte_size(scheme) + 3 + byte_size(userinfo) + size
          {{:url, origin, size, [confidence: :low] ++ extra}, size}

        origin_port != :error ->
          size = length + path_size(rest)
          url = text |> binary_part(start, size) |> trim()
          path = binary_part(url, byte_size(url), -max(byte_size(url) - length, 0))
          {{:url, "#{origin}#{origin_port}#{path}", byte_size(url), extra}, size}

        true ->
          :error
      end
    end
  end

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

  # The host, how much of the text it takes, and the tags of an IP address. A domain in
  # a URL is not ambiguous.
  defp parse_host("[" <> address = host, _start, _goes_on?, _defanged?) do
    with {value, tags} <- address |> String.trim_trailing("]") |> IP.host(),
         do: {"[#{value}]", byte_size(host), tags}
  end

  defp parse_host(host, start, goes_on?, defanged?) do
    unknown? = fn dot, size ->
      (goes_on? and size == byte_size(host)) or
        defanged?.(start + dot, start + dot + 1, size - dot - 1)
    end

    with :error <- Domain.parse(host, unknown?),
         [] <- IPv4.matches(host, defanged?) do
      case Domain.parse_value(host) do
        {:domain, value, size, tags: [:unknown_tld]} -> {value, size, [:unknown_tld]}
        _known_or_invalid -> :error
      end
    else
      {:domain, value, size, extra} -> {value, size, extra[:tags] -- [:ambiguous]}
      [{0, {:ipv4, value, size, extra}} | _] -> {value, size, extra[:tags]}
      _inside -> :error
    end
  end

  defp parse_form(host, start, goes_on?) do
    case Domain.parse_value(host) do
      {:domain, value, size, extra} -> {value, size, extra[:tags]}
      :error -> parse_host(host, start, goes_on?, fn _at, _label, _size -> false end)
    end
  end

  # An empty port is left out.
  defp origin_port(":" <> digits) when digits != "",
    do: with(number when is_integer(number) <- port(digits), do: ":#{number}")

  defp origin_port(_empty), do: ""

  @doc "The number of a port, written in digits, without its leading zeros: `080` is 80."
  @spec port(String.t()) :: 1..65_535 | :error
  def port(digits) do
    case String.to_integer(digits) do
      number when number in 1..65_535 -> number
      _out_of_range -> :error
    end
  end
end
