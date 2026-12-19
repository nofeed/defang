defmodule Defang.Generators do
  @moduledoc false

  import ExUnitProperties
  import StreamData

  @tlds ~w(com net org info io ru cn co.uk xyz)

  @doc "An indicator as {type, value}, in normalised form."
  def indicator, do: one_of([ipv4(), ipv4_cidr(), ipv6(), domain(), url(), email(), hash()])

  def ipv4 do
    gen(all octets <- list_of(integer(0..255), length: 4), do: {:ipv4, Enum.join(octets, ".")})
  end

  def ipv4_cidr do
    gen(
      all {:ipv4, address} <- ipv4(),
          prefix <- integer(0..32),
          do: {:ipv4_cidr, "#{address}/#{prefix}"}
    )
  end

  def ipv6 do
    gen all groups <- list_of(one_of([constant(0), integer(0..0xFFFF)]), length: 7) do
      address = List.to_tuple([0x2001 | groups])
      {:ipv6, address |> :inet.ntoa() |> List.to_string()}
    end
  end

  def domain do
    gen all labels <- list_of(label(), min_length: 1, max_length: 3), tld <- member_of(@tlds) do
      {:domain, Enum.join(labels ++ [tld], ".")}
    end
  end

  def url do
    gen all scheme <- member_of(~w(http https ftp)),
            {_, host} <- one_of([domain(), ipv4()]),
            port <- one_of([constant(""), map(integer(1..65_535), &":#{&1}")]),
            path <- list_of(string([?a..?z, ?A..?Z, ?0..?9, ?_, ?%, ?=], min_length: 1)) do
      {:url, "#{scheme}://#{host}#{port}#{Enum.map(path, &"/#{&1}")}"}
    end
  end

  def email do
    gen all local <- list_of(label(), min_length: 1, max_length: 2), {_, domain} <- domain() do
      {:email, "#{Enum.join(local, ".")}@#{domain}"}
    end
  end

  def hash do
    gen(
      all {type, size} <- member_of(md5: 32, sha1: 40, sha256: 64, sha512: 128),
          digits <- string([?0..?9, ?a..?f], length: size),
          do: {type, digits}
    )
  end

  @doc "Writes an indicator in one of the ways people defang."
  def defanged(text) do
    gen all dot <- member_of(["[.]", "(.)", "{.}", "[dot]", "(DOT)", " [.] ", "\\.", "[.", ".]"]),
            at <- member_of(["[@]", "[at]", "(at)", " [AT] ", "@"]),
            scheme <- member_of([&hxxp/1, &(&1 |> hxxp() |> String.upcase()), & &1]),
            separator <- member_of(["://", "[://]", "[:]//", ":[//]"]) do
      case String.split(text, "://") do
        [scheme_name, rest] ->
          [host | path] = String.split(rest, "/")

          Enum.join(
            [scheme.(scheme_name) <> separator <> String.replace(host, ".", dot) | path],
            "/"
          )

        [text] ->
          text |> String.replace(".", dot) |> String.replace("@", at)
      end
    end
  end

  defp hxxp(scheme), do: String.replace(scheme, "t", "x")

  @doc "Words in several scripts and punctuation, without indicators."
  def prose do
    words =
      one_of([
        string(?a..?z, min_length: 1, max_length: 8),
        member_of([
          "é",
          "пример",
          "攻撃",
          "🚨",
          "👩‍💻",
          "1.2",
          "x::y",
          "(",
          ")",
          "...",
          "<b>",
          <<0xFF>>
        ])
      ])

    gen all words <- list_of(words, max_length: 6),
            separators <- list_of(member_of([" ", "\n", ", ", "\t"]), length: length(words)) do
      words
      |> Enum.zip(separators)
      |> Enum.map_join(fn {word, separator} -> word <> separator end)
    end
  end

  defp label do
    gen(
      all first <- string(?a..?z, length: 1),
          middle <- string([?a..?z, ?0..?9, ?-], max_length: 10),
          last <- string([?a..?z, ?0..?9], length: 1),
          do: first <> middle <> last
    )
  end
end
