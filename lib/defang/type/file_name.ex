defmodule Defang.Type.FileName do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.Type
  alias Defang.Type.Domain

  # Extensions of files that alerts and reports name: programs, scripts, documents,
  # archives, disk images and keys. Extensions that are also TLDs give domains, as
  # `setup.sh` does, so most of those are left out.
  @extensions ~w(exe dll sys scr cpl ocx drv efi msi msp msix appx bat cmd ps1 psm1 psd1 vbs
                 vbe js jse mjs wsf wsh hta lnk url scf iso img vhd vhdx dmg pkg apk ipa jar
                 class war elf bin so dylib deb rpm sh bash zsh py pyc rb pl php jsp aspx asp
                 doc docx docm dot dotm xls xlsx xlsm xlsb xla xlam ppt pptx pptm rtf pdf one
                 txt csv log ini cfg conf json xml yml yaml dat db sqlite tmp bak old
                 zip rar 7z gz tgz tar bz2 xz cab
                 html htm svg eml msg pem crt cer der p12 pfx key ovpn rdp)

  # The words as a regular expression that reads each letter once, d(?:ll|oc[xm]?) and so
  # on, which is faster than trying every word in turn.
  trie = fn trie, words ->
    words
    |> Enum.group_by(&binary_part(&1, 0, 1), &binary_part(&1, 1, byte_size(&1) - 1))
    |> Enum.map_join("|", fn {first, rests} ->
      case Enum.reject(rests, &(&1 == "")) do
        [] -> first
        more -> "#{first}(?:#{trie.(trie, more)})#{if "" in rests, do: "?"}"
      end
    end)
  end

  @regex ~r/(?<![A-Za-z0-9_.%-])[A-Za-z0-9_][A-Za-z0-9_.-]{0,250}\.(?i:#{trie.(trie, @extensions)})(?![A-Za-z0-9_])/E

  @spec extension?(String.t()) :: boolean()
  def extension?(label), do: String.downcase(label, :ascii) in @extensions

  @impl true
  def types, do: [:file_name]

  # A name and one of the extensions, not inside a dotted name: not b.exe in a.b.exe.
  # Names of JavaScript libraries, such as Node.js, and calls in code, such as
  # console.log(, have low confidence.
  @impl true
  def matches(text, _defanged?) do
    @regex
    |> Regex.scan(text, return: :index)
    |> List.flatten()
    |> Type.parse_all(text, &parse/2)
    |> Enum.map(fn {start, {type, value, size, _opts}} = found ->
      if binary_part(text, start + size, min(1, byte_size(text) - start - size)) == "(",
        do: {start, {type, value, size, confidence: :low}},
        else: found
    end)
  end

  # A name that is also a domain, as setup.sh is, is left to the domain, which is tagged
  # `:ambiguous` if its TLD is a common extension.
  defp parse(candidate, _before) do
    case Domain.parse(candidate, fn _dot, _size -> false end) do
      {:domain, _domain, size, _opts} when size == byte_size(candidate) ->
        :error

      _not_a_domain ->
        confidence = if library?(candidate), do: :low, else: :high
        {:file_name, candidate, byte_size(candidate), confidence: confidence}
    end
  end

  # A capital, then small letters: Node.js, Vue.js.
  defp library?(<<first, rest::binary>>) when first in ?A..?Z do
    case String.split(rest, ".") do
      [word, "js"] -> word != "" and lower?(word)
      _other -> false
    end
  end

  defp library?(_name), do: false

  defp lower?(<<char, rest::binary>>) when char in ?a..?z, do: lower?(rest)
  defp lower?(rest), do: rest == ""
end
