defmodule Defang.Type.FilePath do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.{Chars, Type}

  # The top directories of Linux and macOS.
  @roots ~w(bin boot dev etc home lib lib64 media mnt opt private proc root run sbin srv sys
            tmp usr var Applications Library System Users Volumes)

  @hive "(?i:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)" <>
          "|HK(?:LM|CU|CR|U|CC))"

  @separator ~S"\\{1,2}"
  @part ~S{[^\s\\/:*?"<>|,;'\[\]]++}
  @word "(?!%|#{@hive}(?![A-Za-z0-9_]))#{@part}"
  @components "(?=#{@separator}#{@part})(?>#{@separator}#{@part}(?: #{@word})*+(?=#{@separator}))*+" <>
                "(?:#{@separator}#{@part})?"

  @windows ~r/(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))(?:[A-Za-z]:|(?<!\\)\\\\(?:\\\\)?[A-Za-z0-9._$-]++|%[A-Za-z_][A-Za-z0-9_()]{0,63}+%)#{@components}/E

  @unix ~r/(?<![A-Za-z0-9_.~:\/\\%-])(?:~(?:\/[A-Za-z0-9._+@%~-]++)++|(?:\/[A-Za-z0-9._+@%~-]++){2,}+)/E

  @impl true
  def types, do: [:windows_path, :unix_path]

  @doc "The regular expression of a registry hive, by its name or its abbreviation."
  @spec hive() :: String.t()
  def hive, do: @hive

  @doc """
  The regular expression of what follows the start of a Windows path or registry key:
  components after backslashes, doubled in escaped JSON. A component can have spaces
  only if another follows it, as in `C:\\Program Files\\x.exe`, because a space after
  the last one is where the path ends. A word after a space does not start a variable or
  a hive, so that `HKCU\\Run and HKLM\\Run` are two keys.

  Each component is matched once, so the time stays linear.
  """
  @spec components() :: String.t()
  def components, do: @components

  @doc """
  `text` with a line break for each byte that is not valid UTF-8, for each control
  character and for each byte of a space other than the plain one, as in U+3000: a path or
  key ends before them, as before a space that no component follows. Sizes and positions
  stay as they are.
  """
  @spec blank(binary()) :: binary()
  def blank(text) do
    valid = if String.valid?(text), do: text, else: blank_invalid(text, text, 0, [])
    # The spaces of Unicode but the plain one, as `[^\S ]` with the `u` flag finds them, in
    # UTF-8: a byte regex reads a megabyte in a millisecond, and that one in 30.
    ~r/(?:[\x00-\x09\x0B-\x1F\x7F]|\xC2[\x80-\x9F]|#{Chars.wide_space()})++/E
    |> Regex.replace(valid, &String.duplicate("\n", byte_size(&1)))
  end

  # `rest` is what is left of `text`, and its valid bytes from `from` are not kept yet.
  defp blank_invalid(text, <<_char::utf8, rest::binary>>, from, kept),
    do: blank_invalid(text, rest, from, kept)

  defp blank_invalid(text, <<_byte, rest::binary>>, from, kept) do
    at = byte_size(text) - byte_size(rest) - 1
    blank_invalid(text, rest, at + 1, [?\n, binary_part(text, from, at - from) | kept])
  end

  defp blank_invalid(text, "", from, kept),
    do: IO.iodata_to_binary(Enum.reverse(kept, [binary_part(text, from, byte_size(text) - from)]))

  @doc """
  Parses with `parser` a path or key that `regex` found, without what ends a sentence after
  it: dots, a closing bracket that opens nowhere in it, a final separator and format
  characters. If what is left is no longer a path or key, as `C:` of `C:\\)`, gives `:error`.
  """
  @spec parse(String.t(), {Regex.t(), (String.t() -> Type.parsed() | :error)}) ::
          Type.parsed() | :error
  def parse(candidate, {regex, parser}) do
    path =
      candidate
      |> String.to_charlist()
      |> Enum.reverse()
      |> trim(unopened(candidate))
      |> Enum.reverse()
      |> List.to_string()

    size = byte_size(path)

    case Regex.run(regex, path, return: :index) do
      [{0, ^size} | _] -> parser.(path)
      _none -> :error
    end
  end

  # The characters from the last, so that each is read a fixed number of times.
  defp trim([char | rest], unopened) when char in ~c"./\\", do: trim(rest, unopened)
  defp trim([?) | rest], unopened) when unopened > 0, do: trim(rest, unopened - 1)

  defp trim([char | rest] = path, unopened) do
    if char > 0x7F and <<char::utf8>> =~ ~r/\p{Cf}/u,
      do: trim(rest, unopened),
      else: trim_words(path, unopened)
  end

  defp trim([], _unopened), do: []

  # Without a separator after it, the last component ends at its first space.
  defp trim_words(path, unopened) do
    {component, before} = Enum.split_while(path, &(&1 not in ~c"/\\"))

    case component |> Enum.reverse() |> Enum.split_while(&(&1 != ?\s)) do
      {_component, []} -> path
      {word, cut} -> trim(Enum.reverse(word, before), unopened - unopened(List.to_string(cut)))
    end
  end

  defp unopened(text),
    do: length(:binary.matches(text, ")")) - length(:binary.matches(text, "("))

  @doc "A path or key with its backslashes doubled everywhere, as in JSON, gets single ones."
  @spec unescape(String.t()) :: String.t()
  def unescape(path) do
    if path |> String.replace("\\\\", "") |> String.contains?("\\"),
      do: path,
      else: String.replace(path, "\\\\", "\\")
  end

  @impl true
  def matches(text, _defanged?) do
    blanked = blank(text)

    for {regex, parser} <- [{@windows, &windows/1}, {@unix, &unix/1}],
        found <-
          regex
          |> Regex.scan(blanked, return: :index)
          |> List.flatten()
          |> Type.parse_all(text, fn path, _before -> parse(path, {regex, parser}) end),
        do: found
  end

  # With every backslash doubled, "\\\\server\\\\share" would be \server\share, which is not a
  # path. It is not sure to be one with single backslashes either.
  defp windows(path) do
    case unescape(path) do
      <<?\\, char, _::binary>> when char != ?\\ -> :error
      value -> {:windows_path, value, byte_size(path), []}
    end
  end

  defp unix(path) do
    root? =
      case String.split(path, "/", parts: 3) do
        ["~" | _] -> true
        ["", root, _] -> root in @roots
      end

    {:unix_path, path, byte_size(path), confidence: if(root?, do: :high, else: :low)}
  end
end
