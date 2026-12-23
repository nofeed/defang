defmodule Defang.Type.FilePath do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.Type

  # The top directories of Linux and macOS.
  @roots ~w(bin boot dev etc home lib lib64 media mnt opt private proc root run sbin srv sys
            tmp usr var Applications Library System Users Volumes)

  @impl true
  def types, do: [:windows_path, :unix_path]

  @doc "The regular expression of a registry hive, by its name or its abbreviation."
  @spec hive() :: String.t()
  def hive,
    do:
      "(?i:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)" <>
        "|HK(?:LM|CU|CR|U|CC))"

  @doc """
  The regular expression of what follows the start of a Windows path or registry key:
  components after backslashes, doubled in escaped JSON. A component can have spaces
  only if another follows it, as in `C:\\Program Files\\x.exe`, because a space after
  the last one is where the path ends. A word after a space does not start a variable or
  a hive, so that `HKCU\\Run and HKLM\\Run` are two keys.

  Each component is matched once, so the time stays linear.
  """
  @spec components() :: String.t()
  def components do
    separator = ~S"\\{1,2}"
    part = ~S{[^\s\\/:*?"<>|,;'\[\]]++}
    word = "(?!%|#{hive()}(?![A-Za-z0-9_]))#{part}"

    "(?=#{separator}#{part})(?>#{separator}#{part}(?: #{word})*+(?=#{separator}))*+" <>
      "(?:#{separator}#{part})?"
  end

  @doc """
  `text` with a line break for each byte that is not valid UTF-8 and for each byte of a
  space other than the plain one, as in U+3000: a path or key ends before them, as before
  a space that no component follows. Sizes and positions stay as they are.
  """
  @spec blank(binary()) :: binary()
  def blank(text) do
    valid = if String.valid?(text), do: text, else: blank_invalid(text, text, 0, [])
    # The spaces of Unicode but the plain one, as `[^\S ]` with the `u` flag finds them, in
    # UTF-8: a byte regex reads a megabyte in a millisecond, and that one in 30.
    ~r/(?:[\t-\r]|\xC2[\x85\xA0]|\xE1(?:\x9A\x80|\xA0\x8E)|\xE2(?:\x80[\x80-\x8A\xA8\xA9\xAF]|\x81\x9F)|\xE3\x80\x80)++/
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
  it, until nothing changes: dots, a closing bracket that opens nowhere in it, and a final
  separator. If what is left is no longer a path or key, as `C:` of `C:\\)`, gives `:error`.
  """
  @spec parse(String.t(), binary(), {Regex.t(), (String.t() -> Type.parsed())}) ::
          Type.parsed() | :error
  def parse(candidate, before, {regex, parser}) do
    path = trim(candidate)
    size = byte_size(path)

    case Regex.run(regex, path, return: :index) do
      [{0, ^size} | _] -> parser.(path)
      [{0, size} | _] -> parse(binary_part(path, 0, size), before, {regex, parser})
      _none -> :error
    end
  end

  defp trim(path) do
    trimmed =
      cond do
        String.ends_with?(path, [".", "/", "\\"]) -> String.slice(path, 0..-2//1)
        String.ends_with?(path, ")") and unbalanced?(path) -> String.slice(path, 0..-2//1)
        true -> path
      end

    if trimmed == path, do: path, else: trim(trimmed)
  end

  @doc "A path or key with its backslashes doubled everywhere, as in JSON, gets single ones."
  @spec unescape(String.t()) :: String.t()
  def unescape(path) do
    if path |> String.replace("\\\\", "") |> String.contains?("\\"),
      do: path,
      else: String.replace(path, "\\\\", "\\")
  end

  defp unbalanced?(path),
    do: length(:binary.matches(path, "(")) < length(:binary.matches(path, ")"))

  # A drive, a network share or an environment variable, then components. Unix paths
  # start with a slash and have two components at least, or start with ~/.
  @impl true
  def matches(text) do
    windows =
      ~r/(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))(?:[A-Za-z]:|(?<!\\)\\\\(?:\\\\)?[A-Za-z0-9._$-]++|%[A-Za-z_][A-Za-z0-9_()]{0,63}+%)#{components()}/

    unix =
      ~r/(?<![A-Za-z0-9_.~:\/\\%-])(?:~(?:\/[A-Za-z0-9._+@%~-]++)++|(?:\/[A-Za-z0-9._+@%~-]++){2,}+)/

    blanked = blank(text)

    for {regex, parser} <- [{windows, &windows/1}, {unix, &unix/1}],
        found <-
          regex
          |> Regex.scan(blanked, return: :index)
          |> List.flatten()
          |> Type.parse_all(text, &parse(&1, &2, {regex, parser})),
        do: found
  end

  defp windows(path), do: {:windows_path, unescape(path), byte_size(path), []}

  defp unix(path) do
    root? =
      case String.split(path, "/", parts: 3) do
        ["~" | _] -> true
        ["", root, _] -> root in @roots
      end

    {:unix_path, path, byte_size(path), confidence: if(root?, do: :high, else: :low)}
  end
end
