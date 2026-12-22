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
  Removes what ends a sentence after a path: dots, and a closing bracket that opens
  nowhere in it. Halves the backslashes of escaped JSON.
  """
  @spec trim(String.t()) :: String.t()
  def trim(path) do
    trimmed =
      cond do
        String.ends_with?(path, ".") -> String.slice(path, 0..-2//1)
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

    for {regex, parser} <- [{windows, &windows/2}, {unix, &unix/2}],
        found <-
          regex
          |> Regex.scan(text, return: :index)
          |> List.flatten()
          |> Type.parse_all(text, parser),
        do: found
  end

  defp windows(candidate, _before) do
    path = trim(candidate)
    {:windows_path, unescape(path), byte_size(path), []}
  end

  defp unix(candidate, _before) do
    path = trim(candidate)

    root? =
      case String.split(path, "/", parts: 3) do
        ["~" | _] -> true
        ["", root, _] -> root in @roots
      end

    {:unix_path, path, byte_size(path), confidence: if(root?, do: :high, else: :low)}
  end
end
