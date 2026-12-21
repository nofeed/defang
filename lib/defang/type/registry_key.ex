defmodule Defang.Type.RegistryKey do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.Type
  alias Defang.Type.FilePath

  @hives %{
    "HKLM" => "HKEY_LOCAL_MACHINE",
    "HKCU" => "HKEY_CURRENT_USER",
    "HKCR" => "HKEY_CLASSES_ROOT",
    "HKU" => "HKEY_USERS",
    "HKCC" => "HKEY_CURRENT_CONFIG"
  }

  @impl true
  def types, do: [:registry_key]

  # A hive, by its name or its abbreviation, with the colon of PowerShell drives, then
  # at least one key. The value has the full name of the hive, in upper case.
  @impl true
  def matches(text) do
    ~r/(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))(?i:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HK(?:LM|CU|CR|U|CC)):?#{FilePath.components()}/
    |> Regex.scan(text, return: :index)
    |> List.flatten()
    |> Type.parse_all(text, &parse/2)
  end

  defp parse(candidate, _before) do
    key = FilePath.trim(candidate)
    [hive, rest] = :binary.split(FilePath.unescape(key), "\\")
    hive = hive |> String.trim_trailing(":") |> String.upcase(:ascii)
    {:registry_key, "#{Map.get(@hives, hive, hive)}\\#{rest}", byte_size(key), []}
  end
end
