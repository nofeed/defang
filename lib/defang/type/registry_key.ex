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

  # The last alternative never matches: see `Defang.Type.CVE.matches/2`.
  @regex ~r/(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))#{FilePath.hive()}:?#{FilePath.components()}|\x00(*FAIL)/E

  @impl true
  def types, do: [:registry_key]

  # A hive, by its name or its abbreviation, with the colon of PowerShell drives, then
  # at least one key. The value has the full name of the hive, in upper case.
  @impl true
  def matches(text, _defanged?) do
    parser = {@regex, &key/1}

    @regex
    |> Regex.scan(FilePath.blank(text), return: :index)
    |> List.flatten()
    |> Type.parse_all(text, fn key, _before -> FilePath.parse(key, parser) end)
  end

  defp key(key) do
    [hive, rest] = :binary.split(FilePath.unescape(key), "\\")
    hive = hive |> String.trim_trailing(":") |> String.upcase(:ascii)
    {:registry_key, "#{Map.get(@hives, hive, hive)}\\#{rest}", byte_size(key), []}
  end
end
