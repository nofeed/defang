defmodule Mix.Tasks.Defang.UpdateTlds do
  @shortdoc "Downloads the list of top-level domains from IANA"

  @moduledoc """
  Downloads the list of top-level domains from IANA.

      $ mix defang.update_tlds

  This is for maintainers of this library: it replaces `priv/tlds.txt`, which is
  compiled into it.
  """

  use Mix.Task

  @url ~c"https://data.iana.org/TLD/tlds-alpha-by-domain.txt"

  @impl true
  def run([]) do
    # Not dependencies of this library, so Mix has to be asked for them.
    Enum.each([:inets, :ssl], &Mix.ensure_application!/1)
    options = [ssl: :httpc.ssl_verify_host_options(true), timeout: 30_000]

    case :httpc.request(:get, {@url, []}, options, body_format: :binary) do
      {:ok, {{_, 200, _}, _headers, "# Version " <> _ = list}} ->
        File.write!(Defang.TLD.path(), list)
        Mix.shell().info("Updated #{Defang.TLD.path()}: #{list |> String.split("\n") |> hd()}")

      other ->
        Mix.raise("Could not download #{@url}: #{inspect(other)}")
    end
  end
end
