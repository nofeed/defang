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

  # The root zone has had more than a thousand since 2016.
  @minimum 1000

  @impl true
  def run(args) do
    if OptionParser.parse(args, strict: []) != {[], [], []},
      do: Mix.raise("Usage: mix defang.update_tlds")

    # Not dependencies of this library, so Mix has to be asked for them.
    Enum.each([:inets, :ssl], &Mix.ensure_application!/1)
    options = [ssl: :httpc.ssl_verify_host_options(true), timeout: 30_000]

    case :httpc.request(:get, {@url, []}, options, body_format: :binary) do
      {:ok, {{_, 200, _}, _headers, "# Version " <> _ = list}} ->
        File.write!(Defang.TLD.path(), check!(list))
        Mix.shell().info("Updated #{Defang.TLD.path()}: #{list |> String.split("\n") |> hd()}")

      other ->
        Mix.raise("Could not download #{@url}: #{inspect(other)}")
    end
  end

  @doc false
  def check!(list) do
    size =
      list |> String.split("\n", trim: true) |> Enum.count(&(not String.starts_with?(&1, "#")))

    if size < @minimum, do: Mix.raise("The downloaded list has only #{size} top-level domains")
    list
  end
end
