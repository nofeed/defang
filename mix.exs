defmodule Defang.MixProject do
  use Mix.Project

  @version "0.7.0"
  @source_url "https://github.com/nofeed/defang"

  def project do
    [
      app: :defang,
      version: @version,
      elixir: "~> 1.20",
      description: "Extracts, refangs and defangs indicators of compromise (IOCs) in text",
      # Only used by `mix defang.update_tlds`, which starts them itself.
      elixirc_options: [no_warn_undefined: [:httpc]],
      start_permanent: Mix.env() == :prod,
      elixirc_paths: elixirc_paths(Mix.env()),
      deps: deps(),
      package: package(),
      source_url: @source_url,
      docs: [
        main: "readme",
        source_ref: "v#{@version}",
        extras: ["README.md", "CHANGELOG.md", "LICENSE"]
      ],
      dialyzer: [plt_local_path: "priv/plts", plt_add_apps: [:ex_unit, :inets, :mix, :stix]]
    ]
  end

  # Bitcoin addresses have a SHA-256 checksum.
  def application, do: [extra_applications: [:crypto]]

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_env), do: ["lib"]

  # `files` is explicit because Hex would otherwise include the PLTs in `priv`, and the
  # Mix task, which is only for maintainers.
  defp package do
    [
      licenses: ["Apache-2.0"],
      links: %{"GitHub" => @source_url},
      files:
        ~w(lib/defang.ex lib/defang priv/tlds.txt .formatter.exs mix.exs README.md CHANGELOG.md LICENSE)
    ]
  end

  defp deps do
    [
      {:stix, "~> 0.3", optional: true},
      {:benchee, "~> 1.5", only: :dev, runtime: false},
      {:stream_data, "~> 1.4", only: [:dev, :test]},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false},
      {:ex_doc, "~> 0.40", only: :dev, runtime: false}
    ]
  end
end
