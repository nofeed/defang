defmodule Defang.TLD do
  @moduledoc false
  # The top-level domains of the IANA root zone, read when this module is compiled.
  # `mix defang.update_tlds` refreshes the file.

  @path Path.expand("../../priv/tlds.txt", __DIR__)
  @external_resource @path

  @tlds for line <- File.stream!(@path),
            not String.starts_with?(line, "#"),
            into: %{},
            do: {line |> String.trim() |> String.downcase(), true}

  # TLDs that are also extensions of files often named in alerts and reports. Long
  # lists do harm: every domain under these TLDs is tagged `:ambiguous`, so this
  # leaves out extensions that are rare in such texts (.ml, .ws) or whose TLD is
  # much more common (.com, .ai, .app, .cc, .pl).
  @file_extensions ~w(cab inc md mov pm ps pub py rs sh so zip)

  @spec path() :: Path.t()
  def path, do: @path

  @spec valid?(String.t()) :: boolean()
  def valid?(tld), do: is_map_key(@tlds, tld)

  @form ~r/\A(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})\z/E

  @doc "Whether a top-level domain has the form of one: letters, or punycode."
  @spec form?(String.t()) :: boolean()
  def form?(tld), do: Regex.match?(@form, tld)

  @spec file_extension?(String.t()) :: boolean()
  def file_extension?(tld), do: tld in @file_extensions
end
