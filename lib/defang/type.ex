defmodule Defang.Type do
  @moduledoc false
  # A family of indicators. To add one, write a module and list it in `@modules`.
  #
  # Types work on refanged text and know nothing about defanging or positions in
  # the original input.

  alias Defang.Match

  @type span :: {start :: non_neg_integer(), length :: pos_integer()}
  @type parsed ::
          {Match.type(), value :: String.t(),
           [tags: [Match.tag()], confidence: Match.confidence()]}

  @doc "The types that `c:parse/2` returns."
  @callback types() :: [Match.type()]

  @doc "Finds the spans that look like this type. Spans may overlap."
  @callback candidates(text :: binary()) :: [span()]

  @doc "Validates and normalises a candidate, given the text before it."
  @callback parse(candidate :: binary(), before :: binary()) :: parsed() | :error

  @modules [
    Defang.Type.URL,
    Defang.Type.Email,
    Defang.Type.Domain,
    Defang.Type.IPv4,
    Defang.Type.IPv6,
    Defang.Type.Hash
  ]

  @spec modules() :: [module()]
  def modules, do: @modules

  @spec types() :: [Match.type()]
  def types, do: Enum.flat_map(@modules, & &1.types())
end
