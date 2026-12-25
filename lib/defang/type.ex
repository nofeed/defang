defmodule Defang.Type do
  @moduledoc false
  # A family of indicators. To add one, write a module and list it in `Defang`.
  #
  # Types work on refanged text and know nothing about defanging or positions in
  # the original input.
  #
  # `parse/2`, which each module gives to `parse_all/3`, and `types/0` replace the
  # `validate/1` and `normalise/1` of the first design on purpose: validating already
  # parses the indicator, and one module can return several types.

  alias Defang.Match

  @type span :: {start :: non_neg_integer(), length :: pos_integer()}

  # The size is how much of the candidate the indicator takes, from its start.
  @type parsed ::
          {Match.type(), value :: String.t(), size :: pos_integer(),
           [tags: [Match.tag()], confidence: Match.confidence(), host: String.t()]}

  @type found :: {start :: non_neg_integer(), parsed()}

  @doc "The types that `c:matches/1` returns."
  @callback types() :: [Match.type()]

  @typedoc """
  Whether the character at the first position was defanged, so that the label at the second,
  of the given size, is a top-level domain even if it is not in the list.
  """
  @type defanged? :: (non_neg_integer(), non_neg_integer(), pos_integer() -> boolean())

  @doc "Finds the indicators in a text. They may overlap."
  @callback matches(text :: binary(), defanged?()) :: [found()]

  @doc """
  Parses the candidates at `spans`, leaving out the ones that are not valid. The parser
  gets each candidate and the text before it.
  """
  @spec parse_all([span()], binary(), (binary(), binary() -> parsed() | :error)) :: [found()]
  def parse_all(spans, text, parser) do
    for {start, length} <- spans,
        parsed = parser.(binary_part(text, start, length), binary_part(text, 0, start)),
        parsed != :error,
        do: {start, parsed}
  end
end
