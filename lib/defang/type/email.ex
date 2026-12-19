defmodule Defang.Type.Email do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.Type.Domain

  @impl true
  def types, do: [:email]

  # The lookbehinds only let a local part start where its run of characters does. It
  # has at most 64 bytes, so at most 32 atoms.
  @impl true
  def candidates(text) do
    atom = "[A-Za-z0-9_%+-]"

    ~r/(?<!#{atom})(?<!#{atom}[.'])#{atom}++(?:[.']#{atom}++){0,31}+@#{Domain.source()}/
    |> Regex.scan(text, return: :index)
    |> List.flatten()
  end

  # The local part keeps its case, which is up to the receiving server.
  @impl true
  def parse(candidate, before) do
    [local, host] = :binary.split(candidate, "@")

    with {:domain, domain, _tags} <- Domain.parse(host, before),
         do: {:email, "#{local}@#{domain}", []}
  end
end
