defmodule Defang.Type.Email do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.Type
  alias Defang.Type.Domain

  @impl true
  def types, do: [:email]

  # The lookbehinds only let a local part start where its run of characters does. It
  # has at most 64 bytes, so at most 32 atoms.
  @impl true
  def matches(text) do
    atom = "[A-Za-z0-9_%+-]"

    ~r/(?<!#{atom})(?<!#{atom}[.'])#{atom}++(?:[.']#{atom}++){0,31}+@#{Domain.source()}/
    |> Regex.scan(text, return: :index)
    |> List.flatten()
    |> Type.parse_all(text, &parse/2)
  end

  # The local part is in lower case too: mail providers ignore its case, so Evil@ and
  # evil@ are one address.
  defp parse(candidate, before) do
    [local, host] = :binary.split(candidate, "@")

    with true <- byte_size(local) <= 64,
         {:domain, domain, size, extra} <- Domain.parse(host, before) do
      {:email, "#{String.downcase(local, :ascii)}@#{domain}", byte_size(local) + 1 + size,
       confidence: extra[:confidence]}
    else
      _ -> :error
    end
  end
end
