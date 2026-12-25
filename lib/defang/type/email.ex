defmodule Defang.Type.Email do
  @moduledoc false
  @behaviour Defang.Type

  alias Defang.Type
  alias Defang.Type.Domain

  # The lookbehinds only let a local part start where its run of characters does. It
  # has at most 64 bytes, so at most 32 atoms.
  @atom "[A-Za-z0-9_%+-]"
  @regex ~r/(?<!#{@atom})(?<!#{@atom}[.'])#{@atom}++(?:[.']#{@atom}++){0,31}+@#{Domain.source()}/E

  @impl true
  def types, do: [:email]

  @impl true
  def matches(text, defanged?) do
    @regex
    |> Regex.scan(text, return: :index)
    |> List.flatten()
    |> Type.parse_all(text, &parse(&1, byte_size(&2), defanged?))
  end

  @doc """
  Parses an address that is all of `value`, as feeds give them. Its local part can hold
  every character of an atom in RFC 5322, and its domain is read by its form only, as
  `Defang.Type.Domain.parse_value/1` reads one. In a text, most of those characters end an
  address: `from=bob@evil.com`.
  """
  @spec parse_value(binary()) :: Type.parsed() | :error
  def parse_value(value) do
    atom = "[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]++"

    with [local, host] <- :binary.split(value, "@"),
         true <- Regex.match?(~r/\A#{atom}(?:\.#{atom})*+\z/, local),
         {:domain, _domain, _size, extra} = domain <- Domain.parse_value(host),
         do: address(local, domain, tags: extra[:tags]),
         else: (_ -> :error)
  end

  # A defanged at sign tells that it is an address, but not where it ends: in
  # "bob[@]evil[.]com.Then", a space is missing.
  defp parse(candidate, start, defanged?) do
    [local, host] = :binary.split(candidate, "@")
    at = start + byte_size(local)
    host_start = at + 1

    label? = fn mark, dot, size -> defanged?.(mark, host_start + dot + 1, size - dot - 1) end

    with :error <- Domain.parse(host, &label?.(host_start + &1, &1, &2)),
         :error <- Domain.parse(host, &label?.(at, &1, &2)) do
      :error
    else
      {:domain, _domain, _size, extra} = domain ->
        address(local, domain, Keyword.update!(extra, :tags, &(&1 -- [:ambiguous])))
    end
  end

  # The local part is in lower case too: mail providers ignore its case, so Evil@ and
  # evil@ are one address.
  defp address(local, {:domain, domain, size, _extra}, extra) when byte_size(local) <= 64,
    do:
      {:email, "#{String.downcase(local, :ascii)}@#{domain}", byte_size(local) + 1 + size, extra}

  defp address(_local, _domain, _extra), do: :error
end
