defmodule Defang.Refang do
  @moduledoc false
  # Undoes defanging, recording every replacement so that a span of the result can be
  # traced back to the bytes it came from. A pass can make a new defanged form of what
  # was around a replacement, as "[[.]]" gives "[.]", so passes repeat until one changes
  # nothing, at most @passes times: each nesting needs one more, and without a limit
  # [[[[.]]]] nested 100,000 deep would take quadratic time.

  import Defang.Chars, only: [is_alnum: 1]

  @passes 4

  @enforce_keys [:text, :edits]
  defstruct [:text, :edits]

  # One replacement: `out_size` bytes at `out` in the result stand for `size` bytes
  # at `start` in the input. Unicode clean-up is an edit too, but not defanging.
  @typep edit ::
           {out :: non_neg_integer(), out_size :: non_neg_integer(), start :: non_neg_integer(),
            size :: pos_integer(), defang? :: boolean()}

  # The edits of each pass that changed something, the last pass first. Each is a tuple,
  # for binary search.
  @type t :: %__MODULE__{text: binary(), edits: [tuple()]}

  defguardp is_blank(char) when char in ~c" \t"
  # Full-width full stop, ideographic full stop and its half-width form.
  defguardp is_wide_dot(char) when char in [0xFF0E, 0x3002, 0xFF61]
  # The soft hyphen, 0xAD, is only visible at the end of a line.
  defguardp is_zero_width(char)
            when char in 0x200B..0x200D or char in [0xAD, 0x2060, 0xFEFF]

  defguardp is_t_or_x(char) when char in ~c"tTxX"

  # Treats the text as it is.
  @spec identity(binary()) :: t()
  def identity(text), do: %__MODULE__{text: text, edits: []}

  @spec refang(binary()) :: t()
  def refang(text), do: refang(text, [])

  defp refang(text, passes) when length(passes) == @passes,
    do: %__MODULE__{text: text, edits: passes}

  defp refang(text, passes) do
    case scan(text, nil, 0, <<>>, []) do
      {_out, []} -> %__MODULE__{text: text, edits: passes}
      {out, edits} -> refang(out, [edits |> Enum.reverse() |> List.to_tuple() | passes])
    end
  end

  # `prev` is the last character written, `at` the position in the input.
  @spec scan(binary(), char() | nil, non_neg_integer(), binary(), [edit()]) ::
          {binary(), [edit()]}
  # Most text takes this clause, so it comes first.
  defp scan(<<char, rest::binary>>, _prev, at, out, edits)
       when is_alnum(char) and char not in ~c"hHfF",
       do: scan(rest, char, at + 1, <<out::binary, char>>, edits)

  defp scan(<<char, rest::binary>> = text, _prev, at, out, edits)
       when char in ~c"hHfF" do
    case scheme(text) do
      {replacement, rest} ->
        edit(rest, at, byte_size(replacement), replacement, true, out, edits)

      :error ->
        scan(rest, char, at + 1, <<out::binary, char>>, edits)
    end
  end

  # Escaped characters of URLs in JSON strings. This is not defanging.
  for {escape, char} <- [{"\\/", "/"}, {"\\u0026", "&"}, {"\\u003d", "="}, {"\\u003D", "="}] do
    defp scan(<<unquote(escape), rest::binary>>, _prev, at, out, edits),
      do: edit(rest, at, unquote(byte_size(escape)), unquote(char), false, out, edits)
  end

  # One bracket is missing: evil[.com, evil.]com
  defp scan(<<pair::binary-2, next, _::binary>> = text, prev, at, out, edits)
       when pair in ["[.", ".]"] and is_alnum(prev) and is_alnum(next) do
    <<_::binary-2, rest::binary>> = text
    edit(rest, at, 2, ".", true, out, edits)
  end

  defp scan(<<char, rest::binary>> = text, prev, at, out, edits)
       when char in ~c"[({\\" or (is_blank(char) and is_alnum(prev)) do
    with :error <- joiner(skip_blanks(text), prev), :error <- separator(text) do
      scan(rest, char, at + 1, <<out::binary, char>>, edits)
    else
      {replacement, rest} ->
        edit(rest, at, byte_size(text) - byte_size(rest), replacement, true, out, edits)
    end
  end

  defp scan(<<char::utf8, next, _::binary>> = text, prev, at, out, edits)
       when is_wide_dot(char) and is_alnum(prev) and is_alnum(next) do
    <<_::utf8, rest::binary>> = text
    edit(rest, at, byte_size(text) - byte_size(rest), ".", false, out, edits)
  end

  # Kept after other scripts and emoji, where these characters have a meaning.
  defp scan(<<char::utf8, rest::binary>> = text, prev, at, out, edits)
       when is_zero_width(char) and prev in ?!..?~ do
    size = byte_size(text) - byte_size(rest)
    scan(rest, prev, at + size, out, [{byte_size(out), 0, at, size, false} | edits])
  end

  defp scan(<<char::utf8, rest::binary>> = text, _prev, at, out, edits),
    do:
      scan(rest, char, at + byte_size(text) - byte_size(rest), <<out::binary, char::utf8>>, edits)

  # Invalid UTF-8 is copied. It separates words.
  defp scan(<<byte, rest::binary>>, _prev, at, out, edits),
    do: scan(rest, nil, at + 1, <<out::binary, byte>>, edits)

  defp scan(<<>>, _prev, _at, out, edits), do: {out, edits}

  defp edit(rest, at, size, replacement, defang?, out, edits) do
    edit = {byte_size(out), byte_size(replacement), at, size, defang?}
    out = <<out::binary, replacement::binary>>
    scan(rest, :binary.last(replacement), at + size, out, [edit | edits])
  end

  # hxxp, hXXp, hxtp, htxp and h**p, with or without an s
  defp scheme(<<h, a, b, p, rest::binary>>)
       when h in ~c"hH" and is_t_or_x(a) and is_t_or_x(b) and p in ~c"pP" and
              (a in ~c"xX" or b in ~c"xX"),
       do: if(scheme_end?(rest), do: {<<h, to_t(a), to_t(b), p>>, rest}, else: :error)

  defp scheme(<<h, "**", p, rest::binary>>) when h in ~c"hH" and p in ~c"pP" do
    t = if h == ?H, do: ?T, else: ?t
    if scheme_end?(rest), do: {<<h, t, t, p>>, rest}, else: :error
  end

  defp scheme(<<f, x, p, rest::binary>>) when f in ~c"fF" and x in ~c"xX" and p in ~c"pP",
    do: if(scheme_end?(rest), do: {<<f, to_t(x), p>>, rest}, else: :error)

  defp scheme(_text), do: :error

  # The letters of a scheme also occur inside paths and at the start of domains, so a
  # scheme is only where what follows refangs to ://.
  defp scheme_end?(<<s, rest::binary>>) when s in ~c"sS", do: scheme_end?(rest)
  defp scheme_end?(text), do: url_start?(text, "://")

  defp url_start?(_text, ""), do: true
  defp url_start?(<<char, rest::binary>>, <<char, left::binary>>), do: url_start?(rest, left)
  defp url_start?(<<"\\/", rest::binary>>, "/" <> left), do: url_start?(rest, left)

  defp url_start?(text, left) do
    with {part, rest} <- separator(text),
         size = byte_size(part),
         <<^part::binary-size(^size), left::binary>> <- left do
      url_start?(rest, left)
    else
      _ -> false
    end
  end

  defp to_t(?x), do: ?t
  defp to_t(?X), do: ?T
  defp to_t(char), do: char

  # What stands between two labels: [.] (.) {.} [dot] [ dot ] (at) [@] and so on.
  # Blanks around it belong to it: evil [.] com
  for {open, close} <- [{"[", "]"}, {"(", ")"}, {"{", "}"}],
      {words, replacement} <- [{~w(. dot DOT Dot), "."}, {~w(@ at AT At), "@"}],
      word <- words,
      pad <- ["", " "] do
    defp joiner(<<unquote(open <> pad <> word <> pad <> close), rest::binary>>, prev),
      do: {unquote(replacement), skip_blanks_before_label(rest, prev)}
  end

  defp joiner(_text, _prev), do: :error

  defp separator(<<"\\.", rest::binary>>), do: {".", rest}
  defp separator(<<"[:]", rest::binary>>), do: {":", rest}
  defp separator(<<"[/]", rest::binary>>), do: {"/", rest}
  defp separator(<<"[//]", rest::binary>>), do: {"//", rest}
  defp separator(<<"[://]", rest::binary>>), do: {"://", rest}
  defp separator(_text), do: :error

  defp skip_blanks_before_label(text, prev) when is_alnum(prev) do
    case skip_blanks(text) do
      <<char, _::binary>> = rest when is_alnum(char) -> rest
      _ -> text
    end
  end

  defp skip_blanks_before_label(text, _prev), do: text

  defp skip_blanks(<<char, rest::binary>>) when is_blank(char), do: skip_blanks(rest)
  defp skip_blanks(text), do: text

  # Finds the input bytes behind a span of the refanged text, and whether they were
  # defanged, through every pass from the last.
  @spec locate(t(), non_neg_integer(), pos_integer()) ::
          {start :: non_neg_integer(), length :: pos_integer(), defanged? :: boolean()}
  def locate(%__MODULE__{edits: passes}, start, length) do
    Enum.reduce(passes, {start, length, false}, fn edits, {start, length, defanged?} ->
      {start, length, more?} = locate_in(edits, start, length)
      {start, length, defanged? or more?}
    end)
  end

  defp locate_in(edits, start, length) do
    last = start + length - 1
    first_edit = last_edit_until(edits, start, 0, tuple_size(edits))
    last_edit = next_edits_until(edits, last, first_edit)

    {from, _} = origin(edits, first_edit, start)
    {_, to} = origin(edits, last_edit, last)

    defanged? =
      Enum.any?(max(first_edit, 0)..last_edit//1, fn index ->
        {out, out_size, _, _, defang?} = elem(edits, index)
        defang? and out + out_size > start
      end)

    {from, to - from, defanged?}
  end

  # The input span of one byte of the result, as {start, end}.
  defp origin(_edits, -1, at), do: {at, at + 1}

  defp origin(edits, index, at) do
    case elem(edits, index) do
      {out, out_size, start, size, _} when at < out + out_size ->
        {start, start + size}

      {out, out_size, start, size, _} ->
        from = start + size + at - out - out_size
        {from, from + 1}
    end
  end

  # Binary search for the index of the last edit that starts at or before `at`, or -1.
  defp last_edit_until(_edits, _at, low, high) when low == high, do: low - 1

  defp last_edit_until(edits, at, low, high) do
    middle = div(low + high, 2)

    if elem(elem(edits, middle), 0) <= at,
      do: last_edit_until(edits, at, middle + 1, high),
      else: last_edit_until(edits, at, low, middle)
  end

  # The same from an earlier edit. Few edits are in one span.
  defp next_edits_until(edits, at, index)
       when index + 1 < tuple_size(edits) and elem(elem(edits, index + 1), 0) <= at,
       do: next_edits_until(edits, at, index + 1)

  defp next_edits_until(_edits, _at, index), do: index
end
