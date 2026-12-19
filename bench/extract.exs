# Extracts from 1 MB of mixed text, made of the test fixtures:
#
#     mix run bench/extract.exs
sample = "test/fixtures/*" |> Path.wildcard() |> Enum.map_join("\n", &File.read!/1)

text =
  sample |> String.duplicate(div(1_000_000, byte_size(sample)) + 1) |> binary_part(0, 1_000_000)

prose = "No indicators in this text, only words and some punctuation (like this). "

prose =
  prose |> String.duplicate(div(1_000_000, byte_size(prose)) + 1) |> binary_part(0, 1_000_000)

IO.puts("#{length(Defang.extract(text))} indicators in the mixed text")

Benchee.run(
  %{"extract/1" => &Defang.extract/1, "refang/1" => &Defang.refang/1},
  inputs: %{"mixed, 1 MB" => text, "prose, 1 MB" => prose},
  warmup: 1,
  time: 4
)
