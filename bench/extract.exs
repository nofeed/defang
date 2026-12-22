# Extracts from 1 MB of several texts. The mixed one is made of the test fixtures:
#
#     mix run bench/extract.exs
#
# The last one needs stix, which is in the development dependencies.
sample = "test/fixtures/*" |> Path.wildcard() |> Enum.map_join("\n", &File.read!/1)
prose = "No indicators in this text, only words and some punctuation (like this). "

inputs =
  for {name, unit} <- [
        {"mixed, 1 MB", sample},
        {"prose, 1 MB", prose},
        {"dense URLs, 1 MB", "hxxp://a.sh "},
        {"invalid domains, 1 MB", "a.b "},
        {"dense Windows paths, 1 MB", ~S(C:\a\b.exe )},
        {"backslashes, 1 MB", "\\"},
        {"dense Unix paths, 1 MB", "/etc/a.sh "},
        {"dense user agents, 1 MB", "Mozilla/5.0 (X11) Gecko/20100101 "},
        {"unclosed comments, 1 MB", "Mozilla/5.0 ("}
      ],
      into: %{} do
    copies = div(1_000_000, byte_size(unit)) + 1
    {name, unit |> String.duplicate(copies) |> binary_part(0, 1_000_000)}
  end

# Monero-like strings, made so that each one needs a Keccak-256 hash.
Code.require_file("test/support/generators.ex")
monero = Defang.Generators.crafted_monero() |> Enum.take(10_500) |> Enum.join(" ")
inputs = Map.put(inputs, "crafted Monero addresses, 1 MB", binary_part(monero, 0, 1_000_000))

IO.puts("#{length(Defang.extract(inputs["mixed, 1 MB"]))} indicators in the mixed text")

Benchee.run(
  %{
    "extract/1" => &Defang.extract/1,
    "refang/1" => &Defang.refang/1,
    "defang/1" => &Defang.defang/1
  },
  inputs: inputs,
  warmup: 0.5,
  time: 1.5
)

# The STIX objects of the indicators found in the mixed text.
matches = Defang.extract(inputs["mixed, 1 MB"])

Benchee.run(%{"Defang.Stix.observables/1" => fn -> Defang.Stix.observables(matches) end},
  warmup: 1,
  time: 3
)
