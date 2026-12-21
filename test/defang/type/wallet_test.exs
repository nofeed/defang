defmodule Defang.Type.WalletTest do
  # Bitcoin and Monero addresses, which are found only with a valid checksum.
  use ExUnit.Case, async: true

  import Defang.Helpers

  @monero "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A"

  test "Bitcoin addresses of every kind" do
    for address <- [
          # Pay to public key hash, to script hash, segwit and taproot.
          "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
          "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
          "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
          "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
        ] do
      assert found("pay to #{address}.") == [bitcoin: address]
    end

    assert found("BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ") ==
             [bitcoin: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"]
  end

  test "a Bitcoin address with a wrong checksum is not one" do
    for text <- [
          "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb",
          "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLz",
          "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdr",
          # Mixed case, and taproot with the checksum of segwit.
          "Bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
          "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj1",
          # Testnet.
          "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
          "x1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
        ] do
      assert found(text) == [], text
    end
  end

  test "Monero addresses" do
    assert found("donate to #{@monero}.") == [monero: @monero]

    for text <- [
          String.replace(@monero, "P3A", "P3B"),
          "4" <> String.duplicate("z", 94),
          String.slice(@monero, 0..93),
          "x" <> @monero
        ] do
      assert found(text) == [], text
    end
  end

  test "Keccak-256 is the original Keccak, not SHA-3" do
    for {input, hash} <- [
          {"", "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"},
          {"abc", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"}
        ] do
      assert input |> Defang.Keccak.hash() |> Base.encode16(case: :lower) == hash
    end
  end
end
