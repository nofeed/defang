defmodule Defang.Type.HashTest do
  use ExUnit.Case, async: true

  import Defang.Helpers

  @md5 "d41d8cd98f00b204e9800998ecf8427e"
  @sha1 "da39a3ee5e6b4b0d3255bfef95601890afd80709"

  defp confidence(text), do: List.last(Defang.extract(text)).confidence

  test "types by size" do
    for {type, size} <- [md5: 32, sha1: 40, sha256: 64, sha512: 128] do
      hash = String.duplicate("aB1f", div(size, 4))
      assert found("(#{hash})") == [{type, String.downcase(hash)}]

      for text <- [hash <> "a", "0" <> hash, hash <> "g", "x" <> hash, hash <> "_"] do
        assert found(text) == [], text
      end
    end
  end

  test "not hexadecimal" do
    assert found(String.replace(@md5, "d4", "z4")) == []
    assert found("d41d8cd9-8f00-b204-e980-0998ecf8427e") == []
  end

  test "a label on the same line gives high confidence" do
    for label <- [
          "MD5: ",
          "md5=",
          "MD-5 ",
          "file_md5\": \"",
          "Hash: ",
          "hashes (MD5): ",
          "checksum ",
          "SHA1 x, MD5 "
        ] do
      assert confidence(label <> @md5) == :high, label
    end

    for label <- ["SHA1: ", "sha-1 ", "SHA_1=", "SHA 1 ", "InitiatingProcessSHA1="] do
      assert confidence(label <> @sha1) == :high, label
    end

    assert confidence("MD5" <> String.duplicate(".", 61) <> @md5) == :high
    assert confidence("MD5" <> String.duplicate(".", 62) <> @md5) == :low
    assert confidence("sha256:" <> String.duplicate("ab", 32)) == :high
    assert confidence("SHA-512 " <> String.duplicate("ab", 64)) == :high
  end

  test "otherwise it is low" do
    for before <- [
          "",
          "session ",
          "MD5:\n",
          "MD5:\r\n",
          "SHA1: ",
          "SHA256 ",
          "MD5 " <> String.duplicate(".", 70)
        ] do
      assert confidence(before <> @md5) == :low, before
    end
  end

  test "a label is a whole word" do
    for before <- [
          "#hashtag ",
          "rehash ",
          "http://a.com/rehash ",
          "hashtag: ",
          "digestive ",
          "hashing ",
          "cmd5 ",
          "xsha256 ",
          "1md5 "
        ] do
      assert confidence(before <> @md5) == :low, before
    end

    for before <- [
          "md5sum ",
          "MD5 (file) = ",
          "md5(",
          "imphash: ",
          "ImpHash=",
          "fileHash=",
          "#hash "
        ] do
      assert confidence(before <> @md5) == :high, before
    end

    assert confidence("imphash: " <> @sha1) == :low
    # 64 bytes before the hash is inside a word.
    assert confidence("rehash" <> String.duplicate(".", 60) <> @md5) == :low
  end

  test "labels of SHA-2" do
    sha256 = String.duplicate("ab", 32)

    for label <- ["sha256sum ", "SHA256: ", "SHA2-256 ", "SHA-2 256: ", "sha2_256="] do
      assert confidence(label <> sha256) == :high, label
    end

    for label <- ["SHA2-512 ", "SHA2 ", "SHA2-2560 ", "SHA-2 1 "] do
      assert confidence(label <> sha256) == :low, label
    end
  end

  test "plural labels" do
    for label <- ["hashes: ", "checksums ", "digests ", "Hashes\t"],
        do: assert(confidence(label <> @md5) == :high, label)

    for word <- ["hashess ", "digestss "], do: assert(confidence(word <> @md5) == :low, word)
  end
end
