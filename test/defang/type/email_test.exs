defmodule Defang.Type.EmailTest do
  use ExUnit.Case, async: true

  import Defang.Helpers

  test "addresses" do
    for {text, value} <- [
          {"Bob.Smith+x@EVIL.com", "bob.smith+x@evil.com"},
          {"Evil@Example.com", "evil@example.com"},
          {"<bob@evil.com>,", "bob@evil.com"},
          {"mailto:bob@evil.com?subject=x", "bob@evil.com"},
          {"'bob@evil.com'", "bob@evil.com"},
          {"o'brien@evil.com", "o'brien@evil.com"},
          {"..bob@evil.com.", "bob@evil.com"},
          {"a.b.c.d.e.f.g@evil.com", "a.b.c.d.e.f.g@evil.com"},
          {"to=bob@evil.com;", "bob@evil.com"}
        ] do
      assert found(text) == [email: value], text
    end
  end

  test "what is not an address" do
    for text <- ["bob@evil", "@evil", "bob@evil.notatld", "bob @ evil", "ébob@evil.notatld"] do
      assert found(text) == [], text
    end

    assert found("@evil.com") == [domain: "evil.com"]
  end

  test "what follows an address does not hide it" do
    assert [%{type: :email, value: "bob@evil.com", raw: "bob@EVIL.com", start: 4, length: 12}] =
             Defang.extract("see bob@EVIL.com.Then")
  end

  test "a defanged dot or at sign tells that it is an address under an unknown TLD" do
    for text <- ["mail bob[@]evil[.]zz", "bob[@]evil.zz", "bob@evil[.]zz", "bob (at) evil.zz"] do
      assert [%{type: :email, value: "bob@evil.zz", tags: [:unknown_tld], confidence: :high}] =
               Defang.extract(text)
    end

    assert found("bob@evil.com[.]zz") == [email: "bob@evil.com.zz"]
    assert found("bob@evil.zz") == []

    # The at sign does not tell where the address ends.
    assert [%{value: "bob@evil.com", confidence: :low}] =
             Defang.extract("bob[@]evil[.]com.Then he")
  end

  test "the longest local part" do
    assert found(String.duplicate("a", 64) <> "@evil.com") ==
             [email: String.duplicate("a", 64) <> "@evil.com"]

    for local <- [String.duplicate("a", 65), String.duplicate("a.", 32) <> "a"] do
      assert found(local <> "@evil.com") == [domain: "evil.com"]
    end
  end

  test "confidence is low if what follows was cut" do
    assert [%{value: "bob@evil.com", confidence: :low}] = Defang.extract("bob@EVIL.com.Then")
    assert [%{confidence: :high}] = Defang.extract("bob@EVIL.com")
  end
end
