defmodule Defang.Type.EmailTest do
  use ExUnit.Case, async: true

  import Defang.Helpers

  test "addresses" do
    for {text, value} <- [
          {"Bob.Smith+x@EVIL.com", "Bob.Smith+x@evil.com"},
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
end
