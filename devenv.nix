{ pkgs, ... }:

{
  languages.elixir = {
    enable = true;
    package = pkgs.beam.packages.erlang_29.elixir_1_20;
    lsp.enable = false;
  };

  scripts = {
    check-format.exec = "mix format --check-formatted";
    check-credo.exec = "MIX_ENV=test mix credo --strict";
    check-dialyzer.exec = "MIX_ENV=test mix dialyzer";
    check-docs.exec = "mix docs --warnings-as-errors";

    # The compiler's type checker reports violations as warnings.
    check-tests.exec = ''
      set -e
      MIX_ENV=test mix compile --warnings-as-errors
      MIX_ENV=test mix xref graph --format cycles --label compile-connected --fail-above 0
      MIX_ENV=test mix test --cover --warnings-as-errors
    '';
  };

  # `devenv test` also runs this.
  enterShell = ''
    mix local.hex --force --if-missing
    mix local.rebar --force --if-missing
  '';

  # `devenv test` runs every check. CI runs the same command.
  enterTest = ''
    set -e
    mix deps.get --check-locked
    mix hex.audit
    check-format
    check-tests
    check-credo
    check-dialyzer
    check-docs
  '';
}
