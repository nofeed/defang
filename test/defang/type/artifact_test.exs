defmodule Defang.Type.ArtifactTest do
  # File names, paths, registry keys and user agents, with the rules of the README.
  use ExUnit.Case, async: true

  import Defang.Helpers

  alias Defang.Type.FilePath

  defp confidence(text), do: Enum.map(Defang.extract(text), &{&1.value, &1.confidence})

  test "file names, with one of the extensions, not inside a dotted name" do
    assert found("Open invoice.pdf.exe, then stage2.ps1 runs") == [
             file_name: "invoice.pdf.exe",
             file_name: "stage2.ps1"
           ]

    assert found("a.b.exe") == [file_name: "a.b.exe"]
    assert found("notes.unknownext") == []
    assert confidence("Payload.EXE") == [{"Payload.EXE", :high}]
  end

  test "libraries and calls in code are file names of low confidence" do
    assert confidence("built on Node.js") == [{"Node.js", :low}]
    assert confidence("console.log(x)") == [{"console.log", :low}]
  end

  test "a name that is both a file name and a domain is one ambiguous domain" do
    assert [%{type: :domain, value: "setup.sh", tags: [:ambiguous]}] =
             Defang.extract("runs setup.sh", nested: true)

    assert [%{type: :domain, tags: []}] = Defang.extract("runs setup[.]sh")
    assert [%{type: :domain, value: "script.pl", tags: []}] = Defang.extract("script.pl")
    assert found("my_setup.sh") == [file_name: "my_setup.sh"]
  end

  test "Windows paths from a drive, a share or a variable" do
    assert found(~S|Ran C:\Program Files (x86)\Tool\x.exe today|) == [
             windows_path: ~S|C:\Program Files (x86)\Tool\x.exe|
           ]

    assert found(~S|\\server\share\a.txt and %APPDATA%\run.ps1|) == [
             windows_path: ~S|\\server\share\a.txt|,
             windows_path: ~S|%APPDATA%\run.ps1|
           ]

    assert confidence(~S|c:\temp\a|) == [{~S|c:\temp\a|, :high}]
  end

  test "a Windows path ends at a space after its last component, a dot or a lone bracket" do
    assert found(~S|Dropped C:\Temp\a b and more|) == [windows_path: ~S|C:\Temp\a|]
    assert found(~S|See C:\Temp\a.|) == [windows_path: ~S|C:\Temp\a|]
    assert found(~S|(in C:\Temp\a)|) == [windows_path: ~S|C:\Temp\a|]
    assert found(~S|C:\Temp\(a)|) == [windows_path: ~S|C:\Temp\(a)|]
  end

  test "paths in escaped JSON have their backslashes halved, and keep \\n" do
    assert found(~S|{"p":"C:\\Temp\\a.exe"}|) == [windows_path: ~S|C:\Temp\a.exe|]
    assert found(~S|C:\Users\nick\x|) == [windows_path: ~S|C:\Users\nick\x|]
  end

  test "Unix paths, of high confidence from a usual directory or ~" do
    assert confidence("cat /etc/passwd and ~/.ssh/id_rsa") == [
             {"/etc/passwd", :high},
             {"~/.ssh/id_rsa", :high}
           ]

    assert confidence("see /r/netsec") == [{"/r/netsec", :low}]
    assert found("/etc") == []
    assert found("http://a.com/etc/passwd", types: [:unix_path]) == []
    assert found("file:/etc/passwd", types: [:unix_path]) == []
  end

  test "registry keys, with the full name of the hive" do
    assert found(~S|Sets HKLM\Software\Microsoft\Windows\CurrentVersion\Run|) == [
             registry_key: ~S|HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run|
           ]

    assert found(~S|hkcu:\Software\x and HKEY_USERS\S-1-5-18\y|) == [
             registry_key: ~S|HKEY_CURRENT_USER\Software\x|,
             registry_key: ~S|HKEY_USERS\S-1-5-18\y|
           ]

    assert found("HKLM alone") == []
  end

  test "a Windows path or registry key ends before a byte that is not UTF-8, or a space that is not plain" do
    assert found("C:\\" <> <<0xFF>> <> "abc x", types: [:windows_path]) == []

    assert found("see C:\\Temp\\" <> <<0xFF, 0xFE>> <> "a.exe x", types: [:windows_path]) == [
             windows_path: ~S|C:\Temp|
           ]

    assert found("HKLM\\Software\\a" <> <<0xFF>> <> "b x") == [
             registry_key: ~S|HKEY_LOCAL_MACHINE\Software\a|
           ]

    assert found("C:\\\u3000a x") == []

    for space <- ["\u00A0", "\u2000", "\u200A", "\u3000", "\u2028", "\u0085"] do
      assert found("C:\\Temp\\a#{space}b x") == [windows_path: ~S|C:\Temp\a|], inspect(space)
      assert found("HKLM\\Run\\a#{space}b x") == [registry_key: ~S|HKEY_LOCAL_MACHINE\Run\a|]
    end

    assert found("C:\\Temp\\é\\a x") == [windows_path: ~S|C:\Temp\é\a|]
  end

  test "the characters that end a path are control characters and the spaces of Unicode but the plain one" do
    text = for cp <- 0..0x10FFFF, cp not in 0xD800..0xDFFF, into: "", do: <<cp::utf8>>

    spaces =
      Regex.replace(
        ~r/[^\S ]|[\x00-\x1F\x7F-\x{9F}]/u,
        text,
        &String.duplicate("\n", byte_size(&1))
      )

    assert FilePath.blank(text) == spaces
  end

  test "a path or key ends before a control character" do
    for char <- [0, 1, 0x1F, 0x7F, 0x80, 0x9F] do
      assert found(<<"HKLM\\Software\\a", char::utf8, "b">>) ==
               [registry_key: ~S|HKEY_LOCAL_MACHINE\Software\a|]

      assert found(<<"C:\\Temp\\a", char::utf8, "b">>) == [windows_path: ~S|C:\Temp\a|]
    end
  end

  test "a path or key keeps format characters inside it, and has none at its end" do
    for char <- ["\u202E", "\u200E", "🚨\u200D🚨", "\uE000", "\u0378"] do
      path = "C:\\Temp\\x#{char}y.exe"
      assert found(path) == [windows_path: path], inspect(path)
    end

    for rest <- ["\u202C", "\u202C.", ".\u202C", ")\u202C\u200E)", "\\\u202C"] do
      assert found("C:\\Temp\\x.exe#{rest}") == [windows_path: ~S|C:\Temp\x.exe|], inspect(rest)
      assert found("HKCU\\Run\\é#{rest}") == [registry_key: ~S|HKEY_CURRENT_USER\Run\é|]
    end

    assert found("C:\\Temp\\x\uE000") == [windows_path: "C:\\Temp\\x\uE000"]
  end

  test "a share with every backslash doubled needs four at its start" do
    assert found(~S"a \\server\\share b") == []
    assert found(~S"a \\\\server\\share b") == [windows_path: ~S"\\server\share"]
    assert found(~S"a \\server\share b") == [windows_path: ~S"\\server\share"]
  end

  test "a path or key loses a final separator, and is none if only its start is left" do
    assert found("a /etc/x/. b") == [unix_path: "/etc/x"]
    assert found("a /etc/x/[.] b") == [unix_path: "/etc/x"]
    assert found("a /etc/x/ b") == [unix_path: "/etc/x"]
    assert found(~S|a C:\Temp\ b|) == [windows_path: ~S|C:\Temp|]
    assert found(~S|a HKLM\Run\ b|) == [registry_key: ~S|HKEY_LOCAL_MACHINE\Run|]

    for text <-
          [~S|a C:\) b|, ~S|a HKEY_LOCAL_MACHINE\) b|, ~S|a \\server\) b|] ++
            [~S|a %TEMP%\) b|, ~S|a HKLM:\) b|, "a /etc/. b", "a ~/. b"] do
      assert found(text) == [], text
    end

    assert found(~S|a C:\a b\) c|) == [windows_path: ~S|C:\a|]
  end

  test "user agents, of high confidence only with a comment" do
    agent =
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " <>
        "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"

    assert confidence("UA: #{agent}.") == [{agent, :high}]
    assert confidence("curl/7.68.0 libcurl/7.68.0") == [{"curl/7.68.0 libcurl/7.68.0", :low}]
    assert confidence("since Jan/2024") == [{"Jan/2024", :low}]
  end

  test "a user agent ends before Mozilla and before a word that is not a name" do
    first = "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0.0.0 Safari/537.36"
    second = "Mozilla/5.0 (X11; Linux) Firefox/121.0"
    assert confidence("#{first} #{second}") == [{first, :high}, {second, :high}]

    assert confidence("seen in Jan/2024 and Q3/2023 reports") == [
             {"Jan/2024", :low},
             {"Q3/2023", :low}
           ]

    agent = "Mozilla/5.0 (iPhone) Version/17.0 Mobile/15E148 Mobile Safari/604.1"
    assert confidence(agent) == [{agent, :high}]
    assert length(found(String.duplicate("#{second} ", 1000))) == 1000
  end

  test "a comment of a user agent holds printable ASCII: no tabs, line breaks or other spaces" do
    for comment <- [
          "(X11;\tLinux)",
          "(X11;\nLinux)",
          "(X11;\u00A0Linux)",
          "(\u200D)",
          "(é)",
          <<"(", 0xFF, ")">>
        ] do
      assert found("Mozilla/5.0 " <> comment) == [user_agent: "Mozilla/5.0"], inspect(comment)
    end
  end

  test "protocols and ports are not user agents" do
    for text <- ["GET / HTTP/1.1", "open TCP/443 and UDP/53", "ICMP/8", "TLS/1.3"],
        do: assert(found(text) == [], text)

    assert found("Mozilla/5.0 (a (b) c)") == [user_agent: "Mozilla/5.0"]
  end
end
