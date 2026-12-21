defmodule Defang.Type.IdentifiersTest do
  # CVEs, MITRE ATT&CK, autonomous systems and MAC addresses.
  use ExUnit.Case, async: true

  import Defang.Helpers

  test "CVEs, in upper case" do
    assert found("Heartbleed (cve-2014-0160) and CVE-2021-44228, CVE-1999-0001") == [
             cve: "CVE-2014-0160",
             cve: "CVE-2021-44228",
             cve: "CVE-1999-0001"
           ]

    assert found("CVE-2024-1234567") == [cve: "CVE-2024-1234567"]

    for text <- ~w(CVE-1998-0001 CVE-2021-123 CVE-21-1234 XCVE-2021-1234 CVE-2021-1234a) do
      assert found(text) == [], text
    end
  end

  test "MITRE ATT&CK identifiers" do
    assert found("T1059, T1059.001 and TA0001.") == [
             mitre_attack: "T1059",
             mitre_attack: "T1059.001",
             mitre_attack: "TA0001"
           ]

    for text <- ~w(t1059 T105 T10590 T1059.01 T1059.0011 1T1059 TA001 X0007 G007 -G0007) do
      assert found(text) == [], text
    end
  end

  test "ATT&CK identifiers have 0 or 1 as their first digit" do
    assert found("Model T1000 and Lenovo T4600") == [mitre_attack: "T1000"]

    for text <- ~w(T4600 T2023 TA0201 G5000 S2000 M2020) do
      assert found(text) == [], text
    end

    for {text, confidence} <- [
          {"T1059", :high},
          {"T1059.001", :high},
          {"T0866", :high},
          {"TA0001", :high},
          {"TA0108", :high},
          {"G0007", :low},
          {"G1015", :low},
          {"S0154", :low},
          {"S1062", :low},
          {"M1036", :low},
          {"M0801", :low}
        ] do
      assert [%{value: ^text, confidence: ^confidence}] = Defang.extract(text), text
    end
  end

  test "groups, software and mitigations have low confidence without MITRE or ATT&CK" do
    for {text, confidence} <- [
          {"APT28 is G0007", :low},
          {"the M1036 printer", :low},
          {"MITRE group G0007", :high},
          {"ATT&CK software S0154", :high},
          {"see https://attack.mitre.org/groups/G0007/", :high},
          {"MITRE ATT&CK\nG0007", :low},
          {"att&ck: M1036", :high},
          {"T1059 and TA0001", :high},
          # The context is the 128 bytes before.
          {"MITRE" <> String.duplicate(" ", 123) <> "G0007", :high},
          {"MITRE" <> String.duplicate(" ", 124) <> "G0007", :low}
        ] do
      assert [%{type: :mitre_attack} | _] = matches = Defang.extract(text, types: [:mitre_attack])
      assert Enum.all?(matches, &(&1.confidence == confidence)), text
    end
  end

  test "autonomous systems" do
    assert found("AS13335, ASN15169, ASN 16509, ASN:8075 and AS4294967295") == [
             asn: "AS13335",
             asn: "AS15169",
             asn: "AS16509",
             asn: "AS8075",
             asn: "AS4294967295"
           ]

    for text <- ~w(AS4294967296 AS013335 as13335 AS13335a XAS13335 AS) do
      assert found(text) == [], text
    end
  end

  test "autonomous systems below 1000 have low confidence" do
    for {text, confidence} <- [
          {"the OpenSSL ASN1 parser", :low},
          {"EDI over AS2", :low},
          {"AS999", :low},
          {"AS1000", :high},
          {"ASN 13335", :high}
        ] do
      assert [%{type: :asn, confidence: ^confidence}] = Defang.extract(text), text
    end
  end

  test "autonomous systems that are not on the internet are tagged" do
    for {number, tags} <- [
          {64_495, []},
          {64_496, [:documentation]},
          {64_511, [:documentation]},
          {65_536, [:documentation]},
          {65_551, [:documentation]},
          {64_512, [:private]},
          {65_534, [:private]},
          {4_199_999_999, []},
          {4_200_000_000, [:private]},
          {4_294_967_294, [:private]},
          {65_552, [:reserved]},
          {131_071, [:reserved]},
          {131_072, []},
          {0, [:reserved]},
          {23_456, [:reserved]},
          {65_535, [:reserved]},
          {100_000, [:reserved]},
          {4_294_967_295, [:reserved]},
          {13_335, []}
        ] do
      assert [%{tags: ^tags}] = Defang.extract("AS#{number}")
    end
  end

  test "MAC addresses, in lower case with colons" do
    for text <- [
          "00:15:5D:01:CA:05",
          "00-15-5d-01-ca-05",
          "0015.5D01.CA05",
          "(00:15:5d:01:ca:05)."
        ] do
      assert found(text) == [mac: "00:15:5d:01:ca:05"], text
    end

    for text <- [
          "00:15:5d:01:ca",
          "00:15:5d:01:ca:05:06",
          "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
          "00:15-5d:01:ca:05",
          "00:15:5d:01:ca:0g",
          "0015.5d01.ca05.1234",
          "x00:15:5d:01:ca:05"
        ] do
      assert found(text, types: [:mac]) == [], text
    end
  end

  test "dotted MAC addresses of digits only have low confidence" do
    for {text, confidence} <- [
          {"build 2023.1105.1200", :low},
          {"0015.5d01.ca05", :high},
          {"00:15:50:01:20:05", :high},
          {"00-15-50-01-20-05", :high}
        ] do
      assert [%{type: :mac, confidence: ^confidence}] = Defang.extract(text), text
    end
  end

  test "defang/1 leaves them as they are" do
    text = "T1059.001 0015.5d01.ca05 CVE-2014-0160 AS13335"
    assert Defang.defang(text) == text
  end
end
