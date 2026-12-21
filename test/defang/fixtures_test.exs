defmodule Defang.FixturesTest do
  # The fixtures were written for this library.
  use ExUnit.Case, async: true

  import Defang.Helpers

  test "a phishing email" do
    assert found(fixture("phishing.eml")) == [
             domain: "mail.contoso-billing.example.net",
             ipv4: "198.51.100.23",
             domain: "mx1.corp.example.org",
             email: "anna.keller@example.org",
             email: "billing@contoso-billing.example.net",
             email: "pay.desk+urgent@secure-mailbox.top",
             email: "anna.keller@example.org",
             file_name: "INV-20261218.pdf",
             file_name: "INV-20261218.pdf",
             # The text is taken as it is, so HTML entities are not decoded.
             url: "https://login.contoso-billing.top/pay?id=8841&amp;u=anna",
             url: "http://203.0.113.77:8080/pay_(final)/index.php"
           ]
  end

  test "an EDR alert" do
    text = fixture("edr_alert.json")

    assert found(text) == [
             ipv4: "10.20.30.40",
             mac: "00:15:5d:01:ca:05",
             ipv6: "fe80::215:5dff:fe01:ca05",
             url: "http://cdn.update-check.xyz/stage2.ps1",
             windows_path: "C:\\Temp\\setup.zip",
             sha1: "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12",
             sha256: "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592",
             md5: "9e107d9d372bb6826bd81d3542a419d6",
             ipv4: "192.0.2.146",
             ipv6: "2001:db8:85a3::8a2e:370:7334"
           ]

    assert [%{type: :md5}] = for(m <- Defang.extract(text), m.confidence == :low, do: m)
    # Inside the path C:\Temp\setup.zip.
    assert [%{value: "setup.zip"}] =
             for(m <- Defang.extract(text, nested: true), :ambiguous in m.tags, do: m)
  end

  test "a vendor report" do
    text = fixture("vendor_report.txt")

    assert found(text) == [
             md5: "9e107d9d372bb6826bd81d3542a419d6",
             url: "https://api.quiet-harbor.com/v2/beacon",
             ipv4: "185.220.101.7",
             ipv4_cidr: "185.220.101.0/24",
             domain: "quiet-harbor.com",
             domain: "quiet-harbour.net",
             domain: "update.zip",
             email: "ops@quiet-harbor.com",
             domain: "install.sh"
           ]

    assert [%{value: "install.sh"}] = for(m <- Defang.extract(text), m.tags != [], do: m)
  end

  test "a chat" do
    assert found(fixture("chat.txt")) == [
             url: "http://evil-cdn.info/a.js",
             domain: "evil-cdn.info",
             file_name: "a.js",
             url: "ftp://45.9.148.3/drop",
             domain: "evil-cdn.info",
             sha1: "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
           ]
  end
end
