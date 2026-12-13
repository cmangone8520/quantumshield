Feature: TLS scan evidence

  Scenario: Older clients report unavailable post-quantum probes
    Given an OpenSSL client without ML-KEM and a classical TLS server
    When that server is scanned
    Then post-quantum readiness is unknown, not unsupported or intolerant

  Scenario: Hybrid key exchange is available but not preferred
    Given a server that selects classical key exchange by default but accepts hybrid probes
    When that server is scanned
    Then its readiness is partial with a not-preferred finding

  Scenario: Repeated timeouts stay inconclusive
    Given a server with a successful baseline and probes that time out twice
    When that server is scanned
    Then the report counts those probes as inconclusive

  Scenario: Connections retain the validated destination
    Given a validated DNS result and an OpenSSL subprocess spy
    When that server is scanned
    Then every subprocess uses the approved numeric destination and the original TLS name

  Scenario: Trust depends on chain and hostname
    Given a local server with a generated CA chain and a DNS name on its certificate
    When the server is scanned using matching and nonmatching names
    Then only the matching name is trusted

  Scenario Outline: Certificate expiry follows the configured thresholds
    Given a certificate expiring <days> days from a fixed time
    When its scan evidence is assessed
    Then its expiry finding is <finding> and its certificate score is <score>

    Examples:
      | days | finding  | score |
      | -1   | expired  | 16    |
      | 29   | expiring | 18    |
      | 30   | none     | 20    |
