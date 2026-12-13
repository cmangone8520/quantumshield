Feature: Local scan application

  Scenario: A failed scan releases capacity
    Given two scans at the parallel scan limit
    When a third scan arrives and then retries after one scan fails
    Then it is first rejected and later saved without a failed history entry

  Scenario: A missing body length is rejected early
    Given the scan API with a spy resolver
    When it receives a JSON scan request without a content length
    Then it returns 411 without resolving a destination or saving a scan

  Scenario Outline: A provider failure preserves a saved overview
    Given a scan with an existing AI overview
    When regeneration fails because the provider returns <failure>
    Then the API reports a safe error and retains the old overview

    Examples:
      | failure           |
      | unreadable JSON   |
      | a timeout         |

  Scenario: Only one overview request per scan can run
    Given a scan with an in-flight overview request
    When a second overview request arrives
    Then the API rejects the duplicate and calls the provider only once

  Scenario: Persistence and retention survive restart
    Given scan history beyond the retention limit with two ports for one host
    When the database is reopened
    Then only the newest 500 scans remain and comparisons do not cross ports

  Scenario: Same-second comparisons use the preceding scan
    Given three scans of one endpoint saved in the same second
    When their previous scans are requested
    Then each points only to the immediately preceding scan, if any

  Scenario: The built dashboard and scan API are served together
    Given the built dashboard served alongside an API with a local TLS server
    When a scan is started, reopened, and downloaded through that API
    Then history, report, and download agree and the built dashboard assets are served
