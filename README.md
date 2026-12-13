# tlsexp-check

Reads a plain-text host list, opens a TLS connection to every entry and prints
the days left before each certificate expires. The command exits non-zero as
soon as one certificate falls inside the warning window, so it can sit in a
pre-deploy hook.

    python -m tlsexp.cli hosts.txt --days 21

Sample output:

    host              status    days  expires
    api.test:443      ok          64  2024-07-05
    old.test:443      expired     -3  2024-04-28

Entries are `host` or `host:port`; blank lines and `#` comments are skipped.

Exit codes: `0` all clear, `1` inside the window or unreachable, `2` expired,
`3` unreadable input.

Run the tests with `python -m unittest discover -s tests`.
