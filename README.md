# tlsexp-check

Reads a plain-text host list and reports how many days each certificate has
left before it expires.

    python -m tlsexp.cli hosts.txt --days 21

Entries are `host` or `host:port`; blank lines and `#` comments are skipped.

Run the tests with `python -m unittest discover -s tests`.
