"""loudpi-fuzz's itests: the adapters against real local processes, nak and
bitcoind, every one bound to 127.0.0.1. They run apart from the unit tests,
which build no network adapter of nostr-sdk or bdkpython:

    uv run python -m unittest discover -s itests -t .
"""
