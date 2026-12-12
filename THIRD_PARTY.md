# Third-party code

loudpi-fuzz is released under the Unlicense, in `LICENSE`. The code below was
written by others. It keeps its own license, and its notice is reproduced
here as that license requires.

## BIP-340 verification

`src/loudpi/fuzz/bip340.py` is a port of `bip-0340/reference.py` in
[bitcoin/bips](https://github.com/bitcoin/bips) at commit
`f98774a68c23269d9bfa78c8d9c4671ebf4ceb69`. Signing and key generation are
removed, and point arithmetic works in Jacobian coordinates. BIP-340
offers its code under BSD-2-Clause, MIT or CC0 1.0; this port takes
BSD-2-Clause.

`fixtures/bip340/vectors.csv` is `bip-0340/test-vectors.csv` from the same
repository, with its secret key and aux_rand columns removed.

```
Copyright (c) Pieter Wuille, Jonas Nick, Tim Ruffing, authors of BIP-340.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
```

## BIP-322 test vectors

`fixtures/bip322/basic-test-vectors.json` and
`fixtures/bip322/generated-test-vectors.json` are
`bip-0322/basic-test-vectors.json` and `bip-0322/generated-test-vectors.json`
in [bitcoin/bips](https://github.com/bitcoin/bips) at commit
`9f3d3bc6a60db16efbdc71ac8f7ea30217fc0c39`, unchanged. BIP-322 is released
under CC0 1.0, which asks for no notice.

`tests/test_bip322.py` also holds one signature from Bitcoin Core's
`test/functional/rpc_signmessage.py`, a test vector of a public key and a
message, checked with bitcoind's `verifymessage`.
