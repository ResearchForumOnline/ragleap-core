# Two wrapping keys and one simulated SRTP hop

Shafaet Brady Hussain · 15 December 2026 · Independent experiment on a contributor branch

[verified] [The script](srtp_custody.py) uses the existing `RtpCall` send and receive paths on both sides of a synthetic media hop. The experiment runs outside the installed package. It opens no sockets and accepts no keys, files, addresses, speech or command-line credentials. The address tuple in the fixture only satisfies the in-memory call interface.

## Reproduce offline after installation

Use an isolated Python environment. From the repository root, install the two test libraries, then run the script. The phone library keeps its usual dependencies. The command examples use a POSIX shell.

```sh
python -m pip install "cryptography==51.0.1" "pylibsrtp==1.1.0"
PYTHONPATH=packages/ragleap-phone/src python benchmarks/phone/srtp_custody.py
```

For PowerShell, set `$env:PYTHONPATH = "packages/ragleap-phone/src"` and run `python benchmarks/phone/srtp_custody.py`. The test runner reports names and results. All secret values are newly generated for the run. Keys and packets stay out of the output.

## What is being tested

The [ZMath vault](https://github.com/ResearchForumOnline/ZMath/blob/c0282a73df572314a1a4738511a2d8bccef65492/dual-key/README.md) and [custody study](https://github.com/ResearchForumOnline/research/blob/e8a9686c101d73a9c3afda9adf357ed296c6c930/papers/evidence-and-computation-2026/papers/07-device-custody.md) motivate a question about access to key material. The [CallChat design](https://github.com/ResearchForumOnline/CallChat/blob/451a874c1f0bc48f738ca0121c98d7d4fa79fd27/README.md) uses different media technology. This experiment does not reproduce either product.

1. **Key custody.** Make a fresh session identifier and two separate directions of traffic material. Protect the bundle under two independent random wrapping keys using the library implementation of [AES Key Wrap](https://www.rfc-editor.org/rfc/rfc3394.html). Require both to open the bundle, then check the expected session identifier. This local fixture has no key distribution protocol.
2. **Media.** Give each direction its own libSRTP sender and receiver using [AEAD AES-128-GCM](https://www.rfc-editor.org/rfc/rfc7714.html). Protect the output of `RtpCall.pop_datagram()`. Only pass a successfully unprotected packet to `RtpCall.on_datagram()`. Compare the recovered bytes with the original encoded RTP packet before decoding audio.
3. **Interpretation.** Two wrapping keys control access to the bundle. The two traffic secrets distinguish directions. The same process holds both wrapping keys, so a second human approver is not demonstrated.

## Local evidence

[verified] Python 3.12.16 on Windows, eight passing tests. Synthetic tones only. Both G.711 laws, 50 packets per direction per law, 200 byte-exact packet round trips in total. The recovered PCM frames contained nonzero samples at 16 kHz. The equality check covers RTP packets, since G.711 and resampling change the PCM samples.

| Measurement | Per packet | Across 200 packets |
| --- | ---: | ---: |
| RTP with a 160-byte audio payload | 172 bytes | 34,400 bytes |
| SRTP for the same packet | 188 bytes | 37,600 bytes |
| Difference | 16 bytes | 3,200 bytes |

The checks also cover missing, repeated, incorrect or reversed wrapping keys, an altered bundle, a different expected session, wrong-direction and different-session traffic material, plaintext, a changed authentication tag and a repeated packet. They check that a subsequent valid packet is accepted. No plaintext fallback is present in the test path.

[unverified] No provider, PBX, signalling, DTLS handshake, key rotation, real-time scheduling, independent peer, hardware key isolation or live network was tested. There is no claim of end-to-end protection. The regular [RTP endpoint](../../packages/ragleap-phone/src/ragleap_phone/udp.py) is unchanged.

[plan] If this direction is useful, first agree on the peer and on an authenticated session establishment method. [DTLS-SRTP](https://www.rfc-editor.org/rfc/rfc5764.html#section-4.2) is one standards-based option where both peers support it. Treat the key custody experiment separately. A live system should never have to hand out a recoverable bundle of media secrets just to support this demonstration.

Codex assisted with test code, execution, analysis and writing. The branch carries no upstream approval.
