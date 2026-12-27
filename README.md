# AmneziaWG WARP Tools

Generate a Cloudflare WARP profile for AmneziaWG. Each run registers a new
WARP profile and saves one configuration file in the current directory.

- [generate_config.py](generate_config.py) handles the CLI, WARP registration
  and configuration output.
- [generate_packet.py](generate_packet.py) captures UDP datagrams for the
  optional AmneziaWG `I1`–`I5` fields.

## Quick start

Run these commands from the repository directory with Python 3.9 or newer.

```bash
python -m pip install requests wireguard-tools aioquic aiortc
python generate_config.py
```

The default command captures five outbound UDP datagrams from an HTTP/3
session with `h3.speed.cloudflare.com` and writes `WARP_QUIC_ONLY.conf`
for AmneziaWG 2.0. Import the file into a client that supports the selected
[AmneziaWG version](#amneziawg-versions).

**Keep the configuration private.** It contains your private key. Each run
overwrites the file for the selected strategy, even if you change the AWG
version, DNS or port. Rename the file first if you want to keep both profiles.

## Examples

```bash
# AWG 1.0 without packet capture
python generate_config.py --version 1.0

# AWG 1.5 with a local WebRTC exchange
python generate_config.py --version 1.5 --i1 webrtc-session

# AWG 2.0 with a mixed sequence and a 30-second capture budget
python generate_config.py --i1 session-mix --capture-timeout 30

# AWG 3.1 with Google DNS, port 4500 and a 15-second keepalive
python generate_config.py --version 3.1 -d google -p 4500 -k 15

# Custom DNS resolvers
python generate_config.py -d "9.9.9.9, 149.112.112.112"

python generate_config.py --help
```

## CLI options

| Option | Values | Default |
| --- | --- | --- |
| `-v`, `--version`, `--awg-version` | `1.0`, `1.5`, `2.0`, `3.0`, `3.1` | `2.0` |
| `--i1` | [Packet strategy](#packet-strategies) for AWG 1.5 and newer | `quic-only` |
| `--capture-timeout` | Positive finite number of seconds | `15` |
| `-do`, `--domain` | HTTP/3 hostname for QUIC capture | `h3.speed.cloudflare.com` |
| `-p`, `--port` | WARP endpoint port `2408` or `4500` | `2408` |
| `-d`, `--dns` | `cloudflare`, `google` or a comma-separated list of addresses | `cloudflare` |
| `-k`, `--keepalive` | `PersistentKeepalive` in seconds | `5` |

The WARP endpoint is `engage.cloudflareclient.com`. The `--domain` option
only selects the HTTP/3 server used for packet capture.

## Packet strategies

| `--i1` | Sequence from `I1` to `I5` | Output file |
| --- | --- | --- |
| `quic-only` | QUIC, QUIC, QUIC, QUIC, QUIC | `WARP_QUIC_ONLY.conf` |
| `session-mix` | QUIC, STUN, QUIC, DTLS, SRTP | `WARP_SESSION_MIX.conf` |
| `stun-first-mix` | STUN, QUIC, QUIC, DTLS, SRTP | `WARP_STUN_FIRST_MIX.conf` |
| `webrtc-session` | STUN, STUN, DTLS, DTLS, SRTP | `WARP_WEBRTC_SESSION.conf` |
| `stun-dtls` | STUN, STUN, DTLS, DTLS, DTLS | `WARP_STUN_DTLS.conf` |

Every run requires `requests`, `wireguard-tools` and access to the Cloudflare
WARP registration API. Additional requirements depend on the strategy.

- **QUIC** uses `aioquic` and requires an HTTP/3 server reachable over IPv4
  on UDP port 443. The generator records the first five outgoing datagrams
  from one connection. A datagram can contain multiple QUIC packets.
- **WebRTC** uses `aiortc` to connect two local peers with a silent audio
  track. The generator selects datagrams in order from one direction of
  a single flow. `stun-dtls` also opens a data channel for extra DTLS traffic.
- **Mixed strategies** require both libraries. They combine datagrams 1 and 3
  from the HTTP/3 session with STUN, DTLS and SRTP from a local WebRTC exchange.
  Both captures share the timeout budget.

Each field stores the complete UDP payload as `<b 0x...>`. Capture runs once
during generation. If the handshake fails or the required sequence is
incomplete, the generator stops before WARP registration. DNS lookup and
connection cleanup can extend the total runtime beyond the capture timeout.

## AmneziaWG versions

The version flag selects the fields written to the configuration. All versions
use `Jc = 4`, `Jmin = 40`, `Jmax = 70`, `H1`–`H4` set to `1`–`4`
respectively, and `MTU = 1280`.

| Version | Interface settings |
| --- | --- |
| `1.0` | `S1 = 0`, `S2 = 0`. Omit `--i1` to skip capture and write `WARP_AWG_1.0.conf`. |
| `1.5` | Adds `I1`–`I5` to the 1.0 settings. |
| `2.0` | Adds `S3 = 0` and `S4 = 0` to the 1.5 settings. |
| `3.0` | Adds `ContentPaddingAddition = 0-32`, `RekeyAfterTime = 105-115` and `RekeyTimeout = 5-6` to the 2.0 settings. |
| `3.1` | Adds `RandomTrailers = off` and `DisableCookies = off` to the 3.0 settings. |

The 3.x presets are experimental. WARP compatibility and resistance to
blocking remain unverified. See the [AmneziaWG documentation](https://docs.amnezia.org/documentation/amnezia-wg/)
and [configuration reference](https://github.com/amnezia-vpn/amneziawg-go#configuration).

## Google Colab

If your local network blocks WARP registration, you can run the generator
in [Google Colab](https://colab.research.google.com/). Both capture and
registration run from the Colab runtime.

1. Create a notebook and install the dependencies in a cell.

   ```python
   %pip install requests wireguard-tools aioquic aiortc
   ```

2. Upload `generate_config.py` and `generate_packet.py`.

   ```python
   from google.colab import files
   files.upload()
   ```

3. Generate the profile. If UDP port 443 is unavailable, use
   `--i1 webrtc-session` for local capture.

   ```python
   !python generate_config.py
   ```

4. Download the file printed by the generator. Replace the filename below
   if you chose a different strategy.

   ```python
   files.download("WARP_QUIC_ONLY.conf")
   ```

5. Import the file into AmneziaWG and delete the copy from the Colab runtime.
