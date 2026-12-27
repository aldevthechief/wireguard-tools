import argparse
import json
import math
import requests
from datetime import datetime
from generate_packet import DEFAULT_SNI, I1_GENERATORS
from wireguard_tools import WireguardKey

parser = argparse.ArgumentParser(description='Generate an AmneziaWG WARP config.')
parser.add_argument(
    '--i1',
    choices=I1_GENERATORS,
    help='packet style (quic-only by default; omitted for AWG 1.0)',
)
parser.add_argument(
    '-v', '--version', '--awg-version',
    choices=('1.0', '1.5', '2.0', '3.0', '3.1'),
    default='2.0',
    help='AmneziaWG config version (2.0 by default)',
)
parser.add_argument(
    '--capture-timeout',
    type=float,
    default=15.0,
    help='live QUIC/WebRTC capture timeout in seconds (15 by default)',
)
parser.add_argument(
    '-p',
    '--port',
    type=int,
    choices=(2408, 4500),
    default=2408,
    help='endpoint port (2408 by default)',
)
parser.add_argument(
    '-d',
    '--dns',
    default='cloudflare',
    help=(
        'DNS provider or custom comma-separated addresses; '
        'examples: cloudflare, google, "9.9.9.9, 149.112.112.112"'
    ),
)
parser.add_argument(
    '-k',
    '--keepalive',
    type=int,
    default=5,
    help='PersistentKeepalive value (default: 5)',
)
parser.add_argument(
    '-do',
    '--domain',
    metavar='DOMAIN',
    default=DEFAULT_SNI,
    help=f'QUIC domain ({DEFAULT_SNI} by default)',
)
args = parser.parse_args()

if not math.isfinite(args.capture_timeout) or args.capture_timeout <= 0:
    parser.error('--capture-timeout must be a positive finite number')
if args.version == '1.0' and args.i1 is not None:
    parser.error('--i1 requires AmneziaWG 1.5 or newer')
if args.version != '1.0' and args.i1 is None:
    args.i1 = 'quic-only'

dns_servers = {
    'cloudflare': '1.1.1.1, 2606:4700:4700::1111, 1.0.0.1, 2606:4700:4700::1001',
    'google': '8.8.8.8, 2001:4860:4860::8888, 8.8.4.4, 2001:4860:4860::8844',
}
dns = dns_servers.get(args.dns.lower(), args.dns)
i1 = ''
if args.i1 is not None:
    i1_generator = I1_GENERATORS[args.i1]
    try:
        if args.i1 in ('stun-dtls', 'webrtc-session'):
            i1 = i1_generator(timeout=args.capture_timeout)
        else:
            i1 = i1_generator(sni=args.domain, timeout=args.capture_timeout)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f'Capture failed: {error}\n')

version_params = ['S1 = 0', 'S2 = 0']
if args.version in ('2.0', '3.0', '3.1'):
    version_params += ['S3 = 0', 'S4 = 0']
if args.version in ('3.0', '3.1'):
    version_params += [
        'ContentPaddingAddition = 0-32',
        'RekeyAfterTime = 105-115',
        'RekeyTimeout = 5-6',
    ]
if args.version == '3.1':
    version_params += ['RandomTrailers = off', 'DisableCookies = off']
version_params = '\n'.join(version_params)
if i1:
    i1 = '\n' + i1

private_key = WireguardKey.generate()
public_key = private_key.public_key()

curr_time = datetime.now().strftime('%y%m%d%H%M')
api_link = f'https://api.cloudflareclient.com/v0i{curr_time}/reg'

headers = {
    'user-agent' : '',
    'content-type' : 'application/json'
}

d = {
    'install_id' : '',
    'tos' : datetime.now().isoformat()[:-7] + '.000Z',
    'key': str(public_key),
    'fcm_token' : '',
    'type' : 'android',
    'locale' : 'en_US'
}

response = requests.post(url=api_link, data=json.dumps(d).replace(' ', ''), headers=headers).json()

user_id = response['result']['id']
token = response['result']['token']

headers = {
    'user-agent': '',
    'content-type': 'application/json',
    'authorization': f'Bearer {token}'
}

api_link += f'/{user_id}'
response = requests.patch(url=api_link, data='{"warp_enabled":true}', headers=headers).json()

config = response['result']['config']

peer_key = config['peers'][0]['public_key']
endpoint = config['peers'][0]['endpoint']['host']
address_ipv4 = config['interface']['addresses']['v4']
address_ipv6 = config['interface']['addresses']['v6']
ports = config['peers'][0]['endpoint']['ports']

s = f'''[Interface]
PrivateKey = {private_key}
Jc = 4
Jmin = 40
Jmax = 70
H1 = 1
H2 = 2
H3 = 3
H4 = 4
{version_params}
MTU = 1280
Address = {address_ipv4}, {address_ipv6}
DNS = {dns}{i1}

[Peer]
PublicKey = {peer_key}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = engage.cloudflareclient.com:{args.port}
PersistentKeepalive = {args.keepalive}'''

strategy_name = (args.i1 or "awg-1.0").replace("-", "_").upper()
config_name = f"WARP_{strategy_name}.conf"
with open(config_name, 'w') as f:
    print(s, file=f)

print(f'Config saved to {config_name}')
