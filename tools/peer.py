"""peer.py: a second soulseek client (aioslsk) for interop tests.

  peer.py serve SECONDS            share tools/peer-data/share and stay online
  peer.py fetch QUERY SECONDS      also search QUERY and download every hit
"""
import asyncio, logging, os, sys
from aioslsk.client import SoulSeekClient
from aioslsk.settings import Settings

here = os.path.dirname(os.path.abspath(__file__))
data = os.path.join(here, os.environ.get('PEER_DATA', 'peer-data'))

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(name)s %(message)s')
logging.getLogger('aioslsk').setLevel(logging.DEBUG if os.environ.get('PEER_DEBUG') else logging.INFO)
log = logging.getLogger('peer')

settings = Settings(
    credentials={'username': os.environ.get('PEER_USER', 'peer-test'), 'password': 'peer-test-pass'},
    network={
        'server': {'hostname': '127.0.0.1', 'port': 2242},
        'listening': {'port': int(os.environ.get('PEER_PORT', '61234')), 'obfuscated_port': int(os.environ.get('PEER_PORT', '61234')) + 1},
        'upnp': {'enabled': False},
    },
    shares={
        'scan_on_start': True,
        'download': os.path.join(data, 'dl'),
        'directories': [{'path': os.path.join(data, 'share'), 'share_mode': 'everyone'}],
    },
)


async def main():
    mode, rest = sys.argv[1], sys.argv[2:]
    async with SoulSeekClient(settings) as client:
        await client.login()
        log.info('logged in')
        if mode == 'serve':
            await asyncio.sleep(float(rest[0]))
            return
        query, seconds = rest[0], float(rest[1])
        await asyncio.sleep(3)
        request = await client.searches.search(query)
        await asyncio.sleep(6)
        log.info('search %r: %d results', query, len(request.results))
        transfers = []
        for result in request.results:
            for item in result.shared_items:
                log.info('hit %s %s %d', result.username, item.filename, item.filesize)
                transfers.append(await client.transfers.download(result.username, item.filename))
        end = asyncio.get_event_loop().time() + seconds
        while asyncio.get_event_loop().time() < end:
            await asyncio.sleep(1)
            for t in transfers:
                log.info('transfer %s %s %s/%s', t.remote_path, t.state.VALUE.name, t.bytes_transfered, t.filesize)
            if transfers and all(t.is_finalized() for t in transfers):
                break

asyncio.run(main())
