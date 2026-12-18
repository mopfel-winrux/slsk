# slsk

A Soulseek client for Urbit, in pure Hoon, over the `%mach` TCP vane.

Search, download, share, browse users, private chat, rooms, wishlist, and
the distributed search tree. `%mach` cannot listen, so every peer
connection is one the ship opens; a peer who also cannot accept
connections is out of reach.

## Needs

- A runtime and kernel with `%mach`, at `[%zuse 408]` (see `desk/sys.kelvin`).
- For fast share lists and search replies, the runtime's urwasm jet. Without
  it the app falls back to a slower inflate in Hoon by itself.

## Install

In dojo:

    |new-desk %slsk
    |mount %slsk

Replace the contents of `<pier>/slsk/` with the contents of `desk/`, then:

    |commit %slsk
    |install our %slsk

Open `/slsk` on the ship's web interface. Either:

- **Log in as my ship** uses the ship's `@p` as the Soulseek name (the
  short form, for a name over the server's 30 characters) and a password
  derived from the ship's secret. The account is created on first login,
  and the same ship derives the same password after a reinstall.
  `.^([@t @t] %gx /=slsk=/account/noun)` shows the name and password.
- Or type an existing Soulseek name and password. A name that has never
  been used is registered by logging in with it.

The server has no password reset.

## Layout

- `desk/app/slsk.hoon`: the agent. Commands are `%noun` pokes (see
  `$command`) or JSON at `POST /slsk/cmd`.
- `desk/lib/slsk.hoon`, `desk/sur/slsk.hoon`: the wire protocol.
- `desk/lib/zlib.hoon`: inflate in Hoon, resumable. `desk/lib/unzip.hoon`:
  inflate through urwasm, running `desk/lib/inflate-wasm.hoon`, which
  `tools/wasm/build.sh` generates from `tools/wasm/inflate.c`.
- `desk/web/index.html`: the page.
- `desk/gen/slsk-test.hoon`: `+slsk!slsk-test` checks MD5 and inflate.
- `desk/lib/wasm`, `desk/sur/wasm`, `docket`, `server`, `dbug`,
  `default-agent`, `skeleton` and `desk/mar` are copied from urbit/urbit.

## Limits

- The Soulseek password is kept in agent state and sent to the server
  in the clear, as the protocol requires.
- Shared and downloaded files are held in agent state.
- Uploads are paced by a fixed rate (`%rate`), since `%mach` does not
  yet say when its send queue has drained.

## Development

`tools/` holds the dev loop used to build this: `sync.sh` (copy `desk/`
into a mounted desk and commit), `build.sh` (compile one file and show
the error), `dojo.sh` (run dojo commands through `%lens`), `ui.sh`
(drive the page's HTTP endpoints), `peer.py` (a second client, aioslsk,
for interop tests against a local soulfind server) and `fake_parent.py`
(a stand-in parent for the search tree). They expect a fake ship under
`piers/` and are rough.
