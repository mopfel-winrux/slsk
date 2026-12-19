::  slsk: soulseek client over %mach
::
::    we can't listen, so every peer connection is one we open: either
::    directly to a peer's address, or to answer a ConnectToPeer that
::    the server relays to us (PierceFireWall). a peer that can't accept
::    connections either is out of reach
::
::    pokes, as %noun; see $command. the same commands arrive as json
::    from the web page at /slsk
::
/-  *slsk
/+  slsk, zlib, inflater=unzip, server, default-agent, dbug
|%
+$  card  card:agent:gall
::  $purpose: why we asked the server for a peer's address
::
+$  purpose
  $%  [%peer msgs=(list peer)]                          ::  say these on a P
      [%offer token=@ud]                                ::  offer an upload
      [%file token=@ud]                                 ::  upload on an F
  ==
::  $mode: what a connection's incoming bytes mean
::
+$  mode
  $%  [%peer ~]                                         ::  framed messages
      [%distrib level=@ud root=@t]                      ::  search tree
      [%down-init ~]                                    ::  await token
      [%down user=@t path=@t size=@ud got=@ud bits=(list octs)]
      [%up-init token=@ud]                              ::  await offset
      [%up token=@ud sent=@ud]                          ::  sending
  ==
::  $conn: one peer connection
::
::    .first: bytes to send as soon as it opens
::    .pierce: token of the relayed request we're answering, if any
::    .tok: upload this connection exists for, if any
::    .at: last time bytes arrived
::
+$  conn
  $:  user=@t
      open=?
      first=(list octs)
      pierce=(unit @ud)
      tok=(unit @ud)
      at=@da
      buf=octs
      =mode
  ==
+$  down  [size=@ud status=@tas note=@t]
+$  up    [user=@t path=@t status=?(%queued %asked %moving) since=@da]
+$  room  [users=(set @t) log=(list [user=@t text=@t])]
+$  dirs  (list [dir=@t files=(list file)])
::  $job: a share list being opened a piece at a time
::
+$  job
  $%  [%wasm body=octs]                                 ::  to inflate, urwasm
      [%zip =flow:zlib]                                 ::  inflating, hoon
      [%read r=red:slsk left=@ud =dirs]                 ::  parsing
  ==
::  $fit: whether urwasm works here: not yet known, being tried
::  since .at, or known
::
+$  fit  $~([%untried ~] $%([%untried ~] [%trying at=@da] [%good ~] [%bad ~]))
+$  state-5
  $:  %5
      =fit
      wasm=?
      jobs=(map @t job)
      asked=(set @t)
      me=@t
      pass=@t
      host=(unit @t)
      home=(unit [ip=@if port=@ud])
      auto=?
      tries=@ud
      epoch=@ud
      ticks=@ud
      status=$~(%off ?(%off %dns %dialing %login %on))
      sbuf=octs
      next=@ud
      conns=(map @ud conn)
      wants=(jar @t purpose)
      searches=(map @ud [query=@t wish=? hits=(list result)])
      downs=(map [user=@t path=@t] down)
      incoming=(map @ud [user=@t path=@t size=@ud])
      ups=(map @ud up)
      line=(list @ud)
      slots=_2
      shares=(map @t octs)
      files=(map [user=@t path=@t] octs)
      chats=(list [user=@t mine=? text=@t])
      browses=(map @t dirs)
      rooms=(map @t room)
      room-list=(list [name=@t users=@ud])
      wishes=(list @t)
      wish-gap=_~m12
      vips=(set @t)
      vip-left=@ud
      banned=(list @t)
      parent=(unit @ud)
      seen=(list [user=@t token=@ud at=@da])
      rate=_262.144
      note=@t
  ==
+$  command
  $%  [%login user=@t pass=@t ip=@if port=@ud]
      [%login-host user=@t pass=@t host=@t port=@ud]
      [%login-ship host=@t port=@ud]
      [%logout ~]
      [%search query=@t]
      [%forget token=@ud]
      [%download user=@t path=@t size=@ud]
      [%share path=@t data=octs]
      [%unshare path=@t]
      [%reshare user=@t path=@t as=@t]
      [%say user=@t text=@t]
      [%browse user=@t]
      [%join room=@t]
      [%leave room=@t]
      [%say-room room=@t text=@t]
      [%rooms ~]
      [%wish query=@t]
      [%unwish query=@t]
      [%rate bytes=@ud]
      [%wasm on=?]
  ==
::  limits. uploads are paced by .rate in state, a guess at what
::  peers can take, until %mach can tell us its queue has drained
::
++  pace-time   ~s0..4000
++  max-frame   67.108.864
++  max-conns   150
++  max-hits    300
++  max-browse  16.777.216
++  max-raw     67.108.864
++  zip-step    16.384
++  read-step   4.000
++  idle-time   ~s90
--
::
=|  state-5
=*  state  -
%-  agent:dbug
^-  agent:gall
=<
|_  =bowl:gall
+*  this  .
    def   ~(. (default-agent this %|) bowl)
    hc    ~(. +> [bowl ~])
::
++  on-init
  ^-  (quip card _this)
  [~[bind:hc try:hc] this]
++  on-save   !>(state)
++  on-load
  |=  old=vase
  ^-  (quip card _this)
  =/  new
    %-  mule  |.
    ?:  ?=([%2 *] q.old)
      ;;(state-5 [%5 [%untried ~] & ~ ~ +.q.old])
    ?:  ?=([%3 *] q.old)
      ;;(state-5 [%5 [%untried ~] & +.q.old])
    ?:  ?=([%4 *] q.old)
      ;;(state-5 [%5 [%untried ~] +.q.old])
    !<(state-5 old)
  ?:  ?=(%| -.new)
    ~&  %slsk-state-reset
    :_  this
    :-  bind:hc
    %+  murn
      .^((list path) %ma /(scot %p our.bowl)//(scot %da now.bowl)/connections)
    |=  name=path
    ^-  (unit card)
    ?.  ?=([%slsk *] name)  ~
    `[%pass [%mach t.name] %arvo %m %close t.name]
  ::  connections outlive a code reload, and %mach closes each one
  ::  with a gift when the runtime restarts, so state needs no repair
  ::
  ::  the code or the runtime under it may be new: try urwasm again
  ::
  [~[bind:hc try:hc] this(state p.new(fit [%untried ~]))]
::
++  on-poke
  |=  [=mark =vase]
  ^-  (quip card _this)
  ?+    mark  (on-poke:def mark vase)
      %noun
    ?>  =(our src):bowl
    =^  cards  state  abet:(poke:hc !<(command vase))
    [cards this]
  ::
      %handle-http-request
    ::  eyre pokes as a guest when nobody is logged in; +on-http
    ::  turns those away
    ::
    =^  cards  state
      abet:(on-http:hc !<([@ta inbound-request:eyre] vase))
    [cards this]
  ==
::
++  on-watch
  |=  =path
  ^-  (quip card _this)
  ?:  ?=([%http-response *] path)
    `this
  (on-watch:def path)
::
++  on-arvo
  |=  [=wire =sign-arvo]
  ^-  (quip card _this)
  ?+    sign-arvo  (on-arvo:def wire sign-arvo)
      [%eyre *]  `this
      [%mach *]
    =^  cards  state  abet:(on-mach:hc +.sign-arvo)
    [cards this]
  ::
      [%behn %wake *]
    =^  cards  state  abet:(on-wake:hc wire ?=(^ error.sign-arvo))
    [cards this]
  ::
      [%iris %http-response *]
    =^  cards  state  abet:(on-dns:hc client-response.sign-arvo)
    [cards this]
  ==
::
++  on-peek
  |=  =path
  ^-  (unit (unit cage))
  ?+  path  (on-peek:def path)
    [%x %status ~]    ``noun+!>(status)
    [%x %account ~]   ``noun+!>([me pass])
    [%x %searches ~]  ``noun+!>(searches)
    [%x %downs ~]     ``noun+!>(downs)
    [%x %ups ~]       ``noun+!>([ups line])
    [%x %files ~]     ``noun+!>((turn ~(tap by files) |=([k=[@t @t] v=octs] [k p.v])))
    [%x %hashes ~]    ``noun+!>((turn ~(tap by files) |=([k=[@t @t] v=octs] [k p.v `@ux`(rev 3 32 (shay p.v q.v))])))
    [%x %shares ~]    ``noun+!>((turn ~(tap by shares) |=([k=@t v=octs] [k p.v])))
    [%x %chats ~]     ``noun+!>(chats)
    [%x %conns ~]     ``noun+!>((turn ~(tap by conns) |=([k=@ud v=conn] [k user.v open.v -.mode.v])))
    [%x %browses ~]   ``noun+!>(browses)
    [%x %rooms ~]     ``noun+!>(rooms)
    [%x %tree ~]      ``noun+!>([parent vips vip-left banned wishes wish-gap])
    [%x %json ~]      ``json+!>((state-json:hc ~ ~ ~))
  ==
::
++  on-leave  on-leave:def
++  on-agent  on-agent:def
++  on-fail   on-fail:def
--
::
|_  [=bowl:gall cards=(list card)]
++  abet  [(flop cards) state]
++  core  .
++  emit  |=(=card core(cards [card cards]))
++  bind  `card`[%pass /eyre %arvo %e %connect [~ /slsk] %slsk]
::
::  %mach cards. the wire must match on every task for a connection,
::  since %mach only lets the opening duct send and close
::
++  dial
  |=  [=path =addr:mach]
  (emit [%pass [%mach path] %arvo %m %connect path addr])
++  give
  |=  [=path =octs]
  ?:  =(0 p.octs)  core
  (emit [%pass [%mach path] %arvo %m %send path octs])
++  hang
  |=  =path
  (emit [%pass [%mach path] %arvo %m %close path])
++  wait
  |=  [=wire for=@dr]
  (emit [%pass wire %arvo %b %wait (add now.bowl for)])
++  cid-path  |=(cid=@ud `path`/c/(scot %ud cid))
++  tell      |=(msg=server-out (give /server (en-server:slsk msg)))
++  say-peer  |=([cid=@ud msg=peer] (give (cid-path cid) (en-peer:slsk msg)))
++  low       |=(a=@t (cass (trip a)))
::
::  commands
::
++  poke
  |=  cmd=command
  ^+  core
  ?-    -.cmd
      %login
    ?>  =(%off status)
    ?>  &((gth port.cmd 0) (lte port.cmd 65.535))
    =:  me     user.cmd
        pass   pass.cmd
        host   ~
        home   `[ip.cmd port.cmd]
        auto   &
        tries  0
      ==
    start
  ::
      %login-host
    ?>  =(%off status)
    ?>  &((gth port.cmd 0) (lte port.cmd 65.535))
    =/  ip  (slaw %if (cat 3 '.' host.cmd))
    ?^  ip
      $(cmd [%login user.cmd pass.cmd `@if`u.ip port.cmd])
    =:  me     user.cmd
        pass   pass.cmd
        host   `host.cmd
        home   `[.0.0.0.0 port.cmd]
        auto   &
        tries  0
      ==
    start
  ::
      %login-ship
    ::  the password we already use for this name wins over a fresh
    ::  derivation, which changes if the ship's +code is reset
    ::
    =/  word=@t  ?:(&(=(me ship-name) !=('' pass)) pass ship-pass)
    $(cmd [%login-host ship-name word host.cmd port.cmd])
  ::
      %logout
    =/  was  status
    =.  core  hang-all
    =:  auto    |
        status  %off
        parent  ~
      ==
    ?:  ?=(?(%off %dns) was)  core
    (hang /server)
  ::
      %search
    ?>  =(%on status)
    (seek query.cmd |)
  ::
      %forget
    core(searches (~(del by searches) token.cmd))
  ::
      %download
    ?>  =(%on status)
    =.  downs  (~(put by downs) [user path]:cmd [size.cmd %asked ''])
    (want user.cmd [%peer ~[[%queue-upload path.cmd]]])
  ::
      %share
    =.  shares  (~(put by shares) path.cmd data.cmd)
    announce
  ::
      %unshare
    =.  shares  (~(del by shares) path.cmd)
    announce
  ::
      %reshare
    =.  shares  (~(put by shares) as.cmd (~(got by files) [user path]:cmd))
    announce
  ::
      %say
    ?>  =(%on status)
    =.  chats  (scag 500 `_chats`[[user.cmd & text.cmd] chats])
    (tell [%message-user user.cmd text.cmd])
  ::
      %browse
    ?>  =(%on status)
    =.  asked  (~(put in asked) user.cmd)
    (want user.cmd [%peer ~[[%shares-request ~]]])
  ::
      %join
    ?>  =(%on status)
    (tell [%join-room room.cmd])
  ::
      %leave
    ?>  =(%on status)
    (tell [%leave-room room.cmd])
  ::
      %say-room
    ?>  =(%on status)
    (tell [%say-room room.cmd text.cmd])
  ::
      %rooms
    ?>  =(%on status)
    (tell [%room-list ~])
  ::
      %wish
    ?:  (lien wishes |=(w=@t =(w query.cmd)))  core
    core(wishes (snoc wishes query.cmd))
  ::
      %unwish
    core(wishes (skip wishes |=(w=@t =(w query.cmd))))
  ::
      %rate
    core(rate (max 16.384 bytes.cmd))
  ::
      %wasm
    core(wasm on.cmd)
  ==
::  +ship-name: the soulseek name for this ship: its @p, or the short
::  form of one longer than the 30 characters the server allows
::
++  ship-name
  ^-  @t
  =/  full=@t  (scot %p our.bowl)
  ?:  (lte (met 3 full) 30)  full
  (crip (cite:title our.bowl))
::  +ship-pass: the password that goes with +ship-name
::
::    derived from the secret behind the ship's +code, so the same
::    ship finds the same account again after a reinstall
::
++  ship-pass
  ^-  @t
  =/  code=@
    .^(@p %j /(scot %p our.bowl)/code/(scot %da now.bowl)/(scot %p our.bowl))
  %-  crip
  ((x-co:co 32) (end [3 16] (shax (jam [%slsk-password our.bowl code]))))
::  +seek: start a search
::
++  seek
  |=  [query=@t wish=?]
  ^+  core
  =/  token=@ud  next
  =.  next  +(next)
  =.  searches  (~(put by searches) token [query wish ~])
  ?:  wish
    (tell [%wishlist-search token query])
  (tell [%file-search token query])
::  +start: connect to the server, resolving its name first if needed
::
++  start
  ^+  core
  =.  core  (emit try)
  ?~  home  core
  =.  sbuf  [0 0]
  ?~  host
    =.  status  %dialing
    (dial /server [%if ip.u.home port.u.home])
  =.  status  %dns
  %-  emit
  :*  %pass  /dns  %arvo  %i  %request
      :^  %'GET'
          (cat 3 'https://cloudflare-dns.com/dns-query?type=A&name=' u.host)
        ~[['accept' 'application/dns-json']]
      ~
      *outbound-config:iris
  ==
::  +on-dns: the answer to our name lookup
::
++  on-dns
  |=  res=client-response:iris
  ^+  core
  ?.  =(%dns status)  core
  ?.  ?=(%finished -.res)
    ?:  ?=(%progress -.res)  core
    (lost %dns-cancelled)
  ?~  full-file.res  (lost %dns-empty)
  =/  ip  (dns-answer q.data.u.full-file.res)
  ?~  ip
    =.  note  'could not resolve the server name'
    (lost %dns-no-address)
  ?~  home  core
  =.  home  `[u.ip port.u.home]
  =.  status  %dialing
  (dial /server [%if u.ip port.u.home])
::
++  dns-answer
  |=  body=@t
  ^-  (unit @if)
  =/  jon  (de:json:html body)
  ?~  jon  ~
  ?.  ?=(%o -.u.jon)  ~
  =/  ans  (~(get by p.u.jon) 'Answer')
  ?~  ans  ~
  ?.  ?=(%a -.u.ans)  ~
  =/  all=(list json)  p.u.ans
  |-  ^-  (unit @if)
  ?~  all  ~
  =/  hit=(unit @if)
    ?.  ?=(%o -.i.all)  ~
    =/  typ  (~(get by p.i.all) 'type')
    =/  dat  (~(get by p.i.all) 'data')
    ?.  ?=([~ %n *] typ)  ~
    ?.  =('1' p.u.typ)  ~
    ?.  ?=([~ %s *] dat)  ~
    =/  got  (slaw %if (cat 3 '.' p.u.dat))
    ?~  got  ~
    `u.got
  ?^  hit  hit
  $(all t.all)
::  +lost: the server connection is gone; maybe try again
::
++  lost
  |=  why=*
  ^+  core
  ~&  [%slsk %offline why]
  =.  core  hang-all
  =:  status  %off
      sbuf    [0 0]
      parent  ~
      rooms   ~
      wants   ~
    ==
  ?.  auto  core
  =/  delay=@dr  (mul ~s10 (bex (min tries 5)))
  =.  tries  +(tries)
  =.  epoch  +(epoch)
  (wait /redial/(scot %ud epoch) delay)
::  +hang-all: close every peer connection and forget what rode on them
::
++  hang-all
  ^+  core
  =/  all=(list @ud)  ~(tap in ~(key by conns))
  =.  core
    |-  ^+  core
    ?~  all  core
    =.  core  (hang (cid-path i.all))
    $(all t.all)
  =:  conns     ~
      incoming  ~
      ups       ~
      line      ~
    ==
  core
::  +orphan: tell the server we hang from nobody and want a parent
::
++  orphan
  ^+  core
  =.  core  (tell [%branch-level 0])
  =.  core  (tell [%branch-root me])
  (tell [%have-no-parent &])
::  +announce: tell the server how much we share
::
++  announce
  ^+  core
  ?.  =(%on status)  core
  =/  dirs  (silt (turn ~(tap in ~(key by shares)) |=(p=@t dir:(dir-of:slsk p))))
  (tell [%shared-folders-files ~(wyt in dirs) ~(wyt by shares)])
::  +want: get a peer's address so we can open a connection for .pur
::
++  want
  |=  [user=@t pur=purpose]
  ^+  core
  =/  had=?  (~(has by wants) user)
  =.  wants  (~(add ja wants) user pur)
  ?:  had  core
  (tell [%get-peer-address user])
::  +open-conn: start a peer connection
::
++  open-conn
  |=  [=addr:mach =conn]
  ^+  core
  =/  cid=@ud  next
  =.  next  +(next)
  =.  conns  (~(put by conns) cid conn(at now.bowl))
  (dial (cid-path cid) addr)
::
::  timers
::
++  on-wake
  |=  [=wire bad=?]
  ^+  core
  ?+    wire  core
      [%probe %run ~]    (probe bad)
      [%probe %judge ~]  judge
      [%pace @ ~]
    (pace (slav %ud i.t.wire))
  ::
      [%redial @ ~]
    ?.  =(epoch (slav %ud i.t.wire))  core
    ?.  &(auto =(%off status))  core
    start
  ::
      [%job @ ~]
    (toil (slav %t i.t.wire) bad)
  ::
      [%tick @ ~]
    ?.  =(epoch (slav %ud i.t.wire))  core
    ?.  =(%on status)  core
    =.  ticks  +(ticks)
    =?  core  =(0 (mod ticks 2))  (tell [%ping ~])
    ::  still no parent: ask again
    ::
    =?  core  =(~ parent)  orphan
    =.  core  sweep
    (wait wire ~m1)
  ::
      [%wish @ ~]
    ?.  =(epoch (slav %ud i.t.wire))  core
    ?.  =(%on status)  core
    =.  core  (wait wire wish-gap)
    =/  all=(list @t)  wishes
    ?~  all  core
    =/  query=@t  i.all
    =.  wishes  (snoc t.all query)
    ::  one search per wish: drop the last round if it found nothing
    ::
    =.  searches
      %-  ~(gas by *(map @ud [query=@t wish=? hits=(list result)]))
      %+  skip  ~(tap by searches)
      |=  [k=@ud v=[query=@t wish=? hits=(list result)]]
      &(wish.v =(query query.v) =(~ hits.v))
    (seek query &)
  ==
::  a jet that fails takes its whole event down, past any +mule, and
::  without its jet urwasm is slower than plain hoon. so urwasm is
::  only used once it has been tried in a timer event of its own:
::  %behn tells us if that event crashed, and the time until the
::  next event tells us if it was slow
::
++  try  `card`[%pass /probe/run %arvo %b %wait now.bowl]
++  use-wasm  &(wasm ?=(%good -.fit))
++  probe-size  32.768
++  probe
  |=  bad=?
  ^+  core
  ?:  bad
    ~&  [%slsk %urwasm-crashed]
    core(fit [%bad ~])
  =/  raw=octs  [probe-size (fil 3 probe-size 'a')]
  =/  out  (mule |.((inflate:inflater (store:zlib raw) (mul 2 probe-size))))
  ?.  &(?=(%& -.out) =(`raw p.out))
    ~&  [%slsk %urwasm-wrong]
    core(fit [%bad ~])
  =.  fit  [%trying now.bowl]
  (wait /probe/judge ~s0)
++  judge
  ^+  core
  ?.  ?=(%trying -.fit)  core
  ?:  (gth (sub now.bowl at.fit) ~s2)
    ~&  [%slsk %urwasm-slow `@dr`(sub now.bowl at.fit)]
    core(fit [%bad ~])
  core(fit [%good ~])
::  +unzip: start opening a share list we asked for
::
++  unzip
  |=  [user=@t body=octs]
  ^+  core
  ?.  (~(has in asked) user)  core
  =.  asked  (~(del in asked) user)
  ?:  (gth p.body max-browse)
    core(note (rap 3 'share list of ' user ' is too large to open' ~))
  ::  urwasm inflates the list at once, in the job's first timer
  ::  event; plain hoon has to inflate in pieces
  ::
  =/  j
    %-  mule  |.
    ^-  job
    ?:  use-wasm
      [%wasm body]
    [%zip (begin:zlib body)]
  ?:  ?=(%| -.j)
    core(note (rap 3 'share list of ' user ' could not be read' ~))
  ::  a job already under way has a timer running
  ::
  =/  busy=?  (~(has by jobs) user)
  =.  jobs  (~(put by jobs) user p.j)
  =.  note  ''
  ?:  busy  core
  (wait /job/(scot %t user) ~s0)
::  +toil: do one piece of a job, then yield to other events
::
++  toil
  |=  [user=@t bad=?]
  ^+  core
  =/  j  (~(get by jobs) user)
  ?~  j  core
  ::  the last piece crashed its event. if that was urwasm, carry on
  ::  in plain hoon; anything else would only crash again
  ::
  ?:  &(bad ?=(%wasm -.u.j))
    ~&  [%slsk %urwasm-crashed user]
    =/  f  (mule |.((begin:zlib body.u.j)))
    ?:  ?=(%| -.f)
      core(jobs (~(del by jobs) user))
    =.  fit  [%bad ~]
    =.  jobs  (~(put by jobs) user [%zip p.f])
    (wait /job/(scot %t user) ~s0)
  ?:  bad
    %=  core
      jobs  (~(del by jobs) user)
      note  (rap 3 'share list of ' user ' could not be read' ~)
    ==
  =/  nex  (mule |.((work u.j)))
  ?:  ?=(%| -.nex)
    ~&  [%slsk %bad-share-list user]
    %=  core
      jobs  (~(del by jobs) user)
      note  (rap 3 'share list of ' user ' could not be read' ~)
    ==
  ?:  ?=(%& -.p.nex)
    %=  core
      jobs     (~(del by jobs) user)
      browses  (~(put by browses) user p.p.nex)
    ==
  =.  jobs  (~(put by jobs) user p.p.nex)
  (wait /job/(scot %t user) ~s0)
::  +work: one piece of a job, giving the share list when done
::
++  work
  |=  j=job
  ^-  (each dirs job)
  ?-    -.j
      %wasm
    =/  r=red:slsk  [0 (need (inflate:inflater body.j max-raw))]
    =^  n  r  (g-u32:slsk r)
    [%| %read r n ~]
  ::
      %zip
    =/  f=flow:zlib  (step:zlib flow.j zip-step)
    ?>  (lte tot.f max-raw)
    ?:  live.f
      [%| %zip f]
    =/  r=red:slsk  [0 (whole:zlib f)]
    =^  n  r  (g-u32:slsk r)
    [%| %read r n ~]
  ::
      %read
    =/  r=red:slsk  r.j
    =/  left=@ud  left.j
    =/  all=dirs  dirs.j
    =/  room=@ud  read-step
    |-  ^-  (each dirs job)
    ?:  =(0 left)
      [%& (flop all)]
    ?:  =(0 room)
      [%| %read r left all]
    =^  dir    r  (g-str:slsk r)
    =^  files  r  (g-files:slsk r)
    %=  $
      left  (dec left)
      all   [[dir files] all]
      room  (sub room (min room +((lent files))))
    ==
  ==
::  +sweep: drop connections and offers that went quiet
::
++  sweep
  ^+  core
  =/  old=(list [cid=@ud =conn])
    %+  skim  ~(tap by conns)
    |=  [cid=@ud =conn]
    ?&  (gth now.bowl (add at.conn idle-time))
        ?=(?(%peer %distrib %down-init %up-init) -.mode.conn)
        !=(`cid parent)
    ==
  =.  core
    |-  ^+  core
    ?~  old  core
    =.  core  (hang (cid-path cid.i.old))
    $(old t.old)
  =/  stale=(list @ud)
    %+  murn  ~(tap by ups)
    |=  [token=@ud =up]
    ?.  &(?=(%asked status.up) (gth now.bowl (add since.up ~m3)))  ~
    `token
  |-  ^+  core
  ?~  stale  core
  =.  core  (drop-up i.stale)
  $(stale t.stale)
::
::  %mach gifts
::
++  on-mach
  |=  gif=gift:mach
  ^+  core
  ?+    gif  core
      [%connected *]
    ?:  ?=([%server ~] name.gif)
      =.  status  %login
      (tell [%login me pass 177 1])
    ?.  ?=([%c @ ~] name.gif)  core
    =/  cid=@ud  (slav %ud i.t.name.gif)
    =/  con  (~(get by conns) cid)
    ?~  con  core
    =.  conns  (~(put by conns) cid u.con(open &, first ~, at now.bowl))
    (give name.gif (join:slsk first.u.con))
  ::
      [%received *]
    ?:  ?=([%server ~] name.gif)
      (hear-server octs.gif)
    ?.  ?=([%c @ ~] name.gif)  core
    (hear-peer (slav %ud i.t.name.gif) octs.gif)
  ::
      [%closed *]
    ?:  ?=([%server ~] name.gif)
      ::  a connection we lost track of holds the name: close it, and
      ::  the close will bring us back here to try again
      ::
      ?:  ?=([%connect %taken] p.gif)  (hang /server)
      (lost p.gif)
    ?.  ?=([%c @ ~] name.gif)  core
    (shut (slav %ud i.t.name.gif) p.gif)
  ==
::  +shut: a peer connection closed
::
++  shut
  |=  [cid=@ud why=wye:mach]
  ^+  core
  =/  con  (~(get by conns) cid)
  ?~  con  core
  =.  conns  (~(del by conns) cid)
  ::  couldn't answer a relayed request: tell the server
  ::
  =?  core  &(!open.u.con ?=(^ pierce.u.con) =(%on status))
    (tell [%cant-connect-to-peer u.pierce.u.con user.u.con])
  ::  an upload's connection never opened: free its slot
  ::
  =?  core  &(!open.u.con ?=(^ tok.u.con))
    (drop-up u.tok.u.con)
  ?-    -.mode.u.con
      ?(%down-init %up-init)  core
      %peer
    ?:  open.u.con  core
    ::  we can't reach this peer, so what we asked of it is dead
    ::
    (fail-downs user.u.con 'unreachable')
  ::
      %distrib
    ?.  =(`cid parent)  core
    ~&  [%slsk %parent-lost user.u.con]
    =.  parent  ~
    ?.  =(%on status)  core
    orphan
  ::
      %down
    =,  mode.u.con
    ?:  (gte got size)  core
    ~&  [%slsk %download-cut user path got size why]
    core(downs (~(put by downs) [user path] [size %failed 'connection closed']))
  ::
      %up
    ::  we outran the peer and %mach cut us off: slow down
    ::
    =?  rate  ?=([%local %overflowed] why)  (max 16.384 (div rate 2))
    =?  note  ?=([%local %overflowed] why)  'upload cut off: peer too slow, rate halved'
    (drop-up token.mode.u.con)
  ==
::  +fail-downs: give up on what we asked of a peer we can't reach
::
++  fail-downs
  |=  [who=@t why=@t]
  ^+  core
  =/  dead=(list [[user=@t path=@t] =down])
    %+  skim  ~(tap by downs)
    |=  [[user=@t path=@t] =down]
    &(=(user who) ?=(%asked status.down))
  |-  ^+  core
  ?~  dead  core
  =.  downs  (~(put by downs) -.i.dead [size.down.i.dead %failed why])
  $(dead t.dead)
::
::  server
::
++  hear-server
  |=  new=octs
  ^+  core
  =.  sbuf  (append:slsk sbuf new)
  |-  ^+  core
  ?:  &((gte p.sbuf 4) (gth (cut 3 [0 4] q.sbuf) max-frame))
    ~&  [%slsk %server-frame-too-big ~]
    (hang /server)
  =/  got  (take-frame:slsk sbuf)
  ?~  got  core
  =.  sbuf  rest.u.got
  =/  msg  (mule |.((de-server:slsk msg.u.got)))
  ?:  ?=(%| -.msg)
    ~&  [%slsk %bad-server-message p.msg.u.got]
    $
  =.  core  (on-server p.msg)
  $
::
++  on-server
  |=  msg=server-in
  ^+  core
  ?-    -.msg
      %login-ok
    =:  status  %on
        tries   0
        epoch   +(epoch)
        ticks   0
        parent  ~
        wants   ~
        note    ''
      ==
    =.  core  (tell [%set-status 2])
    =.  core  announce
    =.  core  (tell [%check-privileges ~])
    =.  core  (tell [%accept-children |])
    =.  core  (tell [%have-no-parent &])
    =.  core  (wait /tick/(scot %ud epoch) ~m1)
    (wait /wish/(scot %ud epoch) ~s20)
  ::
      %login-fail
    ~&  [%slsk %login-failed reason.msg]
    =.  auto  |
    =.  note  (cat 3 'login failed: ' reason.msg)
    (hang /server)
  ::
      %peer-address
    =/  purs=(list purpose)  (flop (~(get ja wants) user.msg))
    =.  wants  (~(del by wants) user.msg)
    ?:  |(=(0 ip.msg) =(0 port.msg))
      ~&  [%slsk %no-address user.msg `@if`ip.msg port.msg]
      =.  core  (fail-downs user.msg 'offline')
      |-  ^+  core
      ?~  purs  core
      =?  core  ?=(?(%offer %file) -.i.purs)  (drop-up token.i.purs)
      $(purs t.purs)
    =/  =addr:mach  [%if ip.msg port.msg]
    |-  ^+  core
    ?~  purs  core
    =/  new  (plan user.msg i.purs)
    =?  core  ?=(^ new)  (open-conn addr u.new)
    $(purs t.purs)
  ::
      %connect-to-peer
    =?  vips  priv.msg  (~(put in vips) user.msg)
    ?:  ?|  ?=(%'D' kind.msg)
            &(?=(%'P' kind.msg) (gte ~(wyt by conns) max-conns))
        ==
      (tell [%cant-connect-to-peer token.msg user.msg])
    %+  open-conn  [%if ip.msg port.msg]
    :*  user.msg  |
        ~[(en-init:slsk [%pierce token.msg])]
        `token.msg  ~  now.bowl
        [0 0]
        ?:(?=(%'P' kind.msg) [%peer ~] [%down-init ~])
    ==
  ::
      %user-status
    =.  vips
      ?:  priv.msg
        (~(put in vips) user.msg)
      (~(del in vips) user.msg)
    core
  ::
      %message-user
    =.  chats  (scag 500 `_chats`[[user.msg | text.msg] chats])
    (tell [%message-acked id.msg])
  ::
      %file-search
    (answer user.msg token.msg query.msg)
  ::
      %relogged
    ~&  [%slsk %relogged-elsewhere ~]
    core(auto |, note 'logged in from somewhere else')
  ::
      %possible-parents
    ?.  =(~ parent)  core
    ?~  peers.msg
      ::  nobody to hang from: we are a root, and the server feeds us
      ::
      =.  core  (tell [%branch-level 0])
      (tell [%branch-root me])
    =/  all=(list [user=@t ip=@if port=@ud])  peers.msg
    =/  try=(list [user=@t ip=@if port=@ud])  (scag 3 all)
    |-  ^+  core
    ?~  try  core
    =/  busy=?
      %+  lien  ~(val by conns)
      |=(=conn &(=(user.conn user.i.try) ?=(%distrib -.mode.conn)))
    =?  core  !busy
      %+  open-conn  [%if ip.i.try port.i.try]
      :*  user.i.try  |
          ~[(en-init:slsk [%peer-init me %'D' 0])]
          ~  ~  now.bowl
          [0 0]
          [%distrib 0 user.i.try]
      ==
    $(try t.try)
  ::
      %say-room
    =/  old  (~(get by rooms) room.msg)
    ?~  old  core
    =.  log.u.old  (scag 300 `_log.u.old`[[user.msg text.msg] log.u.old])
    core(rooms (~(put by rooms) room.msg u.old))
  ::
      %joined-room
    core(rooms (~(put by rooms) room.msg [(silt users.msg) ~]))
  ::
      %left-room
    core(rooms (~(del by rooms) room.msg))
  ::
      %user-joined
    =/  old  (~(get by rooms) room.msg)
    ?~  old  core
    core(rooms (~(put by rooms) room.msg u.old(users (~(put in users.u.old) user.msg))))
  ::
      %user-left
    =/  old  (~(get by rooms) room.msg)
    ?~  old  core
    core(rooms (~(put by rooms) room.msg u.old(users (~(del in users.u.old) user.msg))))
  ::
      %room-list
    =/  top=(list [name=@t users=@ud])
      %+  scag  300
      %+  sort  rooms.msg
      |=([a=[name=@t users=@ud] b=[name=@t users=@ud]] (gth users.a users.b))
    core(room-list top)
  ::
      %privileged          core(vips (silt users.msg))
      %privileges          core(vip-left seconds.msg)
      %wishlist-interval   core(wish-gap (mul ~s1 (max 60 seconds.msg)))
      %excluded            core(banned phrases.msg)
      %cant-connect-to-peer  core
      %other               core
  ==
::  +answer: reply to someone's search if we share a match
::
++  answer
  |=  [user=@t token=@ud query=@t]
  ^+  core
  ?:  =(me user)  core
  ::  the same search can reach us from the server and from our parent
  ::
  ?:  %+  lien  seen
      |=  [u=@t t=@ud at=@da]
      &(=(u user) =(t token) (lth now.bowl (add at ~s30)))
    core
  =.  seen  (scag 300 `_seen`[[user token now.bowl] seen])
  =/  hits=(list file)
    %+  murn  ~(tap by shares)
    |=  [path=@t data=octs]
    ^-  (unit file)
    ?.  (match:slsk query path)  ~
    ?:  (lien banned |=(b=@t !=(~ (find (low b) (low path)))))  ~
    `[path p.data '' ~]
  ?~  hits  core
  =/  free=?  (lth active slots)
  %+  want  user
  [%peer ~[[%search-reply me token hits free 0 (lent line)]]]
::  +plan: the connection that serves .pur
::
++  plan
  |=  [user=@t pur=purpose]
  ^-  (unit conn)
  ?-    -.pur
      %peer
    :-  ~
    :*  user  |
        :-  (en-init:slsk [%peer-init me %'P' 0])
        (turn msgs.pur en-peer:slsk)
        ~  ~  now.bowl  [0 0]  [%peer ~]
    ==
  ::
      %offer
    =/  u  (~(get by ups) token.pur)
    ?~  u  ~
    =/  data  (~(get by shares) path.u.u)
    ?~  data  ~
    :-  ~
    :*  user  |
        :~  (en-init:slsk [%peer-init me %'P' 0])
            (en-peer:slsk [%transfer-request 1 token.pur path.u.u p.u.data])
        ==
        ~  `token.pur  now.bowl  [0 0]  [%peer ~]
    ==
  ::
      %file
    :-  ~
    :*  user  |
        :~  (en-init:slsk [%peer-init me %'F' 0])
            (u32:slsk token.pur)
        ==
        ~  `token.pur  now.bowl  [0 0]  [%up-init token.pur]
    ==
  ==
::
::  peers
::
++  hear-peer
  |=  [cid=@ud new=octs]
  ^+  core
  =/  con  (~(get by conns) cid)
  ::  a connection we have no record of: close it, so the peer
  ::  doesn't keep talking to nobody
  ::
  ?~  con  (hang (cid-path cid))
  =/  =conn  u.con(at now.bowl)
  ?-    -.mode.conn
      ?(%peer %distrib)
    =.  conns  (~(put by conns) cid conn(buf (append:slsk buf.conn new)))
    (frames cid)
  ::
      %down-init
    ::  the uploader names the transfer; we answer with our offset
    ::
    =.  buf.conn  (append:slsk buf.conn new)
    ?:  (lth p.buf.conn 4)
      core(conns (~(put by conns) cid conn))
    =/  token=@ud  (cut 3 [0 4] q.buf.conn)
    =/  rest=octs  [(sub p.buf.conn 4) (rsh [3 4] q.buf.conn)]
    =/  inc  (~(get by incoming) token)
    ?~  inc
      ~&  [%slsk %unknown-transfer user.conn token]
      (hang (cid-path cid))
    =.  incoming  (~(del by incoming) token)
    =.  downs  (~(put by downs) [user path]:u.inc [size.u.inc %moving ''])
    =.  conns
      %+  ~(put by conns)  cid
      conn(buf [0 0], mode [%down user.u.inc path.u.inc size.u.inc 0 ~])
    =.  core  (give (cid-path cid) (u64:slsk 0))
    ?:  &(=(0 p.rest) !=(0 size.u.inc))  core
    (hear-peer cid rest)
  ::
      %down
    =,  mode.conn
    =/  now=@ud  (add got p.new)
    =/  all=(list octs)  [new bits]
    ?:  (lth now size)
      core(conns (~(put by conns) cid conn(mode [%down user path size now all])))
    ::  complete. the downloader closes the connection
    ::
    =/  data=octs  [size (end [3 size] (can 3 (flop all)))]
    =.  files  (~(put by files) [user path] data)
    =.  downs  (~(put by downs) [user path] [size %done ''])
    =.  conns  (~(put by conns) cid conn(mode [%down user path size now ~]))
    (hang (cid-path cid))
  ::
      %up-init
    ::  the downloader says where to start
    ::
    =.  buf.conn  (append:slsk buf.conn new)
    ?:  (lth p.buf.conn 8)
      core(conns (~(put by conns) cid conn))
    =/  offset=@ud  (cut 3 [0 8] q.buf.conn)
    =/  token=@ud  token.mode.conn
    =/  u  (~(get by ups) token)
    =?  ups  ?=(^ u)  (~(put by ups) token u.u(status %moving))
    =.  conns  (~(put by conns) cid conn(buf [0 0], mode [%up token offset]))
    (pace cid)
  ::
      %up  core
  ==
::  +frames: handle every whole message waiting on a connection
::
++  frames
  |=  cid=@ud
  ^+  core
  =/  con  (~(get by conns) cid)
  ?~  con  core
  ?:  &((gte p.buf.u.con 4) (gth (cut 3 [0 4] q.buf.u.con) max-frame))
    ~&  [%slsk %frame-too-big user.u.con]
    =.  conns  (~(put by conns) cid u.con(buf [0 0]))
    (hang (cid-path cid))
  =/  got  (take-frame:slsk buf.u.con)
  ?~  got  core
  =.  conns  (~(put by conns) cid u.con(buf rest.u.got))
  =.  core
    ?+    -.mode.u.con  core
        %peer
      ::  a share list takes unjetted inflate long enough to stall
      ::  the ship, so it is opened a piece at a time
      ::
      ?:  &((gte p.msg.u.got 4) =(5 (cut 3 [0 4] q.msg.u.got)))
        (unzip user.u.con [(sub p.msg.u.got 4) (rsh [3 4] q.msg.u.got)])
      =/  msg  (mule |.((de-peer:slsk use-wasm msg.u.got)))
      ?:  ?=(%| -.msg)
        ~&  [%slsk %bad-peer-message user.u.con p.msg.u.got]
        core
      (on-peer cid user.u.con p.msg)
    ::
        %distrib
      =/  msg  (mule |.((de-distrib:slsk msg.u.got)))
      ?:  ?=(%| -.msg)  core
      (on-distrib cid p.msg)
    ==
  (frames cid)
::  +on-distrib: one message from a would-be parent in the search tree
::
++  on-distrib
  |=  [cid=@ud msg=distrib]
  ^+  core
  =/  con  (~(get by conns) cid)
  ?~  con  core
  ?.  ?=(%distrib -.mode.u.con)  core
  ?-    -.msg
      %other  core
      %branch-level
    core(conns (~(put by conns) cid u.con(level.mode level.msg)))
  ::
      %branch-root
    core(conns (~(put by conns) cid u.con(root.mode user.msg)))
  ::
      %search
    ?:  &(?=(^ parent) !=(u.parent cid))  core
    =.  core  ?^(parent core (adopt cid))
    (answer user.msg token.msg query.msg)
  ==
::  +adopt: the first to send us a search becomes our parent
::
++  adopt
  |=  cid=@ud
  ^+  core
  =/  con  (~(get by conns) cid)
  ?~  con  core
  ?.  ?=(%distrib -.mode.u.con)  core
  =.  parent  `cid
  =.  core  (tell [%branch-level +(level.mode.u.con)])
  =.  core  (tell [%branch-root root.mode.u.con])
  =.  core  (tell [%have-no-parent |])
  =/  rest=(list @ud)
    %+  murn  ~(tap by conns)
    |=  [k=@ud v=conn]
    ?.  &(?=(%distrib -.mode.v) !=(k cid))  ~
    `k
  |-  ^+  core
  ?~  rest  core
  =.  core  (hang (cid-path i.rest))
  $(rest t.rest)
::  +pace: send the next piece of an upload
::
++  pace
  |=  cid=@ud
  ^+  core
  =/  con  (~(get by conns) cid)
  ?~  con  core
  ?.  ?=(%up -.mode.u.con)  core
  =/  u  (~(get by ups) token.mode.u.con)
  ?~  u  (hang (cid-path cid))
  =/  data  (~(get by shares) path.u.u)
  ?~  data  (hang (cid-path cid))
  =/  sent=@ud  sent.mode.u.con
  ?:  (gte sent p.u.data)  core
  =/  len=@ud  (min (max 4.096 (div rate 4)) (sub p.u.data sent))
  =.  conns
    (~(put by conns) cid u.con(mode [%up token.mode.u.con (add sent len)]))
  =.  core  (give (cid-path cid) [len (cut 3 [sent len] q.u.data)])
  ?:  (gte (add sent len) p.u.data)  core
  (wait /pace/(scot %ud cid) pace-time)
::
::  upload queue
::
++  active
  ^-  @ud
  (lent (skip ~(val by ups) |=(=up ?=(%queued status.up))))
::  +next-up: offer queued uploads while slots are free
::
++  next-up
  ^+  core
  ?:  (gte active slots)  core
  =/  all=(list @ud)  line
  ?~  all  core
  =/  token=@ud  i.all
  =.  line  t.all
  =/  u  (~(get by ups) token)
  ?~  u  next-up
  =.  ups  (~(put by ups) token u.u(status %asked, since now.bowl))
  =.  core  (want user.u.u [%offer token])
  next-up
::  +drop-up: an upload ended, one way or another
::
++  drop-up
  |=  token=@ud
  ^+  core
  =.  ups  (~(del by ups) token)
  =.  line  (skip line |=(t=@ud =(t token)))
  next-up
::  +on-peer: one message from a peer
::
++  on-peer
  |=  [cid=@ud user=@t msg=peer]
  ^+  core
  ?+    -.msg  core
      %search-reply
    =/  token=@ud  token.result.msg
    =/  sea  (~(get by searches) token)
    ?~  sea  core
    ?:  (gte (lent hits.u.sea) max-hits)
      (hang (cid-path cid))
    ::  a peer's newer answer replaces its older one
    ::
    =/  rest=(list result)
      (skip hits.u.sea |=(r=result =(user.r user.result.msg)))
    =.  hits.u.sea  (scag 500 `(list result)`[result.msg rest])
    core(searches (~(put by searches) token u.sea))
  ::
      %shares-reply  core
  ::
      %shares-request
    =/  by-dir=(jar @t file)
      %+  roll  ~(tap by shares)
      |=  [[path=@t data=octs] acc=(jar @t file)]
      =/  [dir=@t name=@t]  (dir-of:slsk path)
      (~(add ja acc) dir [name p.data '' ~])
    (say-peer cid [%shares-reply ~(tap by by-dir)])
  ::
      %info-request
    %+  say-peer  cid
    [%info-reply 'urbit %slsk' slots (lent line) (lth active slots)]
  ::
      %transfer-request
    ::  a peer is ready to send us a file we queued
    ::
    ?.  =(1 dir.msg)
      (say-peer cid [%transfer-reply token.msg | 'Cancelled'])
    ?.  (~(has by downs) [user path.msg])
      (say-peer cid [%transfer-reply token.msg | 'Cancelled'])
    =.  incoming  (~(put by incoming) token.msg [user path.msg size.msg])
    =.  downs  (~(put by downs) [user path.msg] [size.msg %ready ''])
    (say-peer cid [%transfer-reply token.msg & ''])
  ::
      %queue-upload
    ::  a peer wants one of our files
    ::
    =/  data  (~(get by shares) path.msg)
    ?~  data
      (say-peer cid [%upload-denied path.msg 'File not shared.'])
    ?:  %+  lien  ~(val by ups)
        |=(=up &(=(user user.up) =(path.msg path.up)))
      core
    =/  token=@ud  next
    =.  next  +(next)
    ?:  (lth active slots)
      =.  ups  (~(put by ups) token [user path.msg %asked now.bowl])
      (say-peer cid [%transfer-request 1 token path.msg p.u.data])
    ::  no slot: wait in line, privileged users ahead of the rest
    ::
    =.  ups  (~(put by ups) token [user path.msg %queued now.bowl])
    =.  line
      ?.  (~(has in vips) user)
        (snoc line token)
      =/  [head=(list @ud) tail=(list @ud)]
        %+  skid  line
        |=  t=@ud
        =/  u  (~(get by ups) t)
        ?~(u | (~(has in vips) user.u.u))
      :(weld head ~[token] tail)
    core
  ::
      %transfer-reply
    =/  u  (~(get by ups) token.msg)
    ?~  u  core
    ?.  ok.msg
      ~&  [%slsk %upload-refused user reason.msg]
      (drop-up token.msg)
    (want user [%file token.msg])
  ::
      %folder-request
    =/  files=(list file)
      %+  murn  ~(tap by shares)
      |=  [path=@t data=octs]
      ^-  (unit file)
      =/  [dir=@t name=@t]  (dir-of:slsk path)
      ?.  =(dir dir.msg)  ~
      `[name p.data '' ~]
    (say-peer cid [%folder-reply token.msg dir.msg files])
  ::
      %place-request
    =/  place=@ud
      =/  i=@ud  1
      =/  rest=(list @ud)  line
      |-  ^-  @ud
      ?~  rest  0
      =/  u  (~(get by ups) i.rest)
      ?:  &(?=(^ u) =(user user.u.u) =(path.msg path.u.u))  i
      $(rest t.rest, i +(i))
    (say-peer cid [%place-reply path.msg place])
  ::
      %upload-denied
    ~&  [%slsk %denied user path.msg reason.msg]
    =/  old  (~(get by downs) [user path.msg])
    ?~  old  core
    core(downs (~(put by downs) [user path.msg] u.old(status %failed, note reason.msg)))
  ::
      %upload-failed
    ~&  [%slsk %upload-failed user path.msg]
    =/  old  (~(get by downs) [user path.msg])
    ?~  old  core
    ?:  ?=(%done status.u.old)  core
    core(downs (~(put by downs) [user path.msg] u.old(status %failed, note 'upload failed')))
  ::
      %place-reply
    =/  old  (~(get by downs) [user path.msg])
    ?~  old  core
    ?.  ?=(%asked status.u.old)  core
    =/  note=@t  (cat 3 'place ' (scot %ud place.msg))
    core(downs (~(put by downs) [user path.msg] u.old(status %queued, note note)))
  ==
::
::  web page
::
++  reply
  |=  [id=@ta pay=simple-payload:http]
  ^+  core
  =/  out=(list card)  (give-simple-payload:app:server id pay)
  |-  ^+  core
  ?~  out  core
  =.  core  (emit i.out)
  $(out t.out)
::
++  on-http
  |=  [id=@ta req=inbound-request:eyre]
  ^+  core
  =/  url  (parse-request-line:server url.request.req)
  =/  args  (~(gas by *(map @t @t)) args.url)
  ?.  authenticated.req
    (reply id (login-redirect:gen:server request.req))
  ?+    [method.request.req site.url]  (reply id not-found:gen:server)
      [%'GET' [%slsk ~]]
    =/  page=@t
      .^  @t  %cx
          /(scot %p our.bowl)/[q.byk.bowl]/(scot %da now.bowl)/web/index/html
      ==
    (reply id (html-response:gen:server (as-octs:mimes:html page)))
  ::
      [%'GET' [%slsk %state ~]]
    ::  details only for the search and browse the page is showing
    ::
    =/  sea=(unit @ud)
      =/  v  (~(get by args) 'search')
      ?~(v ~ (rush u.v dem))
    =/  dir=(unit @ud)
      =/  v  (~(get by args) 'dir')
      ?~(v ~ (rush u.v dem))
    %+  reply  id
    (json-response:gen:server (state-json sea (~(get by args) 'browse') dir))
  ::
      [%'GET' [%slsk %file ~]]
    =/  usr  (~(get by args) 'user')
    ?~  usr  (reply id [[400 ~] ~])
    =/  pid  (~(get by args) 'pid')
    ?~  pid  (reply id [[400 ~] ~])
    =/  got  (slaw %ux u.pid)
    ?~  got  (reply id [[400 ~] ~])
    =/  key  [u.usr `@t`u.got]
    =/  data  (~(get by files) key)
    ?~  data  (reply id not-found:gen:server)
    =/  name=@t  (safe-name name:(dir-of:slsk +.key))
    %+  reply  id
    :_  `u.data
    :-  200
    :~  ['content-type' 'application/octet-stream']
        ['content-disposition' (rap 3 'attachment; filename="' name '"' ~)]
    ==
  ::
      [%'POST' [%slsk %share ~]]
    ?~  body.request.req  (reply id [[400 ~] ~])
    =/  name  (~(get by args) 'name')
    ?~  name  (reply id [[400 ~] ~])
    ?:  =('' u.name)  (reply id [[400 ~] ~])
    =.  core  (poke [%share u.name u.body.request.req])
    (reply id (json-response:gen:server [%b &]))
  ::
      [%'POST' [%slsk %cmd ~]]
    ?~  body.request.req  (reply id [[400 ~] ~])
    =/  cmd  (mule |.((cmd-json (need (de:json:html q.u.body.request.req)))))
    ?:  ?=(%| -.cmd)
      (reply id [[400 ~] ~])
    =/  new  (mule |.((poke p.cmd)))
    ?:  ?=(%| -.new)
      (reply id [[409 ~] ~])
    (reply:p.new id (json-response:gen:server [%b &]))
  ==
::  +safe-name: a file name fit for a header
::
++  safe-name
  |=  name=@t
  ^-  @t
  =/  raw=tape
    %+  turn  (trip name)
    |=  c=@tD
    ?:  ?|  &((gte c 'a') (lte c 'z'))
            &((gte c 'A') (lte c 'Z'))
            &((gte c '0') (lte c '9'))
            =(c '.')  =(c '-')  =(c '_')  =(c ' ')
        ==
      c
    '_'
  |-  ^-  @t
  ?~  raw  'download'
  ?:  =(i.raw '.')  $(raw t.raw)
  (crip raw)
::  +cmd-json: a command from the web page
::
++  cmd-json
  |=  jon=json
  ^-  command
  ?>  ?=(%o -.jon)
  =/  str  |=(k=@t (so:dejs:format (~(got by p.jon) k)))
  =/  num  |=(k=@t (ni:dejs:format (~(got by p.jon) k)))
  =/  pid  |=(k=@t `@t`(slav %ux (str k)))
  =/  cmd=@t  (str 'cmd')
  ?+  cmd  !!
    %login     [%login-host (str 'user') (str 'pass') (str 'host') (num 'port')]
    %logout    [%logout ~]
    %login-ship  [%login-ship (str 'host') (num 'port')]
    %search    [%search (str 'query')]
    %forget    [%forget (num 'token')]
    %download  [%download (str 'user') (pid 'pid') (num 'size')]
    %unshare   [%unshare (pid 'pid')]
    %reshare   [%reshare (str 'user') (pid 'pid') (str 'as')]
    %say       [%say (str 'user') (str 'text')]
    %browse    [%browse (str 'user')]
    %join      [%join (str 'room')]
    %leave     [%leave (str 'room')]
    %say-room  [%say-room (str 'room') (str 'text')]
    %rooms     [%rooms ~]
    %wish      [%wish (str 'query')]
    %unwish    [%unwish (str 'query')]
    %rate      [%rate (num 'bytes')]
    %wasm      [%wasm (bo:dejs:format (~(got by p.jon) 'on'))]
  ==
::  +state-json: everything the web page shows
::
++  state-json
  |=  [sea=(unit @ud) bro=(unit @t) dir=(unit @ud)]
  ^-  json
  =,  enjs:format
  =/  pid  |=(p=@t s+(scot %ux p))
  =/  file-json
    |=  f=file
    ^-  json
    =/  att  (~(gas by *(map @ud @ud)) attrs.f)
    %-  pairs
    :~  ['name' s+name.f]
        ['pid' (pid name.f)]
        ['size' (numb size.f)]
        ['bitrate' (numb (~(gut by att) 0 0))]
        ['seconds' (numb (~(gut by att) 1 0))]
    ==
  %-  pairs
  :~  ['status' s+status]
      ['wasm' b+wasm]
      ['urwasm' s+-.fit]
      ['me' s+me]
      ['ship' s+ship-name]
      ['host' s+?~(host '' u.host)]
      ['note' s+note]
      ['rate' (numb rate)]
      ['conns' (numb ~(wyt by conns))]
      ['parent' s+?~(parent '' =/(c (~(get by conns) u.parent) ?~(c '' user.u.c)))]
      ['vipLeft' (numb vip-left)]
      ['slots' (numb slots)]
      ['wishGap' (numb (div wish-gap ~s1))]
      ['wishes' a+(turn wishes |=(w=@t s+w))]
    ::
      :-  'searches'
      :-  %a
      %+  turn
        (sort ~(tap by searches) |=([a=[k=@ud *] b=[k=@ud *]] (gth k.a k.b)))
      |=  [token=@ud query=@t wish=? hits=(list result)]
      %-  pairs
      :~  ['token' (numb token)]
          ['query' s+query]
          ['wish' b+wish]
          ['count' (numb (lent hits))]
          :-  'hits'
          :-  %a
          %+  turn  ?.(=(`token sea) ~ (scag 100 hits))
          |=  r=result
          %-  pairs
          :~  ['user' s+user.r]
              ['free' b+free.r]
              ['speed' (numb speed.r)]
              ['queue' (numb queue.r)]
              ['count' (numb (lent files.r))]
              ['files' a+(turn (scag 100 files.r) file-json)]
          ==
      ==
    ::
      :-  'downs'
      :-  %a
      %+  turn  ~(tap by downs)
      |=  [[user=@t path=@t] =down]
      %-  pairs
      :~  ['user' s+user]
          ['name' s+path]
          ['pid' (pid path)]
          ['size' (numb size.down)]
          ['status' s+status.down]
          ['note' s+note.down]
          ['have' b+(~(has by files) [user path])]
      ==
    ::
      :-  'ups'
      :-  %a
      %+  turn  ~(tap by ups)
      |=  [token=@ud =up]
      %-  pairs
      :~  ['user' s+user.up]
          ['name' s+path.up]
          ['status' s+status.up]
      ==
    ::
      :-  'shares'
      :-  %a
      %+  turn  ~(tap by shares)
      |=  [path=@t data=octs]
      (pairs ~[['name' s+path] ['pid' (pid path)] ['size' (numb p.data)]])
    ::
      :-  'chats'
      :-  %a
      %+  turn  (flop (scag 200 chats))
      |=  [user=@t mine=? text=@t]
      (pairs ~[['user' s+user] ['mine' b+mine] ['text' s+text]])
    ::
      :-  'rooms'
      :-  %a
      %+  turn  ~(tap by rooms)
      |=  [name=@t =room]
      %-  pairs
      :~  ['name' s+name]
          ['users' a+(turn (scag 300 ~(tap in users.room)) |=(u=@t s+u))]
          :-  'log'
          :-  %a
          %+  turn  (flop (scag 200 log.room))
          |=([user=@t text=@t] (pairs ~[['user' s+user] ['text' s+text]]))
      ==
    ::
      :-  'roomList'
      :-  %a
      %+  turn  room-list
      |=([name=@t users=@ud] (pairs ~[['name' s+name] ['users' (numb users)]]))
    ::
      :-  'jobs'
      :-  %a
      %+  turn  ~(tap by jobs)
      |=  [user=@t =job]
      %-  pairs
      :~  ['user' s+user]
          ['stage' s+?-(-.job %wasm 'unpacking', %zip 'unpacking', %read 'reading')]
          :-  'done'
          %-  numb
          ?-  -.job
            %wasm  0
            %zip   (done:zlib flow.job)
            %read  (lent dirs.job)
          ==
      ==
    ::  folder names for the browse the page is showing, and files
    ::  for the one folder it has open
    ::
      :-  'browses'
      :-  %a
      %+  turn  ~(tap by browses)
      |=  [user=@t all=dirs]
      =/  show=?  =(`user bro)
      %-  pairs
      :~  ['user' s+user]
          ['count' (numb (lent all))]
          :-  'dirs'
          :-  %a
          %+  turn  ?:(&(show ?=(~ dir)) all ~)
          |=  [dir=@t files=(list file)]
          (pairs ~[['dir' s+dir] ['n' (numb (lent files))]])
        ::
          :-  'open'
          ?.  &(show ?=(^ dir) (lth u.dir (lent all)))  ~
          =/  one  (snag u.dir all)
          %-  pairs
          :~  ['index' (numb u.dir)]
              :-  'files'
              :-  %a
              %+  turn  (scag 2.000 files.one)
              |=  f=file
              =/  full=@t  (rap 3 dir.one '\\' name.f ~)
              (file-json f(name full))
          ==
      ==
  ==
--
::
