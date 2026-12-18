::  slsk: soulseek wire format
::
::    every integer is little-endian. a string is a 32-bit length and
::    that many bytes. server and peer messages are framed as a 32-bit
::    length, a 32-bit code and a body; peer-init and distributed
::    messages use an 8-bit code
::
/-  *slsk
/+  md5, zlib, unzip
|%
::  $red: read cursor over a message body
::
+$  red  [pos=@ud dat=octs]
::
::  writing
::
++  u8   |=(a=@ `octs`[1 (end 3 a)])
++  u32  |=(a=@ `octs`[4 (end 5 a)])
++  u64  |=(a=@ `octs`[8 (end 6 a)])
++  yes  |=(a=? (u8 ?:(a 1 0)))
++  str
  |=  a=@t
  ^-  (list octs)
  =/  n=@ud  (met 3 a)
  ~[[4 n] [n a]]
::  +flat: concatenate lists of octs
::
++  flat  |=(a=(list (list octs)) `(list octs)`(zing a))
::  +join: concatenate octs
::
++  join
  |=  a=(list octs)
  ^-  octs
  [(roll (turn a |=(o=octs p.o)) add) (can 3 a)]
::  +append: add .b to the end of .a
::
++  append
  |=  [a=octs b=octs]
  ^-  octs
  (join ~[a b])
::  +frame: length-prefix a code and body
::
++  frame
  |=  [code=octs body=(list octs)]
  ^-  octs
  =/  pay=octs  (join [code body])
  (join ~[(u32 p.pay) pay])
::  +take-frame: split the first whole message off a receive buffer
::
++  take-frame
  |=  buf=octs
  ^-  (unit [msg=octs rest=octs])
  ?:  (lth p.buf 4)  ~
  =/  len=@ud  (cut 3 [0 4] q.buf)
  =/  all=@ud  (add 4 len)
  ?:  (lth p.buf all)  ~
  :+  ~
    [len (cut 3 [4 len] q.buf)]
  [(sub p.buf all) (rsh [3 all] q.buf)]
::
::  reading
::
++  left  |=(r=red `@ud`(sub p.dat.r pos.r))
++  g-n
  |=  [r=red n=@ud]
  ^-  [@ red]
  ?>  (lte (add pos.r n) p.dat.r)
  [(cut 3 [pos.r n] q.dat.r) r(pos (add pos.r n))]
++  g-u8   |=(r=red (g-n r 1))
++  g-u32  |=(r=red (g-n r 4))
++  g-u64  |=(r=red (g-n r 8))
++  g-yes
  |=  r=red
  ^-  [? red]
  =^  a  r  (g-n r 1)
  [!=(0 a) r]
++  g-str
  |=  r=red
  ^-  [@t red]
  =^  n  r  (g-u32 r)
  (g-n r n)
++  g-rest
  |=  r=red
  ^-  octs
  =/  n=@ud  (left r)
  [n (cut 3 [pos.r n] q.dat.r)]
++  g-kind
  |=  r=red
  ^-  [kind red]
  =^  k  r  (g-str r)
  ?>  ?=(kind k)
  [k r]
::  +g-strs: a counted list of strings
::
++  g-strs
  |=  r=red
  ^-  [(list @t) red]
  =^  n  r  (g-u32 r)
  =|  all=(list @t)
  |-  ^-  [(list @t) red]
  ?:  =(0 n)
    [(flop all) r]
  =^  one  r  (g-str r)
  $(n (dec n), all [one all])
::  +g-file: one file entry of a search reply or share list
::
++  g-file
  |=  r=red
  ^-  [file red]
  =^  code  r  (g-u8 r)
  =^  name  r  (g-str r)
  =^  size  r  (g-u64 r)
  =^  ext   r  (g-str r)
  =^  n     r  (g-u32 r)
  =|  attrs=(list attr)
  |-  ^-  [file red]
  ?:  =(0 n)
    [[name size ext (flop attrs)] r]
  =^  c  r  (g-u32 r)
  =^  v  r  (g-u32 r)
  $(n (dec n), attrs [[c v] attrs])
::  +g-files: a counted list of file entries
::
++  g-files
  |=  r=red
  ^-  [(list file) red]
  =^  n  r  (g-u32 r)
  =|  files=(list file)
  |-  ^-  [(list file) red]
  ?:  =(0 n)
    [(flop files) r]
  =^  f  r  (g-file r)
  $(n (dec n), files [f files])
::
++  p-file
  |=  f=file
  ^-  (list octs)
  %-  flat
    :~
    ~[(u8 1)]
    (str name.f)
    ~[(u64 size.f)]
    (str ext.f)
    ~[(u32 (lent attrs.f))]
    (zing (turn attrs.f |=(a=attr ~[(u32 code.a) (u32 val.a)])))
  ==
::
++  p-files
  |=  fs=(list file)
  ^-  (list octs)
  [(u32 (lent fs)) (zing (turn fs p-file))]
::
::  server messages
::
++  en-server
  |=  msg=server-out
  ^-  octs
  =;  [code=@ud body=(list octs)]
    (frame (u32 code) body)
  ?-    -.msg
      %login
    :-  1
    =/  sum=@t
      %-  hex:md5
      [(add (met 3 user.msg) (met 3 pass.msg)) (cat 3 user.msg pass.msg)]
    %-  flat
    :~
      (str user.msg)
      (str pass.msg)
      ~[(u32 major.msg)]
      (str sum)
      ~[(u32 minor.msg)]
    ==
  ::
    %set-wait-port          [2 ~[(u32 port.msg)]]
    %get-peer-address       [3 (str user.msg)]
    %get-user-status        [7 (str user.msg)]
    %say-room               [13 (weld (str room.msg) (str text.msg))]
    %join-room              [14 (flat ~[(str room.msg) ~[(u32 0)]])]
    %leave-room             [15 (str room.msg)]
    %room-list              [64 ~]
    %check-privileges       [92 ~]
    %wishlist-search        [103 [(u32 token.msg) (str query.msg)]]
    %connect-to-peer        [18 [(u32 token.msg) (weld (str user.msg) (str kind.msg))]]
    %message-user           [22 (weld (str user.msg) (str text.msg))]
    %message-acked          [23 ~[(u32 id.msg)]]
    %file-search            [26 [(u32 token.msg) (str query.msg)]]
    %set-status             [28 ~[(u32 status.msg)]]
    %ping                   [32 ~]
    %shared-folders-files   [35 ~[(u32 dirs.msg) (u32 files.msg)]]
    %have-no-parent         [71 ~[(yes no.msg)]]
    %accept-children        [100 ~[(yes yes.msg)]]
    %branch-level           [126 ~[(u32 level.msg)]]
    %branch-root            [127 (str user.msg)]
    %cant-connect-to-peer   [1.001 [(u32 token.msg) (str user.msg)]]
  ==
::  +de-server: parse a framed server message, length already removed
::
++  de-server
  |=  msg=octs
  ^-  server-in
  =/  r=red  [0 msg]
  =^  code  r  (g-u32 r)
  =/  body=octs  (g-rest r)
  ?+    code  [%other code body]
      %1
    =^  ok  r  (g-yes r)
    ?.  ok
      =^  why  r  (g-str r)
      [%login-fail why]
    =^  motd  r  (g-str r)
    =^  ip    r  (g-u32 r)
    ?:  =(0 (left r))
      [%login-ok motd ip '' |]
    =^  sum   r  (g-str r)
    ?:  =(0 (left r))
      [%login-ok motd ip sum |]
    =^  sup   r  (g-yes r)
    [%login-ok motd ip sum sup]
  ::
      %3
    =^  user  r  (g-str r)
    =^  ip    r  (g-u32 r)
    =^  port  r  (g-u32 r)
    [%peer-address user ip port]
  ::
      %18
    =^  user   r  (g-str r)
    =^  kind   r  (g-kind r)
    =^  ip     r  (g-u32 r)
    =^  port   r  (g-u32 r)
    =^  token  r  (g-u32 r)
    ?:  =(0 (left r))
      [%connect-to-peer user kind ip port token |]
    =^  priv   r  (g-yes r)
    [%connect-to-peer user kind ip port token priv]
  ::
      %7
    =^  user    r  (g-str r)
    =^  status  r  (g-u32 r)
    ?:  =(0 (left r))
      [%user-status user status |]
    =^  priv    r  (g-yes r)
    [%user-status user status priv]
  ::
      %13
    =^  room  r  (g-str r)
    =^  user  r  (g-str r)
    =^  text  r  (g-str r)
    [%say-room room user text]
  ::
      %14
    =^  room   r  (g-str r)
    =^  users  r  (g-strs r)
    [%joined-room room users]
  ::
      %15
    =^  room  r  (g-str r)
    [%left-room room]
  ::
      %16
    =^  room  r  (g-str r)
    =^  user  r  (g-str r)
    [%user-joined room user]
  ::
      %17
    =^  room  r  (g-str r)
    =^  user  r  (g-str r)
    [%user-left room user]
  ::
      %64
    =^  names  r  (g-strs r)
    =^  n      r  (g-u32 r)
    =|  rooms=(list [name=@t users=@ud])
    |-  ^-  server-in
    ?:  |(=(0 n) ?=(~ names))
      [%room-list (flop rooms)]
    =^  count  r  (g-u32 r)
    $(n (dec n), names t.names, rooms [[i.names count] rooms])
  ::
      %69
    =^  users  r  (g-strs r)
    [%privileged users]
  ::
      %92
    =^  secs  r  (g-u32 r)
    [%privileges secs]
  ::
      %104
    =^  secs  r  (g-u32 r)
    [%wishlist-interval secs]
  ::
      %22
    =^  id    r  (g-u32 r)
    =^  time  r  (g-u32 r)
    =^  user  r  (g-str r)
    =^  text  r  (g-str r)
    ?:  =(0 (left r))
      [%message-user id time user text &]
    =^  new   r  (g-yes r)
    [%message-user id time user text new]
  ::
      %26
    =^  user   r  (g-str r)
    =^  token  r  (g-u32 r)
    =^  query  r  (g-str r)
    [%file-search user token query]
  ::
      %41
    [%relogged ~]
  ::
      %93
    ::  a distributed search wrapped by the server
    ::
    =^  dc  r  (g-u8 r)
    ?.  =(3 dc)
      [%other code body]
    =^  one    r  (g-u32 r)
    =^  user   r  (g-str r)
    =^  token  r  (g-u32 r)
    =^  query  r  (g-str r)
    [%file-search user token query]
  ::
      %102
    =^  n  r  (g-u32 r)
    =|  peers=(list [user=@t ip=@if port=@ud])
    |-  ^-  server-in
    ?:  =(0 n)
      [%possible-parents (flop peers)]
    =^  user  r  (g-str r)
    =^  ip    r  (g-u32 r)
    =^  port  r  (g-u32 r)
    $(n (dec n), peers [[user ip port] peers])
  ::
      %160
    =^  n  r  (g-u32 r)
    =|  all=(list @t)
    |-  ^-  server-in
    ?:  =(0 n)
      [%excluded (flop all)]
    =^  one  r  (g-str r)
    $(n (dec n), all [one all])
  ::
      %1.001
    =^  token  r  (g-u32 r)
    [%cant-connect-to-peer token]
  ==
::
::  peer init messages
::
++  en-init
  |=  msg=init
  ^-  octs
  ?-  -.msg
    %pierce     (frame (u8 0) ~[(u32 token.msg)])
    %peer-init  %+  frame  (u8 1)
                (flat ~[(str user.msg) (str kind.msg) ~[(u32 token.msg)]])
  ==
::
::  peer messages
::
++  en-peer
  |=  msg=peer
  ^-  octs
  =;  [code=@ud body=(list octs)]
    (frame (u32 code) body)
  ?-    -.msg
      %shares-request  [4 ~]
      %shares-reply
    :-  5
    :_  ~
    %-  store:zlib
    %-  join
    %-  flat
    :~
      ~[(u32 (lent dirs.msg))]
    ::
      %-  zing
      %+  turn  dirs.msg
      |=  [dir=@t files=(list file)]
      (weld (str dir) (p-files files))
    ::
      ~[(u32 0) (u32 0)]
    ==
  ::
      %search-reply
    :-  9
    :_  ~
    %-  store:zlib
    %-  join
    =,  result.msg
    %-  flat
    :~
      (str user)
      ~[(u32 token)]
      (p-files files)
      ~[(yes free) (u32 speed) (u32 queue) (u32 0) (u32 0)]
    ==
  ::
      %info-request  [15 ~]
      %info-reply
    :-  16
    %-  flat
    :~
      (str about.msg)
      ~[(yes |) (u32 uploads.msg) (u32 queue.msg) (yes free.msg)]
    ==
  ::
      %transfer-request
    :-  40
    %-  flat
    :~
      ~[(u32 dir.msg) (u32 token.msg)]
      (str path.msg)
      ?:(=(1 dir.msg) ~[(u64 size.msg)] ~)
    ==
  ::
      %transfer-reply
    :-  41
    ?:  ok.msg
      ~[(u32 token.msg) (yes &)]
    [(u32 token.msg) (yes |) (str reason.msg)]
  ::
    %queue-upload   [43 (str path.msg)]
    %place-reply    [44 (flat ~[(str path.msg) ~[(u32 place.msg)]])]
    %upload-failed  [46 (str path.msg)]
    %upload-denied  [50 (weld (str path.msg) (str reason.msg))]
    %place-request  [51 (str path.msg)]
    %folder-request  [36 [(u32 token.msg) (str dir.msg)]]
      %folder-reply
    :-  37
    :_  ~
    %-  store:zlib
    %-  join
    %-  flat
    :~  ~[(u32 token.msg)]
        (str dir.msg)
        ~[(u32 1)]
        (str dir.msg)
        (p-files files.msg)
    ==
    %other          [code.msg ~[body.msg]]
  ==
::  +puff: inflate a message body, with urwasm or in plain hoon
::
++  puff
  |=  [wasm=? body=octs]
  ^-  octs
  ?.  wasm
    (expand:zlib body)
  (need (inflate:unzip body max-whole:zlib))
::  +de-peer: parse a framed peer message, length already removed
::
++  de-peer
  |=  [wasm=? msg=octs]
  ^-  peer
  =/  r=red  [0 msg]
  =^  code  r  (g-u32 r)
  =/  body=octs  (g-rest r)
  ?+    code  [%other code body]
      %4   [%shares-request ~]
      %15  [%info-request ~]
  ::
      %5
    =.  r  [0 (puff wasm body)]
    =^  n  r  (g-u32 r)
    =|  dirs=(list [dir=@t files=(list file)])
    |-  ^-  peer
    ?:  =(0 n)
      [%shares-reply (flop dirs)]
    =^  dir    r  (g-str r)
    =^  files  r  (g-files r)
    $(n (dec n), dirs [[dir files] dirs])
  ::
      %9
    =.  r  [0 (puff wasm body)]
    =^  user   r  (g-str r)
    =^  token  r  (g-u32 r)
    =^  files  r  (g-files r)
    =^  free   r  (g-yes r)
    =^  speed  r  (g-u32 r)
    =^  queue  r  (g-u32 r)
    [%search-reply user token files free speed queue]
  ::
      %16
    =^  about  r  (g-str r)
    =^  pic    r  (g-yes r)
    =?  r  pic  +:(g-str r)
    =^  ups    r  (g-u32 r)
    =^  queue  r  (g-u32 r)
    =^  free   r  (g-yes r)
    [%info-reply about ups queue free]
  ::
      %40
    =^  dir    r  (g-u32 r)
    =^  token  r  (g-u32 r)
    =^  path   r  (g-str r)
    ?.  =(1 dir)
      [%transfer-request dir token path 0]
    =^  size   r  (g-u64 r)
    [%transfer-request dir token path size]
  ::
      %41
    =^  token  r  (g-u32 r)
    =^  ok     r  (g-yes r)
    ?:  |(ok =(0 (left r)))
      [%transfer-reply token ok '']
    =^  why    r  (g-str r)
    [%transfer-reply token ok why]
  ::
      %43
    =^  path  r  (g-str r)
    [%queue-upload path]
  ::
      %44
    =^  path   r  (g-str r)
    =^  place  r  (g-u32 r)
    [%place-reply path place]
  ::
      %46
    =^  path  r  (g-str r)
    [%upload-failed path]
  ::
      %50
    =^  path  r  (g-str r)
    =^  why   r  (g-str r)
    [%upload-denied path why]
  ::
      %51
    =^  path  r  (g-str r)
    [%place-request path]
  ::
      %36
    =^  token  r  (g-u32 r)
    =^  dir    r  (g-str r)
    [%folder-request token dir]
  ==
::
::  distributed messages
::
::  +de-distrib: parse a framed distributed message
::
++  de-distrib
  |=  msg=octs
  ^-  distrib
  =/  r=red  [0 msg]
  =^  code  r  (g-u8 r)
  =/  body=octs  (g-rest r)
  ?+    code  [%other code body]
      %3
    =^  one    r  (g-u32 r)
    =^  user   r  (g-str r)
    =^  token  r  (g-u32 r)
    =^  query  r  (g-str r)
    [%search user token query]
  ::
      %4
    =^  level  r  (g-u32 r)
    [%branch-level level]
  ::
      %5
    =^  user  r  (g-str r)
    [%branch-root user]
  ::
      %93
    ::  a wrapped message: its code, then its body
    ::
    $(msg body)
  ==
::
::  shares
::
::  +match: does .path satisfy search .query
::
::    every word must appear in the path, ignoring case; a word that
::    starts with - must not appear
::
++  match
  |=  [query=@t path=@t]
  ^-  ?
  =/  hay=tape  (cass (trip path))
  =/  words=(list tape)
    (skip (split (cass (trip query))) |=(t=tape =(~ t)))
  ?~  words  |
  ?.  (lien `(list tape)`words |=(w=tape !?=([%'-' *] w)))  |
  %+  levy  `(list tape)`words
  |=  w=tape
  ?:  ?=([%'-' ^] w)
    =(~ (find t.w hay))
  !=(~ (find w hay))
::  +split: break a tape at spaces
::
++  split
  |=  t=tape
  ^-  (list tape)
  =|  [cur=tape all=(list tape)]
  |-  ^-  (list tape)
  ?~  t
    (flop [(flop cur) all])
  ?:  =(' ' i.t)
    $(t t.t, cur ~, all [(flop cur) all])
  $(t t.t, cur [i.t cur])
::  +dir-of: split a soulseek path into folder and file name
::
++  dir-of
  |=  path=@t
  ^-  [dir=@t name=@t]
  =/  t=tape  (trip path)
  =/  cuts=(list @ud)  (fand "\\" t)
  ?~  cuts
    ['' path]
  =/  at=@ud  (rear cuts)
  [(crip (scag at t)) (crip (slag +(at) t))]
--
