::  slsk: soulseek protocol types
::
|%
::  $attr: file attribute; code 0 bitrate, 1 seconds, 2 vbr,
::  4 sample rate, 5 bit depth
::
+$  attr  [code=@ud val=@ud]
::  $file: one shared file, as listed in search results and browses
::
+$  file  [name=@t size=@ud ext=@t attrs=(list attr)]
::  $kind: peer connection type
::
+$  kind  ?(%'P' %'F' %'D')
::  $server-out: messages we send to the server
::
+$  server-out
  $%  [%login user=@t pass=@t major=@ud minor=@ud]
      [%set-wait-port port=@ud]
      [%get-peer-address user=@t]
      [%get-user-status user=@t]
      [%say-room room=@t text=@t]
      [%join-room room=@t]
      [%leave-room room=@t]
      [%room-list ~]
      [%check-privileges ~]
      [%wishlist-search token=@ud query=@t]
      [%connect-to-peer token=@ud user=@t =kind]
      [%message-user user=@t text=@t]
      [%message-acked id=@ud]
      [%file-search token=@ud query=@t]
      [%set-status status=@ud]
      [%ping ~]
      [%shared-folders-files dirs=@ud files=@ud]
      [%have-no-parent no=?]
      [%accept-children yes=?]
      [%branch-level level=@ud]
      [%branch-root user=@t]
      [%cant-connect-to-peer token=@ud user=@t]
  ==
::  $server-in: messages the server sends us
::
+$  server-in
  $%  [%login-ok motd=@t ip=@if sum=@t supporter=?]
      [%login-fail reason=@t]
      [%peer-address user=@t ip=@if port=@ud]
      [%connect-to-peer user=@t =kind ip=@if port=@ud token=@ud priv=?]
      [%user-status user=@t status=@ud priv=?]
      [%say-room room=@t user=@t text=@t]
      [%joined-room room=@t users=(list @t)]
      [%left-room room=@t]
      [%user-joined room=@t user=@t]
      [%user-left room=@t user=@t]
      [%room-list rooms=(list [name=@t users=@ud])]
      [%privileged users=(list @t)]
      [%privileges seconds=@ud]
      [%wishlist-interval seconds=@ud]
      [%message-user id=@ud time=@ud user=@t text=@t new=?]
      [%file-search user=@t token=@ud query=@t]
      [%relogged ~]
      [%possible-parents peers=(list [user=@t ip=@if port=@ud])]
      [%excluded phrases=(list @t)]
      [%cant-connect-to-peer token=@ud]
      [%other code=@ud body=octs]
  ==
::  $init: first message on a peer connection
::
+$  init
  $%  [%pierce token=@ud]
      [%peer-init user=@t =kind token=@ud]
  ==
::  $result: a peer's answer to one of our searches
::
+$  result
  $:  user=@t
      token=@ud
      files=(list file)
      free=?
      speed=@ud
      queue=@ud
  ==
::  $peer: messages on a P connection, both directions
::
+$  peer
  $%  [%shares-request ~]
      [%shares-reply dirs=(list [dir=@t files=(list file)])]
      [%search-reply =result]
      [%info-request ~]
      [%info-reply about=@t uploads=@ud queue=@ud free=?]
      [%transfer-request dir=@ud token=@ud path=@t size=@ud]
      [%transfer-reply token=@ud ok=? reason=@t]
      [%queue-upload path=@t]
      [%place-reply path=@t place=@ud]
      [%upload-failed path=@t]
      [%upload-denied path=@t reason=@t]
      [%place-request path=@t]
      [%folder-request token=@ud dir=@t]
      [%folder-reply token=@ud dir=@t files=(list file)]
      [%other code=@ud body=octs]
  ==
::  $distrib: messages on a D connection that we read
::
+$  distrib
  $%  [%search user=@t token=@ud query=@t]
      [%branch-level level=@ud]
      [%branch-root user=@t]
      [%other code=@ud body=octs]
  ==
--
