::  zlib: RFC 1950 streams, as soulseek uses for search results and
::  share lists
::
::    +expand inflates any deflate stream. +store only writes stored
::    (uncompressed) blocks, which every inflater accepts. both are
::    unjetted: inflating costs a few hoon steps per input bit, so a
::    big stream is inflated a piece at a time with +begin, +step and
::    +whole
::
|%
::  $huff: canonical huffman table
::
::    .cnt: number of codes of each length, 16-bit entries
::    .sym: symbols ordered by code length then value, 16-bit entries
::
+$  huff  [cnt=@ sym=@]
::  $flow: an inflate in progress
::
::    .dat: the raw deflate stream, .len bytes of it
::    .pos: the next bit to read
::    .win: output not yet set aside, newest byte first, .n bytes
::    .old: output set aside, newest piece first
::    .tot: bytes of output so far
::    .blk: the huffman block we are inside, if any
::    .live: whether there is more to do
::
+$  flow
  $:  dat=@
      len=@ud
      pos=@ud
      win=(list @)
      n=@ud
      old=(list octs)
      tot=@ud
      blk=(unit [last=? lit=huff dis=huff])
      live=?
  ==
::  +max-whole: the most output +expand will produce
::
++  max-whole  8.388.608
::  +expand: inflate a zlib stream in one go
::
++  expand
  |=  a=octs
  ^-  octs
  =/  f=flow  (begin a)
  |-  ^-  octs
  ?.  live.f
    (whole f)
  ?>  (lth tot.f max-whole)
  $(f (step f 65.536))
::  +begin: start inflating a zlib stream
::
++  begin
  |=  a=octs
  ^-  flow
  ?>  (gte p.a 2)
  ?>  =(8 (cut 2 [0 1] q.a))
  ?>  =(0 (cut 0 [13 1] q.a))
  =|  f=flow
  f(dat (rsh [3 2] (end [3 p.a] q.a)), len (sub p.a 2))
::  +whole: the output of a finished inflate
::
++  whole
  |=  f=flow
  ^-  octs
  ?<  live.f
  [tot.f (can 3 (flop old.f))]
::  +done: how far through its input an inflate is, in percent
::
++  done
  |=  f=flow
  ^-  @ud
  ?:  =(0 len.f)  100
  (min 100 (div (mul 100 pos.f) (mul 8 len.f)))
::  +store: wrap .a in a zlib stream of stored blocks
::
++  store
  |=  a=octs
  ^-  octs
  =/  dat=@  (end [3 p.a] q.a)
  =/  sum=@  (adler32:adler:checksum [p.a dat])
  =|  bits=(list octs)
  =|  pos=@ud
  |-  ^-  octs
  =/  len=@ud  (min 65.535 (sub p.a pos))
  =/  end=?  =(p.a (add pos len))
  =.  bits
    :*  [len (cut 3 [pos len] dat)]
        [2 (mix len 0xffff)]
        [2 len]
        [1 ?:(end 1 0)]
        bits
    ==
  ?.  end
    $(pos (add pos len))
  =/  all=(list octs)
    [[2 0x178] (flop [[4 (rev 3 4 sum)] bits])]
  [(roll (turn all head) add) (can 3 all)]
::  +build: huffman table from a list of code lengths, by symbol
::
++  build
  |=  lens=(list @ud)
  ^-  huff
  =/  cnt=(list @ud)
    %+  turn  (gulf 0 15)
    |=  l=@ud
    ?:  =(0 l)  0
    (lent (skim lens |=(x=@ud =(x l))))
  =|  i=@ud
  =|  pairs=(list [l=@ud i=@ud])
  |-  ^-  huff
  ?^  lens
    =?  pairs  !=(0 i.lens)  [[i.lens i] pairs]
    $(lens t.lens, i +(i))
  =/  sorted=(list [l=@ud i=@ud])
    %+  sort  pairs
    |=  [a=[l=@ud i=@ud] b=[l=@ud i=@ud]]
    ?:  =(l.a l.b)
      (lth i.a i.b)
    (lth l.a l.b)
  :-  (rep 4 cnt)
  (rep 4 (turn sorted |=([l=@ud i=@ud] i)))
::  +fixed-lit, +fixed-dis: tables for fixed-huffman blocks
::
++  fixed-lit
  ^~  ^-  huff
  %-  build
  ;:  weld
    (reap 144 8)
    (reap 112 9)
    (reap 24 7)
    (reap 8 8)
  ==
::
++  fixed-dis
  ^~  ^-  huff
  (build (reap 30 5))
::  length and distance codes: base values (16-bit) and extra bits
::  (8-bit)
::
++  len-base
  ^~  ^-  @
  %+  rep  4
  ^-  (list @)
  :~  3  4  5  6  7  8  9  10  11  13  15  17  19  23  27  31
      35  43  51  59  67  83  99  115  131  163  195  227  258
  ==
::
++  len-more
  ^~  ^-  @
  %+  rep  3
  ^-  (list @)
  :~  0  0  0  0  0  0  0  0  1  1  1  1  2  2  2  2
      3  3  3  3  4  4  4  4  5  5  5  5  0
  ==
::
++  dis-base
  ^~  ^-  @
  %+  rep  4
  ^-  (list @)
  :~  1  2  3  4  5  7  9  13  17  25  33  49  65  97  129  193
      257  385  513  769  1.025  1.537  2.049  3.073  4.097  6.145
      8.193  12.289  16.385  24.577
  ==
::
++  dis-more
  ^~  ^-  @
  %+  rep  3
  ^-  (list @)
  :~  0  0  0  0  1  1  2  2  3  3  4  4  5  5  6  6
      7  7  8  8  9  9  10  10  11  11  12  12  13  13
  ==
::  +order: the order code-length code lengths are stored in
::
++  order
  ^-  (list @ud)
  ~[16 17 18 0 8 7 9 6 10 5 11 4 12 3 13 2 14 1 15]
::  +step: inflate about .max more bytes of output
::
::    output accumulates newest byte first, so a back-reference is a
::    slice of the list's head. between steps only the last 32K stays
::    a list, which is as far back as a reference can reach
::
++  step
  |=  [f=flow max=@ud]
  ^-  flow
  =/  goal=@ud  (add tot.f max)
  |^
  (trim loop)
  ::
  ++  loop
    |-  ^-  flow
    ?.  live.f  f
    ?:  (gte tot.f goal)  f
    =/  blk  blk.f
    ?~  blk
      ?>  (lth pos.f (mul 8 len.f))
      =/  last=?  =(1 (cut 0 [pos.f 1] dat.f))
      =/  type=@  (cut 0 [+(pos.f) 2] dat.f)
      =/  pos=@ud  (add pos.f 3)
      ?>  (lth type 3)
      ?:  =(0 type)
        =/  byt=@ud  (div (add pos 7) 8)
        =/  n=@ud  (cut 3 [byt 2] dat.f)
        =/  new=(list @)  (flop (rip 3 (cut 3 [(add byt 4) n] dat.f)))
        ::  +rip drops the block's final zero bytes
        ::
        =.  new  (weld (reap (sub n (lent new)) 0) new)
        %=  $
          f  %=  f
               pos   (mul 8 :(add byt 4 n))
               win   (weld new win.f)
               n     (add n.f n)
               tot   (add tot.f n)
               live  !last
             ==
        ==
      =/  [[lit=huff dis=huff] nex=@ud]
        ?:  =(1 type)
          [[fixed-lit fixed-dis] pos]
        (dynamic pos)
      $(f f(pos nex, blk `[last lit dis]))
    =/  [last=? lit=huff dis=huff]  u.blk
    =/  pos=@ud  pos.f
    =/  win=(list @)  win.f
    =/  room=@ud  (sub goal tot.f)
    =/  got=@ud  0
    |-  ^-  flow
    ?:  (gte got room)
      ?>  (lte pos (mul 8 len.f))
      ^$(f f(pos pos, win win, n (add n.f got), tot (add tot.f got)))
    =^  sym  pos  (decode lit pos)
    ?:  (lth sym 256)
      $(win [sym win], got +(got))
    ?:  =(256 sym)
      %=  ^$
        f  %=  f
             pos   pos
             win   win
             n     (add n.f got)
             tot   (add tot.f got)
             blk   ~
             live  !last
           ==
      ==
    =/  s=@ud  (sub sym 257)
    ?>  (lth s 29)
    =/  lex=@ud  (cut 3 [s 1] len-more)
    =/  len=@ud  (add (cut 4 [s 1] len-base) (cut 0 [pos lex] dat.f))
    =.  pos  (add pos lex)
    =^  d  pos  (decode dis pos)
    ?>  (lth d 30)
    =/  dex=@ud  (cut 3 [d 1] dis-more)
    =/  gap=@ud  (add (cut 4 [d 1] dis-base) (cut 0 [pos dex] dat.f))
    ?>  (lte gap (add n.f got))
    $(pos (add pos dex), win (copy win gap len), got (add got len))
  ::  +trim: set aside output that no reference can reach
  ::
  ++  trim
    |=  f=flow
    ^-  flow
    =/  keep=@ud  ?:(live.f 32.768 0)
    ?:  (lte n.f keep)  f
    =/  gone=(list @)  (slag keep win.f)
    %=  f
      win  (scag keep win.f)
      n    keep
      old  [[(sub n.f keep) (rep 3 (flop gone))] old.f]
    ==
  ::  +copy: append .len bytes starting .gap bytes back
  ::
  ++  copy
    |=  [out=(list @) gap=@ud len=@ud]
    ^-  (list @)
    ?:  (gte gap len)
      (weld (scag len (slag (sub gap len) out)) out)
    |-  ^-  (list @)
    ?:  =(0 len)
      out
    $(len (dec len), out [(snag (dec gap) out) out])
  ::  +decode: read one symbol, giving it and the next bit position
  ::
  ++  decode
    |=  [h=huff pos=@ud]
    ^-  [@ud @ud]
    =/  code=@ud  0
    =/  first=@ud  0
    =/  index=@ud  0
    =/  len=@ud  1
    |-  ^-  [@ud @ud]
    ?>  (lte len 15)
    =.  code  (add code (cut 0 [pos 1] dat.f))
    =/  count=@ud  (cut 4 [len 1] cnt.h)
    ?:  (lth code (add first count))
      [(cut 4 [(add index (sub code first)) 1] sym.h) +(pos)]
    %=  $
      index  (add index count)
      first  (mul 2 (add first count))
      code   (mul 2 code)
      len    +(len)
      pos    +(pos)
    ==
  ::  +dynamic: read a dynamic block's tables
  ::
  ++  dynamic
    |=  pos=@ud
    ^-  [[huff huff] @ud]
    =/  nlit=@ud  (add 257 (cut 0 [pos 5] dat.f))
    =/  ndis=@ud  (add 1 (cut 0 [(add pos 5) 5] dat.f))
    =/  ncod=@ud  (add 4 (cut 0 [(add pos 10) 4] dat.f))
    =.  pos  (add pos 14)
    =/  cls=(map @ud @ud)
      =|  cls=(map @ud @ud)
      =/  ord=(list @ud)  (scag ncod order)
      |-  ^-  (map @ud @ud)
      ?~  ord  cls
      %=  $
        ord  t.ord
        pos  (add pos 3)
        cls  (~(put by cls) i.ord (cut 0 [pos 3] dat.f))
      ==
    =.  pos  (add pos (mul 3 ncod))
    =/  clh=huff
      (build (turn (gulf 0 18) |=(i=@ud (~(gut by cls) i 0))))
    =/  want=@ud  (add nlit ndis)
    =|  lens=(list @ud)
    =|  n=@ud
    |-  ^-  [[huff huff] @ud]
    ?:  (gte n want)
      ?>  =(n want)
      =/  all=(list @ud)  (flop lens)
      [[(build (scag nlit all)) (build (slag nlit all))] pos]
    =^  sym  pos  (decode clh pos)
    ?:  (lth sym 16)
      $(lens [sym lens], n +(n))
    =/  [prev=@ud times=@ud bits=@ud]
      ?:  =(16 sym)
        ?>  ?=(^ lens)
        [i.lens (add 3 (cut 0 [pos 2] dat.f)) 2]
      ?:  =(17 sym)
        [0 (add 3 (cut 0 [pos 3] dat.f)) 3]
      [0 (add 11 (cut 0 [pos 7] dat.f)) 7]
    %=  $
      lens  (weld (reap times prev) lens)
      n     (add n times)
      pos   (add pos bits)
    ==
  --
--
