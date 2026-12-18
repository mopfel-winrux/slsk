::  md5: RFC 1321 message digest
::
::    soulseek's login needs the hex md5 of username and password.
::    unjetted, so only use it on short inputs
::
|%
::  +md5: digest of .dat, .wid bytes wide, as a 16-byte atom
::
::    byte 0 of the digest is the low byte of the product
::
++  md5
  |=  [wid=@ud dat=@]
  ^-  @
  =/  tot=@ud  (mul 64 +((div (add wid 8) 64)))
  =/  msg=@
    ;:  con
      (end [3 wid] dat)
      (lsh [3 wid] 0x80)
      (lsh [3 (sub tot 8)] (mul 8 wid))
    ==
  =/  blocks=@ud  (div tot 64)
  =/  sum  ~(sum fe 5)
  =/  rol  ~(rol fe 5)
  =+  [a0=`@`0x6745.2301 b0=`@`0xefcd.ab89 c0=`@`0x98ba.dcfe d0=`@`0x1032.5476]
  =|  i=@ud
  |-  ^-  @
  ?:  =(i blocks)
    (rep 5 ~[a0 b0 c0 d0])
  =/  m=@  (cut 9 [i 1] msg)
  =+  [a=a0 b=b0 c=c0 d=d0]
  =|  j=@ud
  |-  ^-  @
  ?:  =(j 64)
    %=  ^$
      i   +(i)
      a0  (sum a0 a)
      b0  (sum b0 b)
      c0  (sum c0 c)
      d0  (sum d0 d)
    ==
  =/  [f=@ g=@ud]
    ?:  (lth j 16)
      [(con (dis b c) (dis (not 5 1 b) d)) j]
    ?:  (lth j 32)
      [(con (dis d b) (dis (not 5 1 d) c)) (mod +((mul 5 j)) 16)]
    ?:  (lth j 48)
      [:(mix b c d) (mod (add 5 (mul 3 j)) 16)]
    [(mix c (con b (not 5 1 d))) (mod (mul 7 j) 16)]
  =/  x=@
    (sum (sum f a) (sum (cut 5 [j 1] kay) (cut 5 [g 1] m)))
  %=  $
    j  +(j)
    a  d
    d  c
    c  b
    b  (sum b (rol 0 (cut 3 [j 1] ess) x))
  ==
::  +hex: digest of .dat as 32 lowercase hex characters
::
++  hex
  |=  [wid=@ud dat=@]
  ^-  @t
  =/  dig=@  (md5 wid dat)
  =/  nib  |=(n=@ ?:((lth n 10) (add n '0') (add (sub n 10) 'a')))
  %+  rep  3
  %-  zing
  %+  turn  (gulf 0 15)
  |=  i=@ud
  =/  byt=@  (cut 3 [i 1] dig)
  ~[(nib (rsh [2 1] byt)) (nib (end [2 1] byt))]
::  +kay: sine table, 64 words
::
++  kay
  ^~  ^-  @
  %+  rep  5
  ^-  (list @)
  :~
        0xd76a.a478  0xe8c7.b756  0x2420.70db  0xc1bd.ceee
        0xf57c.0faf  0x4787.c62a  0xa830.4613  0xfd46.9501
        0x6980.98d8  0x8b44.f7af  0xffff.5bb1  0x895c.d7be
        0x6b90.1122  0xfd98.7193  0xa679.438e  0x49b4.0821
        0xf61e.2562  0xc040.b340  0x265e.5a51  0xe9b6.c7aa
        0xd62f.105d  0x244.1453  0xd8a1.e681  0xe7d3.fbc8
        0x21e1.cde6  0xc337.07d6  0xf4d5.0d87  0x455a.14ed
        0xa9e3.e905  0xfcef.a3f8  0x676f.02d9  0x8d2a.4c8a
        0xfffa.3942  0x8771.f681  0x6d9d.6122  0xfde5.380c
        0xa4be.ea44  0x4bde.cfa9  0xf6bb.4b60  0xbebf.bc70
        0x289b.7ec6  0xeaa1.27fa  0xd4ef.3085  0x488.1d05
        0xd9d4.d039  0xe6db.99e5  0x1fa2.7cf8  0xc4ac.5665
        0xf429.2244  0x432a.ff97  0xab94.23a7  0xfc93.a039
        0x655b.59c3  0x8f0c.cc92  0xffef.f47d  0x8584.5dd1
        0x6fa8.7e4f  0xfe2c.e6e0  0xa301.4314  0x4e08.11a1
        0xf753.7e82  0xbd3a.f235  0x2ad7.d2bb  0xeb86.d391
  ==
::  +ess: shift amounts, 64 bytes
::
++  ess
  ^~  ^-  @
  %+  rep  3
  ^-  (list @)
  :~
        7  12  17  22  7  12  17  22  7  12  17  22  7  12  17  22
        5  9  14  20  5  9  14  20  5  9  14  20  5  9  14  20
        4  11  16  23  4  11  16  23  4  11  16  23  4  11  16  23
        6  10  15  21  6  10  15  21  6  10  15  21  6  10  15  21
  ==
--
