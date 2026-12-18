::  unzip: zlib inflate by way of urwasm
::
::    the work is done by a small wasm module (/lib/inflate-wasm), which
::    the runtime runs natively when its urwasm jet is on. without the
::    jet this is far slower than /lib/zlib, which needs no jet at all
::
/+  wasm=wasm-lia, blob=inflate-wasm
|%
::  +inflate: inflate a zlib stream, unless it is bad or its output
::  is longer than .max
::
++  inflate
  |=  [zip=octs cap=@ud]
  ^-  (unit octs)
  (run blob %$ zip cap)
::  +run: +inflate with a given module and jet hint. a %none hint
::  keeps the runtime's jet out of it
::
++  run
  |=  [bin=octs hint=term zip=octs cap=@ud]
  ^-  (unit octs)
  =/  m  (script:lia-sur:wasm octs ,~)
  =/  arr  (arrows:wasm ,~)
  =/  [yil=yield:m *]
    %-  (run-once:wasm octs ,~)
    :+  [bin [~ ~]]  hint
    ^-  form:m
    ;<  src=@  try:m  (call-1:arr 'inbuf' ~[p.zip])
    ?:  =(0 src)  fail:m
    ;<  ~  try:m  (memwrite:arr src p.zip q.zip)
    ;<  len=@  try:m  (call-1:arr 'inflate' ~[p.zip cap])
    ?:  =(0xffff.ffff len)  fail:m
    ;<  dst=@  try:m  (call-1:arr 'outbuf' ~)
    ;<  res=octs  try:m  (memread:arr dst len)
    (return:m res)
  ?.  ?=(%0 -.yil)  ~
  `p.yil
--
