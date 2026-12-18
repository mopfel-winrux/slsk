::  slsk-wasm-odd: the urwasm inflate off its happy path
::
::    %slow runs it without the jet; %junk gives the jet a module
::    that is not wasm, inside a +mule
::
/+  zlib, unzip, blob=inflate-wasm
:-  %say
|=  [[now=@da *] [how=?(%slow %fast %junk) n=@ud ~] ~]
:-  %noun
=/  zip=octs  (store:zlib [n (fil 3 n 'a')])
?:  ?=(%slow how)
  p:(need (run:unzip blob %none zip 1.000.000))
?:  ?=(%fast how)
  p:(need (run:unzip blob %$ zip 1.000.000))
(mule |.((run:unzip [8 'not wasm'] %$ zip 1.000)))
