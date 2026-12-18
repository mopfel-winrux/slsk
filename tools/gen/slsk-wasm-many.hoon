::  slsk-wasm-many: cost of many small inflates, by engine
::
/+  zlib, unzip
:-  %say
|=  [[now=@da *] [how=?(%wasm %hoon) n=@ud ~] ~]
:-  %noun
=/  zip=octs  (store:zlib [11 'hello hello'])
=/  sum=@ud  0
|-
?:  =(0 n)  sum
?:  ?=(%wasm how)
  $(n (dec n), sum (add sum p:(need (inflate:unzip zip 1.000))))
$(n (dec n), sum (add sum p:(expand:zlib zip)))
