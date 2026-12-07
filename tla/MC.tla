---- MODULE MC ----
(* The model checked in CI: two funds and three payments. a1 and a2 share fund f1 and the invoice record
   r1 (so they contend for both); a3 uses f2 and writes r2 while reading r1, the record a1 and a2 write. *)
EXTENDS Commit
MCFundOf == [a \in Acts |-> IF a = "a3" THEN "f2" ELSE "f1"]
MCWriteOf == [a \in Acts |-> IF a = "a3" THEN "r2" ELSE "r1"]
MCReadOf == [a \in Acts |-> IF a = "a3" THEN "r1" ELSE "none"]
====
