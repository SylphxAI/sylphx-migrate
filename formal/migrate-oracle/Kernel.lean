import Std

-- Valid strict filenames. The digest is opaque; the planner compares all bytes.
structure FileDesc where
  version : Nat
  digest : String
  contract : Bool

structure Revision where
  version : Nat
  digest : String
  completed : Bool
  origin : String

inductive Decision where
  | dirty (v : Nat)
  | missing (v : Nat)
  | drift (v : Nat) (expected actual : String)
  | late (v head : Nat)
  | mixed
  | plan (applied pending : List Nat) (phase : Option Bool)

def advance (current : Option Bool) (next : Bool) : Option Bool :=
  if current = none ∨ current = some next then some next else none

def schedule (applied : List Nat) (floor : Nat) (pending : List Nat)
    (phase : Option Bool) : List FileDesc → Decision
  | [] => .plan applied pending.reverse phase
  | f :: fs =>
    if f.version ≤ floor then .late f.version floor else
    match advance phase f.contract with
    | none => .mixed
    | some p => schedule applied floor (f.version :: pending) (some p) fs

def verifyRows (files : List FileDesc) (success : Decision) : List Revision → Decision
  | [] => success
  | r :: rs =>
    match files.find? (fun f => f.version == r.version) with
    | none => .missing r.version
    | some f => if r.digest = f.digest then verifyRows files success rs
                else .drift r.version r.digest f.digest

def reconcile (files : List FileDesc) (rows : List Revision) : Decision :=
  match rows.find? (fun r => !r.completed) with
  | some r => .dirty r.version
  | none =>
    let applied := rows.map Revision.version
    let pending := files.filter fun f => !applied.contains f.version
    let membership := rows.any fun r => ["atlas", "prisma", "sha256"].contains r.origin
    let floor := if membership then 0 else applied.getLast?.getD 0
    verifyRows files (schedule applied floor [] none pending) rows

-- Strict policy for a possible SET lock_timeout followed by CREATE INDEX.
inductive Violation where
  | missing
  | excessive (ms : Nat)
  | blockingIndex

def safety (timeout : Option Nat) (contract concurrent : Bool) : List Violation :=
  let lock := match timeout with
    | none => [Violation.missing]
    | some ms => if ms = 0 ∨ ms > 5000 then [.excessive ms] else []
  lock ++ (if contract || concurrent then [] else [.blockingIndex])

def applyKernel (files : List FileDesc) (rows : List Revision) (timeout : Option Nat)
    (contract concurrent : Bool) : Decision × List Violation :=
  (reconcile (files.mergeSort fun a b => a.version ≤ b.version)
    (rows.mergeSort fun a b => a.version ≤ b.version), safety timeout contract concurrent)
