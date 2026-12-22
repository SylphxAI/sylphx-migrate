import Kernel

-- A narrow NDJSON dialect: flat arrays of integers, booleans, null and
-- unescaped ASCII hex/origin strings. No dependency on compiler internals.
def quote (s : String) : String :=
  let q := String.singleton (Char.ofNat 34)
  q ++ s ++ q

def arrayText (xs : List String) : String := "[" ++ String.intercalate "," xs ++ "]"

def unquote (s : String) : Option String := do
  let value := ((s.drop 1).dropEnd 1).toString
  guard (quote value == s && value.toList.all Char.isAlphanum)
  return value

def boolean : String → Option Bool
  | "true" => some true
  | "false" => some false
  | _ => none

def files : Nat → List String → Option (List FileDesc × List String)
  | 0, rest => some ([], rest)
  | n + 1, v :: d :: c :: rest => do
    let (fs, tail) ← files n rest
    return (⟨← v.toNat?, ← unquote d, ← boolean c⟩ :: fs, tail)
  | _, _ => none

def rows : List String → Option (List Revision)
  | [] => some []
  | v :: d :: c :: o :: rest => do
    return ⟨← v.toNat?, ← unquote d, ← boolean c, ← unquote o⟩ :: (← rows rest)
  | _ => none

def encode : Decision → String
  | .dirty v => arrayText [quote "dirty", toString v]
  | .missing v => arrayText [quote "missing", toString v]
  | .drift v a b => arrayText [quote "drift", toString v, quote a, quote b]
  | .late v n => arrayText [quote "late", toString v, toString n]
  | .mixed => arrayText [quote "mixed"]
  | .plan a p c => arrayText [quote "plan", arrayText (a.map toString),
      arrayText (p.map toString), (c.map toString).getD "null"]

def diagnostic : Violation → String
  | .missing => quote "missing"
  | .excessive ms => arrayText [toString ms, "5000"]
  | .blockingIndex => quote "blocking"

def run (line : String) : Option String := do
  guard (line.startsWith "[" && line.endsWith "]")
  let t :: c :: i :: count :: rest := ((line.drop 1).dropEnd 1).toString.splitOn "," | none
  let timeout ← if t == "null" then some none else t.toNat?.map some
  let (fs, tail) ← files (← count.toNat?) rest
  let (d, errors) := applyKernel fs (← rows tail) timeout (← boolean c) (← boolean i)
  return arrayText [encode d, arrayText (errors.map diagnostic)]

def main : IO Unit := do
  let input ← IO.getStdin
  let output ← IO.getStdout
  repeat
    let line ← input.getLine
    if line.isEmpty then break
    match run line.trimAscii.toString with
    | none => throw (IO.userError "invalid request")
    | some response => output.putStrLn response; output.flush
