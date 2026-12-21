import Kernel

theorem deterministic (fs rs t p c x y)
    (hx : applyKernel fs rs t p c = x) (hy : applyKernel fs rs t p c = y) : x = y :=
  hx.symm.trans hy

theorem dirtyBlocks (fs rs r) (h : List.find? (fun a : Revision => !a.completed) rs = some r) :
    reconcile fs rs = .dirty r.version := by simp [reconcile, h]

theorem mismatchBlocks (fs rs d) (r : Revision) (f : FileDesc)
    (found : List.find? (fun a : FileDesc => a.version == r.version) fs = some f)
    (drift : r.digest ≠ f.digest) :
    verifyRows fs d (r :: rs) = .drift r.version r.digest f.digest := by
  simp [verifyRows, found, drift]

theorem linearHead (a n vs p) (f : FileDesc) (fs) (h : f.version ≤ n) :
    schedule a n vs p (f :: fs) = .late f.version n := by simp [schedule, h]

-- A release can acquire a phase, but can never switch it in either direction.
theorem phaseMonotone (p q r : Bool) (h : advance (some p) q = some r) : p = r ∧ q = r := by
  cases p <;> cases q <;> simp_all [advance]

theorem matchingLedger (fs : List FileDesc) (rs : List Revision) (d : Decision)
    (matchesAll : ∀ r ∈ rs, ∃ f, fs.find? (fun a => a.version == r.version) = some f ∧
      r.digest = f.digest) : verifyRows fs d rs = d := by
  induction rs with
  | nil => rfl
  | cons r rs ih =>
    obtain ⟨f, found, equal⟩ := matchesAll r (by simp)
    have tail := ih (fun a ha => matchesAll a (by simp [ha]))
    simp [verifyRows, found, equal, tail]

theorem noOp (fs rs) (clean : List.find? (fun r : Revision => !r.completed) rs = none)
    (covered : List.filter (fun f : FileDesc => !(rs.map Revision.version).contains f.version) fs = [])
    (matchesAll : ∀ r ∈ rs, ∃ f, fs.find? (fun a => a.version == r.version) = some f ∧
      r.digest = f.digest) :
    reconcile fs rs = .plan (rs.map Revision.version) [] none := by
  simp only [reconcile, clean, covered, matchingLedger fs rs _ matchesAll, schedule, List.reverse_nil]

theorem expandCannotBypass (t) : Violation.blockingIndex ∈ safety t false false := by
  simp [safety]

theorem timeoutRequired (p c) : Violation.missing ∈ safety none p c := by simp [safety]

#print axioms matchingLedger
#print axioms deterministic
#print axioms dirtyBlocks
#print axioms mismatchBlocks
#print axioms linearHead
#print axioms phaseMonotone
#print axioms noOp
#print axioms expandCannotBypass
#print axioms timeoutRequired
