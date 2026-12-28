/-
  Any number of requests, in any order: no row that a password reset, a ban or
  another revocation had to end, and none that was made on the strength of one,
  is there afterwards, as long as every request follows one locking rule. The lock
  it asks for is the one on the user row, or on a row that the new row rests on.

  The model checkers try every order of two or three requests. This is a proof,
  so it covers all of them. It is about one user and about the steps of a flow
  map (skills/find-auth-races/references/flow-map.md). README.md says what the
  proof does not cover.

  Read `Safe` (what is promised), `Request.ok` (the rule) and the theorem
  `safe` at the end. Lean checks everything in between.
-/
namespace Revocation

/-! ## The model -/

/-- What sort of row: a password, a session, a reset link. -/
abbrev Kind := Nat
/-- Which request. There is one for every number, so there is no limit. -/
abbrev Pid := Nat

structure Key where
  kind : Kind
  id : Nat
deriving DecidableEq, Repr

/-- A row that opens the account, and what its maker relied on. -/
structure Row where
  key : Key
  basis : List Key
deriving DecidableEq, Repr

inductive Op
  | begin
  | commit
  /-- Lock the user row: `true` keeps everybody else out (FOR UPDATE, FOR NO KEY
      UPDATE), `false` lets others share it (FOR SHARE). -/
  | lock (alone : Bool)
  | read (k : Kind)
  | check (k : Kind)
  /-- `check k` that also locks the row it finds: `true` keeps everybody else out (FOR UPDATE,
      FOR NO KEY UPDATE), `false` lets others share it (FOR SHARE). -/
  | checkLock (k : Kind) (alone : Bool)
  | use (k : Kind)
  | insert (k : Kind)
  /-- `others`: spare the rows this request has read. -/
  | delete (k : Kind) (others : Bool)
  | checkUser
  | disableUser
deriving DecidableEq, Repr

structure Request where
  ops : List Op
  /-- The kinds that must be gone once this request is done. -/
  ends : List Kind := []
  /-- The kinds of which the caller's own row stays. -/
  keeps : List Kind := []

def Request.disables (r : Request) : Bool := r.ops.contains .disableUser

/-- A finished revocation: the rows it was meant to end, and the kinds. -/
structure Ended where
  dead : List Key
  kinds : List Kind

structure Db where
  live : List Row
  /-- Every row that was ever committed. -/
  seen : List Key
  next : Nat
  off : Bool := false
  ended : List Ended := []
  /-- Kinds that a finished "disable user" has ended. -/
  closed : List Kind := []
  /-- Who holds the lock on the user row. -/
  holders : List (Pid × Bool) := []
  /-- Who holds a lock on which other row. Deleting a row or using it up locks it as well. -/
  rowLocks : List (Pid × Key × Bool) := []
  /-- Rows used up by a transaction that is still open, and by committed ones. -/
  spending : List (Pid × Key) := []
  spent : List Key := []

structure Proc where
  todo : List Op
  tx : Bool := false
  ins : List Row := []
  del : List Key := []
  proofs : List Key := []
  off : Bool := false
  /-- The rows that were there when its next statement began, if it has begun. -/
  saw : Option (List Key) := none

structure State where
  db : Db
  proc : Pid → Proc

def State.set (s : State) (p : Pid) (q : Proc) : State :=
  { s with proc := fun i => if i = p then q else s.proc i }

/-- READ COMMITTED: what is committed, and what this transaction wrote itself. -/
def State.view (s : State) (p : Pid) : List Row :=
  (s.db.live ++ (s.proc p).ins).filter fun r => r.key ∉ (s.proc p).del

/-- Nobody else has a lock on the row `c` that keeps this request from locking it. -/
def Db.free (d : Db) (p : Pid) (alone : Bool) (c : Key) : Prop :=
  ∀ h ∈ d.rowLocks, h.2.1 = c → h.1 = p ∨ (alone = false ∧ h.2.2 = false)
instance (d : Db) (p : Pid) (x : Bool) (c : Key) : Decidable (d.free p x c) := by
  unfold Db.free; infer_instance

/-- One statement. `none`: it has to wait, or it refuses. `c` is the row it finds, `saw` what was
    there when it began, if that was earlier. Only a `delete` is about more than one row, so only
    there it matters: it waits for whoever holds one of the rows it saw, and misses later ones. -/
def act (s : State) (p : Pid) (c : Key) (saw : Option (List Key)) : Op → Option State
  | .begin => if (s.proc p).tx then none else some (s.set p { s.proc p with tx := true })
  | .commit => if (s.proc p).tx then some s else none
  | .lock x =>
    if ∀ h ∈ s.db.holders, h.1 = p ∨ (x = false ∧ h.2 = false) then
      some { s with db := { s.db with holders := (p, x) :: s.db.holders } }
    else none
  | .read k =>
    if c.kind = k ∧ c ∈ (s.view p).map (·.key) then
      some (s.set p { s.proc p with proofs := c :: (s.proc p).proofs })
    else none
  | .check k =>
    if ∀ q ∈ (s.proc p).proofs, q.kind = k → q ∈ (s.view p).map (·.key) then some s else none
  | .checkLock k x =>
    if ∀ q ∈ (s.proc p).proofs, q.kind = k → q ∈ (s.view p).map (·.key) ∧ s.db.free p x q then
      some { s with db := { s.db with
        rowLocks := ((s.proc p).proofs.filter (·.kind = k)).map (fun q => (p, q, x)) ++ s.db.rowLocks } }
    else none
  | .use k =>
    if c.kind = k ∧ c ∈ (s.view p).map (·.key) ∧ (∀ q ∈ (s.proc p).proofs, q.kind = k → q = c)
        ∧ (∀ h ∈ s.db.spending, h.2 ≠ c) ∧ s.db.free p true c then
      some { ({ s with db := { s.db with
          spending := (p, c) :: s.db.spending, rowLocks := (p, c, true) :: s.db.rowLocks } } : State).set p
        { s.proc p with del := c :: (s.proc p).del, proofs := c :: (s.proc p).proofs } with }
    else none
  | .insert k =>
    some (({ s with db := { s.db with next := s.db.next + 1 } } : State).set p
      { s.proc p with ins := ⟨⟨k, s.db.next⟩, (s.proc p).proofs⟩ :: (s.proc p).ins })
  | .delete k others =>
    let rows := ((s.view p).filter fun r =>
      r.key.kind = k ∧ ¬(others = true ∧ r.key ∈ (s.proc p).proofs) ∧ saw.all fun l => r.key ∈ l).map (·.key)
    if ∀ q ∈ rows, s.db.free p true q then
      some (({ s with db := { s.db with
        rowLocks := rows.map (fun q => (p, q, true)) ++ s.db.rowLocks } } : State).set p
        { s.proc p with del := rows ++ (s.proc p).del })
    else none
  | .checkUser => if s.db.off || (s.proc p).off then none else some s
  | .disableUser => some (s.set p { s.proc p with off := true })

/-- Everything the request wrote becomes visible at once, and its locks go. -/
def publish (s : State) (p : Pid) : State :=
  let q := s.proc p
  { db := { s.db with
      live := s.view p
      seen := s.db.seen ++ q.ins.map (·.key)
      off := s.db.off || q.off
      holders := s.db.holders.filter (·.1 ≠ p)
      rowLocks := s.db.rowLocks.filter (·.1 ≠ p)
      spending := s.db.spending.filter (·.1 ≠ p)
      spent := (s.db.spending.filter (·.1 = p)).map (·.2) ++ s.db.spent }
    proc := fun i => if i = p then { todo := q.todo, proofs := q.proofs } else s.proc i }

/-- The caller's own row stays if the policy says so. -/
def kept (r : Request) (proofs : List Key) (k : Key) : Prop := k ∈ proofs ∧ k.kind ∈ r.keeps
instance (r : Request) (proofs : List Key) (k : Key) : Decidable (kept r proofs k) := by
  unfold kept; infer_instance

/-- A request that ends access is done. Of all rows of those kinds that existed (`old`),
    none may be left but the caller's own. What it made or kept itself counts as new, unless it
    rests on something that another request had ended before. -/
def conclude (r : Request) (old : List Key) (s : State) (p : Pid) : State :=
  if r.ends = [] then s else
  let proofs := (s.proc p).proofs
  let dead := old.filter fun k => k.kind ∈ r.ends ∧ ¬ kept r proofs k
  { s with db := { s.db with
      ended := ⟨dead, r.ends⟩ :: s.db.ended
      closed := if r.disables then r.ends ++ s.db.closed else s.db.closed
      live := s.db.live.map fun w =>
        if w.key ∉ old ∨ kept r proofs w.key then 
          { w with basis := w.basis.filter fun b =>
              b ∉ dead ∨ ∃ e ∈ s.db.ended, w.key.kind ∈ e.kinds ∧ b ∈ e.dead }
        else w } }

inductive Move
  /-- The request's next statement begins: it will not see what is committed after this. -/
  | look (p : Pid)
  /-- The request runs its next statement, which finds the row `found`. -/
  | run (p : Pid) (found : Key := ⟨0, 0⟩)
  /-- It refuses, hangs up or crashes, and its open transaction rolls back. -/
  | stop (p : Pid)

def step (reqs : Pid → Request) (s : State) : Move → Option State
  | .look p => some (s.set p { s.proc p with saw := some ((s.view p).map (·.key)) })
  | .stop p => some
      { db := { s.db with
          holders := s.db.holders.filter (·.1 ≠ p)
          rowLocks := s.db.rowLocks.filter (·.1 ≠ p)
          spending := s.db.spending.filter (·.1 ≠ p) }
        proc := fun i => if i = p then { todo := [] } else s.proc i }
  | .run p c =>
    match (s.proc p).todo with
    | [] => none
    | op :: rest =>
      match act (s.set p { s.proc p with todo := rest, saw := none }) p c (s.proc p).saw op with
      | none => none
      | some t =>
        -- Outside a transaction a statement commits on its own.
        let t := if op = .commit ∨ (t.proc p).tx = false then publish t p else t
        some (if rest = [] then conclude (reqs p) s.db.seen t p else t)

def run (reqs : Pid → Request) : State → List Move → Option State
  | s, [] => some s
  | s, m :: ms => match step reqs s m with
    | none => none
    | some t => run reqs t ms

/-- Any rows may exist at the start, and the account may be on or off. -/
def start (reqs : Pid → Request) (rows : List Row) (next : Nat) (off : Bool) : State :=
  { db := { live := rows, seen := rows.map (·.key), next, off }, proc := fun p => { todo := (reqs p).ops } }

/-! ## What is promised -/

/-- A row that a finished revocation should have ended, or that rests on one. -/
def Outlived (d : Db) (r : Row) : Prop :=
  ∃ e ∈ d.ended, r.key.kind ∈ e.kinds ∧ (r.key ∈ e.dead ∨ ∃ b ∈ r.basis, b ∈ e.dead)

structure Safe (d : Db) : Prop where
  nothing_outlives : ∀ r ∈ d.live, ¬ Outlived d r
  nothing_while_off : ∀ r ∈ d.live, r.key.kind ∉ d.closed

/-! ## The rule -/

/-- What the requests agree on: the kinds each revocation ends, and those a ban ends. -/
structure Policy where
  ends : List (List Kind)
  closes : List Kind
  /-- `(k, g)`: whoever stores a `k` may lock the `g` it rests on instead of the user row.
      So whoever ends every `k` deletes every `g` in an earlier statement. -/
  under : List (Kind × Kind) := []

def Policy.guards (P : Policy) (k : Kind) : Bool := P.ends.any (·.contains k)
/-- Some revocation ends both: a `k` that rests on a `b` must go when the `b` goes. -/
def Policy.ties (P : Policy) (b k : Kind) : Bool := P.ends.any fun e => e.contains b && e.contains k

/-- The lock on a `g` can stand in for the lock on the user row when a `k` is stored: the requests
    agreed on it, and whatever ends every `k` ends every `g` too. -/
def Policy.parent (P : Policy) (k g : Kind) : Bool :=
  P.under.contains (k, g) && P.ends.all fun e => !e.contains k || e.contains g

/-- What is known about a request at one point of its steps. -/
structure Known where
  tx : Bool := false
  lock : Option Bool := none
  /-- Kinds it has read, and those it has read again under the lock. -/
  reads : List Kind := []
  sure : List Kind := []
  /-- `(g, b)`: it holds the lock on a `g` that it rests on and found there under that lock, and
      has read the kind `b` under it. `(g, g)` is in it from the moment it has the lock. -/
  held : List (Kind × Kind) := []
  /-- Kinds it has stored in this transaction. A lock on such a row keeps nobody out. -/
  made : List Kind := []
  deleted : List Kind := []
  active : Bool := false
  disabled : Bool := false
  done : Bool := false
deriving Repr

/-- It looks at the kind `k` while it holds what it holds. -/
def Known.look (a : Known) (k : Kind) : List (Kind × Kind) :=
  (a.held.filter fun h => h.1 = h.2).map (fun h => (h.1, k)) ++ a.held

/-- Every `g` that can stand in for the user row when a `k` is stored is gone, the caller's own too. -/
def Known.ready (P : Policy) (r : Request) (a : Known) (k : Kind) : Prop :=
  ∀ u ∈ P.under, u.1 = k → P.parent k u.2 = true → u.2 ∈ a.deleted ∧ u.2 ∉ r.keeps
instance (P : Policy) (r : Request) (a : Known) (k : Kind) : Decidable (a.ready P r k) := by
  unfold Known.ready; infer_instance

/-- The rule, statement by statement. `none`: broken here. -/
def Known.next (P : Policy) (r : Request) (a : Known) : Op → Option Known
  | .begin => if a.tx || a.done then none else some { a with tx := true }
  | .commit =>
    if !a.tx || a.done then none
    -- A revocation ends every kind it has to, alone under the lock, in one transaction.
    else if r.ends ≠ [] ∧ ¬(a.lock = some true ∧ (∀ k ∈ r.ends, k ∈ a.deleted)
        ∧ (r.disables = true → a.disabled = true)) then none
    else some { reads := a.reads, done := r.ends ≠ [] }
  | .lock x => if a.done then none else
    some (if a.tx then { a with lock := some (x || a.lock = some true) } else a)
  | .read k => if a.done then none else
    some { a with
      sure := if a.lock.isSome ∧ k ∉ a.reads then k :: a.sure else a.sure
      held := if k ∉ a.reads then a.look k else a.held
      reads := k :: a.reads }
  | .check k => if a.done then none else
    some { a with sure := if a.lock.isSome then k :: a.sure else a.sure, held := a.look k }
  | .checkLock k _ => if a.done then none else
    some { a with
      sure := if a.lock.isSome then k :: a.sure else a.sure
      held := if a.tx = true ∧ k ∈ a.reads ∧ k ∉ a.made then (k, k) :: a.look k else a.look k }
  | .use k => if a.done then none else
    some { a with
      sure := if a.lock.isSome then k :: a.sure else a.sure
      held := if a.tx = true ∧ k ∉ a.made then (k, k) :: a.look k else a.look k
      reads := k :: a.reads }
  | .insert k =>
    if a.done then none
    -- Under the lock, after a second look at everything it rests on, and at the account.
    else if P.guards k = true ∧ ¬(a.lock.isSome ∧ (∀ b ∈ a.reads, P.ties b k = true → b ∈ a.sure)
        ∧ (k ∈ P.closes → a.active = true) ∧ (r.disables = true → k ∉ r.ends))
      -- Or under the lock on a row it rests on, after a second look at everything else.
      ∧ ¬((∃ h ∈ a.held, P.parent k h.1 = true ∧ ∀ b ∈ a.reads, P.ties b k = true → (h.1, b) ∈ a.held)
        ∧ (r.disables = true → k ∉ r.ends)) then none
    else some { a with made := k :: a.made }
  | .delete k others => if a.done then none else
    some { a with deleted :=
      if a.lock = some true ∧ (others = true → k ∈ r.keeps) ∧ a.ready P r k then k :: a.deleted
      else a.deleted }
  | .checkUser => if a.done then none else some { a with active := a.lock.isSome }
  | .disableUser =>
    if a.done ∨ a.lock ≠ some true then none else some { a with active := false, disabled := true }

def follows (P : Policy) (r : Request) : Known → List Op → Bool
  | a, [] => r.ends = [] ∨ a.done
  | a, op :: rest => match a.next P r op with
    | none => false
    | some b => follows P r b rest

/-- The rule for a whole request. -/
def Request.ok (P : Policy) (r : Request) : Bool :=
  (r.ends = [] ∨ r.ends ∈ P.ends) ∧ (r.disables = true → r.keeps = [] ∧ ∀ k ∈ r.ends, k ∈ P.closes)
    ∧ follows P r {} r.ops

/-! ## The proof -/

/-- What holds of the database and all requests together, at every moment. -/
structure World (P : Policy) (s : State) : Prop where
  alone : ∀ p q m, (p, true) ∈ s.db.holders → (q, m) ∈ s.db.holders → q = p
  old : ∀ k ∈ s.db.seen, k.id < s.db.next
  known : ∀ r ∈ s.db.live, r.key ∈ s.db.seen
  dead : ∀ e ∈ s.db.ended, e.kinds ∈ P.ends ∧ ∀ k ∈ e.dead, k ∈ s.db.seen ∧ k.kind ∈ e.kinds
  clean : ∀ r ∈ s.db.live, ¬ Outlived s.db r
  shut : ∀ k ∈ s.db.closed, P.guards k = true ∧ k ∈ P.closes ∧ s.db.off = true
  open_ : ∀ r ∈ s.db.live, r.key.kind ∉ s.db.closed
  apart : ∀ p q, p ≠ q → ∀ r ∈ (s.proc p).ins, ∀ w ∈ (s.proc q).ins, r.key ≠ w.key
  rowAlone : ∀ p q c m, (p, c, true) ∈ s.db.rowLocks → (q, c, m) ∈ s.db.rowLocks → q = p
  parents : ∀ k ∈ s.db.closed, ∀ g, P.parent k g = true → g ∈ s.db.closed

/-- What `Known` says about a request is true. -/
structure Fits (P : Policy) (r : Request) (d : Db) (p : Pid) (q : Proc) (a : Known) : Prop where
  tx : a.tx = q.tx
  lockTx : a.lock ≠ none → a.tx = true
  held : ∀ x, a.lock = some x → (p, x) ∈ d.holders
  calm : a.lock = none → a.sure = [] ∧ a.deleted = [] ∧ a.active = false ∧ a.disabled = false
  fresh : ∀ w ∈ q.ins, w.key.id < d.next ∧ w.key ∉ d.seen
  insOk : ∀ w ∈ q.ins, P.guards w.key.kind = true →
    ¬ Outlived d w ∧ (r.disables = true → w.key.kind ∉ r.ends)
      ∧ ((a.lock ≠ none ∧ (w.key.kind ∈ P.closes → d.off = false)) ∨ ∃ h ∈ a.held, P.parent w.key.kind h.1 = true)
  reads : ∀ k ∈ q.proofs, k.kind ∈ a.reads
  sure : ∀ k ∈ q.proofs, k.kind ∈ a.sure → ∀ e ∈ d.ended, k ∉ e.dead
  alone : a.deleted ≠ [] → a.lock = some true
  deleted : ∀ w ∈ d.live, w.key.kind ∈ a.deleted → P.guards w.key.kind = true →
    w.key ∈ q.del ∨ kept r q.proofs w.key
  active : a.active = true → d.off = false
  disabled : a.disabled = q.off
  offLock : q.off = true → a.lock = some true
  found : ∀ k ∈ a.reads, ∃ c ∈ q.proofs, c.kind = k
  made : ∀ w ∈ q.ins, w.key.kind ∈ a.made
  heldTx : a.held ≠ [] → a.tx = true
  row : ∀ h ∈ a.held, ∃ c m, c.kind = h.1 ∧ (p, c, m) ∈ d.rowLocks ∧ c ∈ d.live.map (·.key)
  looked : ∀ h ∈ a.held, ∀ k ∈ q.proofs, k.kind = h.2 → ∀ x, P.parent x h.1 = true →
    ∀ e ∈ d.ended, x ∈ e.kinds → k ∉ e.dead
  gone : ∀ c ∈ q.del, (p, c, true) ∈ d.rowLocks
  first : ∀ k ∈ a.deleted, a.ready P r k
  saw : ∀ l, q.saw = some l → a.lock = some true → ∀ w ∈ d.live, P.guards w.key.kind = true →
    a.ready P r w.key.kind → w.key ∈ l ∨ w.key ∈ q.del

def Idle (q : Proc) : Prop := q.tx = false → q.ins = [] ∧ q.del = [] ∧ q.off = false

theorem guards_of_mem {P : Policy} {e : List Kind} {k : Kind} (he : e ∈ P.ends) (hk : k ∈ e) :
    P.guards k = true := by
  simp only [Policy.guards, List.any_eq_true]; exact ⟨e, he, by simpa using hk⟩

theorem ties_of_mem {P : Policy} {e : List Kind} {b k : Kind} (he : e ∈ P.ends) (hb : b ∈ e) (hk : k ∈ e) :
    P.ties b k = true := by
  simp only [Policy.ties, List.any_eq_true]; exact ⟨e, he, by simp [hb, hk]⟩

theorem Policy.parent_ends {P : Policy} {k g : Kind} (h : P.parent k g = true) {e : List Kind} (he : e ∈ P.ends)
    (hk : k ∈ e) : g ∈ e := by
  simp only [Policy.parent, Bool.and_eq_true, List.all_eq_true] at h
  simpa [hk] using h.2 e he

theorem Policy.parent_under {P : Policy} {k g : Kind} (h : P.parent k g = true) : (k, g) ∈ P.under := by
  simp only [Policy.parent, Bool.and_eq_true] at h
  simpa using h.1

theorem Policy.parent_guards {P : Policy} {k g : Kind} (h : P.parent k g = true) (hk : P.guards k = true) :
    P.guards g = true := by
  simp only [Policy.guards, List.any_eq_true] at hk
  obtain ⟨e, he, hk⟩ := hk
  exact guards_of_mem he (Policy.parent_ends h he (by simpa using hk))

theorem mem_look {a : Known} {k : Kind} {h : Kind × Kind} (hh : h ∈ a.look k) :
    h ∈ a.held ∨ (h.2 = k ∧ ∃ h' ∈ a.held, h'.1 = h.1) := by
  rcases List.mem_append.1 hh with hh | hh
  · obtain ⟨h', h1, rfl⟩ := List.mem_map.1 hh
    exact Or.inr ⟨rfl, h', (List.mem_filter.1 h1).1, rfl⟩
  · exact Or.inl hh

theorem mem_view {s : State} {p : Pid} {r : Row} :
    r ∈ s.view p ↔ (r ∈ s.db.live ∨ r ∈ (s.proc p).ins) ∧ r.key ∉ (s.proc p).del := by
  simp only [State.view, List.mem_filter, List.mem_append, decide_eq_true_eq]

/-- A row that is there to be read has not been ended. -/
theorem not_dead_of_view {P : Policy} {s : State} (W : World P s) {r p a}
    (F : Fits P r s.db p (s.proc p) a) {c : Key} (hc : c ∈ (s.view p).map (·.key)) :
    ∀ e ∈ s.db.ended, c ∉ e.dead := by
  intro e he hd
  obtain ⟨w, hw, rfl⟩ := List.mem_map.1 hc
  have hk := (W.dead e he).2 _ hd
  rcases (mem_view.1 hw).1 with h | h
  · exact W.clean w h ⟨e, he, hk.2, Or.inl hd⟩
  · exact (F.fresh w h).2 hk.1

/-- Everything this request rests on of the kind `k` is there, so what it holds now covers `k` as well. -/
theorem Fits.look {P r d p q a} (F : Fits P r d p q a) {k : Kind}
    (hk : ∀ c ∈ q.proofs, c.kind = k → ∀ e ∈ d.ended, c ∉ e.dead) :
    (a.look k ≠ [] → a.tx = true)
    ∧ (∀ h ∈ a.look k, ∃ c m, c.kind = h.1 ∧ (p, c, m) ∈ d.rowLocks ∧ c ∈ d.live.map (·.key))
    ∧ (∀ h ∈ a.look k, ∀ c ∈ q.proofs, c.kind = h.2 → ∀ x, P.parent x h.1 = true →
        ∀ e ∈ d.ended, x ∈ e.kinds → c ∉ e.dead) := by
  refine ⟨fun h => ?_, fun h hh => ?_, fun h hh c hc hc2 x hx e he hxe => ?_⟩
  · apply F.heldTx
    intro h0; simp [Known.look, h0] at h
  · rcases mem_look hh with h1 | ⟨_, h', h1, h2⟩
    · exact F.row h h1
    · rw [← h2]; exact F.row h' h1
  · rcases mem_look hh with h1 | ⟨h1, _⟩
    · exact F.looked h h1 c hc hc2 x hx e he hxe
    · exact hk c hc (hc2.trans h1) e he

/-- What another request does before it commits changes nothing for this one. -/
theorem Fits.frame {P r d d' p q a} (F : Fits P r d p q a)
    (h1 : ∀ h ∈ d.holders, h ∈ d'.holders) (h1' : ∀ h ∈ d.rowLocks, h ∈ d'.rowLocks)
    (h2 : d.next ≤ d'.next) (h3 : d'.seen = d.seen)
    (h4 : d'.live = d.live) (h5 : d'.ended = d.ended) (h6 : d'.off = d.off) :
    Fits P r d' p q a := by
  obtain ⟨tx, lockTx, held, calm, fresh, insOk, reads, sure, alone, deleted, active, disabled, offLock,
    found, made, heldTx, row, looked, gone, first, saw⟩ := F
  constructor <;> simp only [h3, h4, h5, h6, Outlived] at * <;> try assumption
  · exact fun x hx => h1 _ (held x hx)
  · exact fun w hw => ⟨Nat.lt_of_lt_of_le (fresh w hw).1 h2, (fresh w hw).2⟩
  · intro h hh; obtain ⟨c, m, h3, h4, h5⟩ := row h hh; exact ⟨c, m, h3, h1' _ h4, h5⟩
  · exact fun c hc => h1' _ (gone c hc)

/-- Only the open work of one request changes. -/
theorem World.update {P s} (W : World P s) {t : State} {p : Pid}
    (hd : t.db.seen = s.db.seen ∧ t.db.live = s.db.live ∧ t.db.ended = s.db.ended ∧ t.db.off = s.db.off
      ∧ t.db.closed = s.db.closed) (hn : s.db.next ≤ t.db.next)
    (hl : ∀ p q m, (p, true) ∈ t.db.holders → (q, m) ∈ t.db.holders → q = p)
    (hr : ∀ p q c m, (p, c, true) ∈ t.db.rowLocks → (q, c, m) ∈ t.db.rowLocks → q = p)
    (hq : ∀ q, q ≠ p → t.proc q = s.proc q)
    (hi : ∀ w ∈ (t.proc p).ins, w ∈ (s.proc p).ins ∨ ∀ q, q ≠ p → ∀ r ∈ (s.proc q).ins, r.key ≠ w.key) :
    World P t := by
  obtain ⟨h1, h2, h3, h4, h5⟩ := hd
  obtain ⟨-, w2, w3, w4, w5, w6, w7, w8, -, w9⟩ := W
  refine ⟨hl, ?_, ?_, ?_, ?_, ?_, ?_, ?_, hr, by rw [h5]; exact w9⟩
  · intro k hk; rw [h1] at hk; exact Nat.lt_of_lt_of_le (w2 k hk) hn
  · rw [h1, h2]; exact w3
  · rw [h1, h3]; exact w4
  · simp only [Outlived, h2, h3]; exact w5
  · rw [h5, h4]; exact w6
  · rw [h2, h5]; exact w7
  · intro a b hab r hr w hw
    by_cases ha : a = p
    · subst ha
      rw [hq b (Ne.symm hab)] at hw
      rcases hi r hr with h | h
      · exact w8 a b hab r h w hw
      · exact fun e => h b (Ne.symm hab) w hw e.symm
    · rw [hq a ha] at hr
      by_cases hb : b = p
      · subst hb
        rcases hi w hw with h | h
        · exact w8 a b hab r hr w h
        · exact h a hab r hr
      · rw [hq b hb] at hw; exact w8 a b hab r hr w hw

/-- One statement, before it is committed. -/
structure Acted (P : Policy) (r : Request) (s t : State) (p : Pid) (b : Known) : Prop where
  world : World P t
  fits : Fits P r t.db p (t.proc p) b
  todo : (t.proc p).todo = (s.proc p).todo
  others : ∀ q, q ≠ p → t.proc q = s.proc q
  holders : ∀ h ∈ s.db.holders, h ∈ t.db.holders
  rowLocks : ∀ h ∈ s.db.rowLocks, h ∈ t.db.rowLocks
  next : s.db.next ≤ t.db.next
  same : t.db.seen = s.db.seen ∧ t.db.live = s.db.live ∧ t.db.ended = s.db.ended ∧ t.db.off = s.db.off
    ∧ t.db.closed = s.db.closed

@[simp] theorem set_same (s : State) (p : Pid) (q : Proc) : (s.set p q).proc p = q := by simp [State.set]
@[simp] theorem set_db (s : State) (p : Pid) (q : Proc) : (s.set p q).db = s.db := rfl
theorem set_other (s : State) {p i : Pid} (q : Proc) (h : i ≠ p) : (s.set p q).proc i = s.proc i := by
  simp [State.set, h]

/-- A statement that leaves the database alone and stores no new row. -/
theorem acted_of_set {P r s p b} (W : World P s) (q : Proc) (hi : ∀ w ∈ q.ins, w ∈ (s.proc p).ins)
    (hq : q.todo = (s.proc p).todo) (F : Fits P r s.db p q b) : Acted P r s (s.set p q) p b where
  world := W.update (p := p) ⟨rfl, rfl, rfl, rfl, rfl⟩ (Nat.le_refl _) W.alone W.rowAlone (fun _ h => set_other s q h)
    (fun w hw => Or.inl (hi w (by simpa using hw)))
  fits := by simpa using F
  todo := by simpa using hq
  others := fun _ h => set_other s q h
  holders := fun _ h => h
  rowLocks := fun _ h => h
  next := Nat.le_refl _
  same := ⟨rfl, rfl, rfl, rfl, rfl⟩

theorem acted_of_id {P r s p b} (W : World P s) (F : Fits P r s.db p (s.proc p) b) : Acted P r s s p b where
  world := W
  fits := F
  todo := rfl
  others := fun _ _ => rfl
  holders := fun _ h => h
  rowLocks := fun _ h => h
  next := Nat.le_refl _
  same := ⟨rfl, rfl, rfl, rfl, rfl⟩

/-- Row locks that nobody else keeps from being taken. -/
theorem alone_of_free {d : Db} {p : Pid} {x : Bool} {cs : List Key}
    (hd : ∀ p q c m, (p, c, true) ∈ d.rowLocks → (q, c, m) ∈ d.rowLocks → q = p) (hf : ∀ c ∈ cs, d.free p x c) :
    ∀ a q c m, (a, c, true) ∈ cs.map (fun q => (p, q, x)) ++ d.rowLocks →
      (q, c, m) ∈ cs.map (fun q => (p, q, x)) ++ d.rowLocks → q = a := by
  intro a q c m h1 h2
  simp only [List.mem_append, List.mem_map, Prod.mk.injEq] at h1 h2
  rcases h1 with ⟨c1, h1, rfl, rfl, rfl⟩ | h1 <;> rcases h2 with ⟨c2, h2, rfl, h3, rfl⟩ | h2
  · rfl
  · have := hf _ h1 _ h2 rfl; simpa using this
  · subst h3; have := hf _ h2 _ h1 rfl; simp at this; exact this.symm
  · exact hd a q c m h1 h2

theorem act_ok {P r} {s t : State} {p c op a b} {saw : Option (List Key)} (W : World P s)
    (F : Fits P r s.db p (s.proc p) a) (hs : (s.proc p).saw = none)
    (hsaw : ∀ l, saw = some l → a.lock = some true → ∀ w ∈ s.db.live, P.guards w.key.kind = true →
      a.ready P r w.key.kind → w.key ∈ l ∨ w.key ∈ (s.proc p).del)
    (FF : ∀ q, q ≠ p → ∀ w ∈ (s.proc q).ins, w.key.id < s.db.next)
    (hb : a.next P r op = some b) (hop : op ≠ .commit) (ht : act s p c saw op = some t) :
    Acted P r s t p b := by
  have nd := fun {c} => not_dead_of_view W F (c := c)
  -- A row that is there and was not made in this transaction is committed.
  have committed : ∀ {c}, c ∈ (s.view p).map (·.key) → c.kind ∉ a.made → c ∈ s.db.live.map (·.key) := by
    intro c hc hm
    obtain ⟨w, hw, rfl⟩ := List.mem_map.1 hc
    rcases (mem_view.1 hw).1 with h | h
    · exact List.mem_map.2 ⟨w, h, rfl⟩
    · exact absurd (F.made w h) hm
  have noSaw : ∀ {X : Prop}, ∀ l, (s.proc p).saw = some l → X := by
    intro X l h; rw [hs] at h; simp at h
  cases op with
  | commit => exact absurd rfl hop
  | begin =>
    simp only [act, Known.next] at ht hb
    split at ht <;> simp at ht
    split at hb <;> simp at hb
    subst ht hb
    refine acted_of_set W _ (fun _ h => h) rfl { F with tx := rfl, lockTx := fun _ => rfl, heldTx := fun _ => rfl }
  | lock x =>
    simp only [act, Known.next] at ht hb
    split at ht <;> simp at ht
    split at hb <;> simp at hb
    rename_i hc _
    subst ht hb
    have hl : ∀ a q m, (a, true) ∈ (p, x) :: s.db.holders → (q, m) ∈ (p, x) :: s.db.holders → q = a := by
      have := W.alone
      intro a q m h1 h2
      simp only [List.mem_cons, Prod.mk.injEq] at h1 h2
      rcases h1 with ⟨rfl, rfl⟩ | h1 <;> rcases h2 with ⟨rfl, rfl⟩ | h2
      · rfl
      · have := hc _ h2; simpa using this
      · have := hc _ h1; simp at this; exact this.symm
      · exact this a q m h1 h2
    refine ⟨W.update (p := p) ⟨rfl, rfl, rfl, rfl, rfl⟩ (Nat.le_refl _) hl W.rowAlone (fun _ _ => rfl) (fun _ h => Or.inl h),
      ?_, rfl, fun _ _ => rfl, fun _ h => List.mem_cons_of_mem _ h, fun _ h => h, Nat.le_refl _, ⟨rfl, rfl, rfl, rfl, rfl⟩⟩
    have F' := F.frame (d' := { s.db with holders := (p, x) :: s.db.holders })
      (fun _ h => List.mem_cons_of_mem _ h) (fun _ h => h) (Nat.le_refl _) rfl rfl rfl rfl
    split
    · rename_i htx
      refine { F' with
        lockTx := fun _ => htx, held := ?_, calm := ?_, insOk := ?_, alone := ?_, offLock := ?_, saw := fun l h => noSaw l h }
      · intro y hy
        have h1 := F'.held
        simp only [Option.some.injEq] at hy
        cases x <;> simp at hy
        · cases y <;> simp_all
        · subst hy; simp
      · simp
      · intro w hw hg
        have h := F'.insOk w hw hg
        exact ⟨h.1, h.2.1, h.2.2.imp (fun h => ⟨by simp, h.2⟩) id⟩
      · intro h; simp [F'.alone h]
      · intro h; simp [F'.offLock h]
    · exact F'
  | read k =>
    simp only [act, Known.next] at ht hb
    split at ht <;> simp only [Option.some.injEq, reduceCtorEq] at ht
    split at hb <;> simp only [Option.some.injEq, reduceCtorEq] at hb
    subst ht hb
    rename_i hc _
    have hn := nd hc.2
    refine acted_of_set W _ (fun _ h => h) rfl { F with
      calm := ?_, reads := ?_, sure := ?_, deleted := ?_, saw := fun l h => noSaw l h
      found := ?_, heldTx := ?_, row := ?_, looked := ?_, insOk := ?_ }
    · intro h; have h : a.lock = none := h; have := F.calm h; simp [h, this]
    · intro w hw hg
      have h := F.insOk w hw hg
      refine ⟨h.1, h.2.1, h.2.2.imp id fun ⟨h, h1, h2⟩ => ⟨h, ?_, h2⟩⟩
      dsimp only
      split
      · exact List.mem_append.2 (Or.inr h1)
      · exact h1
    · intro q hq
      rcases List.mem_cons.1 hq with rfl | hq
      · simp [hc.1]
      · exact List.mem_cons_of_mem _ (F.reads q hq)
    · intro q hq hs
      rcases List.mem_cons.1 hq with rfl | hq
      · exact hn
      · have h1 := F.sure q hq; have h2 := F.reads q hq
        split at hs
        · rcases List.mem_cons.1 hs with h | h
          · rename_i hx; exact absurd (h ▸ h2) hx.2
          · exact h1 h
        · exact h1 hs
    · intro w hw h1 h2
      rcases F.deleted w hw h1 h2 with h | h
      · exact Or.inl h
      · exact Or.inr ⟨List.mem_cons_of_mem _ h.1, h.2⟩
    · intro j hj
      rcases List.mem_cons.1 hj with rfl | hj
      · exact ⟨c, by simp, hc.1⟩
      · obtain ⟨c', h1, h2⟩ := F.found j hj; exact ⟨c', List.mem_cons_of_mem _ h1, h2⟩
    all_goals
      have none_yet : k ∉ a.reads → ∀ c ∈ (s.proc p).proofs, c.kind = k → ∀ e ∈ s.db.ended, c ∉ e.dead :=
        fun h c hc hk => absurd (hk ▸ F.reads c hc) h
    · dsimp only
      split
      · rename_i h; exact (F.look (none_yet h)).1
      · exact F.heldTx
    · dsimp only
      split
      · rename_i h; exact (F.look (none_yet h)).2.1
      · exact F.row
    · intro h hh q hq
      rcases List.mem_cons.1 hq with rfl | hq
      · exact fun _ _ _ e he _ => hn e he
      · dsimp only at hh
        split at hh
        · rename_i h'; exact (F.look (none_yet h')).2.2 h hh q hq
        · exact F.looked h hh q hq
  | check k =>
    simp only [act, Known.next] at ht hb
    split at ht <;> simp at ht
    split at hb <;> simp at hb
    subst ht hb
    rename_i hc _
    have L := F.look (k := k) fun q hq h => nd (hc q hq h)
    refine acted_of_id W { F with
      calm := ?_, sure := ?_, saw := fun l h => noSaw l h, heldTx := L.1, row := L.2.1, looked := L.2.2, insOk := ?_ }
    · intro h; have h : a.lock = none := h; have := F.calm h; simp [h, this]
    · intro w hw hg
      have h := F.insOk w hw hg
      exact ⟨h.1, h.2.1, h.2.2.imp id fun ⟨h, h1, h2⟩ => ⟨h, List.mem_append.2 (Or.inr h1), h2⟩⟩
    · intro q hq hs
      split at hs
      · rcases List.mem_cons.1 hs with h | h
        · exact nd (hc q hq h)
        · exact F.sure q hq h
      · exact F.sure q hq hs
  | checkLock k x =>
    simp only [act, Known.next] at ht hb
    split at ht <;> simp only [Option.some.injEq, reduceCtorEq] at ht
    split at hb <;> simp only [Option.some.injEq, reduceCtorEq] at hb
    subst ht hb
    rename_i hc _
    have hr := alone_of_free (cs := (s.proc p).proofs.filter (·.kind = k)) (p := p) (x := x) W.rowAlone (by
      intro c h
      have h := List.mem_filter.1 h
      exact (hc c h.1 (by simpa using h.2)).2)
    refine ⟨W.update (p := p) ⟨rfl, rfl, rfl, rfl, rfl⟩ (Nat.le_refl _) W.alone hr (fun _ _ => rfl) (fun _ h => Or.inl h),
      ?_, rfl, fun _ _ => rfl, fun _ h => h, fun _ h => List.mem_append.2 (Or.inr h), Nat.le_refl _, ⟨rfl, rfl, rfl, rfl, rfl⟩⟩
    have F' := F.frame (d' := { s.db with
        rowLocks := ((s.proc p).proofs.filter (·.kind = k)).map (fun q => (p, q, x)) ++ s.db.rowLocks })
      (fun _ h => h) (fun _ h => List.mem_append.2 (Or.inr h)) (Nat.le_refl _) rfl rfl rfl rfl
    have hn : ∀ q ∈ (s.proc p).proofs, q.kind = k → ∀ e ∈ s.db.ended, q ∉ e.dead := fun q hq h => nd (hc q hq h).1
    have L := F'.look (k := k) hn
    refine { F' with
      calm := ?_, sure := ?_, saw := fun l h => noSaw l h, heldTx := ?_, row := ?_, looked := ?_, insOk := ?_ }
    · intro h; have h : a.lock = none := h; have := F.calm h; simp [h, this]
    · intro w hw hg
      have h := F'.insOk w hw hg
      refine ⟨h.1, h.2.1, h.2.2.imp id fun ⟨h, h1, h2⟩ => ⟨h, ?_, h2⟩⟩
      have h1 : h ∈ a.look k := List.mem_append.2 (Or.inr h1)
      dsimp only
      split
      · exact List.mem_cons_of_mem _ h1
      · exact h1
    · intro q hq hs
      split at hs
      · rcases List.mem_cons.1 hs with h | h
        · exact hn q hq h
        · exact F.sure q hq h
      · exact F.sure q hq hs
    · dsimp only
      split
      · rename_i h; exact fun _ => h.1
      · exact L.1
    · intro h hh
      dsimp only at hh
      split at hh
      · rename_i hx
        rcases List.mem_cons.1 hh with rfl | hh
        · obtain ⟨c, h1, h2⟩ := F.found k hx.2.1
          exact ⟨c, x, h2, List.mem_append.2 (Or.inl (List.mem_map.2 ⟨c, List.mem_filter.2 ⟨h1, by simpa using h2⟩, rfl⟩)),
            committed (hc c h1 h2).1 (h2 ▸ hx.2.2)⟩
        · exact L.2.1 h hh
      · exact L.2.1 h hh
    · intro h hh
      dsimp only at hh
      split at hh
      · rcases List.mem_cons.1 hh with rfl | hh
        · exact fun q hq h _ _ e he _ => hn q hq h e he
        · exact L.2.2 h hh
      · exact L.2.2 h hh
  | use k =>
    simp only [act, Known.next] at ht hb
    split at ht <;> simp only [Option.some.injEq, reduceCtorEq] at ht
    split at hb <;> simp only [Option.some.injEq, reduceCtorEq] at hb
    subst ht hb
    rename_i hc _
    have hn := nd hc.2.1
    have hk : ∀ q ∈ (s.proc p).proofs, q.kind = k → ∀ e ∈ s.db.ended, q ∉ e.dead :=
      fun q hq h => by rw [hc.2.2.1 q hq h]; exact hn
    have hr := alone_of_free (cs := [c]) (p := p) (x := true) W.rowAlone (by simpa using hc.2.2.2.2)
    simp only [List.map_cons, List.map_nil, List.singleton_append] at hr
    refine ⟨W.update (p := p) ⟨rfl, rfl, rfl, rfl, rfl⟩ (Nat.le_refl _) W.alone hr (fun _ h => set_other _ _ h)
        (fun _ h => Or.inl (by simpa using h)),
      ?_, by simp, fun _ h => set_other _ _ h, fun _ h => h, fun _ h => List.mem_cons_of_mem _ h, Nat.le_refl _,
      ⟨rfl, rfl, rfl, rfl, rfl⟩⟩
    have F' := F.frame (d' := { s.db with spending := (p, c) :: s.db.spending, rowLocks := (p, c, true) :: s.db.rowLocks })
      (fun _ h => h) (fun _ h => List.mem_cons_of_mem _ h) (Nat.le_refl _) rfl rfl rfl rfl
    have L := F'.look (k := k) hk
    simp only [set_same, set_db]
    refine { F' with
      calm := ?_, reads := ?_, sure := ?_, deleted := ?_, insOk := ?_, found := ?_, heldTx := ?_, row := ?_, looked := ?_
      gone := ?_, saw := fun l h => noSaw l h }
    · intro h; have h : a.lock = none := h; have := F.calm h; simp [h, this]
    · intro w hw hg
      have h := F'.insOk w hw hg
      refine ⟨h.1, h.2.1, h.2.2.imp id fun ⟨h, h1, h2⟩ => ⟨h, ?_, h2⟩⟩
      have h1 : h ∈ a.look k := List.mem_append.2 (Or.inr h1)
      dsimp only
      split
      · exact List.mem_cons_of_mem _ h1
      · exact h1
    · intro q hq
      rcases List.mem_cons.1 hq with rfl | hq
      · simp [hc.1]
      · exact List.mem_cons_of_mem _ (F.reads q hq)
    · intro q hq hs
      rcases List.mem_cons.1 hq with rfl | hq
      · exact hn
      · split at hs
        · rcases List.mem_cons.1 hs with h | h
          · exact hk q hq h
          · exact F.sure q hq h
        · exact F.sure q hq hs
    · intro w hw h1 h2
      rcases F.deleted w hw h1 h2 with h | h
      · exact Or.inl (List.mem_cons_of_mem _ h)
      · exact Or.inr ⟨List.mem_cons_of_mem _ h.1, h.2⟩
    · intro j hj
      rcases List.mem_cons.1 hj with rfl | hj
      · exact ⟨c, by simp, hc.1⟩
      · obtain ⟨c', h1, h2⟩ := F.found j hj; exact ⟨c', List.mem_cons_of_mem _ h1, h2⟩
    · dsimp only
      split
      · rename_i h; exact fun _ => h.1
      · exact L.1
    · intro h hh
      dsimp only at hh
      split at hh
      · rename_i hx
        rcases List.mem_cons.1 hh with rfl | hh
        · exact ⟨c, true, hc.1, by simp, committed hc.2.1 (hc.1 ▸ hx.2)⟩
        · exact L.2.1 h hh
      · exact L.2.1 h hh
    · intro h hh q hq
      rcases List.mem_cons.1 hq with rfl | hq
      · exact fun _ _ _ e he _ => hn e he
      · dsimp only at hh
        split at hh
        · rcases List.mem_cons.1 hh with rfl | hh
          · exact fun h _ _ e he _ => hk q hq h e he
          · exact L.2.2 h hh q hq
        · exact L.2.2 h hh q hq
    · intro q hq
      rcases List.mem_cons.1 hq with rfl | hq
      · simp
      · exact List.mem_cons_of_mem _ (F.gone q hq)
  | insert k =>
    simp only [act, Known.next] at ht hb
    simp only [Option.some.injEq] at ht
    split at hb
    · simp at hb
    split at hb
    · simp at hb
    simp only [Option.some.injEq] at hb
    rename_i hg
    subst ht hb
    have new : (⟨k, s.db.next⟩ : Key) ∉ s.db.seen := fun h => Nat.lt_irrefl _ (W.old _ h)
    have F' := F.frame (d' := { s.db with next := s.db.next + 1 }) (fun _ h => h) (fun _ h => h) (Nat.le_succ _) rfl rfl rfl rfl
    refine ⟨W.update (p := p) ⟨rfl, rfl, rfl, rfl, rfl⟩ (Nat.le_succ _) W.alone W.rowAlone (fun _ h => set_other _ _ h) ?_,
      ?_, by simp, fun _ h => set_other _ _ h, fun _ h => h, fun _ h => h, Nat.le_succ _, ⟨rfl, rfl, rfl, rfl, rfl⟩⟩
    · intro w hw
      simp only [set_same, List.mem_cons] at hw
      rcases hw with rfl | hw
      · exact Or.inr fun q hq r hr e => Nat.lt_irrefl _ (by have := FF q hq r hr; rw [e] at this; exact this)
      · exact Or.inl hw
    · simp only [set_same, set_db]
      refine { F' with fresh := ?_, insOk := ?_, made := ?_ }
      · intro w hw
        rcases List.mem_cons.1 hw with rfl | hw
        · exact ⟨Nat.lt_succ_self _, new⟩
        · exact F'.fresh w hw
      · intro w hw hgw
        rcases List.mem_cons.1 hw with rfl | hw
        · -- Nothing it rests on has been ended, in either way of keeping the rule.
          have alive : (∀ q ∈ (s.proc p).proofs, P.ties q.kind k = true → ∀ e ∈ s.db.ended, k ∈ e.kinds → q ∉ e.dead) →
              ¬ Outlived s.db ⟨⟨k, s.db.next⟩, (s.proc p).proofs⟩ := by
            rintro hq ⟨e, he, hk, h | ⟨q, hq1, h⟩⟩
            · exact new ((W.dead e he).2 _ h).1
            · exact hq q hq1 (ties_of_mem (W.dead e he).1 ((W.dead e he).2 _ h).2 hk) e he hk h
          by_cases h1 : a.lock.isSome = true ∧ (∀ b ∈ a.reads, P.ties b k = true → b ∈ a.sure)
              ∧ (k ∈ P.closes → a.active = true) ∧ (r.disables = true → k ∉ r.ends)
          · refine ⟨alive fun q hq ht e he _ => F.sure q hq (h1.2.1 _ (F.reads q hq) ht) e he, h1.2.2.2, Or.inl ⟨?_, fun h => F.active (h1.2.2.1 h)⟩⟩
            intro h; have h : a.lock = none := h; simp [h] at h1
          · have h2 : (∃ h ∈ a.held, P.parent k h.1 = true ∧ ∀ b ∈ a.reads, P.ties b k = true → (h.1, b) ∈ a.held)
                ∧ (r.disables = true → k ∉ r.ends) :=
              Classical.byContradiction fun h2 => hg ⟨hgw, h1, h2⟩
            obtain ⟨⟨h, hh, hp, hl⟩, hd⟩ := h2
            exact ⟨alive fun q hq ht e he hk => F.looked _ (hl _ (F.reads q hq) ht) q hq rfl k hp e he hk, hd, Or.inr ⟨h, hh, hp⟩⟩
        · exact F'.insOk w hw hgw
      · intro w hw
        rcases List.mem_cons.1 hw with rfl | hw
        · simp
        · exact List.mem_cons_of_mem _ (F.made w hw)
  | delete k others =>
    simp only [act, Known.next] at ht hb
    split at hb <;> simp only [Option.some.injEq, reduceCtorEq] at hb
    generalize hrows : ((s.view p).filter fun r => decide
      (r.key.kind = k ∧ ¬(others = true ∧ r.key ∈ (s.proc p).proofs) ∧ (saw.all fun l => decide (r.key ∈ l)) = true)).map (·.key)
      = rows at ht
    split at ht <;> simp only [Option.some.injEq, reduceCtorEq] at ht
    rename_i hfree
    subst ht hb
    have hr := alone_of_free (cs := rows) (p := p) (x := true) W.rowAlone hfree
    refine ⟨W.update (p := p) ⟨rfl, rfl, rfl, rfl, rfl⟩ (Nat.le_refl _) W.alone hr (fun _ h => set_other _ _ h)
        (fun _ h => Or.inl (by simpa using h)),
      ?_, by simp, fun _ h => set_other _ _ h, fun _ h => h, fun _ h => List.mem_append.2 (Or.inr h), Nat.le_refl _,
      ⟨rfl, rfl, rfl, rfl, rfl⟩⟩
    have F' := F.frame (d' := { s.db with rowLocks := rows.map (fun q => (p, q, true)) ++ s.db.rowLocks })
      (fun _ h => h) (fun _ h => List.mem_append.2 (Or.inr h)) (Nat.le_refl _) rfl rfl rfl rfl
    simp only [set_same, set_db]
    refine { F' with calm := ?_, alone := ?_, deleted := ?_, gone := ?_, first := ?_, saw := fun l h => noSaw l h }
    · intro h; have h : a.lock = none := h; have := F.calm h; simp [h, this]
    · intro h
      split at h
      · rename_i hx; exact hx.1
      · exact F.alone h
    · intro w hw hk hgk
      by_cases hd : w.key ∈ (s.proc p).del
      · exact Or.inl (List.mem_append.2 (Or.inr hd))
      · have hv : w ∈ s.view p := mem_view.2 ⟨Or.inl hw, hd⟩
        have old : w.key.kind ∈ a.deleted → _ := fun h => (F.deleted w hw h hgk).resolve_left hd
        by_cases hx : w.key.kind = k
        · by_cases ho : others = true ∧ w.key ∈ (s.proc p).proofs
          · split at hk
            · rename_i hy; exact Or.inr ⟨ho.2, hx ▸ hy.2.1 ho.1⟩
            · exact Or.inr (old hk)
          · split at hk
            · -- It was there when the statement began, because nobody can have stored it since.
              rename_i hy
              refine Or.inl (List.mem_append.2 (Or.inl ?_))
              rw [← hrows]
              refine List.mem_map.2 ⟨w, List.mem_filter.2 ⟨hv, decide_eq_true ⟨hx, ho, ?_⟩⟩, rfl⟩
              cases hl : saw with
              | none => rfl
              | some l => simpa using (hsaw l hl hy.1 w hw hgk (hx ▸ hy.2.2)).resolve_right hd
            · exact Or.inr (old hk)
        · split at hk
          · rcases List.mem_cons.1 hk with h | h
            · exact absurd h hx
            · exact Or.inr (old h)
          · exact Or.inr (old hk)
    · intro q hq
      rcases List.mem_append.1 hq with hq | hq
      · exact List.mem_append.2 (Or.inl (List.mem_map.2 ⟨q, hq, rfl⟩))
      · exact List.mem_append.2 (Or.inr (F.gone q hq))
    · intro x hx u hu h1 h2
      split at hx
      · rename_i hy
        have h : a.ready P r x := by
          rcases List.mem_cons.1 hx with h | h
          · exact h ▸ hy.2.2
          · exact F.first x h
        rw [if_pos hy]
        exact ⟨List.mem_cons_of_mem _ (h u hu h1 h2).1, (h u hu h1 h2).2⟩
      · rename_i hy
        rw [if_neg hy]
        exact F.first x hx u hu h1 h2
  | checkUser =>
    simp only [act, Known.next] at ht hb
    split at ht <;> simp at ht
    split at hb <;> simp at hb
    subst ht hb
    rename_i hc _
    simp at hc
    refine acted_of_id W { F with calm := ?_, active := fun _ => hc.1 }
    · intro h; have h : a.lock = none := h; have := F.calm h; simp [h, this]
  | disableUser =>
    simp only [act, Known.next] at ht hb
    simp at ht
    split at hb <;> simp at hb
    subst ht hb
    rename_i hc
    simp at hc
    refine acted_of_set W _ (fun _ h => h) rfl
      { F with calm := ?_, active := by simp, disabled := rfl, offLock := fun _ => hc.2 }
    · intro h; simp [hc.2] at h

/-- While a request is alone and has ended everything that can stand in for the user row, nobody else
    can have a new row of that kind to commit. -/
theorem no_new {P : Policy} {rp rq : Request} {s : State} {p q a aq} (W : World P s) (hq : q ≠ p)
    (F : Fits P rp s.db p (s.proc p) a) (G : Fits P rq s.db q (s.proc q) aq) (hl : aq.lock = some true)
    {w : Row} (hw : w ∈ (s.proc p).ins) (hg : P.guards w.key.kind = true) (hr : aq.ready P rq w.key.kind) : False := by
  rcases (F.insOk w hw hg).2.2 with ⟨h, _⟩ | ⟨h, hh, hp⟩
  · cases hl' : a.lock with
    | none => exact h hl'
    | some m => exact hq (W.alone q p m (G.held true hl) (F.held m hl')).symm
  · obtain ⟨c, m, h1, h2, h3⟩ := F.row h hh
    obtain ⟨v, hv, rfl⟩ := List.mem_map.1 h3
    have hd := hr _ (Policy.parent_under hp) rfl hp
    rcases G.deleted v hv (h1 ▸ hd.1) (h1 ▸ Policy.parent_guards hp hg) with h4 | h4
    · exact hq (W.rowAlone q p _ m (G.gone _ h4) h2).symm
    · exact hd.2 (h1 ▸ h4.2)

/-- A request goes on after its writes became visible. `b` knows nothing that needs a lock. -/
theorem publish_ok {P} {reqs : Pid → Request} {s : State} {p a b} (W : World P s)
    (F : Fits P (reqs p) s.db p (s.proc p) a)
    (hb : b.tx = false ∧ b.lock = none ∧ b.sure = [] ∧ b.deleted = [] ∧ b.active = false ∧ b.disabled = false ∧ b.held = [])
    (hr : b.reads = a.reads) :
    World P (publish s p) ∧ Fits P (reqs p) (publish s p).db p ((publish s p).proc p) b
      ∧ Idle ((publish s p).proc p)
      ∧ ∀ q, q ≠ p → (publish s p).proc q = s.proc q
        ∧ ∀ aq, Fits P (reqs q) s.db q (s.proc q) aq → Fits P (reqs q) (publish s p).db q (s.proc q) aq := by
  have live : ∀ w, w ∈ (publish s p).db.live → (w ∈ s.db.live ∨ w ∈ (s.proc p).ins) ∧ w.key ∉ (s.proc p).del :=
    fun w hw => mem_view.1 hw
  have seen : ∀ k, k ∈ (publish s p).db.seen → k ∈ s.db.seen ∨ ∃ w ∈ (s.proc p).ins, w.key = k := by
    intro k hk
    rcases List.mem_append.1 hk with h | h
    · exact Or.inl h
    · obtain ⟨w, h1, h2⟩ := List.mem_map.1 h; exact Or.inr ⟨w, h1, h2⟩
  have holders : ∀ h, h ∈ (publish s p).db.holders → h ∈ s.db.holders ∧ h.1 ≠ p := by
    intro h hh; simpa [publish] using hh
  have rowLocks : ∀ h, h ∈ (publish s p).db.rowLocks → h ∈ s.db.rowLocks := by
    intro h hh; exact (List.mem_filter.1 hh).1
  have offs : (publish s p).db.off = true → s.db.off = true ∨ (s.proc p).off = true := by
    intro h; simpa [publish] using h
  have other : ∀ q, q ≠ p → (publish s p).proc q = s.proc q := by intro q h; simp [publish, h]
  have self : (publish s p).proc p = { todo := (s.proc p).todo, proofs := (s.proc p).proofs } := by simp [publish]
  -- If this request switched the account off, it held the lock alone.
  have solo : (s.proc p).off = true → ∀ q m, (q, m) ∈ s.db.holders → q = p :=
    fun h q m hq => W.alone p q m (F.held true (F.offLock h)) hq
  refine ⟨⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, W.parents⟩, ?_, ?_, ?_⟩
  · intro x q m h1 h2; exact W.alone x q m (holders _ h1).1 (holders _ h2).1
  · intro k hk
    rcases seen k hk with h | ⟨w, h, rfl⟩
    · exact W.old k h
    · exact (F.fresh w h).1
  · intro w hw
    rcases (live w hw).1 with h | h
    · exact List.mem_append.2 (Or.inl (W.known w h))
    · exact List.mem_append.2 (Or.inr (List.mem_map.2 ⟨w, h, rfl⟩))
  · intro e he
    exact ⟨(W.dead e he).1, fun k hk => ⟨List.mem_append.2 (Or.inl ((W.dead e he).2 k hk).1), ((W.dead e he).2 k hk).2⟩⟩
  · intro w hw ho
    rcases (live w hw).1 with h | h
    · exact W.clean w h ho
    · obtain ⟨e, he, hk, _⟩ := id ho
      exact (F.insOk w h (guards_of_mem (W.dead e he).1 hk)).1 ho
  · intro k hk
    have h := W.shut k hk
    exact ⟨h.1, h.2.1, by simp [publish, h.2.2]⟩
  · intro w hw hc
    rcases (live w hw).1 with h | h
    · exact W.open_ w h hc
    · have h1 := W.shut _ hc
      rcases (F.insOk w h h1.1).2.2 with h2 | ⟨x, hx, hp⟩
      · have h2 := h2.2 h1.2.1
        simp [h1.2.2] at h2
      · -- The row it holds is still there, so its kind has not been closed.
        obtain ⟨c, _, h3, _, h4⟩ := F.row x hx
        obtain ⟨v, hv, rfl⟩ := List.mem_map.1 h4
        exact W.open_ v hv (h3 ▸ W.parents _ hc _ hp)
  · intro x q hxq r hr w hw
    by_cases hx : x = p
    · subst hx; simp [self] at hr
    · by_cases hq : q = p
      · subst hq; simp [self] at hw
      · rw [other x hx] at hr; rw [other q hq] at hw; exact W.apart x q hxq r hr w hw
  · intro x q c m h1 h2; exact W.rowAlone x q c m (rowLocks _ h1) (rowLocks _ h2)
  · obtain ⟨b1, b2, b3, b4, b5, b6, b7⟩ := hb
    constructor <;> simp [self, b1, b2, b3, b4, b5, b6, b7]
    · intro k hk; rw [hr]; exact F.reads k hk
    · intro k hk; rw [hr] at hk; exact F.found k hk
  · intro _; simp [self]
  · intro q hq
    refine ⟨other q hq, fun aq G => ?_⟩
    have away : (s.proc p).off = true → aq.lock = none := by
      intro h
      cases hl : aq.lock with
      | none => rfl
      | some m => exact absurd (solo h q m (G.held m hl)) hq
    have calmOff : aq.lock ≠ none → s.db.off = false → (publish s p).db.off = false := by
      intro hl ho
      cases h : (publish s p).db.off with
      | false => rfl
      | true => rcases offs h with h | h
                · simp [ho] at h
                · exact absurd (away h) hl
    refine { G with
      held := ?_, fresh := ?_, insOk := ?_, deleted := ?_, active := ?_, row := ?_, gone := ?_, saw := ?_ }
    · intro x hx
      simp only [publish, List.mem_filter, decide_eq_true_eq]
      exact ⟨G.held x hx, hq⟩
    · intro w hw
      refine ⟨(G.fresh w hw).1, fun h => ?_⟩
      rcases seen _ h with h | ⟨v, hv, he⟩
      · exact (G.fresh w hw).2 h
      · exact W.apart p q (Ne.symm hq) v hv w hw he
    · intro w hw hg
      have h := G.insOk w hw hg
      exact ⟨h.1, h.2.1, h.2.2.imp (fun h => ⟨h.1, fun hc => calmOff h.1 (h.2 hc)⟩) id⟩
    · intro w hw hk hg
      rcases (live w hw).1 with h | h
      · exact G.deleted w h hk hg
      · exact (no_new W hq F G (G.alone (by intro h0; simp [h0] at hk)) h hg (G.first _ hk)).elim
    · intro h
      exact calmOff (by intro h0; simp [(G.calm h0).2.2.1] at h) (G.active h)
    · intro h hh
      obtain ⟨c, m, h1, h2, h3⟩ := G.row h hh
      obtain ⟨v, hv, rfl⟩ := List.mem_map.1 h3
      refine ⟨_, m, h1, List.mem_filter.2 ⟨h2, by simpa using hq⟩, List.mem_map.2 ⟨v, ?_, rfl⟩⟩
      -- Whoever deletes that row has to wait for `q`.
      exact mem_view.2 ⟨Or.inl hv, fun hd => hq (W.rowAlone p q _ m (F.gone _ hd) h2)⟩
    · intro c hc; exact List.mem_filter.2 ⟨G.gone c hc, by simpa using hq⟩
    · intro l hl hx w hw hg hr
      rcases (live w hw).1 with h | h
      · exact G.saw l hl hx w h hg hr
      · exact (no_new W hq F G hx h hg hr).elim

/-- Everything a revocation has to end is gone, it was alone, and nobody holds a row that could stand
    in for the user row. -/
theorem conclude_ok {P} {reqs : Pid → Request} {s : State} {p b} {old : List Key} (W : World P s)
    (hP : (reqs p).ends ∈ P.ends) (hC : (reqs p).disables = true → (reqs p).keeps = [] ∧ ∀ k ∈ (reqs p).ends, k ∈ P.closes)
    (F : Fits P (reqs p) s.db p (s.proc p) b) (hb : b.held = [])
    (hold : ∀ k ∈ old, k ∈ s.db.seen)
    (none_left : ∀ w ∈ s.db.live, w.key.kind ∈ (reqs p).ends → w.key ∉ old ∨ kept (reqs p) (s.proc p).proofs w.key)
    (none_off : (reqs p).disables = true → s.db.off = true ∧ ∀ w ∈ s.db.live, w.key.kind ∉ (reqs p).ends)
    (free : ∀ h, h ∉ s.db.holders) :
    World P (conclude (reqs p) old s p) ∧ Fits P (reqs p) (conclude (reqs p) old s p).db p (s.proc p) b
      ∧ ∀ q aq, Fits P (reqs q) s.db q (s.proc q) aq →
        (∀ h ∈ aq.held, ∀ k ∈ (reqs p).ends, ¬ P.parent k h.1 = true) →
        Fits P (reqs q) (conclude (reqs p) old s p).db q (s.proc q) aq := by
  unfold conclude
  split
  · exact ⟨W, F, fun _ _ G _ => G⟩
  · have back : ∀ w : Row, w ∈ s.db.live.map (fun w =>
        if w.key ∉ old ∨ kept (reqs p) (s.proc p).proofs w.key then
          { w with basis := w.basis.filter fun b =>
              b ∉ (old.filter fun k => k.kind ∈ (reqs p).ends ∧ ¬ kept (reqs p) (s.proc p).proofs k)
                ∨ ∃ e ∈ s.db.ended, w.key.kind ∈ e.kinds ∧ b ∈ e.dead }
        else w) → ∃ v ∈ s.db.live, w.key = v.key ∧ (∀ b ∈ w.basis, b ∈ v.basis)
          ∧ (w.key.kind ∈ (reqs p).ends → ∀ b ∈ w.basis, b ∉ old.filter fun k => k.kind ∈ (reqs p).ends ∧ ¬ kept (reqs p) (s.proc p).proofs k) := by
      intro w hw
      obtain ⟨v, hv, rfl⟩ := List.mem_map.1 hw
      refine ⟨v, hv, ?_⟩
      split
      · refine ⟨rfl, fun b hb => (List.mem_filter.1 hb).1, fun _ b hb => ?_⟩
        have hb := List.mem_filter.1 hb
        rcases of_decide_eq_true hb.2 with h | ⟨e, he, hk, h⟩
        · exact h
        · exact absurd ⟨e, he, hk, Or.inr ⟨b, hb.1, h⟩⟩ (W.clean v hv)
      · rename_i hn
        exact ⟨rfl, fun _ h => h, fun hk => absurd (none_left v hv hk) hn⟩
    have refit : ∀ d : Db, d.next = s.db.next → d.seen = s.db.seen → d.rowLocks = s.db.rowLocks →
        (∀ c ∈ s.db.live.map (·.key), c ∈ d.live.map (·.key)) →
        (∀ e ∈ d.ended, e.kinds = (reqs p).ends ∨ e ∈ s.db.ended) →
        ∀ q aq, Fits P (reqs q) s.db q (s.proc q) aq → (∀ h ∈ aq.held, ∀ k ∈ (reqs p).ends, ¬ P.parent k h.1 = true) →
        Fits P (reqs q) d q (s.proc q) aq := by
      intro d hn hs hr hlive hends q aq G H
      have hl : aq.lock = none := by
        cases hl : aq.lock with
        | none => rfl
        | some m => exact absurd (G.held m hl) (free _)
      have hc := G.calm hl
      refine { G with
        held := ?_, fresh := ?_, insOk := ?_, sure := ?_, deleted := ?_, active := ?_, row := ?_, looked := ?_, gone := ?_
        saw := fun _ _ h => by simp [hl] at h }
      · intro x hx; simp [hl] at hx
      · rw [hn, hs]; exact G.fresh
      · intro w hw hg
        have h := G.insOk w hw hg
        rcases h.2.2 with h1 | ⟨x, hx, hp⟩
        · exact absurd hl h1.1
        · refine ⟨?_, h.2.1, Or.inr ⟨x, hx, hp⟩⟩
          rintro ⟨e, he, hk, h2⟩
          rcases hends e he with h3 | h3
          · exact H x hx _ (h3 ▸ hk) hp
          · exact h.1 ⟨e, h3, hk, h2⟩
      · intro k _ hk; simp [hc.1] at hk
      · intro w _ hk; simp [hc.2.1] at hk
      · intro h; simp [hc.2.2.1] at h
      · intro h hh
        obtain ⟨c, m, h1, h2, h3⟩ := G.row h hh
        exact ⟨c, m, h1, hr ▸ h2, hlive c h3⟩
      · intro h hh k hk hkk x hp e he hx
        rcases hends e he with h3 | h3
        · exact (H h hh x (h3 ▸ hx) hp).elim
        · exact G.looked h hh k hk hkk x hp e h3 hx
      · rw [hr]; exact G.gone
    have keys : ∀ f : Row → Row, (∀ w, (f w).key = w.key) → ∀ c ∈ s.db.live.map (·.key), c ∈ (s.db.live.map f).map (·.key) := by
      intro f hf c hc
      obtain ⟨w, hw, rfl⟩ := List.mem_map.1 hc
      exact List.mem_map.2 ⟨f w, List.mem_map.2 ⟨w, hw, rfl⟩, hf w⟩
    refine ⟨⟨W.alone, W.old, ?_, ?_, ?_, ?_, ?_, W.apart, W.rowAlone, ?_⟩, ?_, fun q aq G H => ?_⟩
    · intro w hw
      obtain ⟨v, hv, h1, _⟩ := back w hw
      rw [h1]; exact W.known v hv
    · intro e he
      rcases List.mem_cons.1 he with rfl | he
      · refine ⟨hP, fun k hk => ?_⟩
        have h := List.mem_filter.1 hk
        simp only [decide_eq_true_eq] at h
        exact ⟨hold k h.1, h.2.1⟩
      · exact W.dead e he
    · rintro w hw ⟨e, he, hk, h⟩
      obtain ⟨v, hv, h1, h2, h3⟩ := back w hw
      rcases List.mem_cons.1 he with rfl | he
      · rcases h with h | ⟨b, hb, h⟩
        · have h := List.mem_filter.1 h
          simp only [decide_eq_true_eq] at h
          rw [h1] at h
          rcases none_left v hv h.2.1 with h4 | h4
          · exact h4 h.1
          · exact h.2.2 h4
        · exact h3 hk b hb h
      · refine W.clean v hv ⟨e, he, h1 ▸ hk, ?_⟩
        rcases h with h | ⟨b, hb, h⟩
        · exact Or.inl (h1 ▸ h)
        · exact Or.inr ⟨b, h2 b hb, h⟩
    · intro k hk
      simp only at hk
      split at hk
      · rename_i hd
        rcases List.mem_append.1 hk with h | h
        · exact ⟨guards_of_mem hP h, (hC hd).2 k h, (none_off hd).1⟩
        · exact W.shut k h
      · exact W.shut k hk
    · intro w hw hk
      obtain ⟨v, hv, h1, _⟩ := back w hw
      rw [h1] at hk
      simp only at hk
      split at hk
      · rename_i hd
        rcases List.mem_append.1 hk with h | h
        · exact (none_off hd).2 v hv h
        · exact W.open_ v hv h
      · exact W.open_ v hv hk
    · intro k hk g hg
      simp only at hk ⊢
      split at hk
      · rename_i hd
        rw [if_pos hd]
        rcases List.mem_append.1 hk with h | h
        · exact List.mem_append.2 (Or.inl (Policy.parent_ends hg hP h))
        · exact List.mem_append.2 (Or.inr (W.parents k h g hg))
      · rename_i hd
        rw [if_neg hd]
        exact W.parents k hk g hg
    · refine refit _ (by rfl) (by rfl) (by rfl) ?_ ?_ p b F (by simp [hb])
      · exact keys _ (by intro w; split <;> rfl)
      · intro e he; exact (List.mem_cons.1 he).imp (fun h => by rw [h]) id
    · refine refit _ (by rfl) (by rfl) (by rfl) ?_ ?_ q aq G H
      · exact keys _ (by intro w; split <;> rfl)
      · intro e he; exact (List.mem_cons.1 he).imp (fun h => by rw [h]) id

/-- What holds between any two statements. -/
structure Inv (P : Policy) (reqs : Pid → Request) (s : State) : Prop where
  world : World P s
  each : ∀ p, ∃ a, follows P (reqs p) a (s.proc p).todo = true
    ∧ Fits P (reqs p) s.db p (s.proc p) a ∧ Idle (s.proc p)

theorem not_done {P r a b op} (hop : op ≠ .commit) (h : Known.next P r a op = some b) : b.done = false := by
  have hd : a.done = false := by
    cases hd : a.done with
    | false => rfl
    | true => cases op <;> simp [Known.next, hd] at h
  cases op with
  | commit => exact absurd rfl hop
  | _ =>
    simp only [Known.next] at h
    repeat (split at h)
    all_goals first
      | (simp only [Option.some.injEq] at h; subst h; first | exact hd | (split <;> exact hd))
      | (simp at h; done)
      | (simp at h; rw [← h.2]; exact hd)

theorem step_ok {P} {reqs : Pid → Request} (ok : ∀ p, (reqs p).ok P = true) {s t : State} {m : Move}
    (I : Inv P reqs s) (h : step reqs s m = some t) : Inv P reqs t := by
  obtain ⟨W, E⟩ := I
  cases m with
  | look p =>
    simp only [step, Option.some.injEq] at h
    subst h
    refine ⟨W.update (p := p) ⟨rfl, rfl, rfl, rfl, rfl⟩ (Nat.le_refl _) W.alone W.rowAlone (fun _ h => set_other s _ h)
      (fun w hw => Or.inl (by simpa using hw)), fun q => ?_⟩
    by_cases hq : q = p
    · subst hq
      obtain ⟨a, h1, F, h3⟩ := E q
      refine ⟨a, by simpa using h1, ?_, by simpa [Idle] using h3⟩
      simp only [set_same, set_db]
      refine { F with saw := ?_ }
      intro l hl _ w hw _ _
      simp only [Option.some.injEq] at hl
      subst hl
      by_cases hd : w.key ∈ (s.proc q).del
      · exact Or.inr hd
      · exact Or.inl (List.mem_map.2 ⟨w, mem_view.2 ⟨Or.inl hw, hd⟩, rfl⟩)
    · rw [set_other s _ hq]; exact E q
  | stop p =>
    simp only [step, Option.some.injEq] at h
    subst h
    have sub : ∀ h ∈ s.db.holders.filter (·.1 ≠ p), h ∈ s.db.holders := fun _ h => (List.mem_filter.1 h).1
    have sub' : ∀ h ∈ s.db.rowLocks.filter (·.1 ≠ p), h ∈ s.db.rowLocks := fun _ h => (List.mem_filter.1 h).1
    refine ⟨⟨fun a q m h1 h2 => W.alone a q m (sub _ h1) (sub _ h2), W.old, W.known, W.dead, W.clean, W.shut, W.open_, ?_,
        fun a q c m h1 h2 => W.rowAlone a q c m (sub' _ h1) (sub' _ h2), W.parents⟩,
      fun q => ?_⟩
    · intro x q hxq r hr w hw
      simp only at hr hw
      split at hr
      · simp at hr
      · split at hw
        · simp at hw
        · exact W.apart x q hxq r hr w hw
    · by_cases hq : q = p
      · subst hq
        refine ⟨{ done := true }, by simp [follows], ?_, ?_⟩
        · constructor <;> simp
        · intro _; simp
      · obtain ⟨a, h1, F, h3⟩ := E q
        simp only [hq, ite_false]
        refine ⟨a, h1, { F with held := ?_, row := ?_, gone := ?_ }, h3⟩
        · intro x hx
          simp only [List.mem_filter, decide_eq_true_eq]
          exact ⟨F.held x hx, hq⟩
        · intro h hh
          obtain ⟨c, m, h1, h2, h3⟩ := F.row h hh
          exact ⟨c, m, h1, List.mem_filter.2 ⟨h2, by simpa using hq⟩, h3⟩
        · intro c hc; exact List.mem_filter.2 ⟨F.gone c hc, by simpa using hq⟩
  | run p c =>
    obtain ⟨a, hf, F, hi⟩ := E p
    have hok := ok p
    simp only [Request.ok, decide_eq_true_eq] at hok
    obtain ⟨hP, hC, -⟩ := hok
    simp only [step] at h
    split at h
    · simp at h
    · rename_i op rest htodo
      rw [htodo] at hf
      simp only [follows] at hf
      split at hf
      · simp at hf
      rename_i b hb
      split at h
      · simp at h
      rename_i u hu
      simp only [Option.some.injEq] at h
      -- Taking the statement off the list changes nothing that matters.
      have W0 : World P (s.set p { s.proc p with todo := rest, saw := none }) :=
        W.update (p := p) ⟨rfl, rfl, rfl, rfl, rfl⟩ (Nat.le_refl _) W.alone W.rowAlone (fun _ h => set_other s _ h)
          (fun w hw => Or.inl (by simpa using hw))
      have F0 : Fits P (reqs p) (s.set p { s.proc p with todo := rest, saw := none }).db p
          ((s.set p { s.proc p with todo := rest, saw := none }).proc p) a := by
        simp only [set_same, set_db]
        exact { F with saw := fun _ h => by simp at h }
      have O0 : ∀ q, q ≠ p → ∃ aq, follows P (reqs q) aq ((s.set p { s.proc p with todo := rest, saw := none }).proc q).todo = true
          ∧ Fits P (reqs q) (s.set p { s.proc p with todo := rest, saw := none }).db q
            ((s.set p { s.proc p with todo := rest, saw := none }).proc q) aq
          ∧ Idle ((s.set p { s.proc p with todo := rest, saw := none }).proc q) := by
        intro q hq; rw [set_other s _ hq]; exact E q
      have todo0 : ((s.set p { s.proc p with todo := rest, saw := none }).proc p).todo = rest := by simp
      have saw0 : ((s.set p { s.proc p with todo := rest, saw := none }).proc p).saw = none := by simp
      have hsaw : ∀ l, (s.proc p).saw = some l → a.lock = some true →
          ∀ w ∈ (s.set p { s.proc p with todo := rest, saw := none }).db.live, P.guards w.key.kind = true →
          a.ready P (reqs p) w.key.kind →
          w.key ∈ l ∨ w.key ∈ ((s.set p { s.proc p with todo := rest, saw := none }).proc p).del := by
        simpa using F.saw
      have seen0 : (s.set p { s.proc p with todo := rest, saw := none }).db.seen = s.db.seen := rfl
      generalize s.set p { s.proc p with todo := rest, saw := none } = s0 at *
      by_cases hop : op = .commit
      · subst hop
        simp only [act] at hu
        split at hu <;> simp at hu
        subst hu
        simp only [Known.next] at hb
        split at hb <;> simp at hb
        obtain ⟨hr, hb⟩ := hb
        simp only [true_or, ite_true] at h
        obtain ⟨W1, F1, I1, O1⟩ := publish_ok (b := b) W0 F0 (by subst hb; simp) (by subst hb; rfl)
        have todo1 : ((publish s0 p).proc p).todo = rest := by simpa [publish] using todo0
        have others : ∀ q, q ≠ p → ∃ aq, follows P (reqs q) aq ((publish s0 p).proc q).todo = true
            ∧ Fits P (reqs q) (publish s0 p).db q ((publish s0 p).proc q) aq ∧ Idle ((publish s0 p).proc q) := by
          intro q hq
          obtain ⟨aq, h1, G, h3⟩ := O0 q hq
          rw [(O1 q hq).1]; exact ⟨aq, h1, (O1 q hq).2 aq G, h3⟩
        split at h
        · rename_i hrest
          by_cases he : (reqs p).ends = []
          · simp only [conclude, he, ite_true] at h
            subst h
            refine ⟨W1, fun q => ?_⟩
            by_cases hq : q = p
            · subst hq; exact ⟨b, by rw [todo1]; exact hf, F1, I1⟩
            · exact others q hq
          · obtain ⟨hl, hd, hx⟩ := hr he
            have hP := hP.resolve_left he
            have view : ∀ w ∈ (publish s0 p).db.live, w.key.kind ∈ (reqs p).ends →
                w ∈ (s0.proc p).ins ∨ kept (reqs p) (s0.proc p).proofs w.key := by
              intro w hw hk
              have hv := mem_view.1 (show w ∈ s0.view p from hw)
              rcases hv.1 with h | h
              · exact Or.inr ((F0.deleted w h (hd _ hk) (guards_of_mem hP hk)).resolve_left hv.2)
              · exact Or.inl h
            have proofs1 : ((publish s0 p).proc p).proofs = (s0.proc p).proofs := by simp [publish]
            have C := conclude_ok (reqs := reqs) (p := p) (b := b) (old := s.db.seen) W1 hP hC F1 (by subst hb; rfl)
              (by intro k hk; exact List.mem_append.2 (Or.inl (seen0 ▸ hk)))
              (by
                intro w hw hk
                rcases view w hw hk with h | h
                · exact Or.inl (seen0 ▸ (F0.fresh w h).2)
                · rw [proofs1]; exact Or.inr h)
              (by
                intro hdis
                have hoff := F0.disabled ▸ hx hdis
                refine ⟨by simp [publish, hoff], fun w hw hk => ?_⟩
                rcases view w hw hk with h | h
                · exact (F0.insOk w h (guards_of_mem hP hk)).2.1 hdis hk
                · have := h.2; simp [(hC hdis).1] at this)
              (by
                intro h hh
                simp only [publish, List.mem_filter, decide_eq_true_eq] at hh
                exact hh.2 (W0.alone p h.1 h.2 (F0.held true hl) hh.1))
            have same : (conclude (reqs p) s.db.seen (publish s0 p) p).proc = (publish s0 p).proc := by
              simp [conclude, he]
            subst h
            refine ⟨C.1, fun q => ?_⟩
            rw [same]
            by_cases hq : q = p
            · subst hq; exact ⟨b, by rw [todo1]; exact hf, C.2.1, I1⟩
            · obtain ⟨aq, h1, G, h3⟩ := O0 q hq
              have G1 := (O1 q hq).2 aq G
              rw [← (O1 q hq).1] at G1
              have G2 := C.2.2 q aq G1 (by
                -- This request has deleted every row that `q` could hold instead of the user row.
                intro x hx k hk hp
                obtain ⟨c, m, h4, h5, h6⟩ := G.row x hx
                obtain ⟨v, hv, rfl⟩ := List.mem_map.1 h6
                have hr := F0.first k (hd k hk) _ (Policy.parent_under hp) rfl hp
                rcases F0.deleted v hv (h4 ▸ hr.1) (h4 ▸ Policy.parent_guards hp (guards_of_mem hP hk)) with h7 | h7
                · exact hq (W0.rowAlone p q _ m (F0.gone _ h7) h5)
                · exact hr.2 (h4 ▸ h7.2))
              refine ⟨aq, ?_, G2, ?_⟩
              · rw [(O1 q hq).1]; exact h1
              · rw [(O1 q hq).1]; exact h3
        · subst h
          refine ⟨W1, fun q => ?_⟩
          by_cases hq : q = p
          · subst hq; exact ⟨b, by rw [todo1]; exact hf, F1, I1⟩
          · exact others q hq
      · have A := act_ok W0 F0 saw0 hsaw (fun q hq w hw => by
          obtain ⟨_, _, G, _⟩ := O0 q hq; exact (G.fresh w hw).1) hb hop hu
        have O2 : ∀ q, q ≠ p → ∃ aq, follows P (reqs q) aq (u.proc q).todo = true
            ∧ Fits P (reqs q) u.db q (u.proc q) aq ∧ Idle (u.proc q) := by
          intro q hq
          obtain ⟨aq, h1, G, h3⟩ := O0 q hq
          rw [A.others q hq]
          exact ⟨aq, h1, G.frame A.holders A.rowLocks A.next A.same.1 A.same.2.1 A.same.2.2.1 A.same.2.2.2.1, h3⟩
        have todo2 : (u.proc p).todo = rest := A.todo.trans todo0
        -- Only a commit can be the last step of a revocation.
        have plain : ∀ v, (if rest = [] then conclude (reqs p) s.db.seen v p else v) = v := by
          intro v
          split
          · rename_i hrest
            subst hrest
            simp only [follows, not_done hop hb, decide_eq_true_eq] at hf
            simp [conclude, show (reqs p).ends = [] by simpa using hf]
          · rfl
        rw [plain] at h
        simp only [hop, false_or] at h
        split at h
        · rename_i htx
          have hbtx : b.tx = false := A.fits.tx.trans htx
          have hbl : b.lock = none := by
            cases hl : b.lock with
            | none => rfl
            | some m => have := A.fits.lockTx (by simp [hl]); simp [hbtx] at this
          have hbh : b.held = [] := by
            cases hl : b.held with
            | nil => rfl
            | cons x xs => have := A.fits.heldTx (by simp [hl]); simp [hbtx] at this
          have hc := A.fits.calm hbl
          obtain ⟨W1, F1, I1, O1⟩ := publish_ok (b := b) A.world A.fits ⟨hbtx, hbl, hc.1, hc.2.1, hc.2.2.1, hc.2.2.2, hbh⟩ rfl
          subst h
          refine ⟨W1, fun q => ?_⟩
          by_cases hq : q = p
          · subst hq; exact ⟨b, by simpa [publish, todo2] using hf, F1, I1⟩
          · obtain ⟨aq, h1, G, h3⟩ := O2 q hq
            rw [(O1 q hq).1]; exact ⟨aq, h1, (O1 q hq).2 aq G, h3⟩
        · rename_i htx
          subst h
          refine ⟨A.world, fun q => ?_⟩
          by_cases hq : q = p
          · subst hq; exact ⟨b, by rw [todo2]; exact hf, A.fits, fun h => absurd h htx⟩
          · exact O2 q hq

theorem run_ok {P} {reqs : Pid → Request} (ok : ∀ p, (reqs p).ok P = true) :
    ∀ (moves : List Move) {s t : State}, Inv P reqs s → run reqs s moves = some t → Inv P reqs t
  | [], s, t, I, h => by simp only [run, Option.some.injEq] at h; exact h ▸ I
  | m :: ms, s, t, I, h => by
    simp only [run] at h
    split at h
    · simp at h
    · rename_i u hu; exact run_ok ok ms (step_ok ok I hu) h

theorem start_ok {P} {reqs : Pid → Request} (ok : ∀ p, (reqs p).ok P = true) {rows next off}
    (fresh : ∀ r ∈ rows, r.key.id < next) : Inv P reqs (start reqs rows next off) := by
  refine ⟨⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, by simp [start], by simp [start]⟩, fun p => ⟨{}, ?_, ?_, ?_⟩⟩
  · simp [start]
  · simpa [start] using fresh
  · intro r hr; exact List.mem_map.2 ⟨r, hr, rfl⟩
  · simp [start]
  · simp [start, Outlived]
  · simp [start]
  · simp [start]
  · simp [start]
  · have := ok p
    simp only [Request.ok, decide_eq_true_eq] at this
    exact this.2.2
  · constructor <;> simp [start]
  · intro _; simp [start]

/-- If every request follows the rule, then after any number of requests, in any order, with any
    of them stopping anywhere: nothing outlives a revocation, and nothing is open while the
    account is off. -/
theorem safe (P : Policy) (reqs : Pid → Request) (ok : ∀ p, (reqs p).ok P = true)
    (rows : List Row) (next : Nat) (off : Bool) (fresh : ∀ r ∈ rows, r.key.id < next)
    (moves : List Move) (t : State) (h : run reqs (start reqs rows next off) moves = some t) : Safe t.db :=
  have I := (run_ok ok moves (start_ok ok fresh) h).world
  ⟨I.clean, I.open_⟩

/-! ## One-time things work once

This needs no rule beyond the `use` step itself: one statement that both finds the row unspent
and spends it. -/

structure Once (s : State) : Prop where
  nodup : s.db.spent.Nodup
  gone : ∀ k ∈ s.db.spent, k.id < s.db.next ∧ (∀ w ∈ s.db.live, w.key ≠ k) ∧ ∀ q, ∀ w ∈ (s.proc q).ins, w.key ≠ k
  one : (s.db.spending.map (·.2)).Nodup
  apart : ∀ h ∈ s.db.spending, h.2 ∉ s.db.spent
  mine : ∀ h ∈ s.db.spending, h.2.id < s.db.next ∧ h.2 ∈ (s.proc h.1).del
    ∧ ∀ q, q ≠ h.1 → ∀ w ∈ (s.proc q).ins, w.key ≠ h.2
  live : ∀ w ∈ s.db.live, w.key.id < s.db.next
  ins : ∀ q, ∀ w ∈ (s.proc q).ins, w.key.id < s.db.next
  others : ∀ q q', q ≠ q' → ∀ w ∈ (s.proc q).ins, ∀ v ∈ (s.proc q').ins, w.key ≠ v.key
  new : ∀ q, ∀ w ∈ (s.proc q).ins, ∀ v ∈ s.db.live, w.key ≠ v.key

/-- Changes to one request's notes that store no row and take nothing back. -/
theorem Once.set {s : State} (O : Once s) (p : Pid) (q : Proc) (h1 : q.ins = (s.proc p).ins)
    (h2 : ∀ k ∈ (s.proc p).del, k ∈ q.del) : Once (s.set p q) := by
  obtain ⟨o1, o2, o3, o4, o5, o6, o7, o8, o9⟩ := O
  have hi : ∀ i, ((s.set p q).proc i).ins = (s.proc i).ins := by
    intro i; by_cases h : i = p
    · subst h; simp [h1]
    · rw [set_other s q h]
  have hd : ∀ i, ∀ k ∈ (s.proc i).del, k ∈ ((s.set p q).proc i).del := by
    intro i; by_cases h : i = p
    · subst h; simpa using h2
    · rw [set_other s q h]; exact fun _ h => h
  constructor <;> simp only [set_db, hi] <;> try assumption
  exact fun h hh => ⟨(o5 h hh).1, hd _ _ (o5 h hh).2.1, (o5 h hh).2.2⟩

/-- Row locks play no part here. -/
theorem Once.locks {s : State} (O : Once s) (l : List (Pid × Key × Bool)) :
    Once { s with db := { s.db with rowLocks := l } } :=
  ⟨O.nodup, O.gone, O.one, O.apart, O.mine, O.live, O.ins, O.others, O.new⟩

theorem Once.act {s t : State} {p c saw op} (O : Once s) (h : act s p c saw op = some t) : Once t := by
  cases op <;> simp only [Revocation.act] at h
  case begin => split at h <;> simp at h; subst h; exact O.set p _ rfl (fun _ h => h)
  case commit => split at h <;> simp at h; subst h; exact O
  case lock x =>
    split at h <;> simp at h; subst h
    exact ⟨O.nodup, O.gone, O.one, O.apart, O.mine, O.live, O.ins, O.others, O.new⟩
  case read k => split at h <;> simp at h; subst h; exact O.set p _ rfl (fun _ h => h)
  case check k => split at h <;> simp at h; subst h; exact O
  case checkLock k x => split at h <;> simp at h; subst h; exact O.locks _
  case checkUser => split at h <;> simp at h; subst h; exact O
  case disableUser => simp at h; subst h; exact O.set p _ rfl (fun _ h => h)
  case delete k o =>
    split at h <;> simp only [Option.some.injEq, reduceCtorEq] at h; subst h
    exact (O.locks _).set p _ rfl (fun _ h => List.mem_append.2 (Or.inr h))
  case use k =>
    split at h <;> simp at h; subst h
    rename_i hc
    obtain ⟨-, hv, -, hf, -⟩ := hc
    obtain ⟨w, hw, rfl⟩ := List.mem_map.1 hv
    have hw := mem_view.1 hw
    have O' := O.set p { s.proc p with del := w.key :: (s.proc p).del, proofs := w.key :: (s.proc p).proofs } rfl
      (fun _ h => List.mem_cons_of_mem _ h)
    have hi : ∀ i, ((s.set p { s.proc p with del := w.key :: (s.proc p).del, proofs := w.key :: (s.proc p).proofs }).proc i).ins
        = (s.proc i).ins := by
      intro i; by_cases h : i = p
      · subst h; simp
      · rw [set_other s _ h]
    refine ⟨O'.nodup, O'.gone, ?_, ?_, ?_, O'.live, O'.ins, O'.others, O'.new⟩
    · refine List.nodup_cons.2 ⟨fun h => ?_, O.one⟩
      obtain ⟨h, h1, h2⟩ := List.mem_map.1 h
      exact hf h h1 h2
    · intro h hh
      rcases List.mem_cons.1 hh with rfl | hh
      · intro hs
        rcases hw.1 with h | h
        · exact (O.gone _ hs).2.1 w h rfl
        · exact (O.gone _ hs).2.2 p w h rfl
      · exact O.apart h hh
    · intro h hh
      rcases List.mem_cons.1 hh with rfl | hh
      · refine ⟨?_, by simp [State.set], ?_⟩
        · rcases hw.1 with h | h
          · exact O.live w h
          · exact O.ins p w h
        · intro q hq v hv
          have hv : v ∈ (s.proc q).ins := hi q ▸ hv
          rcases hw.1 with h | h
          · exact O.new q v hv w h
          · exact O.others q p hq v hv w h
      · exact O'.mine h hh
  case insert k =>
    simp at h; subst h
    have hi : ∀ i, ∀ w ∈ ((({ s with db := { s.db with next := s.db.next + 1 } } : State).set p
        { s.proc p with ins := ⟨⟨k, s.db.next⟩, (s.proc p).proofs⟩ :: (s.proc p).ins }).proc i).ins,
        w ∈ (s.proc i).ins ∨ (i = p ∧ w.key.id = s.db.next) := by
      intro i w hw; by_cases h : i = p
      · subst h
        simp only [set_same, List.mem_cons] at hw
        rcases hw with rfl | hw
        · exact Or.inr ⟨rfl, rfl⟩
        · exact Or.inl hw
      · rw [set_other _ _ h] at hw; exact Or.inl hw
    have ne : ∀ {a b : Key}, a.id = s.db.next → b.id < s.db.next → a ≠ b := by
      intro a b h1 h2 h3; rw [← h3, h1] at h2; exact Nat.lt_irrefl _ h2
    refine ⟨O.nodup, fun x hx => ⟨Nat.lt_succ_of_lt (O.gone x hx).1, (O.gone x hx).2.1, fun q w hw => ?_⟩, O.one, O.apart,
      fun h hh => ⟨Nat.lt_succ_of_lt (O.mine h hh).1, ?_, fun q hq w hw => ?_⟩,
      fun w hw => Nat.lt_succ_of_lt (O.live w hw), fun q w hw => ?_, fun q q' hq w hw v hv => ?_, fun q w hw v hv => ?_⟩
    · rcases hi q w hw with h | h
      · exact (O.gone x hx).2.2 q w h
      · exact ne h.2 (O.gone x hx).1
    · by_cases h1 : h.1 = p
      · have := (O.mine h hh).2.1; rw [h1] at this ⊢; simpa using this
      · rw [set_other _ _ h1]; exact (O.mine h hh).2.1
    · rcases hi q w hw with h1 | h1
      · exact (O.mine h hh).2.2 q hq w h1
      · exact ne h1.2 (O.mine h hh).1
    · rcases hi q w hw with h | h
      · exact Nat.lt_succ_of_lt (O.ins q w h)
      · simp [h.2]
    · rcases hi q w hw with h | h <;> rcases hi q' v hv with h' | h'
      · exact O.others q q' hq w h v h'
      · exact (ne h'.2 (O.ins q w h)).symm
      · exact ne h.2 (O.ins q' v h')
      · exact absurd (h.1.trans h'.1.symm) hq
    · rcases hi q w hw with h | h
      · exact O.new q w h v hv
      · exact ne h.2 (O.live v hv)

theorem eq_of_nodup {l : List (Pid × Key)} (h : (l.map (·.2)).Nodup) {a b} (ha : a ∈ l) (hb : b ∈ l)
    (hab : a.2 = b.2) : a = b := by
  induction l with
  | nil => simp at ha
  | cons x xs ih =>
    rw [List.map_cons, List.nodup_cons] at h
    rcases List.mem_cons.1 ha with h1 | h1 <;> rcases List.mem_cons.1 hb with h2 | h2
    · rw [h1, h2]
    · exact absurd (List.mem_map.2 ⟨b, h2, by rw [← hab, h1]⟩) h.1
    · exact absurd (List.mem_map.2 ⟨a, h1, by rw [hab, h2]⟩) h.1
    · exact ih h.2 h1 h2

theorem Once.publish {s : State} (O : Once s) (p : Pid) : Once (publish s p) := by
  have other : ∀ q, q ≠ p → (Revocation.publish s p).proc q = s.proc q := by
    intro q h; simp [Revocation.publish, h]
  have ins : ∀ q, ∀ w ∈ ((Revocation.publish s p).proc q).ins, q ≠ p ∧ w ∈ (s.proc q).ins := by
    intro q w hw
    by_cases h : q = p
    · subst h; simp [Revocation.publish] at hw
    · rw [other q h] at hw; exact ⟨h, hw⟩
  have live : ∀ w ∈ (Revocation.publish s p).db.live, (w ∈ s.db.live ∨ w ∈ (s.proc p).ins) ∧ w.key ∉ (s.proc p).del :=
    fun w hw => mem_view.1 hw
  have spent : ∀ k ∈ (Revocation.publish s p).db.spent, (p, k) ∈ s.db.spending ∨ k ∈ s.db.spent := by
    intro k hk
    rcases List.mem_append.1 hk with h | h
    · obtain ⟨⟨a, b⟩, h1, rfl⟩ := List.mem_map.1 h
      have h1 := List.mem_filter.1 h1
      have h2 : a = p := by simpa using h1.2
      exact Or.inl (h2 ▸ h1.1)
    · exact Or.inr h
  have spending : ∀ h ∈ (Revocation.publish s p).db.spending, h ∈ s.db.spending ∧ h.1 ≠ p := by
    intro h hh; simpa [Revocation.publish] using hh
  have uniq : ∀ h ∈ s.db.spending, ∀ h' ∈ s.db.spending, h.2 = h'.2 → h = h' :=
    fun a ha b hb e => eq_of_nodup O.one ha hb e
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · refine List.nodup_append.2 ⟨?_, O.nodup, ?_⟩
    · exact List.Nodup.sublist (List.Sublist.map _ List.filter_sublist) O.one
    · rintro a ha b hb rfl
      obtain ⟨h, h1, rfl⟩ := List.mem_map.1 ha
      exact O.apart h (List.mem_filter.1 h1).1 hb
  · intro k hk
    rcases spent k hk with h | h
    · have m := O.mine _ h
      refine ⟨m.1, fun w hw e => (live w hw).2 (e ▸ m.2.1), fun q w hw => ?_⟩
      exact m.2.2 q (ins q w hw).1 w (ins q w hw).2
    · have m := O.gone k h
      refine ⟨m.1, fun w hw => ?_, fun q w hw => m.2.2 q w (ins q w hw).2⟩
      rcases (live w hw).1 with h | h
      · exact m.2.1 w h
      · exact m.2.2 p w h
  · exact List.Nodup.sublist (List.Sublist.map _ List.filter_sublist) O.one
  · intro h hh hs
    have h1 := spending h hh
    rcases spent _ hs with h2 | h2
    · exact h1.2 (congrArg Prod.fst (uniq h h1.1 _ h2 rfl))
    · exact O.apart h h1.1 h2
  · intro h hh
    have h1 := spending h hh
    have m := O.mine h h1.1
    refine ⟨m.1, by rw [other _ h1.2]; exact m.2.1, fun q hq w hw => m.2.2 q hq w (ins q w hw).2⟩
  · intro w hw
    rcases (live w hw).1 with h | h
    · exact O.live w h
    · exact O.ins p w h
  · exact fun q w hw => O.ins q w (ins q w hw).2
  · exact fun q q' hq w hw v hv => O.others q q' hq w (ins q w hw).2 v (ins q' v hv).2
  · intro q w hw v hv
    rcases (live v hv).1 with h | h
    · exact O.new q w (ins q w hw).2 v h
    · exact O.others q p (ins q w hw).1 w (ins q w hw).2 v h

theorem Once.conclude {s : State} (O : Once s) (r : Request) (old : List Key) (p : Pid) : Once (conclude r old s p) := by
  unfold Revocation.conclude
  split
  · exact O
  · have back : ∀ {f : Row → Row}, (∀ w, (f w).key = w.key) → ∀ w ∈ s.db.live.map f, ∃ v ∈ s.db.live, w.key = v.key := by
      intro f hf w hw; obtain ⟨v, hv, rfl⟩ := List.mem_map.1 hw; exact ⟨v, hv, hf v⟩
    refine ⟨O.nodup, fun k hk => ⟨(O.gone k hk).1, fun w hw => ?_, (O.gone k hk).2.2⟩, O.one, O.apart, O.mine,
      fun w hw => ?_, O.ins, O.others, fun q w hw v hv => ?_⟩
    · obtain ⟨v, hv, h⟩ := back (by intro w; split <;> rfl) w hw
      rw [h]; exact (O.gone k hk).2.1 v hv
    · obtain ⟨v, hv, h⟩ := back (by intro w; split <;> rfl) w hw
      rw [h]; exact O.live v hv
    · obtain ⟨v', hv', h⟩ := back (by intro w; split <;> rfl) v hv
      rw [h]; exact O.new q w hw v' hv'

theorem Once.step {reqs : Pid → Request} {s t : State} {m : Move} (O : Once s) (h : step reqs s m = some t) : Once t := by
  cases m with
  | look p =>
    simp only [Revocation.step, Option.some.injEq] at h
    subst h
    exact O.set p _ rfl (fun _ h => h)
  | stop p =>
    simp only [Revocation.step, Option.some.injEq] at h
    subst h
    have ins : ∀ q, ∀ w ∈ (if q = p then ({ todo := [] } : Proc) else s.proc q).ins, w ∈ (s.proc q).ins := by
      intro q w hw; split at hw
      · simp at hw
      · exact hw
    have sub : ∀ h ∈ s.db.spending.filter (·.1 ≠ p), h ∈ s.db.spending ∧ h.1 ≠ p := by
      intro h hh; simpa using hh
    refine ⟨O.nodup, fun k hk => ⟨(O.gone k hk).1, (O.gone k hk).2.1, fun q w hw => (O.gone k hk).2.2 q w (ins q w hw)⟩,
      List.Nodup.sublist (List.Sublist.map _ List.filter_sublist) O.one, fun h hh => O.apart h (sub h hh).1,
      fun h hh => ?_, O.live, fun q w hw => O.ins q w (ins q w hw),
      fun q q' hq w hw v hv => O.others q q' hq w (ins q w hw) v (ins q' v hv), fun q w hw => O.new q w (ins q w hw)⟩
    have m := O.mine h (sub h hh).1
    refine ⟨m.1, ?_, fun q hq w hw => m.2.2 q hq w (ins q w hw)⟩
    simp only [(sub h hh).2, ite_false]; exact m.2.1
  | run p c =>
    simp only [Revocation.step] at h
    split at h
    · simp at h
    rename_i op rest _
    split at h
    · simp at h
    rename_i u hu
    have A := (O.set p { s.proc p with todo := rest, saw := none } rfl (fun _ h => h)).act hu
    simp only [Option.some.injEq] at h
    subst h
    split <;> split <;> first
      | exact (A.publish p).conclude _ _ _
      | exact A.conclude _ _ _
      | exact A.publish p
      | exact A

/-- Whatever the requests do, in any number and order, no row is spent twice. -/
theorem used_once (reqs : Pid → Request) (rows : List Row) (next : Nat) (off : Bool)
    (fresh : ∀ r ∈ rows, r.key.id < next) (moves : List Move) (t : State)
    (h : run reqs (start reqs rows next off) moves = some t) : t.db.spent.Nodup := by
  have go : ∀ (moves : List Move) {s t : State}, Once s → run reqs s moves = some t → Once t := by
    intro moves
    induction moves with
    | nil => intro s t O h; simp only [run, Option.some.injEq] at h; exact h ▸ O
    | cons m ms ih =>
      intro s t O h
      simp only [run] at h
      split at h
      · simp at h
      · rename_i u hu; exact ih (O.step hu) h
  exact (go moves (by constructor <;> simp [start]; exact fresh) h).nodup

/-! ## What goes wrong without the rule

Requests that leave a part of it out, each with an order that Lean runs. The first shows that the promise is not kept by refusing
everybody: a sign-in and a reset both succeed, and the new session stays. -/

namespace Needed

def password : Kind := 0
def session : Kind := 1
def link : Kind := 2
def device : Kind := 3
def all : List Kind := [password, session, link, device]

def signIn : Request := { ops := [.read password, .begin, .lock false, .checkUser, .check password, .insert session, .commit] }
def reset : Request where
  ends := all
  ops := [.read link, .begin, .lock true, .use link, .delete password false, .insert password,
    .delete session false, .delete link false, .delete device false, .commit]
def ban : Request where
  ends := [session]
  ops := [.begin, .lock true, .disableUser, .delete session false, .commit]
def policy : Policy := { ends := [all, [session]], closes := [session] }

def rows : List Row := [⟨⟨password, 0⟩, []⟩, ⟨⟨link, 1⟩, []⟩, ⟨⟨session, 2⟩, [⟨password, 0⟩]⟩]
def two (a b : Request) : Pid → Request := fun p => if p = 0 then a else if p = 1 then b else { ops := [] }

instance (d : Db) (r : Row) : Decidable (Outlived d r) := by unfold Outlived; infer_instance

/-- How it ended: `some true` when what is left keeps the promise. -/
def ending (reqs : Pid → Request) (moves : List Move) (rows : List Row := rows) : Option Bool :=
  (run reqs (start reqs rows 3 false) moves).map fun t =>
    decide ((∀ r ∈ t.db.live, ¬ Outlived t.db r) ∧ ∀ r ∈ t.db.live, r.key.kind ∉ t.db.closed)

def go (p : Pid) (n : Nat) : List Move := List.replicate n (.run p)
def find (p : Pid) (k : Kind) (id : Nat) : Move := .run p ⟨k, id⟩
/-- The whole reset, by request 1. -/
def resets : List Move := find 1 link 1 :: go 1 2 ++ find 1 link 1 :: go 1 6

example : signIn.ok policy ∧ reset.ok policy ∧ ban.ok policy := by decide
example : ending (two signIn reset) (resets ++ find 0 password 3 :: go 0 6) = some true := by decide
example : ((run (two signIn reset) (start (two signIn reset) rows 3 false) (resets ++ find 0 password 3 :: go 0 6)).map
    fun t => t.db.live.map (·.key.kind)) = some [password, session] := by decide

/-- The password is not looked at again under the lock. -/
def noSecondLook : Request := { signIn with ops := [.read password, .begin, .lock false, .checkUser, .insert session, .commit] }
example : noSecondLook.ok policy = false := by decide
example : ending (two noSecondLook reset) (find 0 password 0 :: resets ++ go 0 5) = some false := by decide

/-- It is looked at again, but before the lock. -/
def lookThenLock : Request := { signIn with ops := [.read password, .begin, .check password, .lock false, .checkUser, .insert session, .commit] }
example : lookThenLock.ok policy = false := by decide
example : ending (two lookThenLock reset) (find 0 password 0 :: go 0 2 ++ resets ++ go 0 4) = some false := by decide

/-- "Remember this device" is stored after the sign-in has committed. -/
def rememberLate : Request := { signIn with ops := signIn.ops ++ [.insert device] }
example : rememberLate.ok policy = false := by decide
example : ending (two rememberLate reset) (find 0 password 0 :: go 0 6 ++ resets ++ go 0 1) = some false := by decide

/-- The reset forgets the devices. -/
def forgetful : Request := { reset with ops := reset.ops.filter (· ≠ .delete device false) }
def remember : Request := { signIn with ops := [.read password, .begin, .lock false, .checkUser, .check password, .insert device, .commit] }
example : forgetful.ok policy = false ∧ remember.ok policy = true := by decide
example : ending (two remember forgetful)
    (find 0 password 0 :: go 0 6 ++ find 1 link 1 :: go 1 2 ++ find 1 link 1 :: go 1 5) = some false := by decide

/-- The reset does not lock the user row. -/
def unlocked : Request := { reset with ops := reset.ops.filter (· ≠ .lock true) }
example : unlocked.ok policy = false := by decide
example : ending (two signIn unlocked)
    (find 0 password 0 :: go 0 5 ++ find 1 link 1 :: go 1 1 ++ find 1 link 1 :: go 1 5 ++ go 0 1 ++ go 1 1) = some false := by decide

/-- The sign-in never asks whether the account is off. -/
def careless : Request := { signIn with ops := signIn.ops.filter (· ≠ .checkUser) }
example : careless.ok policy = false := by decide
example : ending (two careless ban) (find 0 password 0 :: go 1 5 ++ go 0 5) = some false := by decide

/-- The reset only shares the lock, so it does not keep the sign-in out. -/
def shared : Request := { reset with ops := reset.ops.map fun o => if o = .lock true then .lock false else o }
example : shared.ok policy = false := by decide
example : ending (two signIn shared)
    (find 0 password 0 :: go 0 5 ++ find 1 link 1 :: go 1 2 ++ find 1 link 1 :: go 1 5 ++ go 0 1 ++ go 1 1) = some false := by decide

/-- The reset deletes the sessions in one transaction and changes the password in the next. -/
def inTwo : Request where
  ends := all
  ops := [.read link, .begin, .lock true, .use link, .delete session false, .delete link false, .delete device false, .commit,
    .begin, .lock true, .delete password false, .insert password, .commit]
example : inTwo.ok policy = false := by decide
example : ending (two signIn inTwo)
    (find 1 link 1 :: go 1 2 ++ find 1 link 1 :: go 1 4 ++ find 0 password 0 :: go 0 6 ++ go 1 5) = some false := by decide

/-- The ban deletes the sessions in one transaction and disables the account in the next. -/
def banInTwo : Request := { ban with ops := [.begin, .lock true, .delete session false, .commit, .begin, .lock true, .disableUser, .commit] }
example : banInTwo.ok policy = false := by decide
example : ending (two signIn banInTwo) (go 1 4 ++ find 0 password 0 :: go 0 6 ++ go 1 4) = some false := by decide

/-- The ban spares a session. -/
def banButOne : Request := { ban with
  keeps := [session], ops := [.read session, .begin, .lock true, .disableUser, .delete session true, .commit] }
example : banButOne.ok policy = false := by decide
example : ending (two signIn banButOne) (find 1 session 2 :: go 1 5) = some false := by decide

/-! ### The lock on a row it rests on, instead of the user row

An OAuth grant and its refresh tokens. Request 0 stores a token under the lock on the row of the grant, request 1 revokes. -/

def grant : Kind := 4
def token : Kind := 5

def exchange : Request := { ops := [.read grant, .begin, .checkLock grant true, .insert token, .commit] }
def refresh : Request := { ops := [.read token, .read grant, .begin, .checkLock grant true, .use token, .insert token, .commit] }
def revoke : Request where
  ends := [session, grant, token]
  ops := [.begin, .lock true, .delete grant false, .delete token false, .delete session false, .commit]
def expel : Request := { revoke with
  ops := [.begin, .lock true, .disableUser, .delete grant false, .delete token false, .delete session false, .commit] }
def grants : Policy := { ends := [[session, grant, token]], closes := [session, grant, token], under := [(token, grant)] }
def granted : List Row := [⟨⟨session, 0⟩, []⟩, ⟨⟨grant, 1⟩, [⟨session, 0⟩]⟩, ⟨⟨token, 2⟩, [⟨grant, 1⟩]⟩]

example : exchange.ok grants ∧ refresh.ok grants ∧ revoke.ok grants ∧ expel.ok grants := by decide
/-- Unless the requests agree on it, only the lock on the user row counts. -/
example : exchange.ok { grants with under := [] } = false := by decide
/-- The revocation gets to the grant first and has to wait. Then both succeed, and the new token is gone too. -/
example : ending (two exchange revoke) (find 0 grant 1 :: go 0 2 ++ go 1 2 ++ [.look 1] ++ go 1 1) granted = none := by decide
example : ending (two exchange revoke) (find 0 grant 1 :: go 0 2 ++ go 1 2 ++ [.look 1] ++ go 0 2 ++ go 1 4) granted
    = some true := by decide
example : ((run (two exchange revoke) (start (two exchange revoke) granted 3 false)
    (find 0 grant 1 :: go 0 2 ++ go 1 2 ++ [.look 1] ++ go 0 2 ++ go 1 4)).map fun t => (t.db.seen.length, t.db.live.length))
    = some (4, 0) := by decide
/-- The exchange waits for the revocation, and then finds no grant. -/
example : ending (two exchange revoke) (find 0 grant 1 :: go 1 3 ++ go 0 2) granted = none := by decide
example : ending (two exchange revoke) (find 0 grant 1 :: go 1 6 ++ go 0 2) granted = none := by decide
/-- Without a revocation a refresh succeeds, and the new token stays. -/
example : ((run (two refresh revoke) (start (two refresh revoke) granted 3 false)
    (find 0 token 2 :: find 0 grant 1 :: go 0 2 ++ find 0 token 2 :: go 0 2)).map fun t => t.db.live.map (·.key))
    = some [⟨session, 0⟩, ⟨grant, 1⟩, ⟨token, 3⟩] := by decide

/-- The revocation deletes the tokens before the grants. -/
def tokenFirst : Request := { revoke with
  ops := [.begin, .lock true, .delete token false, .delete grant false, .delete session false, .commit] }
example : tokenFirst.ok grants = false := by decide
example : ending (two exchange tokenFirst) (find 0 grant 1 :: go 1 3 ++ go 0 4 ++ go 1 3) granted = some false := by decide
/-- The same when the first `delete` waits for a refresh: it misses the token stored while it waited. -/
example : ending (two refresh tokenFirst) (find 0 token 2 :: find 0 grant 1 :: go 0 2 ++ find 0 token 2 ::
    go 1 2 ++ [.look 1] ++ go 0 2 ++ go 1 4) granted = some false := by decide

/-- The grant is looked at again, but its row is not locked. -/
def noRowLock : Request := { ops := [.read grant, .begin, .check grant, .insert token, .commit] }
example : noRowLock.ok grants = false := by decide
example : ending (two noRowLock revoke) (find 0 grant 1 :: go 0 3 ++ go 1 6 ++ go 0 1) granted = some false := by decide

/-- The token is stored after the commit, when the lock is gone. -/
def tokenLate : Request := { ops := [.read grant, .begin, .checkLock grant true, .commit, .insert token] }
example : tokenLate.ok grants = false := by decide
example : ending (two tokenLate revoke) (find 0 grant 1 :: go 0 3 ++ go 1 6 ++ go 0 1) granted = some false := by decide

/-- The old token is not looked at again under the lock. Nothing in a map says which grant it belongs to, so
    here the refresh takes a new grant, which another request stored after the revocation. -/
def oldToken : Request := { ops := [.read token, .read grant, .begin, .checkLock grant true, .insert token, .commit] }
def approve : Request := { ops := [.begin, .lock false, .checkUser, .insert grant, .commit] }
example : oldToken.ok grants = false ∧ approve.ok grants = true := by decide
example : ending (fun p => if p = 2 then approve else two oldToken revoke p)
    (find 0 token 2 :: go 1 6 ++ go 2 5 ++ find 0 grant 3 :: go 0 4) granted = some false := by decide

/-- The ban ends the tokens but not the grants. -/
def grantStays : Request := { expel with
  ends := [session, token], ops := [.begin, .lock true, .disableUser, .delete token false, .delete session false, .commit] }
def uneven : Policy := { grants with ends := [[session, grant, token], [session, token]] }
example : exchange.ok uneven = false ∧ grantStays.ok uneven = true := by decide
example : ending (two exchange grantStays) (go 1 6 ++ find 0 grant 1 :: go 0 4) granted = some false := by decide

/-- The revocation spares the grant the caller came with, so it does not wait for whoever holds that one. -/
def ownGrantStays : Request := { revoke with
  keeps := [grant]
  ops := [.read grant, .begin, .lock true, .delete grant true, .delete token false, .delete session false, .commit] }
example : ownGrantStays.ok grants = false := by decide
example : ending (two exchange ownGrantStays)
    (find 0 grant 1 :: go 0 2 ++ find 1 grant 1 :: go 1 4 ++ go 0 2 ++ go 1 2) granted = some false := by decide

end Needed

end Revocation
