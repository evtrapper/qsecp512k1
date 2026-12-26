-- qsecp512k1
-- Copyright (c) 2026 MORFMOD INC
-- SPDX-License-Identifier: MIT

import Domain
import Mathlib.AlgebraicGeometry.EllipticCurve.Affine.Point
import Mathlib.FieldTheory.Finite.Basic
import Mathlib.GroupTheory.Perm.Cycle.Type
import Mathlib.Tactic.LinearCombination
import Mathlib.Tactic.Linarith

/- qsecp512k1 by MORFMOD. The public point group used throughout is
   Mathlib's group of nonsingular points, including the point at infinity. -/
namespace Frozen512
open WeierstrassCurve WeierstrassCurve.Affine
noncomputable section
set_option maxHeartbeats 2500000

theorem toPrime {m : ℕ} (h : PrimeN m) : Nat.Prime m := by
  refine Nat.prime_def_lt.mpr ⟨h.1, ?_⟩
  rintro a ha ⟨b, hb⟩
  rcases h.2 a b hb.symm with h1 | h1
  · exact h1
  · rw [h1, mul_one] at hb
    omega

variable {l : ℕ} [Fact l.Prime]

def curve (r : Row) (l : ℕ) : Affine (ZMod l) :=
  ⟨0, 0, 0, r.a, r.b⟩

theorem castMod {m : ℕ} (d : l ∣ m) (x : ℕ) :
    ((x % m : ℕ) : ZMod l) = x :=
  (ZMod.natCast_eq_natCast_iff' _ _ _).mpr (Nat.mod_mod_of_dvd x d)

theorem castSub {m : ℕ} (d : l ∣ m) (hm0 : 0 < m) (x y : ℕ) :
    (subM m x y : ZMod l) = (x : ZMod l) - y := by
  have hm : (m : ZMod l) = 0 := (ZMod.natCast_eq_zero_iff ..).mpr d
  have h : y % m ≤ x + m := by
    exact (Nat.mod_lt _ hm0).le.trans (by omega)
  rw [subM, castMod d, Nat.cast_sub h, Nat.cast_add, hm, add_zero, castMod d]

theorem unitCast {m a : ℕ} (d : l ∣ m) (h : Nat.gcd a m = 1) :
    (a : ZMod l) ≠ 0 := by
  intro e
  have v := Nat.dvd_gcd ((ZMod.natCast_eq_zero_iff ..).mp e) d
  rw [h, Nat.dvd_one] at v
  exact (Fact.out : l.Prime).ne_one v

theorem delta (r : Row) :
    (curve r l).Δ = -16 * (4 * (r.a : ZMod l)^3 + 27 * (r.b : ZMod l)^2) := by
  simp only [curve, WeierstrassCurve.Δ, b₂, b₄, b₆, b₈]
  ring

theorem smooth {r : Row} (d : l ∣ r.m)
    (h : Nat.gcd (6*(4*r.a^3+27*r.b^2)) r.m = 1) :
    (curve r l).Δ ≠ 0 := by
  have u := unitCast d h
  push_cast at u
  rw [delta]
  have two : (2 : ZMod l) ≠ 0 := by
    intro e
    apply u
    rw [show (6 : ZMod l) = 2 * 3 by ring, e, zero_mul, zero_mul]
  rw [show (16 : ZMod l) = 2 ^ 4 by ring]
  exact mul_ne_zero (neg_ne_zero.mpr (pow_ne_zero _ two)) (right_ne_zero_of_mul u)

theorem eqShort {r : Row} {x y : ZMod l} (h : (curve r l).Nonsingular x y) :
    y^2 = x^3 + (r.a : ZMod l)*x + r.b := by
  have e := ((curve r l).nonsingular_iff _ _).mp h
  simpa [equation_iff, curve] using e.1

-- A finite encoding by x and the position of y relative to -y.
def encode (r : Row) : (curve r l).Point → Option (ZMod l × Bool)
  | .zero => none
  | .some x y _ => some (x, decide (y.val < (-y).val))

theorem encodeInj (r : Row) : Function.Injective (encode (l := l) r) := by
  rintro (_ | ⟨x,y,h⟩) (_ | ⟨u,v,k⟩) e
  · rfl
  · contradiction
  · contradiction
  simp only [encode, Option.some.injEq, Prod.mk.injEq, decide_eq_decide] at e
  obtain ⟨rfl, sign⟩ := e
  have eq : y^2 = v^2 := (eqShort h).trans (eqShort k).symm
  rcases sq_eq_sq_iff_eq_or_eq_neg.mp eq with rfl | he
  · rfl
  subst y
  rw [neg_neg] at sign
  have same : -v = v := ZMod.val_injective _ (by omega)
  simp only [same]

theorem finiteCurve (r : Row) : Finite (curve r l).Point :=
  Finite.of_injective _ (encodeInj r)

theorem countBound (r : Row) : Nat.card (curve r l).Point ≤ 2*l+1 := by
  have h := Nat.card_le_card_of_injective _ (encodeInj (l := l) r)
  simpa [Nat.card_eq_fintype_card, ZMod.card, mul_comm] using h

end
end Frozen512
