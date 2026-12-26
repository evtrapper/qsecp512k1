-- qsecp512k1
-- Copyright (c) 2026 MORFMOD INC
-- SPDX-License-Identifier: MIT

import Exact

/- Final theorems for the fixed v8 domain. No geometric premises. -/
namespace Frozen512
open WeierstrassCurve WeierstrassCurve.Affine
noncomputable section
set_option maxHeartbeats 3000000
set_option maxRecDepth 4000

theorem halfOn : E.Nonsingular hx hy := by
  apply equation_iff_nonsingular.mp
  rw [domainEquation]
  have t := (ZMod.natCast_eq_natCast_iff' _ _ p).mpr halfOnCurve.2.2
  push_cast at t
  exact t

def H : E.Point := .some _ _ halfOn

-- Check the doubled Jacobian triple directly, then lift the two
-- congruences to equality of points via the general doubling theorem.
theorem doubleCoordinates :
    let u := dbl root0 ⟨hx,hy,1⟩
    Nat.gcd u.z p = 1 ∧ u.x % p = gx * u.z^2 % p ∧ u.y % p = gy * u.z^3 % p := by
  decide +kernel

theorem halfDouble : H + H = G := by
  let v : J := ⟨hx,hy,1⟩
  let u := dbl root0 v
  have rep : Represents v H := by
    exact ⟨_, _, halfOn, rfl, by simp [v], by simp [v]⟩
  have z : (u.z : ZMod p) ≠ 0 := unitCast (dvd_refl p) doubleCoordinates.1
  obtain ⟨x,y,h,e,ex,ey⟩ := doubleRep (r := root0) (l := p) (dvd_refl _)
    (by decide +kernel) rep z
  have cx : (u.x : ZMod p) = (gx * u.z^2 : ℕ) :=
    (ZMod.natCast_eq_natCast_iff' ..).mpr doubleCoordinates.2.1
  have cy : (u.y : ZMod p) = (gy * u.z^3 : ℕ) :=
    (ZMod.natCast_eq_natCast_iff' ..).mpr doubleCoordinates.2.2
  push_cast at cx cy
  have xx : x = gx := mul_right_cancel₀ (pow_ne_zero 2 z) (ex.symm.trans cx)
  have yy : y = gy := mul_right_cancel₀ (pow_ne_zero 3 z) (ey.symm.trans cy)
  subst x; subst y
  exact e

theorem uniqueHalf (P : E.Point) (h : P + P = G) : P = H := by
  apply sub_eq_zero.mp
  apply noTwoTorsion
  rw [sub_add_sub_comm, h, halfDouble, sub_self]

theorem generates : AddSubgroup.zmultiples G = ⊤ := by
  rw [← AddSubgroup.card_eq_iff_eq_top, Nat.card_zmultiples, generatorOrder, exactCard]

theorem cardinality : Nat.card E.Point = n := exactCard

theorem cofactor : Nat.card E.Point / n = 1 := by
  rw [← generatorOrder]
  exact exactCofactor

theorem hasseForDomain :
    (Nat.card E.Point - (p + 1)) * (Nat.card E.Point - (p + 1)) ≤ 4*p := by
  rw [exactCard]
  decide +kernel

theorem verified :
    Nat.Prime p ∧ Nat.Prime n ∧ E.Δ ≠ 0 ∧ H + H = G ∧
    addOrderOf G = n ∧ Nat.card E.Point = n ∧ Nat.card E.Point / addOrderOf G = 1 ∧
    AddSubgroup.zmultiples G = ⊤ ∧ (∀ P : E.Point, P + P = G → P = H) ∧
    (Nat.card E.Point : ℤ) = (p : ℤ) + 1 - trace ∧ trace^2 ≤ 4*p :=
  ⟨bothPrime.1, bothPrime.2, nonsingularDomain, halfDouble, generatorOrder,
    exactCard, exactCofactor, generates, uniqueHalf, measuredHasse⟩

#check mainPrimes
#check cardinality
#check cofactor
#check verified
#print axioms mainPrimes
#print axioms cardinality
#print axioms cofactor
#print axioms measuredHasse
#print axioms uniqueHalf
#print axioms verified
end
end Frozen512
