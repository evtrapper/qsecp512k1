-- qsecp512k1
-- Copyright (c) 2026 MORFMOD INC
-- SPDX-License-Identifier: MIT

import Geometry

/- Correctness of the two polynomial steps over any prime divisor.
   A nonzero output Z implies every denominator used by that step is a unit. -/
namespace Frozen512
open WeierstrassCurve WeierstrassCurve.Affine
noncomputable section
set_option maxHeartbeats 4000000

variable {l : ℕ} [Fact l.Prime] {r : Row}

def Represents (u : J) (P : (curve r l).Point) : Prop :=
  ∃ (x y : ZMod l) (h : (curve r l).Nonsingular x y),
    P = .some x y h ∧ (u.x : ZMod l) = x * (u.z : ZMod l)^2 ∧
    (u.y : ZMod l) = y * (u.z : ZMod l)^3

theorem dblZ (d : l ∣ r.m) (u : J) :
    ((dbl r u).z : ZMod l) = 2 * (u.y : ZMod l) * u.z := by
  simp only [dbl, castMod d, Nat.cast_mul, Nat.cast_ofNat]

theorem plusZ (d : l ∣ r.m) (hm : 0 < r.m) (u : J) :
    ((plusBase r u).z : ZMod l) = (u.z : ZMod l) *
      (r.x * ((u.z : ZMod l) * u.z) - u.x) := by
  simp only [plusBase, castMod d, castSub d hm, Nat.cast_mul]

theorem doubleRep (d : l ∣ r.m) (hm : 0 < r.m) {u : J}
    {P : (curve r l).Point} (h : Represents u P)
    (hz : ((dbl r u).z : ZMod l) ≠ 0) :
    Represents (dbl r u) (P + P) := by
  obtain ⟨x,y,hp,rfl,hx,hy⟩ := h
  rw [dblZ d, hy] at hz
  have dn : y - (curve r l).negY x y ≠ 0 := by
    simp only [curve, negY, zero_mul, sub_zero, sub_neg_eq_add, ← two_mul]
    intro e
    apply hz
    rw [← mul_assoc, e, zero_mul, zero_mul]
  have nv : ¬ (x = x ∧ y = (curve r l).negY x y) := fun e => dn (sub_eq_zero.mpr e.2)
  have slopeEq : (3 * ((u.x : ZMod l)*u.x) + r.a * (u.z * (u.z : ZMod l)) *
      (u.z * (u.z : ZMod l))) =
      (curve r l).slope x x y y * (2 * (u.y : ZMod l) * u.z) := by
    have s := (eq_div_iff dn).mp (slope_of_Y_ne (W := curve r l) rfl (sub_ne_zero.mp dn))
    simp only [curve, negY, zero_mul, sub_zero, sub_neg_eq_add, mul_zero, add_zero] at s
    rw [hx, hy]
    unfold curve
    linear_combination -(u.z : ZMod l)^4 * s
  rw [Point.add_some nv]
  refine ⟨_, _, _, rfl, ?_, ?_⟩ <;>
    simp only [dbl, castSub d hm, castMod d, Nat.cast_mul, Nat.cast_add, Nat.cast_ofNat] <;>
    simp only [slopeEq] <;>
    simp only [hx, hy, addY, negAddY, addX, negY, curve] <;> ring

theorem plusRep (d : l ∣ r.m) (hm : 0 < r.m) {u : J}
    {P : (curve r l).Point} (h : Represents u P)
    (hb : (curve r l).Nonsingular r.x r.y)
    (hz : ((plusBase r u).z : ZMod l) ≠ 0) :
    Represents (plusBase r u) (P + .some _ _ hb) := by
  obtain ⟨x,y,hp,rfl,hx,hy⟩ := h
  rw [plusZ d hm, hx] at hz
  have ne : x ≠ r.x := by
    intro e
    apply hz
    rw [e]
    ring
  have nv : ¬ (x = r.x ∧ y = (curve r l).negY r.x r.y) := fun e => ne e.1
  have slopeEq : (r.y * (u.z : ZMod l) * (u.z * (u.z : ZMod l)) - u.y) =
      (curve r l).slope x r.x y r.y * ((u.z : ZMod l) *
        (r.x * (u.z * (u.z : ZMod l)) - u.x)) := by
    have s := (eq_div_iff (sub_ne_zero.mpr ne)).mp
      (slope_of_X_ne (W := curve r l) (y₁ := y) (y₂ := r.y) ne)
    rw [hx, hy]
    linear_combination (u.z : ZMod l)^3 * s
  rw [Point.add_some nv]
  refine ⟨_, _, _, rfl, ?_, ?_⟩ <;>
    simp only [plusBase, castSub d hm, castMod d, Nat.cast_mul, Nat.cast_add, Nat.cast_ofNat] <;>
    simp only [slopeEq] <;>
    simp only [hx, hy, addY, negAddY, addX, negY, curve] <;> ring

end
end Frozen512
