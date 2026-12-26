-- qsecp512k1
-- Copyright (c) 2026 MORFMOD INC
-- SPDX-License-Identifier: MIT

import Jacobian

/- From a checked chain to actual finite group orders. -/
namespace Frozen512
open WeierstrassCurve WeierstrassCurve.Affine
noncomputable section
set_option maxHeartbeats 3000000

variable {l : ℕ} [Fact l.Prime] {r : Row}

theorem runRep (d : l ∣ r.m) (hm : 0 < r.m)
    (hb : (curve r l).Nonsingular r.x r.y) (i k : ℕ)
    (top : k / 2^i = 1) (hz : ((run r i k).z : ZMod l) ≠ 0) :
    Represents (run r i k) (k • Point.some _ _ hb) := by
  induction i generalizing k with
  | zero =>
    simp only [pow_zero, Nat.div_one] at top
    subst k
    refine ⟨_, _, hb, one_nsmul _, ?_, ?_⟩ <;> simp [run]
  | succ i ih =>
    have top' : k / 2 / 2^i = 1 := by
      rw [Nat.div_div_eq_div_mul, ← pow_succ']
      exact top
    let u := run r i (k/2)
    have aux (z : ((dbl r u).z : ZMod l) ≠ 0) :
        Represents (dbl r u) ((k/2) • Point.some _ _ hb + (k/2) • Point.some _ _ hb) := by
      have uz : (u.z : ZMod l) ≠ 0 := right_ne_zero_of_mul ((dblZ d u) ▸ z :
        2 * (u.y : ZMod l) * u.z ≠ 0)
      exact doubleRep d hm (ih _ top' uz) z
    simp only [run] at hz ⊢
    by_cases parity : k%2 = 1
    · rw [ite_eq_left parity] at hz ⊢
      have z : ((dbl r u).z : ZMod l) ≠ 0 := by
        rw [plusZ d hm] at hz
        exact left_ne_zero_of_mul hz
      have e := plusRep d hm (aux z) hb hz
      rw [← add_nsmul, ← succ_nsmul, show k / 2 + k / 2 + 1 = k by omega] at e
      exact e
    · rw [ite_eq_right parity] at hz ⊢
      have e := aux hz
      rw [← add_nsmul, show k / 2 + k / 2 = k by omega] at e
      exact e

theorem rowPoint {len : ℕ} (d : l ∣ r.m) (ok : valid r len = true) :
    (curve r l).Nonsingular r.x r.y := by
  simp only [valid, decide_eq_true_eq] at ok
  obtain ⟨_,_,_,_,_,_,_,_,eq,disc,_⟩ := ok
  apply (equation_iff_nonsingular_of_Δ_ne_zero (smooth d disc)).mp
  have cast := congrArg (fun a : ℕ => (a : ZMod l)) eq
  simp only [castMod d, Nat.cast_mul, Nat.cast_add] at cast
  simpa [equation_iff, curve, pow_succ, pow_zero] using cast

theorem rowOrder {len : ℕ} (d : l ∣ r.m) (ok : valid r len = true) (pq : PrimeN r.q) :
    addOrderOf (Point.some _ _ (rowPoint d ok)) = r.q := by
  have : Fact (Nat.Prime r.q) := ⟨toPrime pq⟩
  have hb := rowPoint d ok
  have aux := ok
  simp only [valid, decide_eq_true_eq] at aux
  obtain ⟨hm, _, top, _, _, _, _, _, _, _, z, xx, yy⟩ := aux
  have hz := unitCast d z
  obtain ⟨x,y,hp,e,hx,hy⟩ := runRep d (by omega) hb len _ top hz
  have xx' := congrArg (fun a : ℕ => (a : ZMod l)) xx
  have yy' := congrArg (fun a : ℕ => (a : ZMod l)) yy
  simp only [castMod d, Nat.cast_mul, Nat.cast_add, Nat.cast_zero] at xx' yy'
  have ex : x = r.x := by
    apply mul_right_cancel₀ (pow_ne_zero 2 hz)
    rw [← hx, xx', pow_two]
  have ey : y = (curve r l).negY r.x r.y := by
    simp only [curve, negY, zero_mul, sub_zero]
    apply mul_right_cancel₀ (pow_ne_zero 3 hz)
    rw [← hy, neg_mul]
    apply eq_neg_of_add_eq_zero_left
    rw [pow_succ, pow_two, ← mul_assoc (r.y : ZMod l)]
    exact yy'
  have neg : (r.q-1) • Point.some _ _ hb = - Point.some _ _ hb := by
    rw [e, Point.neg_some]
    subst x; subst y
    simp [curve, negY]
  apply addOrderOf_eq_prime _ (Point.some_ne_zero _)
  have pos := pq.1
  have v := congrArg (fun T => T + Point.some _ _ hb) neg
  simpa only [← succ_nsmul, Nat.sub_add_cancel (show 1 ≤ r.q by omega), neg_add_cancel] using v

theorem orderDivides {len : ℕ} (d : l ∣ r.m) (ok : valid r len = true) (pq : PrimeN r.q) :
    r.q ∣ Nat.card (curve r l).Point := by
  have h := addOrderOf_dvd_natCard (Point.some _ _ (rowPoint d ok))
  rw [rowOrder d ok pq] at h
  exact h

theorem reduction : ReductionLaw := by
  intro r len ok pq l pl d
  let : Fact (Nat.Prime l) := ⟨toPrime pl⟩
  let : Finite (curve r l).Point := finiteCurve r
  exact ⟨Nat.card (curve r l).Point, Nat.card_pos, orderDivides d ok pq, countBound r⟩

theorem mainPrimes : PrimeN p ∧ PrimeN n :=
  ⟨prime_root0 reduction, prime_root1 reduction⟩

theorem bothPrime : Nat.Prime p ∧ Nat.Prime n :=
  ⟨toPrime mainPrimes.1, toPrime mainPrimes.2⟩

#print axioms reduction
#print axioms bothPrime
end
end Frozen512
