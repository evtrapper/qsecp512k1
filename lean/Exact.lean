-- qsecp512k1
-- Copyright (c) 2026 MORFMOD INC
-- SPDX-License-Identifier: MIT

import Cube

/- The exact group size for the frozen domain needs no Hasse theorem.
   The elementary upper bound permits just two multiples. The second
   would force a rational point of order two. -/
namespace Frozen512
open WeierstrassCurve WeierstrassCurve.Affine
noncomputable section
set_option maxHeartbeats 4000000
set_option maxRecDepth 4000

abbrev E : Affine (ZMod p) := curve root0 p

theorem domainEquation (x y : ZMod p) :
    E.Equation x y ↔ y^2 = x^3 + 7 := by
  simp [equation_iff, E, curve, topBinding]

theorem nonsingularDomain : E.Δ ≠ 0 := by
  apply smooth (r := root0) (l := p) (dvd_refl _)
  decide +kernel

instance ellipticDomain : E.IsElliptic := ⟨isUnit_iff_ne_zero.mpr nonsingularDomain⟩
instance finiteDomain : Finite E.Point := finiteCurve root0

theorem baseOn : E.Nonsingular gx gy :=
  rowPoint (r := root0) (l := p) (dvd_refl _) verify_root0

def G : E.Point := .some _ _ baseOn

theorem generatorOrder : addOrderOf G = n :=
  rowOrder (r := root0) (l := p) (dvd_refl _) verify_root0 (prime_root1 reduction)

theorem generatorMultiple : n ∣ Nat.card E.Point := by
  rw [← generatorOrder]
  exact addOrderOf_dvd_natCard G

theorem noTwoTorsion (P : E.Point) (h : P + P = 0) : P = 0 := by
  cases P with
  | zero => rfl
  | some x y on =>
    have hy := (Point.some.inj (eq_neg_of_add_eq_zero_left h)).2
    have e : y = -y := by simpa [E, curve, negY] using hy
    have two : (2 : ZMod p) ≠ 0 := by
      rw [← Nat.cast_ofNat]
      intro h2
      have dv := (ZMod.natCast_eq_zero_iff 2 p).mp h2
      exact (by decide +kernel : ¬ p ≤ 2) (Nat.le_of_dvd (by decide) dv)
    have yz : y = 0 := by
      apply (mul_eq_zero.mp (show (2 : ZMod p) * y = 0 by
        rw [two_mul, ← eq_neg_iff_add_eq_zero]; exact e)).resolve_left two
    have eq := (domainEquation x y).mp (equation_iff_nonsingular.mpr on)
    rw [yz, zero_pow (by decide : 2 ≠ 0)] at eq
    exfalso
    apply nonCube (-x)
    linear_combination eq

theorem oddCard : ¬ 2 ∣ Nat.card E.Point := by
  intro even
  obtain ⟨P, h⟩ := exists_prime_addOrderOf_dvd_card' 2 even
  have hh := addOrderOf_nsmul_eq_zero P
  rw [h, two_smul] at hh
  rw [noTwoTorsion _ hh, addOrderOf_zero] at h
  contradiction

theorem exactCard : Nat.card E.Point = n := by
  have pos : 0 < Nat.card E.Point := Nat.card_pos
  have bound : Nat.card E.Point ≤ 2*p+1 := countBound root0
  have strict : 2*p+1 < n*3 := by decide +kernel
  have odd := oddCard
  obtain ⟨k,hk⟩ := generatorMultiple
  have lt : k < 3 := Nat.lt_of_mul_lt_mul_left (hk ▸ bound.trans_lt strict : n*k < n*3)
  have casesK : k = 0 ∨ k = 1 ∨ k = 2 := by omega
  rcases casesK with rfl | rfl | rfl
  · rw [hk, mul_zero] at pos; omega
  · simpa using hk
  · exact False.elim (odd ⟨n, hk.trans (Nat.mul_comm ..)⟩)

theorem exactCofactor : Nat.card E.Point / addOrderOf G = 1 := by
  rw [exactCard, generatorOrder, Nat.div_self bothPrime.2.pos]

theorem measuredHasse : (Nat.card E.Point : ℤ) = (p : ℤ) + 1 - trace ∧ trace^2 ≤ 4*p := by
  rw [exactCard]
  have ht := traceIdentity
  exact ⟨by omega, ht.2.1⟩

#print axioms generatorOrder
#print axioms exactCard
#print axioms exactCofactor
end
end Frozen512
