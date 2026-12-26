-- qsecp512k1
-- Copyright (c) 2026 MORFMOD INC
-- SPDX-License-Identifier: MIT

import Reduction
namespace Frozen512
set_option maxHeartbeats 2000000

-- Each recursion consumes exactly one bit of the exponent.
def powMod (m a : ℕ) : ℕ → ℕ → ℕ
  | 0, _ => 1
  | i+1, k =>
    let z := powMod m a i (k/2)
    if k%2 = 1 then (z*z*a)%m else (z*z)%m

theorem powMod_ok {m : ℕ} (a i k : ℕ) (h : k < 2^i) :
    (powMod m a i k : ZMod m) = (a : ZMod m)^k := by
  induction i generalizing k with
  | zero =>
    rw [pow_zero] at h
    rw [show k = 0 by omega, powMod, Nat.cast_one, pow_zero]
  | succ i ih =>
    rw [pow_succ] at h
    rw [powMod]
    split
    · rw [ZMod.natCast_mod, Nat.cast_mul, Nat.cast_mul, ih _ (by omega), ← pow_add, ← pow_succ,
        show k / 2 + k / 2 + 1 = k by omega]
    · rw [ZMod.natCast_mod, Nat.cast_mul, ih _ (by omega), ← pow_add,
        show k / 2 + k / 2 = k by omega]

def exponent : ℕ := (p-1)/3
theorem certificate :
    3*exponent = p-1 ∧ exponent < 2^512 ∧ powMod p 7 512 exponent % p ≠ 1 % p := by
  decide +kernel

instance fieldPrime : Fact (Nat.Prime p) := ⟨bothPrime.1⟩

theorem nonCube (x : ZMod p) : x^3 ≠ 7 := by
  intro eq
  have h7 : (7 : ZMod p) ≠ 0 := by
    rw [← Nat.cast_ofNat]
    intro h
    have dv := (ZMod.natCast_eq_zero_iff 7 p).mp h
    have le := Nat.le_of_dvd (by decide : 0 < 7) dv
    exact (by decide +kernel : ¬ p ≤ 7) le
  have xne : x ≠ 0 := by
    intro e
    rw [e, zero_pow (by decide)] at eq
    exact h7 eq.symm
  apply certificate.2.2
  apply (ZMod.natCast_eq_natCast_iff' _ _ _).mp
  rw [powMod_ok _ _ _ certificate.2.1, Nat.cast_one, Nat.cast_ofNat, ← eq, ← pow_mul,
    certificate.1, ZMod.pow_card_sub_one_eq_one xne]
end Frozen512
