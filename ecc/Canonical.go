package ecc

import (
	"bytes"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
)

// IsCanonicalPublicKey reports whether u is a reduced Curve25519 u-coordinate
// of a point in the prime-order subgroup.
func IsCanonicalPublicKey(u [32]byte) bool {
	var x, one, num, den, y field.Element
	if _, err := x.SetBytes(u[:]); err != nil || !bytes.Equal(x.Bytes(), u[:]) {
		return false
	}
	one.One()
	// y = (u-1)/(u+1)
	num.Subtract(&x, &one)
	den.Add(&x, &one)
	y.Multiply(&num, den.Invert(&den))
	p, err := new(edwards25519.Point).SetBytes(y.Bytes())
	if err != nil {
		return false
	}
	var oneScalar [32]byte
	oneScalar[0] = 1
	lMinusOne, _ := edwards25519.NewScalar().SetCanonicalBytes(oneScalar[:])
	lMinusOne.Negate(lMinusOne)
	// [L]P = [L-1]P + P is the identity only in the prime-order subgroup.
	q := new(edwards25519.Point).ScalarMult(lMinusOne, p)
	q.Add(q, p)
	return q.Equal(edwards25519.NewIdentityPoint()) == 1
}
