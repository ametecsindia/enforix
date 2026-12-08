package licence

import "fmt"

// Commercial lifecycle (master instruction §8). Stored states are the ones
// changed by explicit events; "available", "expiring soon", "grace period"
// and "expired" are derived from dates and seat counts, never stored, so
// they cannot drift out of sync with the clock.
//
// Subscription (an organisation's pool of N seats for a term):
//   created -> payment_pending -> paid -> (renewed: stays paid, new term)
//   created|payment_pending -> cancelled
//   paid -> revoked (fraud / chargeback; Central admin with reason)
//   complimentary and trial subscriptions are created directly as paid
//   with an approval record.
// Activation (one seat used by one device):
//   active -> released    (device receipt or admin; seat returns to pool)
//   active -> transferred (replacement PC approved; seat moves)
//   active -> revoked     (admin; offline devices keep working until their
//                          signed licence expires — revocation is not instant)

type SubState string

const (
	SubCreated        SubState = "created"
	SubPaymentPending SubState = "payment_pending"
	SubPaid           SubState = "paid"
	SubCancelled      SubState = "cancelled"
	SubRevoked        SubState = "revoked"
)

type ActState string

const (
	ActActive      ActState = "active"
	ActReleased    ActState = "released"
	ActTransferred ActState = "transferred"
	ActRevoked     ActState = "revoked"
)

var subTransitions = map[SubState][]SubState{
	SubCreated:        {SubPaymentPending, SubPaid, SubCancelled},
	SubPaymentPending: {SubPaid, SubCancelled},
	SubPaid:           {SubRevoked},
}

var actTransitions = map[ActState][]ActState{
	ActActive: {ActReleased, ActTransferred, ActRevoked},
}

func can[T comparable](m map[T][]T, from, to T) bool {
	for _, x := range m[from] {
		if x == to {
			return true
		}
	}
	return false
}

func CheckSubTransition(from, to SubState) error {
	if !can(subTransitions, from, to) {
		return fmt.Errorf("invalid subscription transition %s -> %s", from, to)
	}
	return nil
}

func CheckActTransition(from, to ActState) error {
	if !can(actTransitions, from, to) {
		return fmt.Errorf("invalid activation transition %s -> %s", from, to)
	}
	return nil
}
