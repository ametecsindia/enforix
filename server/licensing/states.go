package licensing

import (
	"errors"
	"log/slog"

	"github.com/jackc/pgx/v5/pgconn"
)

// States are the GST state / union territory codes (place of supply).
var States = []struct{ Code, Name string }{
	{"35", "Andaman and Nicobar Islands"}, {"37", "Andhra Pradesh"}, {"12", "Arunachal Pradesh"},
	{"18", "Assam"}, {"10", "Bihar"}, {"04", "Chandigarh"}, {"22", "Chhattisgarh"},
	{"26", "Dadra and Nagar Haveli and Daman and Diu"}, {"07", "Delhi"}, {"30", "Goa"},
	{"24", "Gujarat"}, {"06", "Haryana"}, {"02", "Himachal Pradesh"}, {"01", "Jammu and Kashmir"},
	{"20", "Jharkhand"}, {"29", "Karnataka"}, {"32", "Kerala"}, {"38", "Ladakh"},
	{"31", "Lakshadweep"}, {"23", "Madhya Pradesh"}, {"27", "Maharashtra"}, {"14", "Manipur"},
	{"17", "Meghalaya"}, {"15", "Mizoram"}, {"13", "Nagaland"}, {"21", "Odisha"},
	{"34", "Puducherry"}, {"03", "Punjab"}, {"08", "Rajasthan"}, {"11", "Sikkim"},
	{"33", "Tamil Nadu"}, {"36", "Telangana"}, {"16", "Tripura"}, {"09", "Uttar Pradesh"},
	{"05", "Uttarakhand"}, {"19", "West Bengal"}, {"97", "Other Territory"},
}

// StateName returns the state for a GST code, or "" when the code is unknown.
func StateName(code string) string {
	for _, s := range States {
		if s.Code == code {
			return s.Name
		}
	}
	return ""
}

// checkCustomer gives a plain-language reason a customer record is refused.
func checkCustomer(in *CustomerIn) error {
	if n := len([]rune(in.Name)); n < 2 || n > 200 {
		return fail(400, "bad_name", "Enter the organisation name (2 to 200 characters).")
	}
	if in.GSTIN != nil && !ValidGSTIN(*in.GSTIN) {
		return fail(400, "bad_gstin", "That GSTIN is not valid (format or check digit).")
	}
	if in.StateCode != nil && StateName(*in.StateCode) == "" {
		return fail(400, "bad_state", "Choose your state from the list.")
	}
	if in.GSTIN != nil && in.StateCode != nil && (*in.GSTIN)[:2] != *in.StateCode {
		return fail(400, "state_mismatch", "The GSTIN belongs to "+StateName((*in.GSTIN)[:2])+" (code "+(*in.GSTIN)[:2]+"), but the state chosen is "+StateName(*in.StateCode)+". Choose the state of the GST registration.")
	}
	return nil
}

var friendlyConstraint = map[string]string{
	"customers_name_check":       "Enter the organisation name (2 to 200 characters).",
	"customers_gstin_check":      "That GSTIN is not valid.",
	"customers_gstin_unique":     "An organisation with this GSTIN is already registered.",
	"customers_state_code_check": "Choose your state from the list.",
	"customers_phone_check":      "Enter the phone number as +91 followed by 10 digits.",
	"subscriptions_seats_check":  "Seats must be between 1 and 100000.",
	"subscriptions_one_trial":    "This organisation has already used its free trial.",
}

// pgMsg turns a database error into text that is safe to show a customer or
// staff member; the raw error goes to the server log only.
func pgMsg(err error) string {
	slog.Warn("database refused a change", "err", err)
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		if m, ok := friendlyConstraint[pe.ConstraintName]; ok {
			return m
		}
	}
	return "The details were not accepted. Check the fields and try again."
}
