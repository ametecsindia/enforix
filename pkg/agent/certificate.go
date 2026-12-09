package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"enforix.in/enforix/pkg/devkey"
	"enforix.in/enforix/pkg/ipc"
	"enforix.in/enforix/pkg/posture"
	"enforix.in/enforix/pkg/report"
	"enforix.in/enforix/pkg/sign"
)

// InstallationCertificate renders the certificate, keeps a copy in the data
// folder (SYSTEM + Administrators only) and, where the platform supports it,
// saves one in the caller's Documents\ENFORIX folder.
func (a *Agent) InstallationCertificate(ctx context.Context, c ipc.Caller) (pdf []byte, saved []string, err error) {
	r, err := a.BuildReport(ctx)
	if err != nil {
		return nil, nil, err
	}
	in := &report.Installation{GeneratedAt: a.now(), Endpoint: r.Endpoint, PolicyName: r.PolicyName, PolicyMode: r.PolicyMode,
		DeviceKeyStore: map[string]string{"tpm": "TPM (non-exportable)"}[devkey.Kind], SetupBy: c.User, OrgLogo: r.OrgLogo}
	if in.PolicyName == "" {
		in.PolicyName, in.PolicyMode = "No policy applied yet", "Audit (nothing blocked)"
	}
	if in.DeviceKeyStore == "" {
		in.DeviceKeyStore = "Windows DPAPI (software)"
	}
	if acc := a.admin(); acc != nil {
		in.AdminUser, in.AdminEmail, in.RecoveryKeyCreated = acc.User, acc.Email, acc.RecoveryKey != ""
	}
	if v, _ := a.Store.Get("posture.facts"); v != "" {
		var f posture.Facts
		if json.Unmarshal([]byte(v), &f) == nil {
			h := f.Hardware
			in.Hardware = [][2]string{{"Manufacturer / model", h.Manufacturer + " " + h.Model}, {"Serial number", h.Serial}, {"Processor", h.CPU},
				{"Memory / disk", fmt.Sprintf("%d GB RAM, %d GB disk", h.RAMGB, h.DiskGB)}}
		}
	}
	ls := a.LicenceStatus()
	in.LicenceState = string(ls.State)
	in.LicenceType = "Not activated"
	if l := ls.Licence; l != nil {
		switch {
		case l.Trial && l.DeviceFingerprint == "":
			in.LicenceType = "Offline evaluation (trial)"
		case l.Trial:
			in.LicenceType = "Free trial"
		case l.Offline:
			in.LicenceType = "Annual licence (offline activation)"
		default:
			in.LicenceType = "Annual licence"
		}
		in.LicenceID, in.LicenceCustomer, in.ValidFrom, in.ValidUntil = l.LicenceID, l.CustomerName, l.ValidFrom, l.ValidUntil
	}
	var buf bytes.Buffer
	if err := report.InstallationPDF(in, &buf); err != nil {
		return nil, nil, err
	}
	name := "ENFORIX-Installation-Certificate-" + sign.InstallationID(a.EndpointID()) + ".pdf"
	dir := filepath.Join(a.cfg.DataDir, "certificates")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, nil, err
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, buf.Bytes(), 0600); err != nil {
		return nil, nil, err
	}
	saved = append(saved, p)
	if a.cfg.SaveForUser != nil && c.SID != "" && c.SID != systemSID {
		if dp, err := a.cfg.SaveForUser(c.SID, name, buf.Bytes()); err == nil {
			saved = append(saved, dp)
		} else {
			a.logAdmin(c, "certificate.documents_copy", "error", map[string]any{"error": err.Error()})
		}
	}
	a.logAdmin(c, "certificate.generated", "ok", map[string]any{"files": saved})
	return buf.Bytes(), saved, nil
}
