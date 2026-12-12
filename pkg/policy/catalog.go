package policy

// Catalog is the single source of truth for every control category ENFORIX
// knows about: which actions it accepts, how it is (or is not) enforced on
// Windows, and the implementation status of that enforcement in this build.
// The desktop UI, reports and website feature claims must read from here so
// that no screen advertises an unimplemented capability.

type Module string

const (
	ModDevice  Module = "device"
	ModApp     Module = "application"
	ModWeb     Module = "web"
	ModMedia   Module = "media"
	ModData    Module = "data"
	ModNetwork Module = "network"
	ModSystem  Module = "system"
)

type Action string

const (
	Allow    Action = "allow"
	Block    Action = "block"
	ReadOnly Action = "readonly"
	Audit    Action = "audit" // record without blocking
)

// restrictiveness for deterministic tie-breaking (higher wins).
var restrictiveness = map[Action]int{Allow: 0, Audit: 1, ReadOnly: 2, Block: 3}

// EnforcementMethod is the classification required by the product brief (§17).
type EnforcementMethod string

const (
	Direct        EnforcementMethod = "directly_enforced"
	WindowsNative EnforcementMethod = "windows_integration"
	BrowserPolicy EnforcementMethod = "browser_integration"
	ThirdPartyPol EnforcementMethod = "third_party_service_policy"
	AuditOnly     EnforcementMethod = "audit_only"
	Unsupported   EnforcementMethod = "unsupported"
)

// ImplStatus is the honest state of the code in this build.
type ImplStatus string

const (
	Implemented  ImplStatus = "implemented_unverified" // code exists, not yet validated on Windows
	Verified     ImplStatus = "verified"               // validated on Windows test matrix (none yet)
	Planned      ImplStatus = "planned"                // policy model only; no enforcement adapter yet
	NotSupported ImplStatus = "unsupported"            // no reliable documented mechanism identified
)

type Category struct {
	ID        string
	Module    Module
	Title     string
	Actions   []Action
	Method    EnforcementMethod
	Mechanism string // documented Windows / browser mechanism
	Status    ImplStatus
	// TargetFields lists which Target fields identify an item in this
	// category (used for validation and the UI).
	TargetFields []string
	Limitation   string
}

var allActs = []Action{Allow, Block, Audit}
var storageActs = []Action{Allow, Block, ReadOnly, Audit}
var devFields = []string{"device_class", "vendor_id", "product_id", "serial", "instance_id"}
var appFields = []string{"publisher", "product_name", "file_hash", "path", "package_family"}
var webFields = []string{"domain"}

const rsa = `HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices (documented "Removable Storage Access" Group Policy registry values)`

var Catalog = []Category{
	// ---- Device control
	{ID: "usb_storage", Module: ModDevice, Title: "USB mass storage, pen drives, external HDD/SSD", Actions: storageActs, Method: WindowsNative, Mechanism: rsa + `; "approved devices only" uses Device Installation Restrictions (deny USBSTOR\Disk, allow approved instance/VID-PID IDs, layered)`, Status: Implemented, TargetFields: devFields,
		Limitation: "Machine-wide; per-Windows-user scope not supported. Approved devices must be identified by device instance ID or VID/PID; a serial number alone cannot be enforced."},
	{ID: "sd_card", Module: ModDevice, Title: "SD cards and memory card readers", Actions: storageActs, Method: WindowsNative, Mechanism: rsa + " (Removable Disks class)", Status: Implemented, TargetFields: devFields,
		Limitation: "Shares the Removable Disks class with USB storage; follows the USB storage setting."},
	{ID: "cd_dvd", Module: ModDevice, Title: "CD/DVD drives", Actions: storageActs, Method: WindowsNative, Mechanism: rsa + " (CD and DVD class)", Status: Implemented, TargetFields: devFields},
	{ID: "mobile_mtp", Module: ModDevice, Title: "Mobile phone MTP/PTP file transfer", Actions: storageActs, Method: WindowsNative, Mechanism: rsa + " (WPD Devices class)", Status: Implemented, TargetFields: devFields,
		Limitation: "Charging continues. Phones exposing a USB mass-storage interface follow the USB storage setting."},
	{ID: "bluetooth_transfer", Module: ModDevice, Title: "Bluetooth file transfer (OBEX)", Actions: allActs, Method: WindowsNative, Mechanism: "Not available in this version", Status: Planned, TargetFields: devFields},
	{ID: "bluetooth_adapter", Module: ModDevice, Title: "Bluetooth adapters", Actions: allActs, Method: WindowsNative, Mechanism: "Device Installation Restrictions by setup class {e0cbf06c-cd8b-4647-bb8a-263b43f0f974}", Status: Implemented, TargetFields: devFields,
		Limitation: "Blocking the adapter also blocks approved Bluetooth headsets."},
	{ID: "usb_network", Module: ModDevice, Title: "USB tethering and USB network adapters", Actions: allActs, Method: WindowsNative, Mechanism: "Device Installation Restrictions: deny RNDIS/NCM/ECM compatible IDs (retroactive)", Status: Implemented, TargetFields: devFields},
	{ID: "printer", Module: ModDevice, Title: "Printers", Actions: allActs, Method: WindowsNative, Mechanism: "Device Installation Restrictions: deny Printer and PrintQueue classes, allow approved device IDs (non-retroactive)", Status: Implemented, TargetFields: devFields},
	{ID: "virtual_printer", Module: ModData, Title: "Virtual printers (Print to PDF/XPS)", Actions: allActs, Method: WindowsNative, Mechanism: "Not available in this version", Status: Planned, TargetFields: []string{"product_name"}},
	{ID: "scanner", Module: ModDevice, Title: "Scanners", Actions: allActs, Method: WindowsNative, Mechanism: "Device Installation Restrictions (Image class)", Status: Implemented, TargetFields: devFields},
	{ID: "webcam", Module: ModMedia, Title: "Camera access", Actions: allActs, Method: WindowsNative, Mechanism: `AppPrivacy LetAppsAccessCamera=2 + device-wide ConsentStore webcam=Deny`, Status: Implemented, TargetFields: appFields,
		Limitation: "All-or-nothing: no per-application approval. Blocking breaks video calls."},
	{ID: "microphone", Module: ModMedia, Title: "Microphone access", Actions: allActs, Method: WindowsNative, Mechanism: "AppPrivacy LetAppsAccessMicrophone=2 + device-wide ConsentStore microphone=Deny", Status: Implemented, TargetFields: appFields,
		Limitation: "Blocking the microphone globally breaks Meet/Teams/SmartDCM calls; prefer per-service browser policy."},

	// ---- Application control
	{ID: "app_execution", Module: ModApp, Title: "Application allow/block lists", Actions: allActs, Method: WindowsNative, Mechanism: "App Control for Business (WDAC) supplemental-style base policy: allow-all plus deny rules by product name, file name or Authenticode hash; compiled with ConvertFrom-CIPolicy, activated with CiTool (Win11) or the CI WMI provider (Win10)", Status: Implemented, TargetFields: appFields,
		Limitation: "Deny-list only: a whole-category block of every application is refused. File-name rules can be bypassed by renaming; prefer product name or hash."},
	{ID: "app_installers", Module: ModApp, Title: "Unauthorised installers (EXE/MSI)", Actions: allActs, Method: WindowsNative, Mechanism: "Windows Installer DisableMSI=1 for MSI packages; named EXE installers through App Control deny rules", Status: Implemented, TargetFields: appFields,
		Limitation: "Block stops setup files (.msi) that a normal Windows user starts. Installs run by a Windows administrator, and ENFORIX updates, still work. Setup programs (.exe) are blocked only when you add them as application rules."},
	{ID: "scripts", Module: ModApp, Title: "Script execution (VBScript, JScript)", Actions: allActs, Method: WindowsNative, Mechanism: "Windows Script Host Enabled=0 (HKLM)", Status: Implemented, TargetFields: appFields,
		Limitation: "Blocks wscript/cscript only. PowerShell is not restricted (ENFORIX uses it for the security assessment)."},
	{ID: "remote_access_apps", Module: ModApp, Title: "Unauthorised remote-access applications", Actions: allActs, Method: WindowsNative, Mechanism: "App Control deny rules for a curated list (AnyDesk, TeamViewer, RustDesk, UltraViewer, AeroAdmin, Supremo, Ammyy Admin, RemotePC, Chrome Remote Desktop host)", Status: Implemented, TargetFields: appFields,
		Limitation: "Curated list matched by product and file name; approved tools can be excepted by allow rules. Unknown or renamed tools are not detected."},

	// ---- Web
	{ID: "web_domain", Module: ModWeb, Title: "Website allow/block by domain", Actions: allActs, Method: BrowserPolicy, Mechanism: `Chrome, Edge & Brave enterprise policies URLBlocklist / URLAllowlist (HKLM\SOFTWARE\Policies\Google\Chrome, ...\Microsoft\Edge, ...\BraveSoftware\Brave); Firefox enterprise policy WebsiteFilter (...\Mozilla\Firefox)`, Status: Implemented, TargetFields: webFields,
		Limitation: "Covers Chrome, Edge, Brave and Firefox. Opera, portable and other browsers do not read these policies: block them as programs on the Application Control page."},
	{ID: "web_category", Module: ModWeb, Title: "Website categories", Actions: allActs, Method: BrowserPolicy, Mechanism: "Category expanded to curated domain lists, then URLBlocklist", Status: Implemented, TargetFields: []string{"web_category"},
		Limitation: "Categories are curated domain lists shipped with templates, not a live categorisation service."},
	{ID: "browser_upload", Module: ModWeb, Title: "File uploads from Chrome and Edge (all websites)", Actions: []Action{Allow, Block}, Method: BrowserPolicy, Mechanism: "Chrome/Edge/Brave AllowFileSelectionDialogs=0 (the \"choose file\" window never opens; Firefox has no such policy)", Status: Implemented,
		Limitation: "Applies to every website: Chrome and Edge on Windows have no per-website upload policy (per-site upload control needs Chrome Enterprise Premium or Microsoft Purview DLP). Dragging a file onto a web page is not stopped. Downloads are saved straight to the Downloads folder because the Save As window is also turned off."},
	{ID: "encrypted_dns", Module: ModWeb, Title: "Browser DNS-over-HTTPS bypass", Actions: allActs, Method: BrowserPolicy, Mechanism: "Chrome/Edge/Brave DnsOverHttpsMode=off; Firefox DNSOverHTTPS Enabled=0 (locked)", Status: Implemented},

	// ---- Media (service profiles)
	{ID: "media_streaming", Module: ModMedia, Title: "Entertainment streaming services", Actions: allActs, Method: BrowserPolicy, Mechanism: "Exact service domains in URLBlocklist; never shared CDN domains", Status: Implemented, TargetFields: webFields,
		Limitation: "Blocks the streaming service's site, not arbitrary video. Embedded players on other sites are not detected."},
	{ID: "screen_share", Module: ModMedia, Title: "Browser screen sharing", Actions: allActs, Method: BrowserPolicy, Mechanism: "Chrome/Edge ScreenCaptureAllowed / ScreenCaptureAllowedByOrigins", Status: Planned, TargetFields: webFields},

	// ---- Data protection
	{ID: "personal_cloud", Module: ModData, Title: "Unauthorised cloud storage and file-sharing sites", Actions: allActs, Method: BrowserPolicy, Mechanism: "URLBlocklist via web_category cloud_storage / file_sharing", Status: Implemented, TargetFields: webFields},
	{ID: "screen_capture", Module: ModData, Title: "Screen capture prevention", Actions: allActs, Method: Unsupported, Mechanism: "No documented system-wide mechanism; per-application SetWindowDisplayAffinity only", Status: NotSupported,
		Limitation: "ENFORIX never captures screenshots. Blocking screenshots is not offered because Windows has no reliable setting for it."},
	{ID: "clipboard", Module: ModData, Title: "Clipboard transfer restriction", Actions: allActs, Method: Unsupported, Mechanism: "None system-wide without content inspection", Status: NotSupported},

	// ---- Network
	{ID: "firewall_state", Module: ModNetwork, Title: "Windows Firewall profiles", Actions: []Action{Audit}, Method: AuditOnly, Mechanism: "Get-NetFirewallProfile (assessment only; ENFORIX does not change firewall policy)", Status: Implemented},
	{ID: "vpn_proxy_apps", Module: ModNetwork, Title: "Unauthorised VPN / proxy applications", Actions: allActs, Method: WindowsNative, Mechanism: "WDAC deny rules + proxy setting assessment", Status: Planned, TargetFields: appFields},
}

var catalogByID = func() map[string]*Category {
	m := map[string]*Category{}
	for i := range Catalog {
		m[Catalog[i].ID] = &Catalog[i]
	}
	return m
}()

func LookupCategory(id string) (*Category, bool) {
	c, ok := catalogByID[id]
	return c, ok
}

func (c *Category) Supports(a Action) bool {
	for _, x := range c.Actions {
		if x == a {
			return true
		}
	}
	return false
}
