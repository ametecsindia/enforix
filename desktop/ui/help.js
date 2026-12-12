// ENFORIX on-screen help (0.1.8): an "i" icon next to every page title,
// card, field and table column. Hover, focus or click it to read what the
// item is, why it is there and how to use it. Plain words only (user rule:
// no internal development wording on screen).
'use strict';
(() => {
  // Page help: what the page is, why it matters, how to use it.
  const PAGES = {
    overview: ['The protection summary for this PC.', 'Shows at a glance whether ENFORIX is protecting this PC as the policy says.', 'Look at the result next to each setting. "Not working" or "Check this" needs attention: open the matching page from the menu to see why. Click Check now to check every setting again.'],
    device: ['Rules for USB drives, memory cards, phones, CD/DVD, Bluetooth, printers, scanners, cameras and network dongles.', 'Pen drives and phones are the most common way company data leaves a PC and malware comes in.', 'Choose Allow, Block, Read-only or Audit only for each type of device, then save. To let one company pen drive work, add it under Approved and blocked devices or as an exception.'],
    application: ['Rules for programs: remote-access tools, torrent programs and any program you add.', 'Stops staff installing or running programs that can leak data or let outsiders control the PC.', 'Choose a setting for each program group. Add a program by its file name (for example anydesk.exe) to block it or only record its use.'],
    web: ['Rules for websites in Chrome, Edge, Brave and Firefox (Opera and other browsers: block them as programs).', 'Blocks risky or time-wasting websites and, if you choose, allows only the websites your staff need for work.', 'Pick the website mode, then add websites to the Allowed or Blocked list (one at a time, from a ready-made list, or by uploading a file). Use Test a website to see what will happen to an address.'],
    media: ['Rules for video, music and social media services.', 'Streaming and social media waste bandwidth and work time and can be used to share files.', 'Choose a setting for each service type. The table shows how the current policy treats each well-known service.'],
    data: ['Rules that stop company files leaving the PC: cloud storage, file-sharing sites, "Print to PDF" printers and screen capture.', 'These are common ways to copy data out of the office without a pen drive.', 'Choose Block or Audit only for each item and save. Use exceptions for the few staff who really need one.'],
    network: ['Rules for network connections such as phone tethering, USB network dongles and Wi-Fi hotspots.', 'A second internet connection can bypass the office firewall and its monitoring.', 'Choose a setting for each item and save.'],
    system: ['A health check of Windows security on this PC: antivirus, updates, BitLocker, firewall, passwords, screen lock and more.', 'Auditors check these. ENFORIX checks them the way an auditor would, but does not change them.', 'Click Run assessment. Fix items marked "Not working" or "Check this" using the What to do column, then run it again.'],
    policies: ['The security policy in force on this PC, and ready-made templates to choose from.', 'A policy is the full set of rules ENFORIX applies. Templates give you a sensible starting point for your type of business.', 'Click View and edit on a template to see and change its rules, then preview and apply it. Start in Audit mode (records only) and switch to Enforce when you are happy. Version history lets you go back to an earlier policy.'],
    approved: ['Permanent exceptions: a device, website or program that is allowed even though the policy blocks it.', 'Lets one approved item work without weakening the rule for everything else.', 'Follow the four steps: what to allow, choose it, give the reason, then save. The reason and your name appear in audit reports. Remove an exception when it is no longer needed.'],
    temporary: ['Exceptions that end by themselves after the time you choose.', 'For one-off needs, such as copying files for an auditor, without anyone having to remember to remove them.', 'Follow the steps, choose how long (for example 1 hour), give the reason and save. ENFORIX removes it automatically when the time is up, even after a restart.'],
    importexport: ['Copy this PC\'s policy to other PCs of your organisation.', 'Set up one PC carefully, then give every other PC exactly the same rules.', 'Click Export to save a signed .enfxpolicy file. On another PC, open this page, choose the file under Import, check the preview and apply. Files from another organisation are refused.'],
    events: ['What ENFORIX saw on this PC: things blocked, settings changed by someone else, settings deleted and restored, protection started or stopped, licence and clock problems.', 'Answers "what happened to this PC\'s protection?" for you and your auditor.', 'Read the newest entries at the top. Repeated blocks or "changed by someone else" are worth looking into.'],
    auditlog: ['Who changed what in ENFORIX: policy changes, exceptions, reports, sign-ins, sharing and uninstall permission, with the Windows user and time.', 'Auditors ask for a record of every administrator action. The record is tamper-evident: if anyone edits or deletes entries, ENFORIX reports it.', 'Read the newest entries at the top. Use Audit Reports > Administrator Audit Report to give the auditor a signed copy.'],
    reports: ['Signed reports about this PC for your auditor.', 'Gives evidence of how this PC is protected, with your company logo, that cannot be altered without detection.', 'Choose a report type (or All reports) and click Generate report. The PDF, CSV and signed evidence file are saved in Documents\\ENFORIX.'],
    officenet: ['One combined report for all ENFORIX PCs in your office, collected over the office network.', 'Saves visiting every PC to collect reports. Nothing goes to the internet.', 'On one PC (the collecting PC) note the Installation ID. On every other PC, type that ID under Share this PC\'s reports. Then, on the collecting PC, list the PCs and click Collect and build combined report.'],
    hardware: ['The computer\'s make, model, serial number, processor, memory, disk, Windows version and attached devices.', 'Auditors ask for an asset list. It also helps identify a device to approve.', 'This is filled by the last assessment. Run one in System Security to refresh it.'],
    software: ['Programs installed on this PC.', 'Auditors ask for it, and it shows unwanted programs such as remote-access or torrent tools.', 'Type in Search to find a program. Run an assessment in System Security to refresh the list.'],
    pcdetails: ['Who this PC belongs to and how your organisation identifies it.', 'These details appear on this PC\'s reports so an auditor knows whose PC it is. They stay on this PC and are not sent to Ametecs or other PCs.', 'Type the details and click Save. Fields you leave empty are not shown on reports.'],
    licence: ['The ENFORIX licence of this PC.', 'A valid licence keeps updates, online checks and signed reports working. If it expires, protection carries on with the last policy.', 'Type the activation code from the customer portal and click Activate online. Without internet, create an offline request file and import the licence file you get back.'],
    updates: ['New versions of ENFORIX.', 'Updates fix problems and add protection. Every update is checked for Ametecs\' signature before it is installed.', 'Click Check for updates, then Download, verify and install. Without internet, copy the update files to a folder and use Offline update.'],
    settings: ['Company details for reports, the ENFORIX administrator account, and emergency recovery.', 'Keeps reports branded correctly and lets you recover safely if a rule blocks something important.', 'Set your organisation, branch and logo once. Change the administrator password here. Use emergency recovery only if ENFORIX is blocking urgent work.'],
    help: ['How to get help with ENFORIX.', 'If something does not work, a support file helps Ametecs solve it quickly.', 'Click the diagnostics button to save a support file (it has no personal data) and send it with your question.'],
    about: ['The ENFORIX version and company details.', 'Support may ask for your version number.', 'Nothing to change here.'],
  };
  // Field, card and column help. Keys are the label text as shown; "*" at the end matches the beginning.
  const F = {
    // policy templates (cards on Security Policies)
    'Banking Recovery Agency*': 'For agencies that handle bank customer data for collections. Blocks pen drives, non-work website types and AI tools.\nHow to use: View and edit, then preview and apply (Audit mode first).',
    'Banking High Security*': 'The strictest template, for bank contracts that require locked-down PCs. Programs that are not approved are recorded; block a program by adding it in View and edit.',
    'NBFC Recovery Agency*': 'Like Banking Recovery Agency, but AI tools are recorded instead of blocked.',
    'BPO Security*': 'For BPOs and call centres: pen drives and distracting or file-sharing websites blocked.',
    'Corporate Security*': 'For general offices: pen drive use is recorded, gambling and anonymiser websites blocked.',
    'Accounts & Finance*': 'For accounts teams: pen drives read-only (to import statements), no uploads to cloud or file-sharing sites.',
    'Custom Security Policy*': 'An empty starting point in Audit mode. Add your own rules with View and edit.',
    'Audit Only*': 'Checks the Banking Recovery Agency rules without blocking anything, so you can see the effect safely first.',
    'Block chosen websites*': 'Every website opens except those in the Blocked list and blocked categories.',
    'Only allowed websites*': 'Only websites in the Allowed list open. Use for strict desks that need a few websites.',
    // key/value rows
    'Computer': 'The Windows name of this PC.', 'Manufacturer': 'The company that made the PC.', 'Model': 'The PC model.',
    'Serial number': 'The serial number printed on the PC, used in your asset register.', 'Processor': 'The CPU.', 'Memory': 'Installed RAM.', 'Disk': 'Size of the system disk.',
    'Operating system': 'Windows edition, version and build. Auditors check that it is still supported by Microsoft.',
    'TPM': 'The security chip used by BitLocker and Windows security. Version 2.0 is expected.',
    'Secure Boot': 'Stops harmful software loading before Windows starts. It should be on.',
    'Plan': 'The ENFORIX licence edition.', 'Valid from': 'The day the licence started.', 'Valid until': 'The day the licence ends. Renew before this date.',
    'Grace period ends': 'After the end date, ENFORIX keeps working normally until this day.', 'Days remaining': 'Days left until the licence ends.',
    'Activation': 'Whether the licence was activated online or from a file.', 'Licence ID': 'The reference Ametecs uses for this licence.',
    'Next online check': 'When ENFORIX will next check the licence online.', 'Last online check': 'When ENFORIX last asked the licence server about this licence. It asks every 5 minutes, so a revoke or renewal in ENFORIX Central shows here within about 5 minutes.', 'Trial started': 'When the free trial started on this PC (its first activation).', 'Trial ends': 'The free trial ends on this date. Buy a licence to continue.',
    // shared
    'Control': 'What it is: one protection item, such as USB storage.\nHow to use: read the plain explanation under its name; Details shows the exact Windows setting.',
    'Setting': 'What it is: what ENFORIX does for this item: Allow, Block, Read-only or Audit only.\nWhy: lets you choose how strict to be.\nHow to use: pick a value and save. Audit only records use without blocking.',
    'How it works': 'What it is: how ENFORIX applies this item (a Windows setting, a Chrome and Edge setting, or a check only).\nWhy: tells you how strong the protection is.',
    'Last check on this PC': 'What it is: the result when ENFORIX last read the setting back from Windows.\nHow to use: Working is good. Not working or Check this needs attention: open Details.',
    'Result': 'What it is: Working, Not working, Check this, Set - not tested yet, or Not available.\nWhy: shows whether the rule is really in place.\nHow to use: act on anything that is not Working.',
    'What it means': 'A plain explanation of the result.',
    'What to do': 'The step that fixes the item, in plain words.',
    'Check of each setting*': 'What it is: every rule of the current policy and whether it is in place now.\nHow to use: click Check now after making changes.',
    'Status': 'What it is: the current state of this item.',
    'Reason': 'Why the policy treats it this way.',
    'Reason (required, shown in audit reports)': 'What it is: why this exception is needed.\nWhy: auditors ask why each rule was relaxed; your answer is in every report.\nHow to use: write who needs it and why, for example "Accounts team copies bank statements".',
    'Time': 'When it happened, in Indian Standard Time.',
    'What happened': 'A plain description of the event.',
    'By': 'The Windows user (or ENFORIX itself) that did it.',
    'When': 'Date and time in Indian Standard Time.',
    'Name': 'Name of the item as Windows reports it.',
    'Organisation': 'What it is: your company name.\nWhy: printed at the top of every report.\nHow to use: type the full legal name, for example "ABC Finance Pvt Ltd". With a customer licence, the licensed name is used.',
    'Branch': 'What it is: the office or branch where this PC is.\nWhy: shown on reports and in the combined office report.\nHow to use: for example "Kondapur branch".',
    'Branch / location': 'What it is: the office or branch where this PC is.\nWhy: shown on reports.\nHow to use: for example "Kondapur branch".',
    'Asset ID': 'What it is: your company\'s asset tag for this PC.\nWhy: lets auditors match the report to your asset register.\nHow to use: type the tag number stuck on the PC, for example "IT-0042".',
    'Asset tag / ID': 'What it is: your company\'s asset tag for this PC.\nWhy: lets auditors match the report to your asset register.\nHow to use: type the tag number stuck on the PC, for example "IT-0042".',
    'User name': 'What it is: the ENFORIX administrator\'s user name (not the Windows user name).\nHow to use: type the name chosen at setup.',
    'Password': 'What it is: the ENFORIX administrator password.\nWhy: only the ENFORIX administrator can change rules or allow uninstall.\nHow to use: at least 10 characters, not containing the user name.',
    'Password (10+ characters, not containing the user name)': 'What it is: the password for the ENFORIX administrator.\nWhy: protects every change to ENFORIX.\nHow to use: at least 10 characters, not containing the user name. Keep it safe; the recovery key resets it.',
    'Repeat password': 'Type the same password again to avoid typing mistakes.',
    'Current password': 'Your present ENFORIX administrator password, to prove it is you.',
    'New password (10+ characters, not containing the user name)': 'What it is: the new ENFORIX administrator password.\nHow to use: at least 10 characters, not containing the user name.',
    'Repeat new password': 'Type the new password again to avoid typing mistakes.',
    'Recovery key': 'What it is: the long key shown once at setup.\nWhy: resets the administrator password without e-mail or internet.\nHow to use: type it exactly as printed, then choose a new password.',
    'Code from the e-mail': 'What it is: the reset code ENFORIX e-mailed to the recovery address.\nHow to use: type it within 15 minutes.',
    'Recovery e-mail (for password reset codes)': 'What it is: an e-mail address of the ENFORIX administrator.\nWhy: password reset codes are sent here.\nHow to use: use a mailbox the administrator can always open.',
    'Recovery e-mail': 'Where password reset codes are sent. Change it if the administrator changes.',
    // devices
    'Approved and blocked devices': 'What it is: specific devices that are always allowed or always blocked, whatever the rule for their type.\nHow to use: add a company pen drive here so it keeps working while other pen drives are blocked.',
    'Devices present at last assessment*': 'What it is: devices found on this PC at the last assessment.\nHow to use: approve or block one from here instead of typing its ID.',
    'Device': 'The device name Windows shows.',
    'What it is': 'The type of device in plain words.',
    'Instance ID': 'What it is: Windows\' unique ID for this exact device.\nWhy: lets ENFORIX approve one pen drive and not all pen drives of that model.',
    'Type of device': 'What it is: the kind of device to allow (pen drive, phone, printer and so on).\nHow to use: choose the type, then pick the device.',
    'Access': 'What it is: what the device may do: full access or read-only.\nHow to use: choose Read-only when staff only need to open files from it.',
    'Device seen on this PC': 'What it is: devices that have been connected to this PC.\nHow to use: plug the device in, run an assessment, then pick it here.',
    'Device instance ID (or leave empty and use VID/PID)': 'What it is: Windows\' unique ID for one device (Device Manager > Properties > Details > Device instance path).\nHow to use: paste it, or leave it empty and fill VID and PID to cover every device of that model.',
    'VID': 'Vendor ID: 4 characters that identify the maker (from Device Manager > Hardware Ids, after VID_).',
    'PID': 'Product ID: 4 characters that identify the model (from Device Manager > Hardware Ids, after PID_).',
    'Serial number (optional)': 'What it is: the device\'s serial number.\nWhy: recorded for your reference. Windows cannot enforce a rule by serial number alone, so also give the instance ID or VID/PID.',
    'Name (your description)': 'A name you will recognise, for example "Accounts pen drive 1".',
    'Type': 'The kind of device.',
    // programs
    'Programs blocked, recorded or allowed': 'What it is: the program rules of the current policy.\nHow to use: change a rule\'s setting or remove it; add new programs below.',
    'Add a program': 'What it is: a new program rule.\nHow to use: type the program\'s file name (for example anydesk.exe), choose Block or Audit only and add it.',
    'Program file name': 'What it is: the program\'s file name, for example anydesk.exe.\nHow to use: find it in Task Manager > Details while the program runs.',
    'Rule': 'What ENFORIX does with it.',
    'Device, website or program': 'The item this rule or exception is about.',
    // web
    'Website mode': 'What it is: how ENFORIX treats websites.\nBlock chosen websites: everything opens except the Blocked list.\nOnly allowed websites: only the Allowed list opens; everything else is blocked.\nHow to use: start with Block chosen websites; use Only allowed for strict desks.',
    'Allowed websites*': 'What it is: websites that always open, in either mode.\nHow to use: add the websites staff need for work, for example your bank or SmartDCM.',
    'Blocked websites': 'What it is: websites that never open on this PC.\nHow to use: add a website, or pick a ready-made list below.',
    'Test a website': 'What it is: a quick check of what ENFORIX will do with an address.\nHow to use: type the address and click Test.',
    'Add common websites': 'What it is: ready-made lists (banks, government, AI tools and more).\nHow to use: tick the websites you want and add them to Allowed or Blocked.',
    'Upload a website list': 'What it is: add many websites at once from a .txt or .csv file.\nHow to use: download the sample, fill it, upload it and check the preview before adding.',
    'Website categories': 'What it is: groups of websites, such as gambling or streaming.\nHow to use: choose a setting for each group.',
    'Category': 'The group of websites.',
    'What it covers': 'Examples of the websites in this group.',
    'Website': 'What it is: the website address to allow, for example youtube.com.\nHow to use: type the address without https://. Sub-addresses (www.) are included.',
    'Other websites': 'Type more websites your staff need, one at a time.',
    // media
    'How the current policy treats these services': 'What it is: well-known services and whether the current policy allows them.\nHow to use: change the settings above if a service is treated the wrong way.',
    'Service': 'The name of the service.',
    'Domain': 'The website address of the service.',
    'Decision': 'Allowed or blocked under the current policy.',
    // system
    'Assessment*': 'What it is: the time of the last Windows security check.\nHow to use: click Run assessment to check again after fixing something.',
    'Item': 'The Windows feature that was checked.',
    'Notes': 'Things this policy cannot do on this PC, in plain words.',
    'What was checked': 'The Windows security item that was checked.',
    // policies
    'Effective policy': 'What it is: the policy in force on this PC now, its version and whether it is in Audit or Enforce mode.\nHow to use: Audit records only; Enforce blocks. Change it by applying a template.',
    'Version history': 'What it is: every policy applied on this PC.\nWhy: lets you see what changed and go back.\nHow to use: Roll back re-applies the previous policy.',
    '#': 'The order in which policies were applied.',
    'Policy': 'The policy name and version.',
    'Policy impact preview*': 'What it is: what will change on this PC before anything is applied.\nHow to use: read the changes and notes, then confirm or cancel.',
    'Windows settings that will change*': 'The exact Windows and browser settings that ENFORIX will write.',
    'Conflicts with other policy sources (left untouched)': 'Settings already set by your IT team (Group Policy or other tools). ENFORIX does not overwrite them and reports them as "Check this".',
    'Notes and limitations': 'Things this policy cannot do on this PC, in plain words.',
    // exceptions
    'Current approved exceptions': 'What it is: every permanent exception on this PC.\nHow to use: remove one when it is no longer needed.',
    'Current temporary exceptions': 'What it is: exceptions that end by themselves, with their end time.',
    'New permanent exception': 'What it is: allow one device, website or program that the policy blocks.\nHow to use: follow steps 1 to 4.',
    'New temporary exception': 'What it is: allow something for a limited time.\nHow to use: follow steps 1 to 4 and choose how long.',
    '1. What do you want to allow?': 'Choose a device, a website, a program, or a whole control (use a whole control only for a short time).',
    '2. Choose it': 'Pick the exact item to allow.',
    '3. Why?': 'Write the reason. It appears in audit reports.',
    '3. For how long, and why?': 'Choose how long the exception lasts and write the reason.',
    '4. Who it applies to': 'Exceptions apply to everyone who uses this PC.',
    'Allow for': 'What it is: how long the exception lasts.\nHow to use: choose the shortest time that is enough. ENFORIX removes it automatically.',
    'Devices': 'Device exceptions.', 'Websites': 'Website exceptions.', 'Programs': 'Program exceptions.', 'Whole controls': 'Exceptions that relax a whole control.',
    // import/export
    'Export': 'What it is: save this PC\'s policy as a signed .enfxpolicy file.\nHow to use: copy the file to the other PCs and import it there.',
    'Import': 'What it is: load a policy file exported from another PC of your organisation, or a policy in the sample format.\nHow to use: choose the file, check the preview and apply.',
    // reports
    'Generate a report': 'What it is: makes a signed report about this PC.\nHow to use: choose the report type and click Generate report. Files go to Documents\\ENFORIX.',
    'Report type': 'What it is: which report to make.\nAll reports: every report type from one check of the PC.\nEndpoint Security Assessment: the full report, and the one to give the Audit Consolidator or the collecting PC.\nThe others are focused views for the auditor.',
    'Report types': 'What each report type contains.',
    // office network
    'Collect from office PCs': 'What it is: builds one report for all ENFORIX PCs that share with this PC.\nHow to use: give this PC\'s Installation ID to the other PCs, list them below, then click Collect.',
    'PCs to collect from (PC name or IP address, one per line)': 'What it is: the PCs to include in the combined report.\nHow to use: type each PC\'s Windows name (Settings > System > About) or IP address on its own line, or click Find sharing PCs, then Save list.',
    'Share this PC\'s reports': 'What it is: lets the collecting PC include this PC in its combined report.\nWhy: only the PC you name here can collect, and only if it belongs to your organisation.\nHow to use: type the collecting PC\'s Installation ID and click Share with this PC.',
    'Installation ID of the collecting PC': 'What it is: the ID shown on the collecting PC\'s Office Network Reports page (ENFX-XXXX-XXXX-XXXX-XXXX).\nHow to use: copy it exactly. This PC will answer only that PC.',
    'PC': 'The PC\'s name.',
    'Details': 'Results or the reason the PC was not included.',
    // inventory
    'Devices*': 'Devices attached to this PC at the last assessment.',
    'Class': 'The kind of device as Windows groups it.',
    'Application': 'The program name.', 'Publisher': 'The company that made the program.', 'Version': 'The program version.',
    // PC details
    'Asset identification*': 'What it is: your company\'s identification of this PC, plus its Installation ID (fixed for the life of this ENFORIX install).',
    'Assigned to': 'What it is: the person who uses this PC.\nWhy: shown on this PC\'s reports so the auditor knows whose PC it is.\nPrivacy: stays on this PC; it is not sent to Ametecs or to the collecting PC.',
    'Assigned user (full name)': 'The full name of the person who uses this PC.',
    'Employee ID': 'Your company\'s employee number for this person.',
    'Designation': 'The person\'s job title, for example "Collection Executive".',
    'Department': 'The person\'s department, for example "Recovery".',
    'Location / branch': 'Where the person works.',
    'User email': 'The person\'s work e-mail (for your records; ENFORIX does not send mail to it).',
    'User phone': 'The person\'s work phone number (for your records).',
    'Reporting manager': 'The person\'s manager.',
    'Manager email': 'The manager\'s work e-mail (for your records).',
    'Remarks': 'Anything else your auditor should know about this PC.',
    // licence
    'Activate or renew': 'What it is: put a licence on this PC.\nHow to use: online with the activation code, or offline with a request file and a licence file.',
    'Activation code (from the customer portal)': 'What it is: the code shown in the customer portal after purchase or trial (ENFX-XXXX-…).\nHow to use: type or paste it and click Activate online.',
    'Activation code (from portal.enforix.in)': 'What it is: the code shown in the customer portal after purchase or trial (ENFX-XXXX-…).\nHow to use: type or paste it.',
    'No internet on this PC?*': 'Create a request file, upload it in the customer portal from another PC, and import the licence file you get back.',
    'Import licence file from the portal': 'What it is: a signed licence file from the customer portal.\nHow to use: choose the file and click Import.',
    'Other': 'Check for renewal now, or release the licence to move it to another PC.',
    // updates
    'This PC': 'The installed ENFORIX version and when updates were last checked.',
    'How updates are protected': 'How ENFORIX makes sure an update is genuine before installing it.',
    'Offline update (no internet)': 'What it is: install an update from a folder.\nHow to use: copy enforix-update.json and the MSI it names into one folder, type the folder path and click Install from folder.',
    // settings
    'Organisation and asset': 'Company name, branch, asset ID and logo printed on reports.',
    'Company logo on reports': 'What it is: your logo, printed at the top of every report.\nHow to use: choose a PNG or JPG. Large pictures are made smaller automatically.',
    'Company logo*': 'What it is: your logo, printed at the top of every report.\nHow to use: choose a PNG or JPG (optional).',
    'ENFORIX administrator': 'What it is: the ENFORIX administrator account (separate from Windows accounts).\nWhy: only this account can change rules, approve exceptions or allow uninstall.\nHow to use: change the password and recovery e-mail here; save the recovery key safely.',
    'Change password': 'Change the ENFORIX administrator password.',
    'Emergency recovery': 'What it is: removes all ENFORIX restrictions at once.\nWhy: if a rule blocks urgent work and you cannot find which one.\nHow to use: give a reason and confirm. Click Resume enforcement when the problem is solved. It is recorded in the audit log.',
    'Reset the ENFORIX administrator password': 'Use the recovery key, or a code sent to the recovery e-mail, to set a new password.',
    'Sign in as ENFORIX administrator': 'Sign in with the ENFORIX administrator user name and password to change settings.',
    // help
    'Getting help': 'Where to find answers and how to contact Ametecs.',
    'Diagnostics': 'What it is: a support file about ENFORIX on this PC (no personal data).\nHow to use: save it and send it with your question.',
    'Search the log': 'What it is: find entries in this log.\nHow to use: type words the entry contains (for example USB, blocked or a user name) and/or choose From and To, then click Search. Export CSV saves exactly what the search shows.',
    'From': 'Show entries on or after this date and time.',
    'To': 'Show entries on or before this date and time.',
    'Application log': 'What it is: what the ENFORIX service on this PC did: start and stop, every change and who made it, security events (for example a blocked pen drive or program), licence and update checks, warnings and errors. It has no browsing history, documents or keystrokes.\nWhy: Ametecs support can see what went wrong.\nHow to use: choose how many lines, click Load log, then Copy for developer and paste it into your support ticket.',
    'Show last': 'How many of the newest log lines to show.',
    'Show': 'Everything, or only problems: warnings (failed checks, slow actions) and errors.',
    'Something important is blocked?': 'Quick steps: add an exception, or use emergency recovery in Settings.',
  };
  const norm = (s) => s.replace(/\s+/g, ' ').replace(/^[●○]\s*/, '').trim();
  function find(text) {
    const t = norm(text);
    if (F[t]) return F[t];
    const base = t.replace(/\s*\(\d+\)$/, '');
    if (F[base]) return F[base];
    for (const k in F) if (k.endsWith('*') && t.startsWith(k.slice(0, -1))) return F[k];
    return null;
  }
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  function icon(tip) { const i = document.createElement('span'); i.className = 'info'; i.tabIndex = 0; i.setAttribute('role', 'button'); i.setAttribute('aria-label', 'Help: ' + tip); i.dataset.tip = tip; i.textContent = 'i'; return i; }
  // Own text only (labels may wrap their input), so a checkbox label's input is not counted.
  const ownText = (el) => [...el.childNodes].filter((n) => n.nodeType === 3 || (n.nodeType === 1 && /^(B|SPAN|SMALL|EM)$/.test(n.tagName) && !n.classList.contains('info'))).map((n) => n.textContent).join(' ');
  function decorate(root) {
    const page = (location.hash.slice(1) || 'overview');
    const h1 = root.querySelector('main header h1');
    if (h1 && !h1.querySelector('.info') && PAGES[page]) { const [w, y, h] = PAGES[page]; h1.appendChild(icon(`What it is: ${w}\nWhy: ${y}\nHow to use: ${h}`)); }
    root.querySelectorAll('main h3, main h4, main label, main th, main td.muted, .modal h3, .modal h4, .modal label, .modal th, .wiz label, .wiz h3, .wiz h4').forEach((el) => {
      if (el.dataset.i) return;
      el.dataset.i = '1';
      if (el.tagName === 'LABEL' && el.querySelector('input[type=checkbox],input[type=radio]')) return; // an option, not a field
      const tip = el.tagName === 'TD' ? F[norm(ownText(el))] : find(ownText(el)); if (!tip) return;
      const after = [...el.childNodes].find((n) => n.nodeType === 1 && !/^(B|SPAN|SMALL|EM)$/.test(n.tagName)); // keep the icon next to the words, before any button
      el.insertBefore(icon(tip), after || null);
    });
    // Menu: hovering a menu item says what the page is.
    root.querySelectorAll('nav a[href^="#"]').forEach((a) => { const p = PAGES[a.getAttribute('href').slice(1)]; if (p && !a.title) a.title = p[0]; });
  }
  let box = null;
  function show(el) {
    hide(); box = document.createElement('div'); box.className = 'tipbox'; box.innerHTML = esc(el.dataset.tip).replace(/\n/g, '<br>');
    document.body.appendChild(box);
    const r = el.getBoundingClientRect(), b = box.getBoundingClientRect();
    box.style.left = Math.max(8, Math.min(window.innerWidth - b.width - 8, r.left - 10)) + 'px';
    box.style.top = (r.bottom + b.height + 10 < window.innerHeight ? r.bottom + 6 : Math.max(8, r.top - b.height - 6)) + 'px';
  }
  function hide() { if (box) { box.remove(); box = null; } }
  document.addEventListener('mouseover', (e) => { const i = e.target.closest && e.target.closest('.info'); if (i) show(i); });
  document.addEventListener('mouseout', (e) => { if (e.target.closest && e.target.closest('.info')) hide(); });
  document.addEventListener('focusin', (e) => { if (e.target.classList && e.target.classList.contains('info')) show(e.target); });
  document.addEventListener('focusout', hide);
  document.addEventListener('click', (e) => { const i = e.target.closest && e.target.closest('.info'); if (i) { e.preventDefault(); e.stopPropagation(); box ? hide() : show(i); } }, true);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') hide(); });
  let queued = false;
  new MutationObserver(() => { if (!queued) { queued = true; requestAnimationFrame(() => { queued = false; decorate(document); }); } }).observe(document.documentElement, { childList: true, subtree: true });
  window.ENFX_HELP = { PAGES, F, find };
})();
