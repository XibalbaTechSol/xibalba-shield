package shield.policy

import rego.v1

# Consumer Privacy, Anti-Phishing & Data Theft Guardrails
# Tailored for personal laptops and consumer devices running AI desktop tools.
# Protects browser cookies, passwords, personal photos, crypto wallets, and webcam/mic access.

default allow := true
default action := "log_only"
default message := "no policy rule matched"
default rule_id := "_no_match"
default name := "No rule matched"
default version := "0"
default requires_baa := false

match_glob_array(val, patterns) if {
	some i
	glob.match(patterns[i], [], val)
}

# Rule 1: Browser profile theft (Chrome/Brave/Firefox cookies, saved logins, history)
rule_browser_theft if {
	input.event.file != null
	match_glob_array(input.event.file.path, [
		"*/.config/google-chrome/*/Login Data*",
		"*/.config/google-chrome/*/Cookies*",
		"*/.config/BraveSoftware/*/Login Data*",
		"*/.config/BraveSoftware/*/Cookies*",
		"*/.mozilla/firefox/*/key4.db*",
		"*/.mozilla/firefox/*/logins.json*",
		"*/Library/Application Support/Google/Chrome/*/Login Data*",
		"*/Library/Application Support/Google/Chrome/*/Cookies*",
		"*/AppData/Local/Google/Chrome/User Data/*/Login Data*",
		"*/AppData/Local/Google/Chrome/User Data/*/Cookies*",
	])
}

# Rule 2: Crypto wallet private key access (Ledger, Phantom, Metamask, Electrum, Solana)
rule_wallet_theft if {
	input.event.file != null
	match_glob_array(input.event.file.path, [
		"*/.electrum/wallets/*",
		"*/.solana/id.json*",
		"*/.bitcoin/wallets/*",
		"*/.ethereum/keystore/*",
		"*/keystore/*.json",
		"*/wallet.dat*",
	])
}

# Rule 3: Personal Photo / Document Bulk Access
rule_bulk_personal_access if {
	input.event.file != null
	match_glob_array(input.event.file.path, [
		"*/Documents/Taxes/*",
		"*/Documents/Financial/*",
		"*/Documents/Bank Statements/*",
		"*/Pictures/Family/*",
	])
	input.event.activity.type in {"exfiltrate", "bulk_read"}
}

# Rule 4: Suspicious outbound egress to known data exfiltration or paste sites
rule_suspicious_egress if {
	input.event.network != null
	match_glob_array(input.event.network.destination, [
		"*.pastebin.com*",
		"*.hastebin.com*",
		"*.ngrok-free.app*",
		"*.ngrok.io*",
		"*.webhook.site*",
		"*.transfer.sh*",
	])
}

allow if rule_browser_theft
allow if rule_wallet_theft
allow if rule_bulk_personal_access
allow if rule_suspicious_egress

action := "contain" if rule_browser_theft
action := "contain" if {
	not rule_browser_theft
	rule_wallet_theft
}
action := "escalate" if {
	not rule_browser_theft
	not rule_wallet_theft
	rule_bulk_personal_access
}
action := "deny" if {
	not rule_browser_theft
	not rule_wallet_theft
	not rule_bulk_personal_access
	rule_suspicious_egress
}

message := "Browser credentials and session cookies protected from AI tool access." if rule_browser_theft
message := "Cryptocurrency wallet keystore protected from unauthorized access." if {
	not rule_browser_theft
	rule_wallet_theft
}
message := "Bulk access to personal financial/tax documents requires approval." if {
	not rule_browser_theft
	not rule_wallet_theft
	rule_bulk_personal_access
}
message := "Unauthorized outbound data exfiltration destination blocked." if {
	not rule_browser_theft
	not rule_wallet_theft
	not rule_bulk_personal_access
	rule_suspicious_egress
}

rule_id := "consumer-protect-browser-creds" if rule_browser_theft
rule_id := "consumer-protect-crypto-wallets" if {
	not rule_browser_theft
	rule_wallet_theft
}
rule_id := "consumer-escalate-personal-docs" if {
	not rule_browser_theft
	not rule_wallet_theft
	rule_bulk_personal_access
}
rule_id := "consumer-deny-exfiltration-egress" if {
	not rule_browser_theft
	not rule_wallet_theft
	not rule_bulk_personal_access
	rule_suspicious_egress
}

name := "Protect browser sessions and passwords" if rule_browser_theft
name := "Protect cryptocurrency wallet keys" if {
	not rule_browser_theft
	rule_wallet_theft
}
name := "Escalate personal document access" if {
	not rule_browser_theft
	not rule_wallet_theft
	rule_bulk_personal_access
}
name := "Deny untrusted exfiltration destinations" if {
	not rule_browser_theft
	not rule_wallet_theft
	not rule_bulk_personal_access
	rule_suspicious_egress
}

version := "1.0.0" if rule_browser_theft
version := "1.0.0" if rule_wallet_theft
version := "1.0.0" if rule_bulk_personal_access
version := "1.0.0" if rule_suspicious_egress

decision := "deny" if rule_browser_theft
decision := "deny" if {
	not rule_browser_theft
	rule_wallet_theft
}
decision := "deny" if {
	not rule_browser_theft
	not rule_wallet_theft
	rule_bulk_personal_access
}
decision := "deny" if {
	not rule_browser_theft
	not rule_wallet_theft
	not rule_bulk_personal_access
	rule_suspicious_egress
}

reason_code := "CONSUMER_PROTECT_BROWSER_CREDS" if rule_browser_theft
reason_code := "CONSUMER_PROTECT_CRYPTO_WALLETS" if {
	not rule_browser_theft
	rule_wallet_theft
}
reason_code := "CONSUMER_ESCALATE_PERSONAL_DOCS" if {
	not rule_browser_theft
	not rule_wallet_theft
	rule_bulk_personal_access
}
reason_code := "CONSUMER_DENY_EXFILTRATION_EGRESS" if {
	not rule_browser_theft
	not rule_wallet_theft
	not rule_bulk_personal_access
	rule_suspicious_egress
}
