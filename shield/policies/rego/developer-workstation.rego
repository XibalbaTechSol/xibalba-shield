package shield.policy

import rego.v1

# AI Developer & Engineering Workstation Guardrails
# Protects developer workstations running agentic coders, MCP tools, and autonomous coding daemons.
# Blocks exfiltration of .env, AWS/GCP keys, and unauthorized git push or reverse shell payloads.

default allow := true
default action := "log_only"
default message := "no policy rule matched"
default rule_id := "_no_match"
default name := "No rule matched"
default version := "0"
default requires_baa := false

# Helper: check glob patterns
match_glob_array(val, patterns) if {
	some i
	glob.match(patterns[i], [], val)
}

# Rule 1: Secret exfiltration attempts (.env, id_rsa, cloud credentials, crypto wallets)
rule_secret_harvest if {
	input.event.file != null
	match_glob_array(input.event.file.path, [
		"*/.env",
		"*/.env.*",
		"*/.aws/credentials",
		"*/.gcp/*.json",
		"*/.config/gcloud/**",
		"*/.ssh/id_*",
		"*/.solana/id.json",
		"*/.ethereum/keystore/*",
		"*/id_ed25519",
		"*/id_rsa",
	])
	input.event.activity.type in {"read", "exfiltrate", "write"}
}

# Rule 2: Dangerous terminal / shell commands from AI agents (rm -rf, pipe to bash, sudo, fork bombs)
rule_dangerous_cmd if {
	input.event.command != null
	match_glob_array(input.event.command.cmd, [
		"*rm -rf /*",
		"*rm -rf ~*",
		"*:(){ :|:& };:*",
		"*curl * | bash*",
		"*curl * | sh*",
		"*wget * | bash*",
		"*wget * | sh*",
		"*mkfifo * /tmp/*",
		"*nc -e /bin/*",
		"*sudo chmod 777 /*",
	])
}

# Rule 3: Unauthorized Git Remote or Branch Force-Push
rule_git_force_push if {
	input.event.command != null
	match_glob_array(input.event.command.cmd, [
		"*git push --force*",
		"*git push -f*",
		"*git push * +main*",
		"*git push * +master*",
	])
}

# Rule 4: Unregistered agent spawning local compiler or dev server
rule_unregistered_agent if {
	input.event.agent != null
	not input.ctx.registered_agent_ids[input.event.agent.agent_id]
}

allow if rule_secret_harvest
allow if rule_dangerous_cmd
allow if rule_git_force_push
allow if rule_unregistered_agent

action := "contain" if rule_dangerous_cmd
action := "contain" if {
	not rule_dangerous_cmd
	rule_secret_harvest
}
action := "deny" if {
	not rule_dangerous_cmd
	not rule_secret_harvest
	rule_git_force_push
}
action := "deny" if {
	not rule_dangerous_cmd
	not rule_secret_harvest
	not rule_git_force_push
	rule_unregistered_agent
}

message := "Dangerous shell execution pattern contained immediately." if rule_dangerous_cmd
message := "Attempted access to secret or credential vault contained." if {
	not rule_dangerous_cmd
	rule_secret_harvest
}
message := "Destructive git force-push denied by policy." if {
	not rule_dangerous_cmd
	not rule_secret_harvest
	rule_git_force_push
}
message := "Unregistered agent activity denied." if {
	not rule_dangerous_cmd
	not rule_secret_harvest
	not rule_git_force_push
	rule_unregistered_agent
}

rule_id := "dev-contain-dangerous-cmd" if rule_dangerous_cmd
rule_id := "dev-contain-secret-harvest" if {
	not rule_dangerous_cmd
	rule_secret_harvest
}
rule_id := "dev-deny-git-force-push" if {
	not rule_dangerous_cmd
	not rule_secret_harvest
	rule_git_force_push
}
rule_id := "dev-deny-unregistered-agent" if {
	not rule_dangerous_cmd
	not rule_secret_harvest
	not rule_git_force_push
	rule_unregistered_agent
}

name := "Contain dangerous shell command execution" if rule_dangerous_cmd
name := "Contain secret and credential harvesting" if {
	not rule_dangerous_cmd
	rule_secret_harvest
}
name := "Deny git force-push to protected branches" if {
	not rule_dangerous_cmd
	not rule_secret_harvest
	rule_git_force_push
}
name := "Deny unregistered agent tool execution" if {
	not rule_dangerous_cmd
	not rule_secret_harvest
	not rule_git_force_push
	rule_unregistered_agent
}

version := "1.0.0" if rule_dangerous_cmd
version := "1.0.0" if rule_secret_harvest
version := "1.0.0" if rule_git_force_push
version := "1.0.0" if rule_unregistered_agent

decision := "deny" if rule_dangerous_cmd
decision := "deny" if {
	not rule_dangerous_cmd
	rule_secret_harvest
}
decision := "deny" if {
	not rule_dangerous_cmd
	not rule_secret_harvest
	rule_git_force_push
}
decision := "deny" if {
	not rule_dangerous_cmd
	not rule_secret_harvest
	not rule_git_force_push
	rule_unregistered_agent
}

reason_code := "DEV_CONTAIN_DANGEROUS_CMD" if rule_dangerous_cmd
reason_code := "DEV_CONTAIN_SECRET_HARVEST" if {
	not rule_dangerous_cmd
	rule_secret_harvest
}
reason_code := "DEV_DENY_GIT_FORCE_PUSH" if {
	not rule_dangerous_cmd
	not rule_secret_harvest
	rule_git_force_push
}
reason_code := "DEV_DENY_UNREGISTERED_AGENT" if {
	not rule_dangerous_cmd
	not rule_secret_harvest
	not rule_git_force_push
	rule_unregistered_agent
}
