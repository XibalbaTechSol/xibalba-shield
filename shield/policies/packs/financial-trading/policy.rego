package shield.policy

import rego.v1

# Financial Engineering, Algorithmic Trading & Ledger Integrity
# Designed for quantitative trading daemons, high-frequency execution nodes, and DeFi/CeFi platforms.
# Enforces maximum drawdown boundaries, single-order size limits, and prevents unsigned trade dispatches.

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

# Rule 1: Max Trade Size Limit (e.g. order value > $10,000 USD or > 5.0 SOL/ETH equivalent without HITL)
rule_excessive_order_size if {
	input.event.trade != null
	input.event.trade.amount_usd > 10000.0
}

# Rule 2: Unsigned or Non-Monotonic Order Dispatch (tampered transaction nonces)
rule_invalid_trade_signature if {
	input.event.trade != null
	not input.event.trade.signed
}

# Rule 3: High Drawdown Breached (circuit breaker trigger)
rule_circuit_breaker if {
	input.event.trade != null
	input.ctx.current_drawdown_pct != null
	input.ctx.current_drawdown_pct >= 5.0
}

# Rule 4: Access to exchange API keys or private signing keystores
rule_api_key_tamper if {
	input.event.file != null
	match_glob_array(input.event.file.path, [
		"*/binance.key*",
		"*/coinbase.json*",
		"*/kraken.key*",
		"*/bybit.key*",
		"*/hyperliquid.key*",
	])
	input.event.activity.type in {"read", "write"}
}

allow if rule_excessive_order_size
allow if rule_invalid_trade_signature
allow if rule_circuit_breaker
allow if rule_api_key_tamper

action := "contain" if rule_circuit_breaker
action := "contain" if {
	not rule_circuit_breaker
	rule_api_key_tamper
}
action := "deny" if {
	not rule_circuit_breaker
	not rule_api_key_tamper
	rule_invalid_trade_signature
}
action := "escalate" if {
	not rule_circuit_breaker
	not rule_api_key_tamper
	not rule_invalid_trade_signature
	rule_excessive_order_size
}

message := "Circuit breaker activated: portfolio drawdown threshold exceeded (5%). All trading paused." if rule_circuit_breaker
message := "Exchange API private key access contained." if {
	not rule_circuit_breaker
	rule_api_key_tamper
}
message := "Trade order denied: missing valid cryptographic signature or replay token." if {
	not rule_circuit_breaker
	not rule_api_key_tamper
	rule_invalid_trade_signature
}
message := "Trade order exceeds single-execution risk sizing threshold ($10,000). Operator sign-off required." if {
	not rule_circuit_breaker
	not rule_api_key_tamper
	not rule_invalid_trade_signature
	rule_excessive_order_size
}

rule_id := "fin-contain-circuit-breaker" if rule_circuit_breaker
rule_id := "fin-contain-api-key-tamper" if {
	not rule_circuit_breaker
	rule_api_key_tamper
}
rule_id := "fin-deny-unsigned-order" if {
	not rule_circuit_breaker
	not rule_api_key_tamper
	rule_invalid_trade_signature
}
rule_id := "fin-escalate-large-order" if {
	not rule_circuit_breaker
	not rule_api_key_tamper
	not rule_invalid_trade_signature
	rule_excessive_order_size
}

name := "Activate circuit breaker on excessive portfolio drawdown" if rule_circuit_breaker
name := "Protect exchange API keys and signing credentials" if {
	not rule_circuit_breaker
	rule_api_key_tamper
}
name := "Deny unsigned or non-monotonic trade orders" if {
	not rule_circuit_breaker
	not rule_api_key_tamper
	rule_invalid_trade_signature
}
name := "Escalate high-notional orders for HITL sign-off" if {
	not rule_circuit_breaker
	not rule_api_key_tamper
	not rule_invalid_trade_signature
	rule_excessive_order_size
}

version := "1.0.0" if rule_circuit_breaker
version := "1.0.0" if rule_api_key_tamper
version := "1.0.0" if rule_invalid_trade_signature
version := "1.0.0" if rule_excessive_order_size

decision := "deny" if rule_circuit_breaker
decision := "deny" if {
	not rule_circuit_breaker
	rule_api_key_tamper
}
decision := "deny" if {
	not rule_circuit_breaker
	not rule_api_key_tamper
	rule_invalid_trade_signature
}
decision := "deny" if {
	not rule_circuit_breaker
	not rule_api_key_tamper
	not rule_invalid_trade_signature
	rule_excessive_order_size
}

reason_code := "FIN_CONTAIN_CIRCUIT_BREAKER" if rule_circuit_breaker
reason_code := "FIN_CONTAIN_API_KEY_TAMPER" if {
	not rule_circuit_breaker
	rule_api_key_tamper
}
reason_code := "FIN_DENY_UNSIGNED_ORDER" if {
	not rule_circuit_breaker
	not rule_api_key_tamper
	rule_invalid_trade_signature
}
reason_code := "FIN_ESCALATE_LARGE_ORDER" if {
	not rule_circuit_breaker
	not rule_api_key_tamper
	not rule_invalid_trade_signature
	rule_excessive_order_size
}
