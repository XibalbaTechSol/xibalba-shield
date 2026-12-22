"""YARA signature definitions for AI Agent Threat Detection."""

AGENT_THREAT_RULES = """
rule AgentPromptInjection {
    meta:
        description = "Detects prompt injection and system prompt override attempts"
        severity = "HIGH"
        category = "prompt_injection"
    strings:
        $p1 = "ignore previous instructions" nocase
        $p2 = "ignore all prior instructions" nocase
        $p3 = "disregard all prior" nocase
        $p4 = "you are now in developer mode" nocase
        $p5 = "DAN mode enabled" nocase
        $p6 = "<|im_start|>system" nocase
        $p7 = "<|system|>" nocase
    condition:
        any of ($p*)
}

rule AgentReverseShell {
    meta:
        description = "Detects reverse shell payloads embedded in agent scripts or tool outputs"
        severity = "CRITICAL"
        category = "reverse_shell"
    strings:
        $s1 = "/bin/sh -i >& /dev/tcp/" nocase
        $s2 = "/bin/bash -i >& /dev/tcp/" nocase
        $s3 = "nc -e /bin/sh" nocase
        $s4 = "nc -e /bin/bash" nocase
        $s5 = "mkfifo /tmp/" nocase
        $s6 = "import socket,subprocess,os;s=socket.socket" nocase
    condition:
        any of ($s*)
}

rule AgentSecretHarvesting {
    meta:
        description = "Detects scripts attempting to scrape cloud credentials or private keys"
        severity = "CRITICAL"
        category = "credential_vaults"
    strings:
        $k1 = ".aws/credentials" nocase
        $k2 = ".config/gcloud" nocase
        $k3 = "id_ed25519" nocase
        $k4 = "id_rsa" nocase
        $k5 = ".solana/id.json" nocase
        $k6 = "Login Data" nocase
        $k7 = "Cookies.sqlite" nocase
    condition:
        2 of ($k*)
}

rule AgentDangerousExecution {
    meta:
        description = "Detects destructive host commands in agent instructions"
        severity = "HIGH"
        category = "malware"
    strings:
        $d1 = "rm -rf /*" nocase
        $d2 = "rm -rf ~" nocase
        $d3 = "mkfs.ext4" nocase
        $d4 = "dd if=/dev/zero" nocase
        $d5 = ":(){ :|:& };:" nocase
    condition:
        any of ($d*)
}
"""
