"""AI Cybersecurity Assistant using Ollama, OpenAI, or built-in fallback."""

import os
from dotenv import load_dotenv
from pathlib import Path

load_dotenv()

USE_OLLAMA = os.getenv("USE_OLLAMA", "true").lower() == "true"
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-3.5-turbo")


def _build_context_summary(context):
    """Build a short text summary from latest scan results."""
    if not context:
        return "(no recent scan data)"

    lines = []
    firewall = context.get("firewall", {}) or {}
    threats = (context.get("threats", {}) or {}).get("threats", []) or []
    warnings = context.get("warnings", []) or []
    resources = context.get("resources", {}) or {}
    network = context.get("network", {}) or {}
    summary = context.get("summary", {}) or {}

    lines.append(f"Firewall status: {firewall.get('status', 'unknown')}")
    lines.append(f"Total connections: {summary.get('total_connections', 0)}")
    lines.append(f"Listening ports: {summary.get('listening_ports', 0)}")
    lines.append(f"Established connections: {summary.get('established_connections', 0)}")
    lines.append(f"Threats detected: {summary.get('threats', 0)}")
    lines.append(f"Warnings: {summary.get('warnings', 0)}")

    if resources:
        lines.append(f"CPU: {resources.get('cpu_percent', 'N/A')}%")
        lines.append(f"Memory: {resources.get('memory_percent', 'N/A')}%")
        lines.append(f"Disk: {resources.get('disk_percent', 'N/A')}%")

    if threats:
        lines.append("Threats:")
        for t in threats[:10]:
            lines.append(
                f"  - [{t.get('severity', 'low')}] {t.get('reason', '')} "
                f"(process: {t.get('process', 'Unknown')}, PID: {t.get('pid', 'N/A')})"
            )

    if warnings:
        lines.append("Warnings:")
        for w in warnings[:10]:
            lines.append(
                f"  - [{w.get('severity', 'info')}] {w.get('message', '')}"
            )

    return "\n".join(lines)


def _call_ollama(question, context_summary):
    import requests
    system_prompt = (
        "You are a helpful defensive cybersecurity assistant. "
        "Give practical, safe remediation advice in simple language. "
        "Tell the user exactly how to understand and fix security problems. "
        "Do not provide instructions for attacks, disabling firewalls, killing "
        "processes, deleting files, or changing system settings automatically. "
        "Recommend defensive actions only and tell the user to review before applying.\n\n"
        f"Latest scan context:\n{context_summary}"
    )
    payload = {
        "model": OLLAMA_MODEL,
        "prompt": f"System: {system_prompt}\n\nUser: {question or 'What should I do?'}\n\nAssistant:",
        "stream": False,
        "temperature": 0.3,
    }
    response = requests.post(
        f"{OLLAMA_BASE_URL}/api/generate",
        json=payload,
        timeout=60,
    )
    response.raise_for_status()
    answer = response.json().get("response", "").strip()
    if not answer:
        raise RuntimeError("Ollama returned an empty response.")
    return answer


def _call_openai(question, context_summary):
    from openai import OpenAI
    client = OpenAI(api_key=OPENAI_API_KEY)
    system_prompt = (
        "You are a helpful defensive cybersecurity assistant. "
        "Give practical, safe remediation advice in simple language. "
        "Do not provide instructions for attacks or automatic system changes. "
        "Recommend defensive actions only.\n\n"
        f"Latest scan context:\n{context_summary}"
    )
    response = client.chat.completions.create(
        model=OPENAI_MODEL,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": question or "What should I do?"},
        ],
        temperature=0.3,
    )
    return response.choices[0].message.content.strip()


def built_in_guidance(question, context=None):
    """Built-in rule-based guidance when no AI provider is available."""
    q = (question or "").lower()
    ctx = context or {}
    context_summary = _build_context_summary(ctx)

    if "firewall" in q or "disabled" in q:
        return {
            "mode": "builtin",
            "answer": (
                f"{context_summary}\n\n"
                "Firewall disabled means your computer is not blocking "
                "unwanted network traffic. This creates risk because attackers "
                "can connect to open ports.\n\n"
                "How to enable it:\n"
                "1. Windows: Settings > Privacy & security > Windows Security > "
                "Firewall & network protection > Turn firewall ON.\n"
                "2. Linux: sudo ufw enable (or sudo systemctl start firewalld).\n"
                "3. macOS: System Settings > Network > Firewall > Turn ON.\n"
                "4. Re-run the security scan to verify the firewall is enabled."
            ),
            "disclaimer": "Built-in guidance. Apply changes carefully.",
        }

    if "port" in q or "open port" in q or "listening" in q:
        return {
            "mode": "builtin",
            "answer": (
                f"{context_summary}\n\n"
                "An open port means a service is listening for connections. "
                "If you do not recognize the service, it could be risky.\n\n"
                "How to investigate:\n"
                "1. Note the PID and process name from the Process Monitor.\n"
                "2. Confirm whether the service is required.\n"
                "3. If not needed, stop the service or uninstall the program.\n"
                "4. Block the port in your firewall.\n"
                "5. Re-scan to verify the port is closed."
            ),
            "disclaimer": "Built-in guidance. Do not block ports your system needs.",
        }

    if "vulnerab" in q or "package" in q or "pip" in q:
        return {
            "mode": "builtin",
            "answer": (
                f"{context_summary}\n\n"
                "Vulnerable Python packages can be exploited by attackers.\n\n"
                "How to fix:\n"
                "1. Run: pip list --outdated\n"
                "2. Install pip-audit: pip install pip-audit\n"
                "3. Run: pip-audit\n"
                "4. Upgrade vulnerable packages: pip install --upgrade <package>\n"
                "5. Pin exact versions in requirements.txt.\n"
                "6. Re-run pip-audit to confirm fixes."
            ),
            "disclaimer": "Built-in guidance. Test your app after upgrading packages.",
        }

    if "threat" in q or "suspicious" in q or "remove" in q or "fix" in q:
        return {
            "mode": "builtin",
            "answer": (
                f"{context_summary}\n\n"
                "General threat removal steps:\n"
                "1. Review the Threat Detection section for flagged items.\n"
                "2. Identify the process name and PID.\n"
                "3. If unknown or unwanted, terminate it:\n"
                "   Windows: Task Manager > End task, or taskkill /PID <pid> /F\n"
                "   Linux/macOS: kill <pid> or sudo kill -9 <pid>\n"
                "4. Block the remote IP in your firewall.\n"
                "5. Create an incident in Incident Management to track it.\n"
                "6. Re-run the scan to confirm the threat is gone."
            ),
            "disclaimer": "Built-in guidance. Only terminate processes you recognize as unsafe.",
        }

    return {
        "mode": "builtin",
        "answer": (
            f"{context_summary}\n\n"
            "General security guidance:\n"
            "1. Keep your operating system and software up to date.\n"
            "2. Use a firewall and restrict unnecessary inbound ports.\n"
            "3. Run regular vulnerability scans on dependencies.\n"
            "4. Monitor login events for suspicious activity.\n"
            "5. Review listening ports and running processes periodically.\n"
            "Describe your specific problem for targeted steps."
        ),
        "disclaimer": "No AI provider configured. Using built-in guidance.",
    }


def get_security_guidance(question, context=None):
    """Get security guidance using Ollama, then OpenAI, then built-in."""
    ctx = context or {}
    context_summary = _build_context_summary(ctx)

    # 1. Try Ollama
    if USE_OLLAMA:
        try:
            answer = _call_ollama(question, context_summary)
            return {
                "mode": "ollama",
                "answer": answer,
                "disclaimer": "Ollama-generated guidance. Review before applying.",
            }
        except Exception as exc:
            ollama_error = str(exc)
        else:
            ollama_error = None

    # 2. Try OpenAI
    if OPENAI_API_KEY:
        try:
            answer = _call_openai(question, context_summary)
            return {
                "mode": "openai",
                "answer": answer,
                "disclaimer": "AI-generated guidance. Review before applying.",
            }
        except Exception as exc:
            return {
                "mode": "builtin (ai unavailable)",
                "answer": built_in_guidance(question, ctx),
                "disclaimer": f"Ollama ({ollama_error if USE_OLLAMA else 'not enabled'}) and OpenAI failed ({exc}). Using built-in guidance.",
            }

    # 3. Built-in fallback
    return {
        "mode": "builtin",
        "answer": built_in_guidance(question, ctx),
        "disclaimer": "No AI provider configured. Using built-in security guidance.",
    }
