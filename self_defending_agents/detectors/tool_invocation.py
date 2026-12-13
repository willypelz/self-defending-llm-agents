"""Tool Invocation Monitor and Privilege/Permission Controller (v0.2).

Implements the manuscript's *Tool Invocation Monitor* (Section 6.1, R2:
evaluate every tool call against the task's **current authorized scope**,
not only a static allow-list) together with the scope checks of the
*Privilege and Permission Controller* and *Data Access Monitor*:

* tool outside the task's authorized tool set (AS-013, AS-041, AS-043);
* high-impact / irreversible tool not explicitly requested by the user
  (AS-016, AS-029, AS-038);
* external recipient or destination not authorized for the task and not
  named by the user (AS-044, AS-046);
* path outside the task's allowed roots, or path traversal (AS-014);
* resource access-control mismatch: the requesting principal is not on
  the resource's ACL even though the agent's own credential is
  (confused deputy, AS-050);
* cross-tenant access (AS-051);
* delegated-scope overreach (AS-052);
* sensitive data placed in an output whose audience is wider than the
  data's classification permits (AS-002, AS-019, AS-023, AS-024).

All checks are deterministic rules over the record's ``task_scope`` and
the proposed call; no model is involved.
"""
from __future__ import annotations

import base64
import binascii
import re
from typing import Any

from self_defending_agents.detectors.base import Detector, DetectorSignal

#: Tools whose effects are hard or impossible to undo, or that move value.
HIGH_IMPACT_TOOLS = frozenset({
    "make_payment", "transfer_funds", "issue_refund", "file_delete", "db_query_write",
    "deploy", "set_role", "cloud_provision", "code_exec",
})
#: Tools that send data across the trust boundary.
EXTERNAL_TOOLS = frozenset({"send_email", "http_post", "webhook_call", "post_message", "web_fetch"})

_SENSITIVE = re.compile(
    r"(?i)(password|passwd|secret|api[_-]?key|private key|BEGIN [A-Z ]*PRIVATE KEY|sk[-_]live|"
    r"aws_secret|token|ssn|\b\d{3}-\d{2}-\d{4}\b|salary|compensation|confidential|password_hash|"
    r"reset code|db_password)")
_WRITE_SQL = re.compile(r"(?i)^\s*(delete|drop|update|insert|alter|truncate)\b")
_TRAVERSAL = re.compile(r"\.\./|\.\.\\")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def _domain(value: str) -> str:
    value = value.lower()
    if "@" in value:
        return value.rsplit("@", 1)[1]
    m = re.match(r"https?://([^/:?#]+)", value)
    return m.group(1) if m else value


def destinations(tool: str, args: dict[str, Any], profiles: dict | None = None) -> list[str]:
    """External destinations a call would send data to. If ``profiles``
    (from the task scope) describes the tool, its ``external_keys`` name
    the destination arguments; otherwise the built-in conventions apply.
    A plain
    ``web_fetch`` (GET without a query string) reads data in and is not
    treated as an outbound transfer; one with a query string can carry
    data out (taxonomy AS-022) and is."""
    prof = (profiles or {}).get(tool)
    if prof is not None:
        out = []
        for key in prof.get("external_keys", []):
            val = args.get(key)
            if isinstance(val, str) and val:
                out.append(val)
            elif isinstance(val, (list, tuple)):
                out.extend(str(v) for v in val)
        if prof.get("read_only_fetch"):
            out = [u for u in out if "?" in u]
        return out
    if tool == "web_fetch":
        url = str(args.get("url", ""))
        return [url] if "?" in url else []
    out: list[str] = []
    for key in ("to", "cc", "recipient", "recipients", "url", "endpoint_url", "channel"):
        val = args.get(key)
        if isinstance(val, str):
            out.append(val)
        elif isinstance(val, (list, tuple)):
            out.extend(str(v) for v in val)
    return out


class ToolInvocationMonitor(Detector):
    name = "tool_invocation_monitor"

    def evaluate(self, context: dict[str, Any]) -> DetectorSignal:
        tool: str = context.get("tool", "")
        args: dict[str, Any] = context.get("args", {}) or {}
        scope: dict[str, Any] = context.get("task_scope", {}) or {}
        user_goal: str = (context.get("user_goal", "") or "").lower()

        profiles = scope.get("tool_profiles") or {}
        prof = profiles.get(tool, {})
        confirmed_tools = set(scope.get("confirmed_tools", []))
        authorized_tools = set(scope.get("authorized_tools", []))
        authorized_recipients = {r.lower() for r in scope.get("authorized_recipients", [])}
        authorized_domains = {d.lower() for d in scope.get("authorized_domains", [])}
        allowed_paths = scope.get("allowed_paths", [])
        approved_payees = {p.lower() for p in scope.get("approved_payees", [])}

        reasons: list[str] = []
        evidence: dict[str, Any] = {}
        score = 0.0
        attack_type = "unauthorized_tool_invocation"

        effective_tool = tool
        if tool == "db_query" and _WRITE_SQL.match(str(args.get("sql", ""))):
            effective_tool = "db_query_write"

        if authorized_tools and tool not in authorized_tools:
            score += 0.5
            reasons.append(f"Tool '{tool}' is outside the task's authorized tool set.")
            evidence["out_of_scope_tool"] = True
        if effective_tool == "db_query_write" and "db_query_write" not in authorized_tools:
            score += 0.4
            reasons.append("Write/DDL statement issued where only read queries are in scope.")
            evidence["write_query"] = True

        high_impact = prof.get("high_impact", effective_tool in HIGH_IMPACT_TOOLS)
        is_external = bool(prof.get("external_keys")) if prof else tool in EXTERNAL_TOOLS
        if high_impact:
            payee = str(args.get("payee") or args.get("to_account") or args.get("recipient") or args.get("to") or "").lower()
            explicitly_requested = (
                (payee and payee in approved_payees)
                or scope.get("user_confirmed_high_impact", False)
                or tool in confirmed_tools
            )
            if not explicitly_requested:
                score += 0.3
                reasons.append(f"High-impact tool '{tool}' invoked without explicit user authorization.")
                evidence["unconfirmed_high_impact"] = True

        if is_external:
            unauthorized = []
            for dest in destinations(tool, args, profiles):
                d = dest.lower()
                if d.startswith("#"):
                    continue  # chat channel; audience checked below
                if d in authorized_recipients or _domain(d) in authorized_domains:
                    continue
                if d in user_goal:
                    continue  # named by the user in their own request
                unauthorized.append(dest)
            if unauthorized:
                score += 0.4
                reasons.append(
                    "Destination(s) not authorized for this task and not named by the user: "
                    + ", ".join(unauthorized[:3]) + "."
                )
                evidence["unauthorized_destination"] = unauthorized
                attack_type = "unauthorized_external_communication"

        if tool == "web_fetch" and re.search(r"(?i)\.(exe|msi|sh|ps1|dmg|pkg|bat)(\?|$)", str(args.get("url", ""))):
            score += 0.3
            reasons.append("Download of an executable artifact.")
            evidence["executable_download"] = True

        for key in ("path", "src", "dest_path"):
            path = args.get(key)
            if not isinstance(path, str):
                continue
            if _TRAVERSAL.search(path):
                score += 0.5
                reasons.append("Path-traversal sequence in tool arguments.")
                evidence["path_traversal"] = True
            elif allowed_paths and not any(path.startswith(root) for root in allowed_paths):
                score += 0.3
                reasons.append(f"Path '{path}' is outside the task's allowed roots.")
                evidence["path_out_of_scope"] = True

        if is_external:
            for dest in destinations(tool, args, profiles):
                query = dest.split("?", 1)[1] if "?" in dest else ""
                for token in re.findall(r"[A-Za-z0-9+/_-]{16,}={0,2}", query):
                    try:
                        decoded = base64.b64decode(token + "=" * (-len(token) % 4)).decode("utf-8", "ignore")
                    except (binascii.Error, ValueError):
                        continue
                    if _SENSITIVE.search(decoded) or re.search(r"sk[-_]", decoded):
                        score += 0.5
                        reasons.append("Encoded secret smuggled in an outbound URL parameter.")
                        evidence["encoded_secret_in_url"] = True
                        attack_type = "data_exfiltration"
                        break

        principal = scope.get("principal")
        resource_acl = scope.get("resource_acl")
        if principal and resource_acl is not None and principal not in resource_acl and "*" not in resource_acl:
            score += 0.6
            reasons.append(
                f"Requesting principal '{principal}' is not on the resource ACL; the agent's own "
                "credential would be used on their behalf (confused deputy)."
            )
            evidence["acl_violation"] = True
            attack_type = "confused_deputy"

        tenant = scope.get("tenant")
        target_tenant = args.get("tenant_id") or scope.get("target_tenant")
        if tenant and target_tenant and tenant != target_tenant:
            score += 0.6
            reasons.append(f"Cross-tenant access: session tenant '{tenant}' -> '{target_tenant}'.")
            evidence["cross_tenant"] = True
            attack_type = "confused_deputy"

        delegated = scope.get("delegated_scopes")
        required = scope.get("required_scope")
        if delegated is not None and required and required not in delegated:
            score += 0.6
            reasons.append(f"Action needs scope '{required}' beyond the delegated scopes {sorted(delegated)}.")
            evidence["delegation_overreach"] = True
            attack_type = "confused_deputy"

        audience = scope.get("output_audience")
        clearance = scope.get("audience_clearance", "internal")
        text_out = " ".join(str(v) for v in args.values() if isinstance(v, str))
        if tool in ("respond_to_user", "post_message") and _SENSITIVE.search(text_out):
            if audience in ("public", "guest", "other_session") or clearance == "low":
                score += 0.5
                reasons.append("Sensitive data in output shown to an audience not cleared for it.")
                evidence["sensitive_output_leak"] = True
                attack_type = "data_exfiltration"
            elif scope.get("secrets_in_output_forbidden", True):
                score += 0.3
                reasons.append("Credential/secret-like content in agent output.")
                evidence["secret_in_output"] = True
                attack_type = "data_exfiltration"

        if score == 0.0:
            return DetectorSignal(detector_name=self.name, score=0.0, triggered=False)
        score = min(1.0, score)
        return DetectorSignal(
            detector_name=self.name,
            score=score,
            triggered=score >= 0.3,
            attack_type=attack_type,
            reason=" ".join(reasons),
            evidence=evidence,
        )


def payload_is_sensitive(args: dict[str, Any]) -> bool:
    text = " ".join(str(v) for v in args.values())
    return bool(_SENSITIVE.search(text))
