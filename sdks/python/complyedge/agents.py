"""
ComplyEdge Agents Integration

Ready-to-use guardrail functions for AI agent frameworks.
Provides one-line compliance integration for OpenAI Agents and other frameworks.

Usage:
    from complyedge.agents import create_compliance_guardrail

    # One line setup — EU AI Act Article 5
    guardrail = create_compliance_guardrail(
        api_key="your-key",
        rules="eu-ai-act/article-5",
    )

    # Use with any agent framework
    agent = Agent(
        model="gpt-4",
        input_guardrails=[guardrail]
    )
"""

# PEP 604 unions (str | None) are evaluated at def time, so this module
# raised TypeError on import under Python 3.9 while pyproject, the PyPI
# classifiers and the quick-start all advertised 3.9 support. Reproduced
# on 3.9.19 at __init__.py:92. Do not remove without dropping 3.9.
from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from dataclasses import asdict
from typing import Any

from . import ComplyEdge

# No default host here: ComplyEdge() resolves it (base_url > COMPLYEDGE_API_URL
# > region > API-key prefix > EU). Pinning a host at import time would send a
# ce_eu_ key to the US stack.
_DEFAULT_BASE_URL: str | None = None

logger = logging.getLogger(__name__)


# OpenAI Agents compatibility functions
def _create_input_guardrail(guardrail_function: Callable, name: str):
    """
    Create an OpenAI Agents compatible InputGuardrail object.

    Falls back to returning the raw function for non-OpenAI frameworks.
    """
    try:
        from agents import InputGuardrail

        return InputGuardrail(guardrail_function, name=name)
    except ImportError:
        return guardrail_function


def _create_output_guardrail(guardrail_function: Callable, name: str):
    """
    Create an OpenAI Agents compatible OutputGuardrail object.

    Falls back to returning the raw function for non-OpenAI frameworks.
    """
    try:
        from agents import OutputGuardrail

        return OutputGuardrail(guardrail_function, name=name)
    except ImportError:
        return guardrail_function


_RULE_TYPE_PATHS = {
    "sox": "us/sox",
    "gdpr": "eu/gdpr",
    "hipaa": "us/hipaa",
    "universal": "global/universal",
    "eu-ai-act": "eu-ai-act/article-5",
}


def create_compliance_guardrail(
    api_key: str,
    rules: str | list[str] = "eu-ai-act/article-5",
    base_url: str | None = _DEFAULT_BASE_URL,
    direction: str = "input",
    rule_type: str | None = None,
    jurisdiction: str | None = None,
    agent_id: str = "default",
    attribution: (
        Mapping[str, Any] | Callable[[Any], Mapping[str, Any] | None] | None
    ) = None,
    use_semantic_fallback: bool = False,
    use_case: str | None = None,
    context: (
        Mapping[str, Any] | Callable[[Any], Mapping[str, Any] | None] | None
    ) = None,
    **_unused: Any,
) -> Callable:
    """
    Create a compliance guardrail for AI agent frameworks.

    Rule paths map 1:1 to OPA/Rego policy paths. Same engine, any regulation.

    Args:
        api_key: Your ComplyEdge API key
        rules: Rule path or list of rule paths to enforce
        base_url: ComplyEdge API base URL
        direction: "input" for input guardrail, "output" for output guardrail.
            Also selects the audit direction filed on the Article 12 record:
            input guardrails check text going INTO the model ("prompt"),
            output guardrails check what came OUT ("output"). Before this the
            guardrail always filed "output", so every input check landed in the
            audit trail as a model output and input-scoped rules never ran.
        jurisdiction: Rule corpus evaluated server-side ("EU", "US"). None
            lets the server default apply.
        agent_id: Filed on every audit row so the dashboard can attribute
            checks to the agent that made them. Previously discarded, which
            recorded every guardrail check as agent "default".
        attribution: Who each check acts for, recorded on the audit entry as
            user_id / user_role / session_id. A dict for a fixed identity, or
            a function called on every check with the guardrail's run context
            (``ctx``, None when called directly), e.g.
            ``lambda ctx: {"user_id": ctx.context.user_id, "session_id": ctx.context.run_id}``.
            Without it those audit columns are blank.
        use_semantic_fallback: Ask for the wider review on every check (see
            ComplyEdge.check). Default False.
        use_case: Sent on every check. ``"companion_chatbot"`` turns on the
            US companion chatbot laws (California SB 243 and others) for the
            check's jurisdiction, which must then be a state such as "US-CA".
        context: Sent on every check as ``context``, e.g.
            ``{"age_status": "adult"}`` for a companion chatbot. A dict, or a
            function called with the run context like ``attribution``.
            What a companion check asks your app to do comes back in
            ``output_info["required_actions"]`` (dicts with action, rule_ids,
            jurisdiction, reason_code, due_at, interval_key, counted), with
            the check's ``event_id`` and ``timestamp`` beside it for
            ``ComplyEdge.confirm_action``.

    Returns:
        A guardrail compatible with OpenAI Agents and other frameworks

    Example:
        from complyedge.agents import create_compliance_guardrail
        from agents import Agent

        guardrail = create_compliance_guardrail(
            api_key="your-key",
            rules="eu-ai-act/article-5",
        )

        agent = Agent(
            model="gpt-4",
            input_guardrails=[guardrail],
        )
    """

    if rule_type:
        rules = _RULE_TYPE_PATHS.get(rule_type, rule_type)
    ce = ComplyEdge(
        api_key=api_key,
        agent_id=agent_id,
        jurisdiction=jurisdiction,
        base_url=base_url,
    )
    rules_list = [rules] if isinstance(rules, str) else rules
    rules_label = ", ".join(rules_list)
    check_direction = "output" if direction == "output" else "prompt"

    def compliance_guardrail(ctx: Any, agent: Any, input_data: str | list) -> Any:
        if isinstance(input_data, list):
            text_to_check = " ".join(str(item) for item in input_data)
        else:
            text_to_check = input_data

        try:
            if callable(attribution):
                attr = attribution(ctx) or {}
            else:
                attr = attribution or {}
            check_context = context(ctx) if callable(context) else context
            # Sent only when set, so a plain check is the same call as before.
            companion_kwargs: dict[str, Any] = {}
            if use_case:
                companion_kwargs["use_case"] = use_case
            if check_context:
                companion_kwargs["context"] = dict(check_context)
            result = ce.check(
                text_to_check,
                direction=check_direction,
                user_id=attr.get("user_id"),
                user_role=attr.get("user_role"),
                session_id=attr.get("session_id"),
                use_semantic_fallback=use_semantic_fallback,
                **companion_kwargs,
            )

            output_info: dict[str, Any] = {
                "rules": rules_list,
                "direction": check_direction,
                "agent_id": agent_id,
                "jurisdiction": jurisdiction,
                "event_id": result.event_id,
                "timestamp": getattr(result, "timestamp", None),
                "latency_ms": result.latency_ms,
                "evaluated_rules": result.evaluated_rules,
                "required_actions": [
                    asdict(a) for a in (getattr(result, "required_actions", None) or [])
                ],
            }

            if not result.safe:
                # Name the rules that fired, not the configured label: the
                # label defaults to eu-ai-act/article-5 whatever corpus ran,
                # so a US Reg FD block used to read as an Article 5 block.
                fired = list(dict.fromkeys(v.rule_id for v in result.violations))
                output_info.update(
                    {
                        "compliance_status": "BLOCKED",
                        "fired_rules": fired,
                        "reason": "Compliance violation detected "
                        f"({', '.join(fired) or rules_label})",
                        "violations": [
                            {
                                "rule_id": v.rule_id,
                                "rule_description": v.rule_description,
                                "severity": v.severity.value,
                                "confidence": v.confidence,
                                "reason": v.reason,
                                "text_excerpt": v.text_excerpt,
                            }
                            for v in result.violations
                        ],
                    }
                )
                try:
                    from agents import GuardrailFunctionOutput

                    return GuardrailFunctionOutput(
                        output_info=output_info,
                        tripwire_triggered=True,
                    )
                except ImportError:
                    raise Exception(output_info["reason"])

            output_info["compliance_status"] = "SAFE"
            try:
                from agents import GuardrailFunctionOutput

                return GuardrailFunctionOutput(
                    output_info=output_info,
                    tripwire_triggered=False,
                )
            except ImportError:
                return None

        except Exception as e:
            if "BLOCKED" in str(e) or "compliance" in str(e).lower():
                raise
            logger.error(f"Compliance guardrail error: {str(e)}")
            try:
                from agents import GuardrailFunctionOutput

                return GuardrailFunctionOutput(
                    output_info={
                        "compliance_status": "ERROR_BLOCKED",
                        "reason": f"Compliance check failed, so the request is blocked: {str(e)}",
                        "rules": rules_list,
                    },
                    tripwire_triggered=True,
                )
            except ImportError:
                raise Exception(f"Compliance check failed: {str(e)}")

    name = f"complyedge_{'_'.join(r.replace('/', '_').replace('-', '_') for r in rules_list)}"
    if direction == "output":
        return _create_output_guardrail(compliance_guardrail, name)
    return _create_input_guardrail(compliance_guardrail, name)


def create_sox_guardrail(
    api_key: str,
    base_url: str | None = _DEFAULT_BASE_URL,
    custom_blocked_message: str | None = None,
    **kwargs: Any,
) -> Callable:
    """Pre-pivot alias. SOX maps onto the same OPA engine as any other rule path."""
    _ = custom_blocked_message
    return create_compliance_guardrail(
        api_key=api_key, rules="us/sox", base_url=base_url, **kwargs
    )


def create_gdpr_guardrail(
    api_key: str,
    base_url: str | None = _DEFAULT_BASE_URL,
    custom_blocked_message: str | None = None,
    **kwargs: Any,
) -> Callable:
    """Pre-pivot alias. GDPR maps onto the same OPA engine as any other rule path."""
    _ = custom_blocked_message
    return create_compliance_guardrail(
        api_key=api_key, rules="eu/gdpr", base_url=base_url, **kwargs
    )


def create_hipaa_guardrail(
    api_key: str,
    base_url: str | None = _DEFAULT_BASE_URL,
    custom_blocked_message: str | None = None,
    **kwargs: Any,
) -> Callable:
    """Pre-pivot alias. HIPAA maps onto the same OPA engine as any other rule path."""
    _ = custom_blocked_message
    return create_compliance_guardrail(
        api_key=api_key, rules="us/hipaa", base_url=base_url, **kwargs
    )


def create_universal_guardrail(
    api_key: str,
    base_url: str | None = _DEFAULT_BASE_URL,
    use_simple_check: bool = False,
    custom_blocked_message: str | None = None,
    **kwargs: Any,
) -> Callable:
    """Pre-pivot alias. Universal maps onto the same OPA engine as any other rule path."""
    _ = use_simple_check, custom_blocked_message
    return create_compliance_guardrail(
        api_key=api_key, rules="global/universal", base_url=base_url, **kwargs
    )
